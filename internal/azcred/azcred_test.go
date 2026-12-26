package azcred

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

const (
	miToken          = `{"access_token":"from-managed-identity","expires_in":"3600","expires_on":"4070908800","resource":"r","token_type":"Bearer"}`
	identityNotFound = `{"error":"invalid_request","error_description":"Identity not found"}`
)

type answer struct {
	code   int
	body   string
	server string // Server header
}

// fakeIMDS answers the probe (no Metadata header) and the token request
// differently, as the real endpoint does, and refuses every other host.
type fakeIMDS struct {
	probe, token answer
	calls        int
}

func (f *fakeIMDS) Do(r *http.Request) (*http.Response, error) {
	if r.URL.Host != metadataHost {
		return nil, errors.New("no network in tests: " + r.URL.Host)
	}
	f.calls++
	a := f.probe
	if r.Header.Get("Metadata") != "" {
		a = f.token
	}
	h := http.Header{}
	if a.server != "" {
		h.Set("Server", a.server)
	}
	return &http.Response{StatusCode: a.code, Header: h, Body: io.NopCloser(strings.NewReader(a.body)), Request: r}, nil
}

// isolate unsets every variable the chain reads (an empty AZURE_CLIENT_ID
// still counts as set) and puts a fake `az` on PATH. It returns a func
// reporting whether az ran.
func isolate(t *testing.T) (azRan func() bool) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake az is a shell script")
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "AZURE_") || strings.HasPrefix(name, "IDENTITY_") ||
			strings.HasPrefix(name, "MSI_") || name == "IMDS_ENDPOINT" {
			t.Setenv(name, "") // restores the value after the test
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "az-ran")
	script := fmt.Sprintf("#!/bin/sh\n: > '%s'\n"+
		`echo '{"accessToken":"from-az","expiresOn":"2099-01-01 00:00:00.000000","expires_on":4070908800,"tokenType":"Bearer"}'`+"\n", marker)
	if err := os.WriteFile(filepath.Join(dir, "az"), []byte(script), 0o700); err != nil { //nolint:gosec // #nosec G306 -- must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return func() bool {
		_, err := os.Stat(marker)
		return err == nil
	}
}

func getToken(t *testing.T, f *fakeIMDS) (string, error) {
	t.Helper()
	cred, err := newWithTransport(f)
	if err != nil {
		t.Fatal(err)
	}
	// MSAL caches managed identity tokens per resource for the whole
	// process, so each test asks for its own.
	scope := "https://" + strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()) + ".example.test/.default"
	tok, err := cred.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{scope}})
	return tok.Token, err
}

// On an AWS machine the metadata address answers, but not as Azure. The
// chain must move on to the `azure/login` session.
func TestNew_AWSMetadataServiceFallsThroughToAzureCLI(t *testing.T) {
	for _, aws := range []answer{
		{code: http.StatusUnauthorized},
		{code: http.StatusForbidden, server: "EC2ws"},
		{code: http.StatusNotFound, server: "EC2ws"},
	} {
		t.Run(fmt.Sprint(aws.code), func(t *testing.T) {
			isolate(t)
			f := &fakeIMDS{probe: aws, token: aws}
			tok, err := getToken(t, f)
			if err != nil || tok != "from-az" {
				t.Fatalf("token = %q, err = %v; want the az session's token", tok, err)
			}
			if f.calls != 1 {
				t.Errorf("metadata calls = %d; want only the probe", f.calls)
			}
		})
	}
}

// 400 is Azure's usual answer to the probe. A 404 can be transient, and a
// 403 can come from a guest proxy that allows the token request itself.
func TestNew_AzureMachineUsesManagedIdentity(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			azRan := isolate(t)
			tok, err := getToken(t, &fakeIMDS{probe: answer{code: code}, token: answer{code: 200, body: miToken}})
			if err != nil || tok != "from-managed-identity" {
				t.Fatalf("token = %q, err = %v; want the managed identity's token", tok, err)
			}
			if azRan() {
				t.Error("az ran although managed identity answered")
			}
		})
	}
}

// GitHub-hosted runners on Azure: a real metadata service, no identity.
func TestNew_AzureMachineWithoutIdentityFallsThroughToAzureCLI(t *testing.T) {
	isolate(t)
	tok, err := getToken(t, &fakeIMDS{probe: answer{code: 400}, token: answer{code: 400, body: identityNotFound}})
	if err != nil || tok != "from-az" {
		t.Fatalf("token = %q, err = %v; want the az session's token", tok, err)
	}
}

// What a real Azure metadata service says about a token request still ends
// the chain: an operator's own managed identity must not be silently
// replaced by whoever is signed in to az.
func TestNew_AzureMachineRefusalStaysAnError(t *testing.T) {
	for _, tc := range []struct {
		name, clientID string
		token          answer
	}{
		{"client ID not assigned", "00000000-0000-0000-0000-000000000001", answer{code: 400, body: identityNotFound}},
		{"token request forbidden", "", answer{code: 403, body: `{"error":"forbidden"}`}},
	} {
		t.Run(strings.ReplaceAll(tc.name, " ", "-"), func(t *testing.T) {
			azRan := isolate(t)
			if tc.clientID != "" {
				t.Setenv("AZURE_CLIENT_ID", tc.clientID)
			}
			tok, err := getToken(t, &fakeIMDS{probe: answer{code: 400}, token: tc.token})
			var failed *azidentity.AuthenticationFailedError
			if !errors.As(err, &failed) {
				t.Fatalf("token = %q, err = %v; want an AuthenticationFailedError", tok, err)
			}
			if azRan() {
				t.Error("az ran after the managed identity request was refused")
			}
		})
	}
}

// TestOnlyThisPackageBuildsTheDefaultChain: a caller that builds its own
// DefaultAzureCredential loses the azure/login session on runners hosted
// on AWS.
func TestOnlyThisPackageBuildsTheDefaultChain(t *testing.T) {
	root := filepath.Join("..", "..")
	found := 0
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path) //nolint:gosec // walking the repo's own sources
			if err != nil {
				return err
			}
			if !strings.Contains(string(src), "NewDefaultAzureCredential(") {
				return nil
			}
			if path == filepath.Join(root, "internal", "azcred", "azcred.go") {
				found++
				return nil
			}
			t.Errorf("%s builds its own DefaultAzureCredential; use azcred.New", path)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found != 1 {
		t.Error("the scan did not see azcred.go; the guard checks nothing")
	}
}
