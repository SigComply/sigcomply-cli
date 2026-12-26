package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/spec"
	"github.com/sigcomply/sigcomply-cli/internal/vault"
)

// Self-tests of the live E2E harness (live_e2e_harness_test.go). The live
// tests only run against real accounts, so without these the harness's
// parsing and read-back would first run inside a release.

const harnessTokenEnv = "LIVE_E2E_HARNESS_GITHUB_TOKEN"

// harnessProvider is a live provider made hermetic: the GitHub source
// replays its committed cassette from a local server, and the vault is a
// local folder under a per-run prefix, as a cloud bucket would be.
func harnessProvider(t *testing.T) liveProvider {
	t.Helper()
	fg := newFakeGitHub(t)
	root := t.TempDir()
	return liveProvider{
		sources: func(map[string]string) []liveSource {
			return sameConfig([]string{"github"}, map[string]string{
				"org": githubCassetteOrg, "base_url": fg.srv.URL, "token_env": harnessTokenEnv,
			})
		},
		vault: func(_ map[string]string, prefix string) spec.VaultConfig {
			return spec.VaultConfig{Backend: backendLocal, Config: map[string]any{pathKey: filepath.Join(root, filepath.FromSlash(prefix))}}
		},
	}
}

// TestLiveE2EHarness_PassesARealRun runs the whole harness, both
// frameworks, against the built binary: the counts line parses, the run
// folder is found by listing the vault, the integrity report and every
// envelope verify.
func TestLiveE2EHarness_PassesARealRun(t *testing.T) {
	t.Setenv(harnessTokenEnv, "dummy-token")
	t.Setenv(liveRequiredEnv, "")
	t.Setenv(liveBinaryEnv, "")
	t.Setenv(liveOutputEnv, "")
	runLiveE2E(t, harnessProvider(t))
}

// One run, checked again after each kind of damage: the harness must
// report it, by path and policy ID only.
func TestLiveE2EHarness_ReportsDamage(t *testing.T) {
	t.Setenv(harnessTokenEnv, "dummy-token")
	p := harnessProvider(t)
	bin := sigcomplyBinary(t)
	dir := t.TempDir()
	vcfg := p.vault(nil, liveRunPrefix(t))
	manual := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(manual, 0o750); err != nil {
		t.Fatal(err)
	}
	srcs := append(p.sources(nil), liveSource{manualSourceID, map[string]string{liveKeyBackend: backendLocal, pathKey: manual}})
	config := filepath.Join(dir, defaultFW+".sigcomply.yaml")
	writeLiveConfig(t, config, defaultFW, srcs, vcfg)
	res := runLiveBinary(t, bin, dir, "check-soc2", "check", "--config", config, "--no-cloud")

	if got := verifyLiveRun(t, bin, dir, defaultFW, config, "", &vcfg, res); len(got) != 0 {
		t.Fatalf("an undamaged run reported problems: %q", got)
	}

	ctx := context.Background()
	v, err := vault.FromConfig(ctx, &vcfg)
	if err != nil {
		t.Fatal(err)
	}
	const missing = "no policy reported the error the fixture account must cause; did a source stop refusing?"
	if got := verifyLiveRun(t, bin, dir, defaultFW, config, "an error nothing reports", &vcfg, res); !slices.Equal(got, []string{missing}) {
		t.Errorf("expected error absent: problems %q; want only %q", got, missing)
	}
	_, run, keys, _ := liveRunFolder(ctx, v, defaultFW)
	var envelope string
	for _, k := range keys {
		if strings.Contains(k, "/envelopes/") {
			envelope = k
			break
		}
	}
	if envelope == "" {
		t.Fatal("the run wrote no envelope to tamper with")
	}
	file := filepath.Join(vcfg.Str(pathKey), filepath.FromSlash(envelope))
	body, err := os.ReadFile(file) //nolint:gosec // #nosec G304 -- the test's own vault
	if err != nil {
		t.Fatal(err)
	}
	// Still valid JSON, but a signed field changed.
	tampered := strings.Replace(string(body), `"source_id":"`, `"source_id":"x`, 1)
	if tampered == string(body) {
		t.Fatal("envelope has no source_id to tamper with")
	}
	if err := os.WriteFile(file, []byte(tampered), 0o600); err != nil { //nolint:gosec // #nosec G703 -- a path inside the test's own vault
		t.Fatal(err)
	}

	got := verifyLiveRun(t, bin, dir, defaultFW, config, "", &vcfg, res)
	rel := strings.TrimPrefix(envelope, run+"/")
	if !slices.Contains(got, "envelope "+rel+" does not verify") {
		t.Errorf("tampered envelope: problems %q; want one naming %s", got, rel)
	}
	if !slices.ContainsFunc(got, func(p string) bool { return strings.HasPrefix(p, "integrity: ") }) {
		t.Errorf("tampered envelope: problems %q; want the integrity report to flag the hash", got)
	}
}

func TestLiveE2EHarness_OutputDir(t *testing.T) {
	root := t.TempDir()
	t.Setenv(liveOutputEnv, root)
	t.Setenv(liveRequiredEnv, "")
	if dir := liveOutputDir(t); !strings.HasPrefix(dir, root+string(filepath.Separator)) {
		t.Errorf("liveOutputDir = %s; want a folder under %s", dir, root)
	}
	t.Setenv(liveRequiredEnv, "1")
	if dir := liveOutputDir(t); strings.HasPrefix(dir, root) {
		t.Errorf("liveOutputDir = %s under LIVE_E2E_REQUIRED=1; want a temp directory, never the kept one", dir)
	}
}

func TestLiveE2EHarness_CheckOutcomeProblems(t *testing.T) {
	const clean = "SigComply check soc2/2026-Q4 — 3 policies\n  pass=1 fail=1 carried=0 skip=1 error=0 na=0 waived=0\n"
	const errored = "  pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0\n"
	for _, tc := range []struct {
		name    string
		code    int
		stdout  string
		failing []string
		allowed int
		expect  bool
		want    []string
	}{
		{name: "pass", code: 0, stdout: clean},
		{name: "violations", code: 1, stdout: clean},
		{name: "execution error", code: 2, stdout: errored, failing: []string{"soc2.a", "soc2.b"}, want: []string{
			`check exit code = 2; want 0 or 1. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; policies in error: soc2.a, soc2.b`,
			`check reported policies in error: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; policies in error: soc2.a, soc2.b`,
		}},
		{name: "only accepted errors", code: 2, stdout: errored, allowed: 2, expect: true},
		{name: "accepted errors with exit 0", code: 0, stdout: errored, allowed: 2, expect: true, want: []string{
			`check exit code = 0; want 2, because policies are in error. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"`,
		}},
		{name: "accepted errors with exit 1", code: 1, stdout: errored, allowed: 2, expect: true, want: []string{
			`check exit code = 1; want 2, because policies are in error. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"`,
		}},
		{name: "the expected error is missing", code: 1, stdout: clean, expect: true, want: []string{
			"no policy reported the error the fixture account must cause; did a source stop refusing?",
		}},
		{name: "one error accepted, one not", code: 2, stdout: errored, failing: []string{"soc2.b"}, allowed: 1, want: []string{
			`check exit code = 2; want 0 or 1. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; policies in error: soc2.b`,
			`check reported policies in error: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; policies in error: soc2.b`,
		}},
		{name: "an error missing from the vault", code: 2, stdout: errored, allowed: 1, want: []string{
			`check exit code = 2; want 0 or 1. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; no policy result in error`,
			`check reported policies in error: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; no policy result in error`,
		}},
		{name: "accepted errors do not excuse another exit code", code: 3, stdout: errored, allowed: 2, want: []string{
			`check exit code = 3; want 0 or 1. counts: "pass=1 fail=0 carried=0 skip=0 error=2 na=0 waived=0"; no policy result in error`,
		}},
		{name: "config error prints no counts", code: 3, stdout: "", want: []string{
			`check exit code = 3; want 0 or 1. counts: ""; no policy result in error`,
			`check printed no counts line (exit 3)`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkOutcomeProblems(tc.code, tc.stdout, tc.failing, tc.allowed, tc.expect); !slices.Equal(got, tc.want) {
				t.Errorf("problems = %q; want %q", got, tc.want)
			}
		})
	}
}

// Only an error whose reason holds the provider's accepted text is let
// through: the same policy failing for another reason still fails the run.
func TestLiveE2EHarness_ErroredPolicies(t *testing.T) {
	ctx := context.Background()
	vcfg := spec.VaultConfig{Backend: backendLocal, Config: map[string]any{pathKey: t.TempDir()}}
	v, err := vault.FromConfig(ctx, &vcfg)
	if err != nil {
		t.Fatal(err)
	}
	results := map[string]core.PolicyResult{
		"soc2.off":     {Status: core.StatusError, Diag: map[string]any{collectErrorKey: "x: no scanner is on, so y"}},
		"soc2.denied":  {Status: core.StatusError, Diag: map[string]any{collectErrorKey: "x: 403"}},
		"soc2.no_diag": {Status: core.StatusError},
		"soc2.pass":    {Status: core.StatusPass, Diag: map[string]any{collectErrorKey: "no scanner is on"}},
	}
	keys := make([]string, 0, len(results))
	for id, pr := range results {
		pr.PolicyID = id
		data, err := json.Marshal(pr)
		if err != nil {
			t.Fatal(err)
		}
		key := "run/" + id + "/result.json"
		if err := v.PutBinary(ctx, key, data, nil); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	failed, allowed := erroredPolicies(ctx, v, keys, "no scanner is on")
	if !slices.Equal(failed, []string{"soc2.denied", "soc2.no_diag"}) || !slices.Equal(allowed, []string{"soc2.off"}) {
		t.Errorf("failed %q, allowed %q", failed, allowed)
	}
	if failed, allowed = erroredPolicies(ctx, v, keys, ""); len(failed) != 3 || len(allowed) != 0 {
		t.Errorf("nothing accepted: failed %q, allowed %q; want all three to fail", failed, allowed)
	}
}

func TestLiveE2EHarness_NeverConsulted(t *testing.T) {
	stderr := "WARN unbound-source: aws.inspector is configured but no policy slot accepts what it emits, so it was never consulted\n" +
		"WARN unbound-source: gcp.scc is configured but no policy slot accepts what it emits, so it was never consulted\n"
	byRun := map[string][]string{
		defaultFW: unboundSources(stderr),
		isoFW:     unboundSources("WARN unbound-source: gcp.scc is configured but no policy slot accepts what it emits\n"),
	}
	if got := neverConsulted(byRun, 2); !slices.Equal(got, []string{"gcp.scc"}) {
		t.Errorf("neverConsulted = %q; want only the source unbound in both frameworks", got)
	}
}

func TestLiveE2EHarness_UnsetVariableSkips(t *testing.T) {
	const name = "LIVE_E2E_HARNESS_UNSET_VARIABLE"
	t.Setenv(name, "")
	t.Setenv(liveRequiredEnv, "")
	skipped := false
	t.Run("optional", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		liveRequireEnv(t, name)
	})
	if !skipped {
		t.Error("an unset variable without LIVE_E2E_REQUIRED did not skip")
	}
}

const harnessHelperEnv = "LIVE_E2E_HARNESS_HELPER"

// TestLiveE2EHarness_RequiredHelper is run only as a subprocess by
// TestLiveE2EHarness_RequiredFailsInsteadOfSkipping: a t.Fatal cannot be
// asserted in-process without failing the caller.
func TestLiveE2EHarness_RequiredHelper(t *testing.T) {
	switch os.Getenv(harnessHelperEnv) {
	case "env":
		liveRequireEnv(t, "LIVE_E2E_HARNESS_UNSET_VARIABLE")
	case "binary":
		liveBinary(t)
	default:
		t.Skip("subprocess helper")
	}
}

// Under LIVE_E2E_REQUIRED=1 a missing variable, or a missing released
// binary, must fail the test: go test exits 0 on skips, so a skip would
// let a release be promoted unchecked.
func TestLiveE2EHarness_RequiredFailsInsteadOfSkipping(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"env", "LIVE_E2E_REQUIRED=1 but LIVE_E2E_HARNESS_UNSET_VARIABLE unset"},
		{"binary", "LIVE_E2E_REQUIRED=1 but SIGCOMPLY_E2E_BINARY is unset"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestLiveE2EHarness_RequiredHelper$", "-test.count=1") //nolint:gosec // #nosec G204 -- this test binary
			cmd.Env = append(os.Environ(), harnessHelperEnv+"="+tc.mode, liveRequiredEnv+"=1",
				liveBinaryEnv+"=", "LIVE_E2E_HARNESS_UNSET_VARIABLE=")
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("helper passed under LIVE_E2E_REQUIRED=1; want a failure\n%s", out)
			}
			if !strings.Contains(string(out), tc.want) || strings.Contains(string(out), "SKIP") {
				t.Errorf("helper output does not fail with %q:\n%s", tc.want, out)
			}
		})
	}
}

// A vault that cannot be opened is reported by class and exit code only:
// the error itself names accounts and buckets, and the log is public.
func TestLiveE2EHarness_VaultOpenProblem(t *testing.T) {
	const secret = "examplevaultaccount"
	rejected := func(code int, host, body string) error {
		return &azidentity.AuthenticationFailedError{RawResponse: &http.Response{
			StatusCode: code,
			Body:       io.NopCloser(strings.NewReader(secret + body)),
			Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: host, Path: "/" + secret}},
		}}
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"metadata endpoint", rejected(401, "169.254.169.254", ""), "credential rejected, HTTP 401, metadata endpoint"},
		{"token endpoint", rejected(400, "login.example.test", " AADSTS70021: no match"), "credential rejected, HTTP 400, AADSTS70021"},
		{"rejected without a response", &azidentity.AuthenticationFailedError{}, "credential rejected"},
		{"storage", &azcore.ResponseError{StatusCode: 403, ErrorCode: secret}, "HTTP 403"},
		{"timeout", context.DeadlineExceeded, "timeout"},
		{"az session", errors.New("AzureCLICredential: AADSTS700024: expired"), "AADSTS700024"},
		{"anything else", errors.New("dial"), "unclassified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := vaultOpenProblem("azure_blob", 3, fmt.Errorf("open %s: %w", secret, tc.err))
			want := "open the azure_blob vault for read-back: " + tc.want + " (check exit code 3)"
			if got != want {
				t.Errorf("problem = %q; want %q", got, want)
			}
		})
	}
}
