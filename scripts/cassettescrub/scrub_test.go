package main

import (
	"bytes"
	"context"
	"hash/crc32"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/yaml.v3"
)

// Planted values. All are obviously fake (AWS's documentation account ID,
// made-up project names, sequential GUIDs) yet have the real shape, so they
// exercise exactly the detectors a real recording would.
const (
	fakeSuffix     = "-zz99yy88"
	fakeAccount    = "111122223333"
	fakeProject    = "fake-proj-x1"
	fakeProjectNum = "999988887777"
	fakeSub        = "12345678-1234-1234-1234-123456789abc"
	fakeTenant     = "87654321-4321-4321-4321-cba987654321"
	fakeGUID       = "0f0f0f0f-1111-2222-3333-444455556666"
	fakeGUIDUpper  = "0F0F0F0F-1111-2222-3333-444455556666"
	fakeIP         = "54.0.0.1"
	fakeIPDashed   = "ec2-54-0-0-1.compute-1.amazonaws.com"
	fakeRDSHash    = "zz1yy2xx3ww4"
	fakeRDSHost    = "mydb." + fakeRDSHash + ".us-east-1.rds.amazonaws.com"
	fakeEKS        = "0123456789ABCDEF0123456789ABCDEF"
)

func fakeEnv() map[string]string {
	return map[string]string{
		envSuffixes:     " " + fakeSuffix + " ,",
		envAWSAccounts:  fakeAccount,
		envGCPProjects:  fakeProject,
		envGCPNumbers:   fakeProjectNum,
		envAzureSubs:    fakeSub,
		envAzureTenants: fakeTenant,
	}
}

func getenvFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fakeIDs() *identifiers { return identifiersFromEnv(getenvFrom(fakeEnv())) }

// fullBody plants one value of every category, plus values that must survive.
const fullBody = `{"id":"/subscriptions/` + fakeSub + `/resourceGroups/rg` + fakeSuffix + `/providers/Microsoft.Sql/servers/sql` + fakeSuffix + `",` +
	`"tenantId":"` + fakeTenant + `","principalId":"` + fakeGUID + `","echo":"` + fakeGUIDUpper + `",` +
	`"arn":"arn:aws:iam::` + fakeAccount + `:role/e2e","project":"projects/` + fakeProject + `/zones/a","projectNumber":"` + fakeProjectNum + `",` +
	`"publicIp":"` + fakeIP + `","dns":"` + fakeIPDashed + `","endpoint":"` + fakeRDSHost + `",` +
	`"cluster":"https://` + fakeEKS + `.gr7.us-east-1.eks.amazonaws.com","issuer":"https://oidc.eks.us-east-1.amazonaws.com/id/` + fakeEKS + `",` +
	`"privateIps":["10.0.0.5","172.16.4.4","192.168.1.1","169.254.169.254","100.64.0.1"],"sdk":"aws-sdk-go-v2/1.41.11","semver":"1.2.3.4.5"}`

const fakeCRC = "12345"

// writeCassette saves a go-vcr v4 cassette with the given response bodies to
// dir/name.yaml. Interaction i's request URL embeds fakeGUID so the mapping
// between URL and body can be checked.
func writeCassette(t *testing.T, dir, name string, bodies ...string) string {
	t.Helper()
	c := cassette.New(filepath.Join(dir, name))
	c.MarshalFunc = yaml.Marshal
	for i, body := range bodies {
		reqBody := "Action=Describe&Id=" + fakeGUID
		c.AddInteraction(&cassette.Interaction{
			Request: cassette.Request{
				Method:        http.MethodGet,
				URL:           "https://management.azure.com/subscriptions/" + fakeSub + "/items/" + fakeGUID + "?n=" + strconv.Itoa(i),
				Body:          reqBody,
				ContentLength: int64(len(reqBody)),
				Form:          map[string][]string{"Id": {fakeGUID}},
				Headers:       http.Header{"Authorization": {"REDACTED"}, "X-Ms-Client-Request-Id": {fakeGUID}},
			},
			Response: cassette.Response{
				Body:          body,
				ContentLength: int64(len(body)),
				Headers:       http.Header{"X-Amz-Crc32": {fakeCRC}, "Content-Type": {"application/json"}},
				Status:        "200 OK",
				Code:          http.StatusOK,
			},
		})
	}
	if err := c.Save(); err != nil {
		t.Fatalf("save cassette: %v", err)
	}
	return c.File
}

// runCLI runs the command in-process and returns exit code, stdout, stderr.
func runCLI(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, getenvFrom(env), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCheckFlagsEachCategory(t *testing.T) {
	t.Parallel()
	// A body that carries no identifier, so the only hit is the planted one
	// (the request side of writeCassette is replaced below).
	tests := []struct {
		name     string
		planted  string
		category string
	}{
		{"suffix", "sql" + fakeSuffix, catDenylisted},
		{"aws account", "arn:aws:iam::" + fakeAccount + ":root", catDenylisted},
		{"gcp project id", "projects/" + fakeProject, catDenylisted},
		{"gcp project number", fakeProjectNum, catDenylisted},
		{"azure subscription", "/subscriptions/" + fakeSub, catDenylisted},
		{"azure tenant uppercase", strings.ToUpper(fakeTenant), catDenylisted},
		{"guid", fakeGUID, catGUID},
		{"public ipv4 dotted", "ip " + fakeIP + ".", catIPv4},
		{"public ipv4 ec2 hostname", fakeIPDashed, catIPv4},
		{"rds endpoint hash", fakeRDSHost, catRDS},
		{"eks identifier", "id/" + fakeEKS, catEKS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "c.yaml")
			content := "---\nversion: 2\ninteractions:\n    - id: 0\n      response:\n        body: '" + tt.planted + "'\n"
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := runCLI(t, fakeEnv(), "check", path)
			if code != exitViolation {
				t.Fatalf("exit = %d, want %d; stdout=%q", code, exitViolation, stdout)
			}
			if want := path + ":6: " + tt.category; !strings.Contains(stdout, want) {
				t.Errorf("stdout = %q, want a line %q", stdout, want)
			}
			for _, leak := range []string{tt.planted, strings.TrimPrefix(fakeSuffix, "-"), fakeAccount, fakeProject, fakeProjectNum, fakeSub, fakeTenant, fakeGUID, fakeIP, fakeRDSHash, fakeEKS} {
				if strings.Contains(strings.ToLower(stdout+stderr), strings.ToLower(leak)) {
					t.Errorf("output leaks a planted value: %q", stdout+stderr)
				}
			}
		})
	}
}

func TestCheckCleanFilePasses(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "clean.yaml")
	body := `{"ip":"203.0.113.7","private":"10.1.2.3","guid":"` + guidPrefix + `aaaaaaaaaaab","sub":"` + zeroGUID + `","rds":"db.` + rdsHashRepl + `.us-east-1.rds.amazonaws.com","eks":"` + eksRepl + `"}`
	if err := os.WriteFile(path, []byte("body: '"+body+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCLI(t, fakeEnv(), "check", path); code != exitOK {
		t.Fatalf("exit = %d; stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestScrubThenCheckPasses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeCassette(t, dir, "full", fullBody, `{"next":"`+fakeGUID+`"}`)

	if code, _, _ := runCLI(t, fakeEnv(), "check", path); code != exitViolation {
		t.Fatalf("check before scrub: exit = %d, want %d", code, exitViolation)
	}
	if code, _, stderr := runCLI(t, fakeEnv(), "scrub", path); code != exitOK {
		t.Fatalf("scrub: exit = %d; stderr=%q", code, stderr)
	}
	if code, stdout, stderr := runCLI(t, fakeEnv(), "check", path); code != exitOK {
		t.Fatalf("check after scrub: exit = %d; stdout=%q stderr=%q", code, stdout, stderr)
	}

	got := readFile(t, path)
	for _, want := range []string{
		"/subscriptions/" + zeroGUID + "/resourceGroups/rg/", "servers/sql\"", tenantGUID,
		"arn:aws:iam::" + zeroAccount + ":role/e2e", "projects/" + gcpProjectRepl + "/zones",
		`"projectNumber":"` + zeroAccount + `"`, `"publicIp":"203.0.113.1"`,
		"ec2-203-0-113-1.compute-1", "mydb." + rdsHashRepl + ".us-east-1.rds.amazonaws.com",
		"https://" + eksRepl + ".gr7", "/id/" + eksRepl,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("scrubbed cassette lacks %q", want)
		}
	}
}

func TestScrubbedCassettePassesCheckFixtures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeCassette(t, dir, "full", fullBody)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), "bash", filepath.Join(root, "scripts", "check-fixtures.sh"), dir) //nolint:gosec // G204: fixed script, temp dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("check-fixtures.sh failed: %v\n%s", err, out)
	}
}

func TestScrubMappingConsistentAcrossURLAndBody(t *testing.T) {
	t.Parallel()
	path := writeCassette(t, t.TempDir(), "map", fullBody, `{"next":"`+fakeGUID+`"}`)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	c := loadCassette(t, path)
	want := guidPrefix + base6Letters(0)
	for i, in := range c.Interactions {
		if !strings.Contains(in.Request.URL, "/items/"+want+"?") {
			t.Errorf("interaction %d URL = %q, want the GUID mapped to %q", i, in.Request.URL, want)
		}
		if got := in.Request.Form.Get("Id"); got != want {
			t.Errorf("interaction %d form Id = %q, want %q", i, got, want)
		}
		if got := in.Request.Headers.Get("X-Ms-Client-Request-Id"); got != want {
			t.Errorf("interaction %d header = %q, want %q", i, got, want)
		}
	}
	if body := c.Interactions[0].Response.Body; !strings.Contains(body, `"principalId":"`+want+`"`) ||
		!strings.Contains(body, `"echo":"`+strings.ToUpper(want)+`"`) {
		t.Errorf("response body does not reuse the URL's placeholder (case kept): %s", body)
	}
	if body := c.Interactions[1].Response.Body; body != `{"next":"`+want+`"}` {
		t.Errorf("second response body = %q", body)
	}
}

func TestScrubRecomputesCRC32AndContentLength(t *testing.T) {
	t.Parallel()
	path := writeCassette(t, t.TempDir(), "crc", fullBody)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	in := loadCassette(t, path).Interactions[0]
	body := in.Response.Body
	if len(body) == len(fullBody) {
		t.Fatal("test setup: scrub should have changed the body length")
	}
	wantCRC := strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(body))), 10)
	if got := in.Response.Headers.Get("X-Amz-Crc32"); got != wantCRC {
		t.Errorf("X-Amz-Crc32 = %s, want %s (CRC of the scrubbed body)", got, wantCRC)
	}
	if in.Response.ContentLength != int64(len(body)) {
		t.Errorf("response content_length = %d, want %d", in.Response.ContentLength, len(body))
	}
	if in.Request.ContentLength != int64(len(in.Request.Body)) {
		t.Errorf("request content_length = %d, want %d", in.Request.ContentLength, len(in.Request.Body))
	}
}

func TestScrubLeavesContentLengthItDidNotDescribe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	c := cassette.New(filepath.Join(dir, "chunked"))
	c.MarshalFunc = yaml.Marshal
	c.AddInteraction(&cassette.Interaction{Response: cassette.Response{Body: fakeGUID, ContentLength: -1, Code: http.StatusOK}})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if err := scrubFile(c.File, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	if got := loadCassette(t, c.File).Interactions[0].Response.ContentLength; got != -1 {
		t.Errorf("content_length = %d, want -1 (chunked) kept", got)
	}
}

func TestScrubKeepsNonPublicAddressesAndVersions(t *testing.T) {
	t.Parallel()
	path := writeCassette(t, t.TempDir(), "keep", fullBody)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, path)
	for _, keep := range []string{"10.0.0.5", "172.16.4.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "aws-sdk-go-v2/1.41.11", `"1.2.3.4.5"`} {
		if !strings.Contains(got, keep) {
			t.Errorf("scrub changed %q, which identifies nothing", keep)
		}
	}
}

func TestScrubIsIdempotent(t *testing.T) {
	t.Parallel()
	path := writeCassette(t, t.TempDir(), "idem", fullBody, `{"next":"`+fakeGUID+`"}`)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	first := readFile(t, path)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	if second := readFile(t, path); second != first {
		t.Errorf("second scrub changed the file:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestScrubKeepsAndScrubsHeaderComments(t *testing.T) {
	t.Parallel()
	path := writeCassette(t, t.TempDir(), "hdr", `{}`)
	raw := readFile(t, path)
	header := "# PROVENANCE: recorded against sql" + fakeSuffix + "\n#\n"
	if err := os.WriteFile(path, []byte(header+raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, path); !strings.HasPrefix(got, "# PROVENANCE: recorded against sql\n#\n---\n") {
		t.Errorf("header not kept or not scrubbed:\n%s", got)
	}
}

func TestScrubReservesExistingPlaceholders(t *testing.T) {
	t.Parallel()
	taken := guidPrefix + base6Letters(0)
	path := writeCassette(t, t.TempDir(), "reserve", `{"old":"`+taken+`","oldip":"203.0.113.1","new":"`+fakeGUID+`","ip":"`+fakeIP+`"}`)
	if err := scrubFile(path, fakeIDs()); err != nil {
		t.Fatal(err)
	}
	got := loadCassette(t, path).Interactions[0].Response.Body
	want := `{"old":"` + taken + `","oldip":"203.0.113.1","new":"` + guidPrefix + base6Letters(1) + `","ip":"203.0.113.2"}`
	if got != want {
		t.Errorf("body = %s\nwant   %s", got, want)
	}
}

func TestRunUsageErrors(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	tests := []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"no files", []string{"check"}},
		{"unknown mode", []string{"fix", missing}},
		{"check missing file", []string{"check", missing}},
		{"scrub missing file", []string{"scrub", missing}},
		{"scrub non-yaml name", []string{"scrub", "cassette.json"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if code, _, _ := runCLI(t, nil, tt.args...); code != exitUsage {
				t.Errorf("exit = %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestScrubLoadErrorDoesNotEchoContent(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("version: "+fakeAccount+"x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, fakeEnv(), "scrub", path)
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if strings.Contains(stdout+stderr, fakeAccount) {
		t.Errorf("load error echoes file content: %q", stderr)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loadCassette(t *testing.T, path string) *cassette.Cassette {
	t.Helper()
	c, err := cassette.Load(strings.TrimSuffix(path, ".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
