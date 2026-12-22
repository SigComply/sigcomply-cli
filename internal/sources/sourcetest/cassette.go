package sourcetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/smithy-go/encoding/cbor"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/recorder"
)

// This file is the L2 HTTP record/replay seam (WU-1.2). A plugin's test points
// its HTTP client at a recorded cassette and replays it offline through the
// real SDK deserializer. Recording is a maintainer/live-test step that scrubs
// secrets to the §4 placeholders before anything touches disk.

// ReplayClient returns an *http.Client that replays the named go-vcr cassette
// with no network access. cassetteName is the path without the ".yaml" suffix
// (e.g. "testdata/cassettes/list_repos"); replay errors if a request was not
// pre-recorded, which is what keeps the per-PR suite deterministic and offline.
//
// Interactions are replayable, so the same cassette serves a plugin that hits
// an endpoint more than once and the conformance harness's two Collect runs.
func ReplayClient(t *testing.T, cassetteName string) *http.Client {
	t.Helper()
	return ReplayClientWithMatcher(t, cassetteName, MethodURLMatcher)
}

// ReplayClientWithMatcher is ReplayClient with a caller-supplied request
// matcher — used by providers whose operations collide on method+URL (e.g.
// AWS query/json protocols; see AWSMatcher).
func ReplayClientWithMatcher(t *testing.T, cassetteName string, matcher cassette.MatcherFunc) *http.Client {
	t.Helper()
	rec, err := recorder.New(
		cassetteName,
		recorder.WithMode(recorder.ModeReplayOnly),
		recorder.WithSkipRequestLatency(true),
		recorder.WithReplayableInteractions(true),
		recorder.WithMatcher(matcher),
	)
	if err != nil {
		t.Fatalf("sourcetest: load cassette %q: %v", cassetteName, err)
	}
	t.Cleanup(func() {
		if err := rec.Stop(); err != nil {
			t.Errorf("sourcetest: stop recorder: %v", err)
		}
	})
	return rec.GetDefaultClient()
}

// RecordClient returns an *http.Client that records real traffic into the named
// cassette on first run (then replays), scrubbing every interaction to the §4
// placeholders via RedactInteraction before it is written. This is the
// maintainer/live path (build-tagged or one-off), never the per-PR suite. A nil
// realTransport defaults to http.DefaultTransport.
func RecordClient(t *testing.T, cassetteName string, realTransport http.RoundTripper) *http.Client {
	t.Helper()
	return RecordClientWithMatcher(t, cassetteName, realTransport, MethodURLMatcher)
}

// RecordClientWithMatcher is RecordClient with a caller-supplied request
// matcher (the same one replay will use), so multi-operation recordings whose
// requests share a URL are de-duplicated correctly while recording.
func RecordClientWithMatcher(t *testing.T, cassetteName string, realTransport http.RoundTripper, matcher cassette.MatcherFunc) *http.Client {
	t.Helper()
	if realTransport == nil {
		realTransport = http.DefaultTransport
	}
	rec, err := recorder.New(
		cassetteName,
		recorder.WithMode(recorder.ModeRecordOnce),
		recorder.WithRealTransport(realTransport),
		recorder.WithReplayableInteractions(true),
		recorder.WithMatcher(matcher),
		recorder.WithHook(RedactInteraction, recorder.BeforeSaveHook),
	)
	if err != nil {
		t.Fatalf("sourcetest: open cassette %q for recording: %v", cassetteName, err)
	}
	t.Cleanup(func() {
		if err := rec.Stop(); err != nil {
			t.Errorf("sourcetest: stop recorder: %v", err)
		}
	})
	return rec.GetDefaultClient()
}

// MethodURLMatcher matches a live request to a recorded interaction on method +
// URL only. The strict v4 default also compares headers and bodies, which
// breaks the moment a credential header (redacted in the cassette) differs from
// the live token — exactly what redaction guarantees. Method+URL is the stable
// identity of a read-only collection request.
//
//nolint:gocritic // signature is fixed by cassette.MatcherFunc (value receiver).
func MethodURLMatcher(r *http.Request, i cassette.Request) bool {
	return r.Method == i.Method && r.URL.String() == i.URL
}

// AWSMatcher matches AWS SDK requests, which the default method+URL matcher
// cannot tell apart. AWS "query protocol" services (IAM, STS) send every
// operation as POST to one identical URL (e.g. https://iam.amazonaws.com/) with
// the operation AND its parameters in the form-encoded body. "json protocol"
// services (DynamoDB, KMS, …) carry the operation in the X-Amz-Target header and
// the parameters in the JSON body — so two calls of the SAME operation on
// different resources (e.g. DescribeKey per key) share an X-Amz-Target and a URL
// and differ ONLY in the body. So the matcher requires method + URL +
// X-Amz-Target (equal — both empty for query) + an identical request body. It
// deliberately never compares Authorization / X-Amz-Date (the SigV4 signature +
// timestamp differ between record and replay). REST services (S3) have distinct
// per-operation URLs; method+URL already separates them and the body matches
// trivially (often empty).
//
//nolint:gocritic // signature is fixed by cassette.MatcherFunc (value receiver).
func AWSMatcher(r *http.Request, i cassette.Request) bool {
	if r.Method != i.Method || r.URL.String() != i.URL {
		return false
	}
	if r.Header.Get("X-Amz-Target") != i.Headers.Get("X-Amz-Target") {
		return false
	}
	live := readRequestBody(r)
	if live == i.Body {
		return true
	}
	if isCBOR(r.Header) && isCBOR(i.Headers) {
		return cborValuesEqual(live, i.Body)
	}
	return false
}

// isCBOR reports whether a request carries an rpc-v2-cbor body (CloudWatch and
// the other Smithy RPCv2 services).
func isCBOR(h http.Header) bool {
	return strings.Contains(h.Get("Content-Type"), "application/cbor")
}

// cborValuesEqual compares two CBOR request bodies by decoded value rather than
// by bytes. The same payload has more than one valid encoding — an empty map is
// `a0` (definite length) or `bf ff` (indefinite length) — and which one the AWS
// SDK emits has changed across SDK releases without any change to the API
// contract. Byte comparison would then fail a cassette that is still perfectly
// valid, so re-encode both sides through one encoder and compare that.
func cborValuesEqual(live, recorded string) bool {
	lv, err := cbor.Decode([]byte(live))
	if err != nil {
		return false
	}
	rv, err := cbor.Decode([]byte(recorded))
	if err != nil {
		return false
	}
	return bytes.Equal(cbor.Encode(lv), cbor.Encode(rv))
}

// readRequestBody returns the live request body as a string and restores
// r.Body, so the cassette matcher loop (called once per recorded interaction
// against the same *http.Request) and any subsequent real RoundTrip still see
// it — mirroring go-vcr's own default body matcher. AWS SDK v2 (smithy) never
// sets GetBody, so the read-and-restore path is the one that fires.
func readRequestBody(r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody {
		return ""
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		return ""
	}
	r.Body = io.NopCloser(bytes.NewReader(buf.Bytes()))
	return buf.String()
}

// Redaction patterns mirror the §4 placeholder table. Order matters: specific
// secrets are scrubbed before the broad 12-digit account-ID sweep (which also
// zeroes the account field inside any ARN).
var (
	reAccessKey   = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reBearer      = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)
	reEmail       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	reAccountID   = regexp.MustCompile(`\b\d{12}\b`)
	exampleDomain = regexp.MustCompile(`@example\.(com|org|net)$`)
	// A bare 12-digit JSON *number value* (e.g. Azure `"maxSizeBytes":107374182400`)
	// — preceded by :/,/[ and followed by ,/}/] — must NOT become 000000000000
	// (leading zeros are invalid JSON, and byte sizes aren't identity). Zero these
	// to a single 0 before the broad account-ID sweep handles quoted IDs and ARNs.
	reBareNum = regexp.MustCompile(`([:,\[]\s*)\d{12}(\s*[,}\]])`)

	// Header names whose entire value is a secret — replaced wholesale.
	sensitiveHeaders = map[string]bool{
		"Authorization":        true,
		"Proxy-Authorization":  true,
		"Cookie":               true,
		"Set-Cookie":           true,
		"X-Api-Key":            true,
		"X-Amz-Security-Token": true,
		"X-Amz-Credential":     true,
		"X-Goog-Api-Key":       true,
		"Private-Token":        true, // GitLab PAT (canonical form of PRIVATE-TOKEN)
		"Job-Token":            true, // GitLab CI job token
	}
)

// RedactInteraction is the go-vcr BeforeSaveHook that scrubs a recorded
// interaction's headers, URL, and bodies to the stable §4 placeholders, so a
// committed cassette never leaks identity and the WU-0.3 fixture gate passes.
// (Username/login scrubbing beyond email-style logins is field-specific and is
// a plugin's responsibility via an additional hook, not this generic pass.)
func RedactInteraction(i *cassette.Interaction) error {
	scrubHeaders(i.Request.Headers)
	scrubHeaders(i.Response.Headers)
	scrubValues(i.Request.Form) // go-vcr also persists the parsed form, which mirrors a form-encoded body
	i.Request.URL = scrubString(i.Request.URL)
	i.Request.Body = scrubString(i.Request.Body)
	i.Response.Body = scrubString(i.Response.Body)
	refreshAmzCrc32(i.Response.Headers, i.Response.Body)
	return nil
}

// refreshAmzCrc32 rewrites a recorded X-Amz-Crc32 header (DynamoDB sends one)
// to the CRC32 of the scrubbed body. The SDK checks it on replay, so a value
// computed over the pre-scrub body would fail every replay.
func refreshAmzCrc32(h http.Header, body string) {
	if h.Get("X-Amz-Crc32") == "" {
		return
	}
	h.Set("X-Amz-Crc32", strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(body))), 10))
}

// scrubValues scrubs every value of a url.Values-shaped map (e.g. the recorded
// request Form, which AWS query-protocol requests populate alongside Body).
func scrubValues(v map[string][]string) {
	for _, vals := range v {
		for k := range vals {
			vals[k] = scrubString(vals[k])
		}
	}
}

func scrubHeaders(h http.Header) {
	for name, vals := range h {
		if sensitiveHeaders[http.CanonicalHeaderKey(name)] {
			h[name] = []string{"REDACTED"}
			continue
		}
		for k, v := range vals {
			vals[k] = scrubString(v)
		}
	}
}

func scrubString(s string) string {
	s = reAccessKey.ReplaceAllStringFunc(s, redactAccessKey)
	s = reBearer.ReplaceAllString(s, "Bearer REDACTED")
	s = reEmail.ReplaceAllStringFunc(s, redactEmail)
	// Bare numeric JSON values first (→ 0, keeping valid JSON), then quoted IDs /
	// ARNs (→ 000000000000). Run twice so back-to-back matches sharing a delimiter
	// are both caught.
	s = reBareNum.ReplaceAllString(s, "${1}0${2}")
	s = reBareNum.ReplaceAllString(s, "${1}0${2}")
	s = reAccountID.ReplaceAllString(s, "000000000000")
	return s
}

// redactEmail maps each distinct real email to a stable, DISTINCT placeholder in
// the reserved example.com domain. Like redactAccessKey, distinctness matters:
// identity-bearing sources (GCP iam bindings, directory users, Okta/Entra users)
// key records on the member address, so collapsing every email to one placeholder
// would alias separate members into a single record and drop the others. The hash
// is deterministic, so the same email scrubs to the same placeholder everywhere it
// appears; reserved-domain emails (already placeholders) pass through unchanged.
func redactEmail(m string) string {
	if exampleDomain.MatchString(m) {
		return m
	}
	sum := sha256.Sum256([]byte(m))
	return "user-" + strings.ToLower(hex.EncodeToString(sum[:]))[:12] + "@example.com"
}

// redactAccessKey maps each distinct AWS access key ID to a stable, distinct
// placeholder that still contains "EXAMPLE" (so the WU-0.3 fixture gate accepts
// it). Distinctness matters: plugins key records on the access key ID (e.g. the
// iam_access_key source), so collapsing every key to one placeholder would alias
// separate records and collide their per-key follow-up requests under the
// matcher. The hash is deterministic, so the same key scrubs to the same
// placeholder everywhere it appears (response body and request body alike).
func redactAccessKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "AKIAEXAMPLE" + strings.ToUpper(hex.EncodeToString(sum[:]))[:9]
}
