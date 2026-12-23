package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// opaqueSub is a made-up subscription ID in the shape Azure uses.
const opaqueSub = "3f9c1b52-7d4e-4a86-9b1f-5c2de8a7046b"

// skipToken builds a page token the way Azure Resource Manager does: base64
// of deflated JSON that holds the next request.
func skipToken(t *testing.T, sub string) string {
	t.Helper()
	var b bytes.Buffer
	w, err := flate.NewWriter(&b, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"nextPartitionKey":"1!8","url":"https://management.azure.com/subscriptions/` + sub + `/providers/x"}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// packed is the token's JSON compressed by w and base64-encoded.
func packed(t *testing.T, wrap func(io.Writer) io.WriteCloser) string {
	t.Helper()
	var b bytes.Buffer
	w := wrap(&b)
	if _, err := w.Write([]byte(`{"url":"https://management.azure.com/subscriptions/` + opaqueSub + `/providers/x"}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func emptyIDs() *identifiers { return identifiersFromEnv(func(string) string { return "" }) }

func TestOpaque_CheckSeesIntoPageTokens(t *testing.T) {
	tok := skipToken(t, opaqueSub)
	for name, text := range map[string]string{
		"deflated":         "body: " + tok,
		"percent-encoded":  "url: https://x/?t=" + url.QueryEscape(tok),
		"lower-case":       "body: " + strings.NewReplacer("%2F", "%2f", "%2B", "%2b", "%3D", "%3d").Replace(url.QueryEscape(tok)),
		"plain base64":     "body: " + base64.StdEncoding.EncodeToString([]byte("subscriptions/"+opaqueSub+"/x")),
		"after %3D":        "url: https://x/?t%3D" + url.QueryEscape(tok),
		"after a path":     "url: https://x/page/" + tok,
		"gzip":             "body: " + packed(t, func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }),
		"zlib":             "body: " + packed(t, func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }),
		"truncated":        "body: " + tok[:len(tok)-6],
		"JSON escapes":     "body: " + strings.NewReplacer("+", `\u002B`, "/", `\u002F`, "=", `\u003D`).Replace(tok),
		"encoded twice":    "url: https://x/?t=" + url.QueryEscape(url.QueryEscape(tok)),
		"token in a token": "body: " + base64.StdEncoding.EncodeToString([]byte(`{"next":"`+tok+`"}`)),
	} {
		vs, err := checkText(text, emptyIDs())
		if err != nil {
			t.Fatal(err)
		}
		if len(vs) == 0 {
			t.Errorf("%s: the hidden subscription ID was not reported", name)
		}
	}
	clean := map[string]string{
		"placeholder": skipToken(t, "00000000-0000-0000-0000-000000000000"),
		"certificate": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x30, 0x82, 0x01, 0x9f}, 40)),
	}
	for name, v := range clean {
		vs, err := checkText("body: "+v, emptyIDs())
		if err != nil {
			t.Fatal(err)
		}
		if len(vs) != 0 {
			t.Errorf("%s: a harmless encoded value was reported: %v", name, vs)
		}
	}
}

// The recorder replays by URL, so the token in one response body and the
// same token in the next request must become the same placeholder.
func TestOpaque_ScrubKeepsBodyAndURLEqual(t *testing.T) {
	tok := skipToken(t, opaqueSub)
	esc := url.QueryEscape(tok)
	lower := strings.NewReplacer("%2F", "%2f", "%2B", "%2b", "%3D", "%3d").Replace(esc)
	s := newScrubber(emptyIDs(), "")
	spellings := []string{tok, esc, lower}
	got := make([]string, 0, len(spellings))
	for _, in := range spellings {
		out, err := s.scrub("t=" + in)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out)
	}
	if got[0] != got[1] || got[1] != got[2] || !strings.Contains(got[0], opaquePrefix) {
		t.Errorf("one token became different placeholders: %q", got)
	}
}

// Text in front of a token is not part of it.
func TestOpaque_ScrubKeepsWhatPrecedesTheToken(t *testing.T) {
	tok := skipToken(t, opaqueSub)
	s := newScrubber(emptyIDs(), "")
	want := opaquePrefix + base6Letters(0)
	for _, pre := range []string{"https://x/?t%3D", "https://x/page/", "t="} {
		out, err := s.scrub(pre + url.QueryEscape(tok))
		if err != nil {
			t.Fatal(err)
		}
		if out != pre+want {
			t.Errorf("scrub gave %q; want %q", out, pre+want)
		}
	}
}

func TestDashlessAzureIDs(t *testing.T) {
	bare := strings.ReplaceAll(fakeSub, "-", "")
	vs, err := checkText("name: rg-"+bare, fakeIDs())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Error("a subscription ID without dashes was not reported")
	}
	out, err := newScrubber(fakeIDs(), "").scrub("name: rg-" + bare)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, bare) {
		t.Errorf("a subscription ID without dashes was not scrubbed: %q", out)
	}
}

// TestOpaque_CommittedCassettesHideNothing covers every cassette in the
// repository, however it was recorded.
func TestOpaque_CommittedCassettesHideNothing(t *testing.T) {
	seen := 0
	err := filepath.WalkDir(filepath.Join("..", "..", "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.Contains(filepath.ToSlash(path), "/cassettes/") || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		seen++
		raw, err := os.ReadFile(path) //nolint:gosec // #nosec G304 -- repository fixtures
		if err != nil {
			return err
		}
		vs, err := checkText(string(raw), emptyIDs())
		if err != nil {
			return err
		}
		for _, v := range vs {
			if v.category == catOpaque {
				t.Errorf("%s:%d: %s", path, v.line, v.category)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen == 0 {
		t.Fatal("no cassettes found")
	}
}
