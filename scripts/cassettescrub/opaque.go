package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// Azure Resource Manager puts the whole next request, subscription ID
// included, into a page's $skiptoken as base64 of deflated JSON. No plain
// text pattern can see it, so scrub and check both decode such runs. Inside
// one they look for the configured values and for GUIDs, not for the other
// patterns: random bytes match an IP address too easily.

// opaqueRe matches one base64 run, plain or percent-encoded, with a
// percent-encoded byte in front of it if there is one (splitOpaque).
var opaqueRe = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2})?(?:[A-Za-z0-9+/_-]|%2[BbFf]){24,}(?:=|%3[Dd]){0,2}`)

const (
	opaquePrefix   = "opaque-token-"
	maxOpaqueBytes = 1 << 20
	maxOpaqueDepth = 3
	maxOpaqueCuts  = 16
)

// escapes are other spellings of base64 characters. check looks at a line
// with them resolved as well. scrub does not rewrite them, so a value hidden
// that way fails the gate instead of being pushed.
var escapes = strings.NewReplacer(`\u002b`, "+", `\u002B`, "+", `\u002f`, "/", `\u002F`, "/", `\u003d`, "=", `\u003D`, "=", `\/`, "/", "%25", "%")

// splitOpaque cuts a leading separator such as %3D off a run. Its hex digits
// are base64 characters and would shift everything after them.
func splitOpaque(run string) (sep, token string) {
	if strings.HasPrefix(run, "%") && !isEncodedBase64(run[:3]) {
		return run[:3], run[3:]
	}
	return "", run
}

func isEncodedBase64(esc string) bool {
	return strings.EqualFold(esc, "%2B") || strings.EqualFold(esc, "%2F")
}

// opaqueKey is the run as the server sees it, so the spellings in a response
// body (%2f), the follow-up URL (%2F) and its form (/) share a placeholder.
func opaqueKey(run string) string {
	if u, err := url.PathUnescape(run); err == nil {
		return u
	}
	return run
}

func decodeOpaque(k string) []string {
	k = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(k, "="))
	if len(k)%4 == 1 {
		k = k[:len(k)-1]
	}
	b, err := base64.RawStdEncoding.DecodeString(k)
	if err != nil {
		return nil
	}
	out := []string{string(b)}
	// A truncated stream still yields what came before the cut.
	add := func(r io.Reader, err error) {
		if err != nil {
			return
		}
		inflated, _ := io.ReadAll(io.LimitReader(r, maxOpaqueBytes)) //nolint:errcheck // partial output is the point
		if len(inflated) > 0 {
			out = append(out, string(inflated))
		}
	}
	add(flate.NewReader(bytes.NewReader(b)), nil)
	add(gzipReader(b))
	add(zlib.NewReader(bytes.NewReader(b)))
	return out
}

func gzipReader(b []byte) (io.Reader, error) {
	return gzip.NewReader(bytes.NewReader(b))
}

// opaqueLeak reports whether token, read from any of the four base64
// alignments, decodes to text holding a denylisted value (lowercase) or a
// real GUID.
func opaqueLeak(token string, deny []string, depth int) bool {
	k := opaqueKey(token)
	for shift := 0; shift < 4 && shift < len(k); shift++ {
		for _, d := range decodeOpaque(k[shift:]) {
			if textLeak(d, deny, depth) {
				return true
			}
		}
	}
	return false
}

func textLeak(d string, deny []string, depth int) bool {
	lower := strings.ToLower(d)
	for _, v := range deny {
		if strings.Contains(lower, v) {
			return true
		}
	}
	for _, g := range guidRe.FindAllString(d, -1) {
		if !isPlaceholderGUID(g) {
			return true
		}
	}
	if depth <= 1 {
		return false
	}
	for _, r := range opaqueRe.FindAllString(d, -1) {
		if _, tok := splitOpaque(r); findOpaque(tok, deny, depth-1) >= 0 {
			return true
		}
	}
	return false
}

// findOpaque returns where in run the leaking token starts, or -1. "/" is a
// base64 character and a path separator, so the token may start after one.
func findOpaque(run string, deny []string, depth int) int {
	at := 0
	for cut := 0; cut < maxOpaqueCuts; cut++ {
		if opaqueLeak(run[at:], deny, depth) {
			return at
		}
		i := strings.IndexByte(run[at:], '/')
		if i < 0 {
			break
		}
		at += i + 1
	}
	return -1
}

// lineHidesIdentifier is the gate's test for one line.
func lineHidesIdentifier(line string, deny []string) bool {
	texts := []string{line}
	if e := escapes.Replace(line); e != line {
		texts = append(texts, e)
	}
	for _, text := range texts {
		for _, r := range opaqueRe.FindAllString(text, -1) {
			if _, tok := splitOpaque(r); findOpaque(tok, deny, maxOpaqueDepth) >= 0 {
				return true
			}
		}
	}
	return false
}

func (s *scrubber) opaquePlaceholder(run string) string {
	sep, tok := splitOpaque(run)
	at := findOpaque(tok, s.deny, maxOpaqueDepth)
	if at < 0 {
		return run
	}
	k := opaqueKey(tok[at:])
	p, ok := s.opaque[k]
	if !ok {
		p = opaquePrefix + base6Letters(len(s.opaque))
		s.opaque[k] = p
	}
	return sep + tok[:at] + p
}
