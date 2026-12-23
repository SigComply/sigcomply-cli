package main

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// Azure Resource Manager puts the whole next request, subscription ID
// included, into a page's $skiptoken as base64 of deflated JSON. No plain
// text pattern can see it, so scrub and check both decode such runs.

// opaqueRe matches one base64 run, plain or percent-encoded.
var opaqueRe = regexp.MustCompile(`(?:[A-Za-z0-9+/_-]|%2[BbFf]){24,}(?:=|%3[Dd]){0,2}`)

const (
	opaquePrefix   = "opaque-token-"
	maxOpaqueBytes = 1 << 20
	maxOpaqueDepth = 3
)

// opaqueKey is the run as the server sees it, so the spellings in a response
// body (%2f), the follow-up URL (%2F) and its form (/) share a placeholder.
func opaqueKey(run string) string {
	if u, err := url.PathUnescape(run); err == nil {
		return u
	}
	return run
}

func decodeOpaque(run string) []string {
	k := strings.TrimRight(opaqueKey(run), "=")
	k = strings.NewReplacer("-", "+", "_", "/").Replace(k)
	b, err := base64.RawStdEncoding.DecodeString(k)
	if err != nil {
		return nil
	}
	out := []string{string(b)}
	r := flate.NewReader(bytes.NewReader(b))
	if inflated, err := io.ReadAll(io.LimitReader(r, maxOpaqueBytes)); err == nil {
		out = append(out, string(inflated))
	}
	return out
}

// opaqueLeak reports whether run decodes to text holding a denylisted value
// (lowercase) or a real GUID.
func opaqueLeak(run string, deny []string, depth int) bool {
	for _, d := range decodeOpaque(run) {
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
		if depth > 1 {
			for _, r := range opaqueRe.FindAllString(d, -1) {
				if opaqueLeak(r, deny, depth-1) {
					return true
				}
			}
		}
	}
	return false
}

func (s *scrubber) opaquePlaceholder(run string) string {
	if !opaqueLeak(run, s.deny, maxOpaqueDepth) {
		return run
	}
	k := opaqueKey(run)
	p, ok := s.opaque[k]
	if !ok {
		p = opaquePrefix + base6Letters(len(s.opaque))
		s.opaque[k] = p
	}
	return p
}
