package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// Violation categories. These strings are all the gate prints about a hit:
// the CI log is public, so the offending value itself is never written.
const (
	catDenylisted = "denylisted identifier"
	catGUID       = "unscrubbed GUID"
	catIPv4       = "public IPv4 address"
	catRDS        = "RDS endpoint hash"
	catEKS        = "EKS identifier"
	catOpaque     = "identifier inside an encoded token"
)

// violation is one line of one file with one category of leak.
type violation struct {
	line     int
	category string
}

// checkText scans raw cassette text line by line. It works on the text rather
// than on a parsed cassette so it also covers anything scrub cannot parse or
// does not visit (YAML keys, comments, unknown fields).
// A scan error (a line longer than the buffer) is returned, never swallowed:
// stopping early would pass the rest of the file unchecked.
func checkText(text string, ids *identifiers) ([]violation, error) {
	deny := make([]string, 0, len(ids.denylist()))
	for _, d := range ids.denylist() {
		deny = append(deny, strings.ToLower(d))
	}
	var out []violation
	sc := bufio.NewScanner(strings.NewReader(text))
	// Response bodies are single YAML lines and can be megabytes long.
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024*1024)
	for n := 1; sc.Scan(); n++ {
		for _, cat := range lineCategories(sc.Text(), deny) {
			out = append(out, violation{line: n, category: cat})
		}
	}
	return out, sc.Err()
}

// lineCategories returns each category that fires on line, at most once each.
func lineCategories(line string, deny []string) []string {
	var cats []string
	lower := strings.ToLower(line)
	for _, d := range deny {
		if strings.Contains(lower, d) {
			cats = append(cats, catDenylisted)
			break
		}
	}
	for _, g := range guidRe.FindAllString(line, -1) {
		if !isPlaceholderGUID(g) {
			cats = append(cats, catGUID)
			break
		}
	}
	for _, m := range findIPv4(line) {
		if m.ip.isPublic() {
			cats = append(cats, catIPv4)
			break
		}
	}
	for _, m := range rdsRe.FindAllStringSubmatch(line, -1) {
		if m[2] != rdsHashRepl {
			cats = append(cats, catRDS)
			break
		}
	}
	for _, sp := range findEKS(line) {
		if line[sp[0]:sp[1]] != eksRepl {
			cats = append(cats, catEKS)
			break
		}
	}
	for _, r := range opaqueRe.FindAllString(line, -1) {
		if opaqueLeak(r, deny, maxOpaqueDepth) {
			cats = append(cats, catOpaque)
			break
		}
	}
	return cats
}

// checkFile reports violations in path to w as "FILE:LINE: category" and
// returns how many it found.
func checkFile(path string, ids *identifiers, w io.Writer) (int, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's own CLI argument
	if err != nil {
		return 0, err
	}
	if bytes.IndexByte(raw, '\r') >= 0 {
		// A bare CR would split one logical line in two for the scanner and
		// could hide a value across the break; cassettes never contain one.
		raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	}
	vs, err := checkText(string(raw), ids)
	if err != nil {
		return 0, err
	}
	for _, v := range vs {
		if _, err := fmt.Fprintf(w, "%s:%d: %s\n", path, v.line, v.category); err != nil {
			return 0, err
		}
	}
	return len(vs), nil
}
