package main

import (
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/yaml.v3"
)

// literal is one configured value with its case-insensitive matcher. Azure
// GUIDs come back in either case, and suffixes are lowercase in names but may
// be uppercased in some ARM fields.
type literal struct {
	re   *regexp.Regexp
	repl string
}

// scrubber holds the per-file mapping state. One scrubber is used for every
// string of one cassette, so a value maps to the same placeholder in the
// request URL and in the response body; replay matches on method and URL,
// and a follow-up request built from a scrubbed response must still match.
type scrubber struct {
	suffixes    []literal
	azure       []literal
	accounts    []literal
	gcpProjects []literal

	guids      map[string]string // lowercase real GUID -> lowercase placeholder
	usedGUIDs  map[string]bool
	nextGUID   int
	ips        map[ipv4]int
	usedIPs    map[int]bool
	nextIPHost int

	deny   []string          // lowercase configured values
	opaque map[string]string // decoded token -> placeholder
}

// newScrubber builds a scrubber for one file. raw is the file's current text:
// placeholders already in it are reserved, so allocations for new real values
// skip them.
func newScrubber(ids *identifiers, raw string) *scrubber {
	s := &scrubber{
		suffixes:    literals(ids.suffixes, ""),
		azure:       append(literals(ids.azureSubs, zeroGUID), literals(ids.azureTenants, tenantGUID)...),
		accounts:    append(literals(ids.awsAccounts, zeroAccount), literals(ids.gcpNumbers, zeroAccount)...),
		gcpProjects: literals(ids.gcpProjectsLF, gcpProjectRepl),
		guids:       map[string]string{},
		usedGUIDs:   map[string]bool{},
		ips:         map[ipv4]int{},
		usedIPs:     map[int]bool{},
		nextIPHost:  1,
		opaque:      map[string]string{},
	}
	s.azure = append(s.azure, literals(dashless(ids.azureSubs), strings.ReplaceAll(zeroGUID, "-", ""))...)
	s.azure = append(s.azure, literals(dashless(ids.azureTenants), strings.ReplaceAll(tenantGUID, "-", ""))...)
	for _, d := range ids.denylist() {
		s.deny = append(s.deny, strings.ToLower(d))
	}
	for _, g := range allocatedGUIDRe.FindAllString(raw, -1) {
		s.usedGUIDs[strings.ToLower(g)] = true
	}
	for _, m := range ipPlaceholderRe.FindAllStringSubmatch(raw, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil {
			s.usedIPs[n] = true
		}
	}
	return s
}

func literals(values []string, repl string) []literal {
	out := make([]literal, 0, len(values))
	for _, v := range values {
		out = append(out, literal{re: regexp.MustCompile(`(?i)` + regexp.QuoteMeta(v)), repl: repl})
	}
	return out
}

// scrub applies every replacement to one string. The order matters: suffixes
// go first so a suffixed name collapses before a project-ID or GUID pass sees
// it, and the configured Azure IDs go before the generic GUID pass so they get
// their fixed placeholders rather than an allocated one.
func (s *scrubber) scrub(in string) (string, error) {
	out := opaqueRe.ReplaceAllStringFunc(in, s.opaquePlaceholder)
	for _, l := range s.suffixes {
		out = l.re.ReplaceAllLiteralString(out, l.repl)
	}
	for _, l := range s.azure {
		out = l.re.ReplaceAllLiteralString(out, l.repl)
	}
	out = guidRe.ReplaceAllStringFunc(out, s.guidPlaceholder)
	for _, l := range s.accounts {
		out = l.re.ReplaceAllLiteralString(out, l.repl)
	}
	for _, l := range s.gcpProjects {
		out = replaceWholeToken(out, l)
	}
	out, err := s.scrubIPs(out)
	if err != nil {
		return "", err
	}
	out = rdsRe.ReplaceAllString(out, ".${1}"+rdsHashRepl+".${3}.rds.amazonaws.com")
	return replaceSpans(out, findEKS(out), func(string) string { return eksRepl }), nil
}

// replaceWholeToken replaces l only where it is not part of a longer token,
// so project "e2e" leaves "e2e-vault" alone (check then flags the substring,
// which is the fail-closed outcome we want for a name scrub cannot place).
func replaceWholeToken(s string, l literal) string {
	var spans [][2]int
	for _, loc := range l.re.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && isTokenByte(s[loc[0]-1]) {
			continue
		}
		if loc[1] < len(s) && isTokenByte(s[loc[1]]) {
			continue
		}
		spans = append(spans, [2]int{loc[0], loc[1]})
	}
	return replaceSpans(s, spans, func(string) string { return l.repl })
}

// replaceSpans rebuilds s with each (sorted, non-overlapping) span replaced.
func replaceSpans(s string, spans [][2]int, repl func(string) string) string {
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	prev := 0
	for _, sp := range spans {
		b.WriteString(s[prev:sp[0]])
		b.WriteString(repl(s[sp[0]:sp[1]]))
		prev = sp[1]
	}
	b.WriteString(s[prev:])
	return b.String()
}

func (s *scrubber) guidPlaceholder(g string) string {
	if isPlaceholderGUID(g) {
		return g
	}
	key := strings.ToLower(g)
	p, ok := s.guids[key]
	if !ok {
		for {
			p = guidPrefix + base6Letters(s.nextGUID)
			s.nextGUID++
			if !s.usedGUIDs[p] {
				break
			}
		}
		s.guids[key] = p
		s.usedGUIDs[p] = true
	}
	// Keep the original's case: some APIs echo GUIDs uppercase, and a request
	// URL built from an uppercase response value must still match on replay.
	if strings.ToLower(g) != g {
		return strings.ToUpper(p)
	}
	return p
}

// base6Letters writes n as a fixed-width, 12-digit base-6 number with the
// digits a..f. Fixed width (rather than padding with a letter that is also a
// digit) keeps the encoding one-to-one; letters only keep the placeholder free
// of digit runs that the account-ID gate would flag.
func base6Letters(n int) string {
	b := []byte("aaaaaaaaaaaa")
	for i := len(b) - 1; i >= 0 && n > 0; i-- {
		b[i] = byte('a' + n%6)
		n /= 6
	}
	return string(b)
}

func (s *scrubber) scrubIPs(in string) (string, error) {
	matches := findIPv4(in)
	spans := make([][2]int, 0, len(matches))
	repl := make([]string, 0, len(matches))
	for _, m := range matches {
		if !m.ip.isPublic() {
			continue
		}
		n, err := s.ipHost(m.ip)
		if err != nil {
			return "", err
		}
		r := ipPlaceholderNet + strconv.Itoa(n)
		if m.dashed {
			r = strings.ReplaceAll(r, ".", "-")
		}
		spans = append(spans, [2]int{m.start, m.end})
		repl = append(repl, r)
	}
	i := 0
	return replaceSpans(in, spans, func(string) string { i++; return repl[i-1] }), nil
}

var errIPPlaceholdersExhausted = errors.New("more distinct public IPv4 addresses than 203.0.113.0/24 placeholders")

func (s *scrubber) ipHost(ip ipv4) (int, error) {
	if n, ok := s.ips[ip]; ok {
		return n, nil
	}
	for s.usedIPs[s.nextIPHost] {
		s.nextIPHost++
	}
	if s.nextIPHost > maxIPPlaceholder {
		return 0, errIPPlaceholdersExhausted
	}
	n := s.nextIPHost
	s.ips[ip] = n
	s.usedIPs[n] = true
	return n, nil
}

// scrubFile rewrites one cassette in place.
func scrubFile(path string, ids *identifiers) error {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's own CLI argument
	if err != nil {
		return err
	}
	name, ok := strings.CutSuffix(path, ".yaml")
	if !ok {
		return fmt.Errorf("%s: not a .yaml cassette", path)
	}
	c, err := cassette.Load(name)
	if err != nil {
		// The YAML decoder quotes offending input in some errors, and that
		// input may be a real identifier; the log is public, so drop the detail.
		return fmt.Errorf("%s: cannot load as a go-vcr v4 cassette", path)
	}
	s := newScrubber(ids, string(raw))
	for _, i := range c.Interactions {
		if err := s.interaction(i); err != nil {
			return fmt.Errorf("%s: interaction %d: %w", path, i.ID, err)
		}
	}
	// Load leaves MarshalFunc unset (the recorder normally supplies it).
	// yaml.v3 emits the same layout as go-vcr's own marshaller, so an
	// unchanged cassette round-trips byte for byte.
	c.MarshalFunc = yaml.Marshal
	if err := c.Save(); err != nil {
		return fmt.Errorf("%s: save: %w", path, err)
	}
	return restoreHeader(path, string(raw), s)
}

// restoreHeader puts back the comment block above the YAML document marker.
// Hand-built cassettes keep their provenance notes there, and the YAML
// round-trip drops comments. The header is scrubbed like everything else.
func restoreHeader(path, raw string, s *scrubber) error {
	header := leadingComments(raw)
	if header == "" {
		return nil
	}
	header, err := s.scrub(header)
	if err != nil {
		return err
	}
	saved, err := os.ReadFile(path) //nolint:gosec // G304: same operator-supplied path
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(header), saved...), 0o600) //nolint:gosec // G703: rewrites the file just loaded from the operator's argument
}

// leadingComments returns the run of "#" and blank lines that opens raw.
func leadingComments(raw string) string {
	end := 0
	for end < len(raw) {
		nl := strings.IndexByte(raw[end:], '\n')
		if nl < 0 {
			break
		}
		line := strings.TrimSpace(raw[end : end+nl])
		if line != "" && !strings.HasPrefix(line, "#") {
			break
		}
		end += nl + 1
	}
	return raw[:end]
}

// interaction scrubs every string field of one recorded exchange that can
// carry an identifier.
func (s *scrubber) interaction(i *cassette.Interaction) error {
	req, resp := &i.Request, &i.Response
	oldReqLen, oldRespLen := int64(len(req.Body)), int64(len(resp.Body))
	fields := []*string{&req.URL, &req.Body, &req.Host, &req.RemoteAddr, &req.RequestURI, &resp.Body}
	for _, f := range fields {
		v, err := s.scrub(*f)
		if err != nil {
			return err
		}
		*f = v
	}
	for _, m := range []map[string][]string{req.Form, req.Headers, req.Trailer, resp.Headers, resp.Trailer} {
		if err := s.values(m); err != nil {
			return err
		}
	}
	// Bodies change length when a value maps to a shorter placeholder. A
	// recorded length that described the old body must describe the new one,
	// or the replayed response is truncated or padded.
	if req.ContentLength == oldReqLen {
		req.ContentLength = int64(len(req.Body))
	}
	if resp.ContentLength == oldRespLen {
		resp.ContentLength = int64(len(resp.Body))
	}
	refreshAmzCrc32(resp.Headers, resp.Body)
	return nil
}

func (s *scrubber) values(m map[string][]string) error {
	for _, vals := range m {
		for k := range vals {
			v, err := s.scrub(vals[k])
			if err != nil {
				return err
			}
			vals[k] = v
		}
	}
	return nil
}

// refreshAmzCrc32 matches sourcetest.refreshAmzCrc32: DynamoDB's SDK verifies
// this header on replay, so it must be the CRC32 of the scrubbed body.
func refreshAmzCrc32(h http.Header, body string) {
	if h.Get("X-Amz-Crc32") == "" {
		return
	}
	h.Set("X-Amz-Crc32", strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(body))), 10))
}
