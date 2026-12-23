package main

import (
	"regexp"
	"strconv"
	"strings"
)

// The detectors below are shared by scrub and check, so the gate flags exactly
// what scrub would have rewritten: a value scrub leaves alone must not fail the
// gate, and a value the gate accepts must be one scrub treats as a placeholder.

const (
	zeroGUID   = "00000000-0000-0000-0000-000000000000"
	tenantGUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

	// guidPrefix starts every allocated GUID placeholder. It differs from the
	// subscription and tenant placeholders, so allocations never collide with them.
	guidPrefix = "cccccccc-cccc-cccc-cccc-"

	zeroAccount    = "000000000000"
	gcpProjectRepl = "e2e-project"
	rdsHashRepl    = "cexampleaaaa"
	eksRepl        = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	// Public IPs map into TEST-NET-3 (RFC 5737), which is documentation-only.
	ipPlaceholderNet = "203.0.113."
	maxIPPlaceholder = 254
)

var (
	guidRe = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

	// A run of digits and dots; each run is then tested as a whole, which is how
	// "not adjacent to [0-9.]" is enforced without lookaround.
	digitDotRunRe = regexp.MustCompile(`[0-9.]+`)

	// EC2 public DNS names embed the address with dashes. The trailing digit
	// check happens in code, because \d{1,3} can stop short of a longer number.
	ec2DashedRe = regexp.MustCompile(`ec2-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})`)

	// RDS endpoints carry a 12-character label derived from the account and
	// region. Cluster endpoints prefix it with "cluster-", "cluster-ro-" or
	// "cluster-custom-"; the prefix is kept, only the hash is replaced.
	rdsRe = regexp.MustCompile(`\.((?:cluster-(?:ro-|custom-)?)?)([a-z0-9]{12})\.([a-z0-9-]+)\.rds\.amazonaws\.com`)

	// EKS API server hosts and OIDC issuer IDs are 32 uppercase hex characters.
	eksRe = regexp.MustCompile(`[0-9A-F]{32}`)

	// Existing placeholders in a file are reserved before allocation, so a
	// partly scrubbed file never gets two real values on one placeholder.
	allocatedGUIDRe = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(guidPrefix) + `[a-f]{12}`)
	ipPlaceholderRe = regexp.MustCompile(`(?:203\.0\.113\.|ec2-203-0-113-)(\d{1,3})`)
)

// isPlaceholderGUID reports whether g is already scrubbed: the all-zero GUID,
// or one made only of the letters a-f. Real GUIDs essentially always contain a
// digit, and letter-only placeholders avoid the repeated-digit runs that the
// 12-digit account-ID gate in scripts/check-fixtures.sh rejects.
func isPlaceholderGUID(g string) bool {
	if g == zeroGUID {
		return true
	}
	for _, r := range strings.ToLower(g) {
		if r != '-' && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// ipv4 is a parsed dotted-quad address.
type ipv4 [4]int

func (ip ipv4) String() string {
	parts := make([]string, len(ip))
	for i, o := range ip {
		parts[i] = strconv.Itoa(o)
	}
	return strings.Join(parts, ".")
}

// nonPublic lists the special-purpose ranges that can appear in a cassette
// without identifying anything: "this network", private, CGNAT, loopback,
// link-local, IETF protocol assignments, the three documentation nets
// (203.0.113/24 holds the placeholders), benchmarking, and multicast plus
// reserved (224/4 and above, as 224/3).
var nonPublic = []struct {
	base ipv4
	bits int
}{
	{ipv4{0, 0, 0, 0}, 8},
	{ipv4{10, 0, 0, 0}, 8},
	{ipv4{100, 64, 0, 0}, 10},
	{ipv4{127, 0, 0, 0}, 8},
	{ipv4{169, 254, 0, 0}, 16},
	{ipv4{172, 16, 0, 0}, 12},
	{ipv4{192, 0, 0, 0}, 24},
	{ipv4{192, 0, 2, 0}, 24},
	{ipv4{192, 168, 0, 0}, 16},
	{ipv4{198, 18, 0, 0}, 15},
	{ipv4{198, 51, 100, 0}, 24},
	{ipv4{203, 0, 113, 0}, 24},
	{ipv4{224, 0, 0, 0}, 3},
}

func (ip ipv4) uint32() uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3]) //nolint:gosec // G115: octets are 0-255 (parseOctets)
}

// isPublic reports whether ip is outside every nonPublic range.
func (ip ipv4) isPublic() bool {
	v := ip.uint32()
	for _, r := range nonPublic {
		mask := ^uint32(0) << (32 - r.bits)
		if v&mask == r.base.uint32() {
			return false
		}
	}
	return true
}

// parseOctets converts four decimal strings to an address, rejecting any
// octet above 255 (so "999.1.1.1" is not an address at all).
func parseOctets(parts []string) (ipv4, bool) {
	var ip ipv4
	if len(parts) != len(ip) {
		return ip, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return ip, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return ip, false
		}
		ip[i] = n
	}
	return ip, true
}

// ipMatch is one address found in a string, with the byte span to replace.
type ipMatch struct {
	start, end int
	ip         ipv4
	dashed     bool // ec2-A-B-C-D form; the span covers only "A-B-C-D"
}

// findIPv4 returns every standalone dotted quad and every dashed ec2- form in
// s, public or not, in order of appearance. A dotted quad must not touch a
// digit or dot on either side, so version strings like 1.41.11 or 1.2.3.4.5
// never match; a single sentence-ending dot is allowed so "at 54.1.2.3." is
// still caught.
func findIPv4(s string) []ipMatch {
	var out []ipMatch
	for _, loc := range digitDotRunRe.FindAllStringIndex(s, -1) {
		start, end := loc[0], loc[1]
		run := s[start:end]
		if strings.HasSuffix(run, ".") && !strings.HasSuffix(run, "..") {
			run = run[:len(run)-1]
			end--
		}
		if ip, ok := parseOctets(strings.Split(run, ".")); ok {
			out = append(out, ipMatch{start: start, end: end, ip: ip})
		}
	}
	for _, loc := range ec2DashedRe.FindAllStringSubmatchIndex(s, -1) {
		end := loc[1]
		if end < len(s) && s[end] >= '0' && s[end] <= '9' {
			continue
		}
		parts := []string{s[loc[2]:loc[3]], s[loc[4]:loc[5]], s[loc[6]:loc[7]], s[loc[8]:loc[9]]}
		if ip, ok := parseOctets(parts); ok {
			out = append(out, ipMatch{start: loc[2], end: end, ip: ip, dashed: true})
		}
	}
	sortMatches(out)
	return out
}

// sortMatches orders matches by position (insertion sort: lists are tiny and
// the two input slices are each already sorted).
func sortMatches(m []ipMatch) {
	for i := 1; i < len(m); i++ {
		for j := i; j > 0 && m[j].start < m[j-1].start; j-- {
			m[j], m[j-1] = m[j-1], m[j]
		}
	}
}

// findEKS returns the spans of standalone 32-character uppercase hex tokens.
// Requiring a non-alphanumeric neighbor keeps a longer hex string (a hash)
// from being cut in half.
func findEKS(s string) [][2]int {
	var out [][2]int
	for _, loc := range eksRe.FindAllStringIndex(s, -1) {
		if loc[0] > 0 && isAlnum(s[loc[0]-1]) {
			continue
		}
		if loc[1] < len(s) && isAlnum(s[loc[1]]) {
			continue
		}
		out = append(out, [2]int{loc[0], loc[1]})
	}
	return out
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// isTokenByte is the character class that makes a GCP project ID part of a
// longer token (another ID, a bucket name) rather than standing alone.
func isTokenByte(b byte) bool {
	return isAlnum(b) || b == '-'
}
