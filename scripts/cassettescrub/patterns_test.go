package main

import (
	"strings"
	"testing"
)

func TestIPv4IsPublic(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ip   string
		want bool
	}{
		{fakeIP, true},
		{"8.8.4.4", true},
		{"100.63.255.255", true},
		{"100.128.0.0", true},
		{"172.15.0.1", true},
		{"172.32.0.1", true},
		{"192.0.1.1", true},
		{"198.17.0.1", true},
		{"198.20.0.1", true},
		{"203.0.114.1", true},
		{"223.255.255.255", true},
		{"0.1.2.3", false},
		{"10.20.30.40", false},
		{"100.64.0.1", false},
		{"100.127.255.255", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.0.0.9", false},
		{"192.0.2.1", false},
		{"192.168.0.1", false},
		{"198.18.0.1", false},
		{"198.19.255.255", false},
		{"198.51.100.7", false},
		{"203.0.113.10", false},
		{"224.0.0.1", false},
		{"255.255.255.255", false},
	}
	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			t.Parallel()
			ip, ok := parseOctets(strings.Split(tt.ip, "."))
			if !ok {
				t.Fatalf("parse %q failed", tt.ip)
			}
			if got := ip.isPublic(); got != tt.want {
				t.Errorf("isPublic = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFindIPv4(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want []string // matched spans
	}{
		{"standalone", `"ip":"` + fakeIP + `"`, []string{fakeIP}},
		{"sentence end", "at " + fakeIP + ".", []string{fakeIP}},
		{"version three parts", "aws-sdk-go-v2/1.41.11", nil},
		{"five parts", "v1.2.3.4.5", nil},
		{"octet over 255", "300.1.1.1", nil},
		{"four digit octet", "1000.1.1.1", nil},
		{"leading dot", "x.54.0.0.1", nil},
		{"ec2 hostname", "ec2-54-0-0-1.compute-1.amazonaws.com", []string{"54-0-0-1"}},
		{"ec2 longer number", "ec2-54-0-0-1234.x", nil},
		{"ec2 bad octet", "ec2-54-0-0-256.x", nil},
		{"two in order", "ec2-54-0-0-2 and " + fakeIP, []string{"54-0-0-2", fakeIP}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, m := range findIPv4(tt.in) {
				got = append(got, tt.in[m.start:m.end])
			}
			if strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("findIPv4(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsPlaceholderGUID(t *testing.T) {
	t.Parallel()
	tests := []struct {
		g    string
		want bool
	}{
		{zeroGUID, true},
		{tenantGUID, true},
		{guidPrefix + "abcdefabcdef", true},
		{strings.ToUpper(guidPrefix + "abcdefabcdef"), true},
		{"11111111-1111-1111-1111-111111111111", false},
		{"0f0f0f0f-1111-2222-3333-444455556666", false},
	}
	for _, tt := range tests {
		if got := isPlaceholderGUID(tt.g); got != tt.want {
			t.Errorf("isPlaceholderGUID(%q) = %v, want %v", tt.g, got, tt.want)
		}
	}
}

func TestGUIDPlaceholdersAreDistinctLetterOnly(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for i := range 5000 {
		p := guidPrefix + base6Letters(i)
		if seen[p] {
			t.Fatalf("index %d repeats placeholder %s", i, p)
		}
		seen[p] = true
		if p == zeroGUID || p == tenantGUID || strings.HasPrefix(p, "bbbbbbbb") {
			t.Fatalf("index %d collides with a fixed placeholder", i)
		}
		if strings.ContainsAny(p, "0123456789") || !isPlaceholderGUID(p) || !guidRe.MatchString(p) {
			t.Fatalf("index %d gives %s, not a letter-only GUID", i, p)
		}
	}
}

func TestSplitList(t *testing.T) {
	t.Parallel()
	got := splitList(" a , ,b,,  ")
	if strings.Join(got, "|") != "a|b" {
		t.Errorf("splitList = %q", got)
	}
	if splitList("") != nil {
		t.Error("empty value should give no entries")
	}
}

func TestGCPProjectWholeTokenLongestFirst(t *testing.T) {
	t.Parallel()
	ids := identifiersFromEnv(func(k string) string {
		if k == envGCPProjects {
			return "e2e-x,e2e-x-two"
		}
		return ""
	})
	s := newScrubber(ids, "")
	got, err := s.scrub("projects/e2e-x-two/a projects/e2e-x/b sa@e2e-x.iam e2e-x-vault")
	if err != nil {
		t.Fatal(err)
	}
	want := "projects/e2e-project/a projects/e2e-project/b sa@e2e-project.iam e2e-x-vault"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
