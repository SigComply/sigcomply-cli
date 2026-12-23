package main

import (
	"sort"
	"strings"
)

// identifiers holds the real test-account values to remove. They come only
// from the environment (CI secrets), never from flags or files, so they never
// land in a shell history, a committed config or the public CI log.
type identifiers struct {
	suffixes      []string
	awsAccounts   []string
	gcpProjects   []string
	gcpNumbers    []string
	azureSubs     []string
	azureTenants  []string
	gcpProjectsLF []string // gcpProjects, longest first
}

// Environment variable names. Each holds a comma-separated list.
const (
	envSuffixes     = "SCRUB_SUFFIXES"
	envAWSAccounts  = "SCRUB_AWS_ACCOUNT_IDS"
	envGCPProjects  = "SCRUB_GCP_PROJECT_IDS"
	envGCPNumbers   = "SCRUB_GCP_PROJECT_NUMBERS"
	envAzureSubs    = "SCRUB_AZURE_SUBSCRIPTION_IDS"
	envAzureTenants = "SCRUB_AZURE_TENANT_IDS"
)

func identifiersFromEnv(getenv func(string) string) *identifiers {
	ids := &identifiers{
		suffixes:     splitList(getenv(envSuffixes)),
		awsAccounts:  splitList(getenv(envAWSAccounts)),
		gcpProjects:  splitList(getenv(envGCPProjects)),
		gcpNumbers:   splitList(getenv(envGCPNumbers)),
		azureSubs:    splitList(getenv(envAzureSubs)),
		azureTenants: splitList(getenv(envAzureTenants)),
	}
	// Longest first, so a project ID that is a prefix of another ("e2e" and
	// "e2e-two") never eats the head of the longer one.
	ids.gcpProjectsLF = append([]string(nil), ids.gcpProjects...)
	sort.SliceStable(ids.gcpProjectsLF, func(i, j int) bool {
		return len(ids.gcpProjectsLF[i]) > len(ids.gcpProjectsLF[j])
	})
	return ids
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// denylist is every configured value; the gate fails if any survives scrub.
func (ids *identifiers) denylist() []string {
	var out []string
	for _, l := range [][]string{ids.suffixes, ids.awsAccounts, ids.gcpProjects, ids.gcpNumbers, ids.azureSubs, ids.azureTenants} {
		out = append(out, l...)
	}
	return append(out, append(dashless(ids.azureSubs), dashless(ids.azureTenants)...)...)
}

// dashless is the other way Azure writes a subscription or tenant ID.
func dashless(ids []string) []string {
	var out []string
	for _, id := range ids {
		if d := strings.ReplaceAll(id, "-", ""); d != id {
			out = append(out, d)
		}
	}
	return out
}
