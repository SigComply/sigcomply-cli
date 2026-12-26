package cloudidentity

import (
	"context"
	"testing"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/gcp/gcptest"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// cloudidentity_conformance_test.go: gcp.cloud_identity L2. The cassette is
// hand-authored, with invented IDs, from published Policy API responses
// (Google's Policy API guides and the CC0 test data of cisagov/ScubaGoggles),
// because there is no test Workspace to record. It shows that the real client
// decodes those shapes; it cannot show that Google still sends them.
//
// Two pages. Page 1: Google's SYSTEM password pair (one per license set) on
// the root unit, an administrator's 14-character policy there, a 16-character
// one on a sub-unit, and an unrelated Gmail setting. Page 2: Google's
// admins-only 2-Step Verification policy, and a sub-unit with enforcement
// turned off (the 1970 epoch).
func newCassettePlugin(t *testing.T) core.SourcePlugin {
	t.Helper()
	svc, err := ciapi.NewService(context.Background(),
		gcptest.ReplayOptions(t, "testdata/cassettes/policies", "https://cloudidentity.googleapis.com")...)
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{API: &realPolicies{svc: svc}, Now: func() time.Time { return fixedNow }})
}

func TestCassette_PasswordPolicies(t *testing.T) {
	recs := sourcetest.RunConformance(t, &sourcetest.Options{
		Plugin: newCassettePlugin(t), Request: core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}},
		EvidenceTypes:  sourcetest.BuiltinEvidenceTypes(t),
		WantScope:      &core.RecordScope{Account: "C0example"},
		OptionalFields: passwordFieldsGoogleNeverSets,
	})
	got := byID(t, recs)
	if len(got) != 2 {
		t.Fatalf("records = %v, want the two administrator policies", got)
	}
	if p := got["policies/adminpassword"]; p["min_length"] != float64(14) || p[keyPrecedence] != float64(2) {
		t.Errorf("root policy = %v, want min_length 14 at precedence 2", p)
	}
	if p := got["policies/unitpassword"]; p["min_length"] != float64(16) || p["max_age_days"] != float64(90) || p[keyPrecedence] != float64(1) {
		t.Errorf("sub-unit policy = %v, want 16 characters and 90 days at precedence 1", p)
	}
	assertPolicy(t, polMinLength14, recs, core.StatusPass)
}

func TestCassette_MFAPolicies(t *testing.T) {
	recs := sourcetest.RunConformance(t, &sourcetest.Options{
		Plugin: newCassettePlugin(t), Request: core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}},
		EvidenceTypes: sourcetest.BuiltinEvidenceTypes(t),
		WantScope:     &core.RecordScope{Account: "C0example"},
		OptionalFields: append([]string{
			"mfa_policy.precedence", // absent on the default record
			"mfa_policy.defaulted",  // present only on the default record
		}, mfaFieldsGoogleNeverSets...),
	})
	want := map[string]bool{
		"policies/systemadmins2sv":                  true,
		"policies/unit2sv":                          false,
		"customers/C0example" + defaultRecordSuffix: false,
	}
	got := byID(t, recs)
	if len(got) != len(want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	for id, w := range want {
		if got[id][keyTwoFactorRequired] != w {
			t.Errorf("%s two_factor_required = %v, want %v", id, got[id][keyTwoFactorRequired], w)
		}
	}
	assertPolicy(t, polOrg2FA, recs, core.StatusFail)
}
