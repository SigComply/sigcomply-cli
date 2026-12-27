//go:build live

package cloudidentity

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	evidencetypes "github.com/sigcomply/sigcomply-cli/internal/evidence_types"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// cloudidentity_live_test.go: L4a drift test against a real Workspace, the
// only check that Google still sends the shapes in the hand-authored cassette.
// No test Workspace exists, so nothing runs it. Never point it at a company
// Workspace.
//
// The log may be public: it carries counts, policy types, sort orders and key
// names, never a setting value, a record, an ID or an error message.
//
// It needs a super admin through domain-wide delegation, with the
// cloud-identity.policies.readonly scope allow-listed verbatim, and ADC for an
// identity with roles/iam.serviceAccountTokenCreator on the service account:
//
//	GCP_TEST_TARGET_SERVICE_ACCOUNT  the delegated service account's email
//	GCP_TEST_IMPERSONATE_SUBJECT     a Workspace super admin's email
func TestCloudIdentityLive(t *testing.T) {
	env := sourcetest.RequireEnv(t, "GCP_TEST_TARGET_SERVICE_ACCOUNT", "GCP_TEST_IMPERSONATE_SUBJECT")
	ctx := context.Background()
	p, err := NewFromGCP(ctx, AuthConfig{
		TargetServiceAccount: env["GCP_TEST_TARGET_SERVICE_ACCOUNT"],
		ImpersonateSubject:   env["GCP_TEST_IMPERSONATE_SUBJECT"],
	})
	if err != nil {
		t.Fatalf("build plugin: %s", sourcetest.PublicError(err))
	}
	raw, err := p.listing(ctx)
	if err != nil {
		t.Fatalf("list policies: %s", sourcetest.PublicError(err))
	}
	t.Logf("listing: %d policies, root unit known: %v", len(raw), rootUnit(raw) != "")

	t.Run(EvidenceTypeID, func(t *testing.T) { checkLiveSetting(t, p, raw, settingTypePassword, EvidenceTypeID) })
	t.Run(EvidenceTypeMFAPolicy, func(t *testing.T) {
		checkLiveSetting(t, p, raw, settingTypeTwoStepEnforcement, EvidenceTypeMFAPolicy)
	})
}

// checkLiveSetting logs the shape of one setting's policies and checks the
// records they give.
func checkLiveSetting(t *testing.T, p *Plugin, raw []*ciapi.Policy, settingType, evidenceType string) {
	t.Helper()
	matched := 0
	for _, pol := range raw {
		if pol == nil || pol.Setting == nil || pol.Setting.Type != settingType {
			continue
		}
		matched++
		_, unconditional := target(pol.PolicyQuery)
		t.Logf("policy type=%s sortOrder=%v scope=%s unconditional=%v value keys=[%s]",
			pol.Type, querySortOrder(pol.PolicyQuery), queryScope(pol.PolicyQuery), unconditional,
			keyNames(t, pol.Setting.Value))
	}
	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{evidenceType}})
	if err != nil {
		t.Fatalf("collect: %s", sourcetest.PublicError(err))
	}
	t.Logf("%d policies, %d records", matched, len(recs))

	et, ok := sourcetest.BuiltinEvidenceTypes(t).Lookup(evidenceType)
	if !ok {
		t.Fatalf("no registered evidence type %q", evidenceType)
	}
	drift := 0
	for i := range recs {
		if evidencetypes.Validate(et.Schema, recs[i].Payload) != nil {
			drift++
		}
	}
	if drift > 0 {
		t.Errorf("%d of %d records do not match the schema", drift, len(recs))
	}
	if matched == 0 {
		t.Skipf("the tenant returned no %s policy: its shape is still unverified", settingType)
	}
	// The highest-ranked policy is never dropped.
	if len(recs) == 0 {
		t.Errorf("no %s record from %d policies", evidenceType, matched)
	}
}

// keyNames lists the top-level keys of a setting value, without the values.
func keyNames(t *testing.T, raw []byte) string {
	t.Helper()
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		t.Error("a setting value is not a JSON object")
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}
