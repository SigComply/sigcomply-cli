package soc2_test

import (
	"encoding/json"
	"testing"

	"github.com/sigcomply/sigcomply-cli/internal/core"
)

// The external-admin policy judges only identities whose source can tell
// membership. An estate where no source sets is_external used to pass in
// silence; it now passes vacuously, so the operator sees that nothing was
// examined.
func TestNoExternalAdmins_ScopedToSourcesThatTellMembership(t *testing.T) {
	const id = "soc2.cc6.3.no_external_admins"
	const admin, external = "is_admin", "is_external"
	user := func(name string, p map[string]any) core.EvidenceRecord {
		p["id"], p["mfa_enabled"] = name, true
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return core.EvidenceRecord{ID: name, Type: "directory_user", SourceID: "okta", Payload: b}
	}
	for name, tc := range map[string]struct {
		recs        []core.EvidenceRecord
		want        core.PolicyStatus
		wantVacuous bool
	}{
		"no source tells membership": {
			recs: []core.EvidenceRecord{user("a", map[string]any{admin: true})},
			want: core.StatusPass, wantVacuous: true,
		},
		"external admin": {
			recs: []core.EvidenceRecord{user("a", map[string]any{admin: true, external: true})},
			want: core.StatusFail,
		},
		"external non-admin and member admin": {
			recs: []core.EvidenceRecord{
				user("a", map[string]any{admin: false, external: true}),
				user("b", map[string]any{admin: true, external: false}),
			},
			want: core.StatusPass,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := evalPolicy(t, id, map[string][]core.EvidenceRecord{slotEvidence: tc.recs})
			if got.Status != tc.want {
				t.Errorf("status = %q (%v); want %q", got.Status, got.Diag, tc.want)
			}
			if vacuous := len(got.VacuousSlots()) > 0; vacuous != tc.wantVacuous {
				t.Errorf("vacuous = %v; want %v", vacuous, tc.wantVacuous)
			}
		})
	}
}
