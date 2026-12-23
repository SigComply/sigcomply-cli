package evidencetypes

// mfa_policy_test.go pins the mfa_policy shape the way
// password_policy_v2_test.go pins its type: can each in-tree emitter write
// an honest record, and does the schema reject a record that would make
// the org-wide MFA clause error or pass on nothing.

import (
	"encoding/json"
	"testing"

	"github.com/sigcomply/sigcomply-cli/internal/registry"
)

const mfaPolicyTypeID = "mfa_policy"

func TestMFAPolicy_EveryInTreeEmitterCanWriteARecord(t *testing.T) {
	set := registry.NewSet()
	if err := Register(set); err != nil {
		t.Fatalf("Register: %v", err)
	}
	et, ok := set.EvidenceTypes.Lookup(mfaPolicyTypeID)
	if !ok {
		t.Fatalf("%s not registered", mfaPolicyTypeID)
	}
	if et.Version != 1 {
		t.Errorf("version = %d; want 1", et.Version)
	}

	valid := map[string]string{
		// Google: one record per 2SV enforcement policy, ranked.
		"google_org_unit": `{"id":"policies/abc","provider":"google_workspace","scope":"org_unit","precedence":1,"two_factor_required":true}`,
		// Google with no enforcement policy at all: the documented default.
		"google_default": `{"id":"customers/C01/two_step_verification_enforcement/default","provider":"google_workspace","scope":"account","two_factor_required":false,"defaulted":["two_factor_required"]}`,
		// Entra: one record per tenant, with the mechanism.
		"entra_conditional_access": `{"id":"00000000-0000-0000-0000-000000000001","provider":"entra","scope":"account","two_factor_required":true,"enforced_by":"conditional_access","has_exclusions":true}`,
		"entra_none":               `{"id":"00000000-0000-0000-0000-000000000001","provider":"entra","scope":"account","two_factor_required":false}`,
	}
	for name, payload := range valid {
		t.Run("valid_"+name, func(t *testing.T) {
			if err := Validate(et.Schema, json.RawMessage(payload)); err != nil {
				t.Errorf("expected valid, got: %v", err)
			}
		})
	}

	invalid := map[string]string{
		// The clause reads two_factor_required; a record without it would
		// error the policy at evaluation instead of at collection.
		"missing_two_factor_required": `{"id":"t","provider":"entra","scope":"account"}`,
		"missing_scope":               `{"id":"t","provider":"entra","two_factor_required":true}`,
		"missing_provider":            `{"id":"t","scope":"account","two_factor_required":true}`,
		"empty_id":                    `{"id":"","provider":"entra","scope":"account","two_factor_required":true}`,
		"unknown_scope":               `{"id":"t","provider":"entra","scope":"tenant","two_factor_required":true}`,
		"defaulted_unknown_field":     `{"id":"t","provider":"entra","scope":"account","two_factor_required":false,"defaulted":["mfa"]}`,
		"defaulted_as_boolean":        `{"id":"t","provider":"entra","scope":"account","two_factor_required":false,"defaulted":true}`,
	}
	for name, payload := range invalid {
		t.Run("invalid_"+name, func(t *testing.T) {
			if err := Validate(et.Schema, json.RawMessage(payload)); err == nil {
				t.Error("expected a validation error, got none")
			}
		})
	}
}
