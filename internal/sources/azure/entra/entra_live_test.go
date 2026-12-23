//go:build live

package entra

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	evidencetypes "github.com/sigcomply/sigcomply-cli/internal/evidence_types"
	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azcommon"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// entra_live_test.go: L4a Entra ID live drift test (WU-4.5). Builds the real
// app-only credential from the AZURE_* env (DefaultAzureCredential chain),
// confirms it can mint a Graph token, then runs the plugin. The MFA
// registration report (userRegistrationDetails) needs an Entra P1/P2 license;
// on a non-premium tenant the plugin errors by design (never emits false MFA),
// so this test skips on any error from that read (the wrapped error always
// names P1/P2) and otherwise schema-validates the directory_user records. The
// skip cannot tell a missing license from a missing AuditLog.Read.All
// consent; newLivePlugin has proven only that the credential mints a Graph
// token and reads the tenant it belongs to. TestEntraLiveRoster
// covers roster_entry, which needs only User.Read.All, so it has NO P1/P2 skip.
// Gated on creds.
//
//	AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET  app-only Graph creds
func TestEntraLive(t *testing.T) {
	ctx := context.Background()
	p := newLivePlugin(ctx, t)
	recs, err := p.Collect(ctx, core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}})
	if err != nil {
		// The MFA registration report is Entra-P1/P2-gated. Every error from
		// that read carries the P1/P2 hint, a 403 for a missing consent too.
		if strings.Contains(err.Error(), "P1/P2") {
			t.Skipf("graph auth OK; MFA registration report is Entra-P1/P2-gated on this tenant (expected): %s", sourcetest.PublicError(err))
		}
		t.Fatalf("collect: %s", sourcetest.PublicError(err))
	}

	validateLiveRecords(t, recs)
	t.Logf("collected %d directory_user records", len(recs))
	if len(recs) < 1 {
		t.Errorf("directory_user = %d, want >= 1", len(recs))
	}
}

// TestEntraLiveRoster: the roster read never touches the P1/P2-gated report,
// so any error here is a real failure — no licensing skip.
func TestEntraLiveRoster(t *testing.T) {
	ctx := context.Background()
	p := newLivePlugin(ctx, t)
	recs, err := p.Collect(ctx, core.SlotRequest{AcceptedTypes: []string{EvidenceTypeRosterEntry}})
	if err != nil {
		t.Fatalf("collect roster: %s", sourcetest.PublicError(err))
	}
	validateLiveRecords(t, recs)
	t.Logf("collected %d roster_entry records", len(recs))
	if len(recs) < 1 {
		t.Errorf("roster_entry = %d, want >= 1", len(recs))
	}
}

// newLivePlugin builds the real plugin from the AZURE_* env, asserting the
// credential can mint a Graph token first. Skips without creds.
func newLivePlugin(ctx context.Context, t *testing.T) *Plugin {
	t.Helper()
	env := sourcetest.RequireEnv(t, "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")
	cred, err := azcommon.NewCredential(ctx, azcommon.ScopeGraph)
	if err != nil {
		t.Fatal(sourcetest.PublicError(err))
	}
	// Real auth assertion: the SP must be able to mint a Graph token.
	if err := azcommon.VerifyCredential(ctx, cred, azcommon.ScopeGraph); err != nil {
		t.Fatalf("graph credential: %s", sourcetest.PublicError(err))
	}
	// Declaring AZURE_TENANT_ID here is not decoration: NewFromGraph now
	// checks it against the tenant Graph reports, so the live run also
	// asserts that the SP's credentials really belong to the tenant the
	// test environment claims.
	p, err := NewFromGraph(ctx, cred, azcommon.Config{TenantID: env["AZURE_TENANT_ID"]})
	if err != nil {
		t.Fatalf("build entra plugin: %s", sourcetest.PublicError(err))
	}
	return p
}

// validateLiveRecords schema-validates every record against its evidence type.
func validateLiveRecords(t *testing.T, recs []core.EvidenceRecord) {
	t.Helper()
	types := sourcetest.BuiltinEvidenceTypes(t)
	drift := map[string]int{}
	for i := range recs {
		r := &recs[i]
		et, ok := types.Lookup(r.Type)
		if !ok {
			t.Errorf("record %s: no registered evidence type", r.Type)
			continue
		}
		if err := evidencetypes.Validate(et.Schema, r.Payload); err != nil {
			// Record IDs and the validator's text can quote payload values
			// (names, e-mails); the public log gets counts per type only.
			drift[r.Type]++
		}
	}
	if len(drift) > 0 {
		t.Errorf("schema drift: records per type that fail their schema: %v", drift)
	}
}

// TestEntraLivePasswordPolicy: GET /domains needs Domain.Read.All, which
// is a third application permission separate from the two the tests above
// use. An app registration that predates this collector authenticates
// fine and then 403s on the read, so that specific failure is a clean
// skip (the token mint in newLivePlugin already proved auth) rather than
// a red test about a consent nobody has granted yet. No P1/P2 skip: the
// domain read is not license-gated.
func TestEntraLivePasswordPolicy(t *testing.T) {
	ctx := context.Background()
	p := newLivePlugin(ctx, t)
	recs, err := p.Collect(ctx, core.SlotRequest{AcceptedTypes: []string{EvidenceTypePasswordPolicy}})
	if err != nil {
		if strings.Contains(err.Error(), "Authorization_RequestDenied") {
			t.Skipf("graph auth OK; Domain.Read.All is not consented on this app registration: %s", sourcetest.PublicError(err))
		}
		t.Fatalf("collect password policies: %s", sourcetest.PublicError(err))
	}
	validateLiveRecords(t, recs)
	t.Logf("collected %d password_policy records", len(recs))
	// Every tenant keeps a verified initial <tenant>.onmicrosoft.com
	// domain it cannot delete, so zero records is a mapping bug, never an
	// empty estate.
	if len(recs) < 1 {
		t.Errorf("password_policy = %d, want >= 1 (every tenant has a verified initial domain)", len(recs))
	}
}

// TestEntraLiveMFAPolicy reads the tenant's MFA requirement. The test
// tenant keeps security defaults on, which needs no license, so one record
// is expected; with security defaults off and no P1/P2 the Conditional
// Access read fails and the test reports it.
func TestEntraLiveMFAPolicy(t *testing.T) {
	ctx := context.Background()
	p := newLivePlugin(ctx, t)
	recs, err := p.Collect(ctx, core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
	if err != nil {
		if strings.Contains(err.Error(), "Authorization_RequestDenied") {
			t.Skipf("graph auth OK; Policy.Read.All is not consented on this app registration: %s", sourcetest.PublicError(err))
		}
		t.Fatalf("collect mfa policy: %s", sourcetest.PublicError(err))
	}
	validateLiveRecords(t, recs)
	if len(recs) != 1 {
		t.Fatalf("mfa_policy = %d records, want 1 per tenant", len(recs))
	}
	var got mfaPolicyPayload
	if err := json.Unmarshal(recs[0].Payload, &got); err != nil {
		t.Fatal(err)
	}
	t.Logf("two_factor_required=%v enforced_by=%q", got.TwoFactorRequired, got.EnforcedBy)
}
