package backup

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azuretest"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// backup_conformance_test.go: azure.backup_plan L1+L2 (WU-2.12).
// The cassette was recorded with the record driver. Its api-version was edited by hand
// afterwards, so it does not prove what the current version returns.
func TestAzureBackupConformance(t *testing.T) {
	fixedNow := time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC)
	newPlugin := func() core.SourcePlugin {
		adapter, err := newRealBackup(azuretest.SubscriptionID, azuretest.FakeCredential(),
			azuretest.ReplayOptions(t, "testdata/cassettes/plans"))
		if err != nil {
			t.Fatal(err)
		}
		return New(Options{API: adapter, SubscriptionID: azuretest.SubscriptionID, Now: func() time.Time { return fixedNow }})
	}
	recs := sourcetest.RunConformance(t, &sourcetest.Options{
		Plugin: newPlugin(), Request: core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}},
		EvidenceTypes:  sourcetest.BuiltinEvidenceTypes(t),
		OptionalFields: []string{"backup_plan.retention_days", "backup_plan.covers_resource_types"},
	})
	if len(recs) != 3 {
		t.Fatalf("backup_plan records = %d, want 3 (the vault's default policies)", len(recs))
	}
	// A fresh vault's default policies aren't flagged active-with-retention by the
	// mapper until an item is protected; assert the record parses (RunConformance
	// schema-validates every record).
	var p policyPayload
	if err := json.Unmarshal(recs[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	_ = p
}
