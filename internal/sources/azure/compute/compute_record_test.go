//go:build record

package compute

import (
	"context"
	"os"
	"testing"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azcommon"
	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azuretest"
)

// compute_record_test.go records testdata/cassettes/vms.yaml against the real
// Azure Compute + Network APIs (VMs + their NICs, one cassette). Seed a VM by
// hand in the fixture subscription (docs/claude/live-e2e.md) with an ARM
// template, since `az vm create` is broken on some az-CLI/Python builds, and
// delete it after recording. See
// azuretest.RecordLiveOptions:
//
//	AZURE_TEST_SUBSCRIPTION=<sub> go test -tags record -run TestRecordCompute ./internal/sources/azure/compute/ -v
func TestRecordCompute(t *testing.T) {
	sub := os.Getenv("AZURE_TEST_SUBSCRIPTION")
	if sub == "" {
		t.Skip("set AZURE_TEST_SUBSCRIPTION to record against a live subscription")
	}
	cred, err := azcommon.NewCredential(t.Context(), azcommon.ScopeARM)
	if err != nil {
		t.Fatalf("credential: %v", err)
	}
	adapter, err := newRealCompute(sub, cred, azuretest.RecordLiveOptions(t, "testdata/cassettes/vms"))
	if err != nil {
		t.Fatalf("adapter: %v", err)
	}
	p := New(Options{API: adapter, SubscriptionID: sub})

	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}})
	if err != nil {
		t.Fatalf("collect (recording): %v", err)
	}
	// The conformance test pins this count, so a listing that lags or a stray
	// resource fails here, where the recording can be retried.
	if len(recs) != 1 {
		t.Fatalf("collected %d compute_instance record(s); want exactly 1 (provision one running VM, and no other, before recording)", len(recs))
	}
	t.Logf("recorded %d compute_instance record(s)", len(recs))
}
