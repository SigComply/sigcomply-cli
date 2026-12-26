//go:build live

package defender

import (
	"context"
	"os"
	"testing"

	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azcommon"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// TestLiveE2E_AzureDefenderFindingsQuery sends the vulnerability query to the
// real Resource Graph. The live tier's check run never reaches it: the fixture
// keeps every Defender plan on Free, so Collect refuses first. An empty answer
// is a pass; a rejected query, a retired table or a missing permission is not.
func TestLiveE2E_AzureDefenderFindingsQuery(t *testing.T) {
	sub := os.Getenv("LIVE_E2E_AZURE_SUBSCRIPTION_ID")
	if sub == "" {
		if os.Getenv("LIVE_E2E_REQUIRED") == "1" {
			t.Fatal("LIVE_E2E_AZURE_SUBSCRIPTION_ID is unset under LIVE_E2E_REQUIRED=1")
		}
		t.Skip("set LIVE_E2E_AZURE_SUBSCRIPTION_ID to run")
	}
	ctx := context.Background()
	cred, err := azcommon.NewCredential(ctx, azcommon.ScopeARM)
	if err != nil {
		t.Fatalf("credential: %s", sourcetest.PublicError(err))
	}
	api, err := newRealDefender(sub, cred, nil)
	if err != nil {
		t.Fatalf("client: %s", sourcetest.PublicError(err))
	}
	rows, err := api.ListVulnerabilityAssessments(ctx)
	if err != nil {
		t.Fatalf("vulnerability query: %s", sourcetest.PublicError(err))
	}
	t.Logf("%d vulnerability recommendations", len(rows))
}
