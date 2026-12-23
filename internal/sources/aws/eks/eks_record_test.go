//go:build record

package eks

import (
	"context"
	"os"
	"testing"

	awseks "github.com/aws/aws-sdk-go-v2/service/eks"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/aws/awstest"
)

// eks_record_test.go records testdata/cassettes/clusters.yaml, the cassette
// TestEKSConformance replays, against the real EKS API in awstest.Region with
// the ambient AWS credentials. The account must hold exactly one cluster:
// a control-plane-only cluster with a private endpoint, control-plane logging and KMS secrets encryption (scripts/refresh/provision-aws.sh). The cassette-refresh workflow provisions it, records, scrubs
// (scripts/cassettescrub) and tears it down; by hand, inside the env -i
// wrapper of docs/claude/development-workflow.md:
//
//	rm -f internal/sources/aws/eks/testdata/cassettes/clusters.yaml
//	AWS_TEST_RECORD=1 go test -tags record -run TestRecordEKS ./internal/sources/aws/eks/
//
// RecordConfig records once: an existing cassette is replayed, not
// overwritten, hence the rm.
func TestRecordEKS(t *testing.T) {
	if os.Getenv("AWS_TEST_RECORD") != "1" {
		t.Skip("set AWS_TEST_RECORD=1 to record against the ambient AWS account")
	}
	c := awseks.NewFromConfig(awstest.RecordConfig(t, "testdata/cassettes/clusters"))
	p := New(Options{API: c, Region: awstest.Region})

	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}})
	if err != nil {
		t.Fatalf("collect (recording): %v", err)
	}
	// The conformance test pins exactly one record; a second cluster in the
	// account would make the replay fail, so fail here first.
	if len(recs) != 1 {
		t.Fatalf("collected %d kubernetes_cluster record(s); want exactly 1 (provision one cluster, and no other, before recording)", len(recs))
	}
}
