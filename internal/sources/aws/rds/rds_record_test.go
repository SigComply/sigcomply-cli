//go:build record

package rds

import (
	"context"
	"os"
	"testing"

	awsrds "github.com/aws/aws-sdk-go-v2/service/rds"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/aws/awstest"
)

// rds_record_test.go records testdata/cassettes/instances.yaml, the cassette
// TestRDSConformance replays, against the real RDS API in awstest.Region with
// the ambient AWS credentials. The account must hold exactly one DB instance:
// an encrypted, backed-up, deletion-protected PostgreSQL db.t4g.micro on a default parameter group that forces SSL (scripts/refresh/provision-aws.sh). The cassette-refresh workflow provisions it, records, scrubs
// (scripts/cassettescrub) and tears it down; by hand, inside the env -i
// wrapper of docs/claude/development-workflow.md:
//
//	rm -f internal/sources/aws/rds/testdata/cassettes/instances.yaml
//	AWS_TEST_RECORD=1 go test -tags record -run TestRecordRDS ./internal/sources/aws/rds/
//
// RecordConfig records once: an existing cassette is replayed, not
// overwritten, hence the rm.
func TestRecordRDS(t *testing.T) {
	if os.Getenv("AWS_TEST_RECORD") != "1" {
		t.Skip("set AWS_TEST_RECORD=1 to record against the ambient AWS account")
	}
	c := awsrds.NewFromConfig(awstest.RecordConfig(t, "testdata/cassettes/instances"))
	p := New(Options{API: c, Region: awstest.Region})

	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}})
	if err != nil {
		t.Fatalf("collect (recording): %v", err)
	}
	// The conformance test pins exactly one record; a second DB instance in the
	// account would make the replay fail, so fail here first.
	if len(recs) != 1 {
		t.Fatalf("collected %d managed_database_instance record(s); want exactly 1 (provision one DB instance, and no other, before recording)", len(recs))
	}
}
