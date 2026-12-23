//go:build record

package ec2

import (
	"context"
	"os"
	"testing"

	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/aws/awstest"
)

// ec2_record_test.go records testdata/cassettes/instances.yaml, the cassette
// TestEC2Conformance replays, against the real EC2 API in awstest.Region with
// the ambient AWS credentials. The account must hold exactly one instance:
// a running t3.micro with a public IP and an encrypted root volume (scripts/refresh/provision-aws.sh). The cassette-refresh workflow provisions it, records, scrubs
// (scripts/cassettescrub) and tears it down; by hand, inside the env -i
// wrapper of docs/claude/development-workflow.md:
//
//	rm -f internal/sources/aws/ec2/testdata/cassettes/instances.yaml
//	AWS_TEST_RECORD=1 go test -tags record -run TestRecordEC2 ./internal/sources/aws/ec2/
//
// RecordConfig records once: an existing cassette is replayed, not
// overwritten, hence the rm.
func TestRecordEC2(t *testing.T) {
	if os.Getenv("AWS_TEST_RECORD") != "1" {
		t.Skip("set AWS_TEST_RECORD=1 to record against the ambient AWS account")
	}
	c := awsec2.NewFromConfig(awstest.RecordConfig(t, "testdata/cassettes/instances"))
	p := New(Options{API: c, Region: awstest.Region})

	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}})
	if err != nil {
		t.Fatalf("collect (recording): %v", err)
	}
	// The conformance test pins exactly one record; a second instance in the
	// account would make the replay fail, so fail here first.
	if len(recs) != 1 {
		t.Fatalf("collected %d compute_instance record(s); want exactly 1 (provision one instance, and no other, before recording)", len(recs))
	}
}
