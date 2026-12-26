package scc

import (
	"testing"
	"time"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// scc_conformance_test.go: gcp SCC L1+L2, for an organization and a project
// parent. One cassette holds both hosts (findings and service states). Runs
// RunConformance per evidence type (records are sorted within a type, not
// across the 3 the plugin emits). Hand-authored: Security Health Analytics on,
// one HIGH active finding per parent; Event Threat Detection on for the
// organization and off for the project, to cover both states.
func TestGCPSCCConformance(t *testing.T) {
	cases := []struct {
		parent    string
		scope     core.RecordScope
		threat    bool
		findingID string
	}{
		{testOrg, core.RecordScope{Account: testOrgID}, true, testOrg + "/sources/5/locations/global/findings/f1"},
		{testProject, core.RecordScope{Project: testProjectID}, false, testProject + "/sources/5/locations/global/findings/f2"},
	}
	for _, tc := range cases {
		t.Run(tc.parent, func(t *testing.T) {
			collect := func(evidenceType string, optional ...string) core.EvidenceRecord {
				t.Helper()
				records := sourcetest.RunConformance(t, &sourcetest.Options{
					Plugin: New(Options{
						API:    &realSCC{client: sourcetest.ReplayClient(t, "testdata/cassettes/scc"), location: locationGlobal},
						Parent: tc.parent,
						Now:    func() time.Time { return time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC) },
					}),
					Request:        core.SlotRequest{AcceptedTypes: []string{evidenceType}},
					EvidenceTypes:  sourcetest.BuiltinEvidenceTypes(t),
					OptionalFields: optional,
					WantScope:      &tc.scope,
				})
				if len(records) != 1 {
					t.Fatalf("%s: %d records; want 1", evidenceType, len(records))
				}
				return records[0]
			}

			threat := collect(EvidenceTypeThreatService, "threat_detection_service.region")
			if got := decodeThreat(t, &threat); got.IsEnabled != tc.threat {
				t.Errorf("threat = %+v; want is_enabled=%v", got, tc.threat)
			}
			security := collect(EvidenceTypeSecurityService)
			if got := decodeSecurity(t, &security); !got.IsEnabled {
				t.Errorf("security = %+v; want is_enabled=true", got)
			}
			vuln := collect(EvidenceTypeVulnFinding, "vulnerability_finding.title", "vulnerability_finding.cve_id", "vulnerability_finding.score")
			if got := decodeVuln(t, &vuln); got.ID != tc.findingID || got.Status != stateActive || got.CVEID == "" || !got.RemediationAvailable {
				t.Errorf("finding = %+v; want active CVE finding %s with remediation", got, tc.findingID)
			}
		})
	}
}
