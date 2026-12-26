package scc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/googleapi"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
)

// Shared fixture literals, named so goconst stays quiet.
const (
	testCategoryPublicIP  = "PUBLIC_IP_ADDRESS"
	testFindingAAAName    = "organizations/o/sources/s/findings/aaa"
	severityCritical      = "CRITICAL"
	severityHigh          = "HIGH"
	severityMedium        = "MEDIUM"
	severityLow           = "LOW"
	severityInformational = "INFORMATIONAL"
	statusSuppressed      = "SUPPRESSED"
	muteUnmuted           = "UNMUTED"
	muteMuted             = "MUTED"
	statusResolved        = "RESOLVED"
	stateDisabled         = "DISABLED"
)

// Shared literals (goconst: these recur across the table-driven cases).
const (
	stateActive    = "ACTIVE"
	stateEnabled   = "ENABLED"
	classVuln      = "VULNERABILITY"
	classMisconfig = "MISCONFIGURATION"
	testOrgID      = "1234567890"
	testOrg        = "organizations/" + testOrgID
	testProjectID  = "example-project"
	testProject    = "projects/" + testProjectID
	testParentO    = "organizations/o"
	keyOrg         = "organization_id"
	keyProject     = "project_id"
	keyLocation    = "location"
)

// fakeAPI drives the plugin without hitting GCP. It records the parent
// argument and per-method call counts to assert plumbing, dispatch, and
// the KISS-no-DRY axiom.
type fakeAPI struct {
	etdState string
	shaState string
	findings []Finding
	etdErr   error
	shaErr   error
	findErr  error
	etdCall  int
	shaCall  int
	findCall int
	parent   string
}

func (f *fakeAPI) EventThreatDetectionState(_ context.Context, parent string) (string, error) {
	f.etdCall++
	f.parent = parent
	if f.etdErr != nil {
		return "", f.etdErr
	}
	return f.etdState, nil
}

func (f *fakeAPI) SecurityHealthAnalyticsState(_ context.Context, parent string) (string, error) {
	f.shaCall++
	f.parent = parent
	if f.shaErr != nil {
		return "", f.shaErr
	}
	return f.shaState, nil
}

func (f *fakeAPI) ListActiveFindings(_ context.Context, parent string) ([]Finding, error) {
	f.findCall++
	f.parent = parent
	if f.findErr != nil {
		return nil, f.findErr
	}
	return f.findings, nil
}

func reqAll() core.SlotRequest {
	return core.SlotRequest{
		AcceptedTypes: []string{EvidenceTypeThreatService, EvidenceTypeSecurityService, EvidenceTypeVulnFinding},
		PolicyID:      "p1",
	}
}

func decodeThreat(t *testing.T, r *core.EvidenceRecord) threatServicePayload {
	t.Helper()
	var p threatServicePayload
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		t.Fatalf("Unmarshal threat payload: %v", err)
	}
	return p
}

func decodeSecurity(t *testing.T, r *core.EvidenceRecord) securityServicePayload {
	t.Helper()
	var p securityServicePayload
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		t.Fatalf("Unmarshal security payload: %v", err)
	}
	return p
}

func decodeVuln(t *testing.T, r *core.EvidenceRecord) vulnFindingPayload {
	t.Helper()
	var p vulnFindingPayload
	if err := json.Unmarshal(r.Payload, &p); err != nil {
		t.Fatalf("Unmarshal vuln payload: %v", err)
	}
	return p
}

// twoFindings returns two findings with non-sorted IDs (zzz before aaa) so
// tests can assert the by-ID sort.
func twoFindings() []Finding {
	return []Finding{
		{
			Name:           "organizations/o/sources/s/findings/zzz",
			ResourceName:   "//compute.googleapis.com/projects/p/instances/i",
			ResourceType:   "google.compute.Instance",
			Category:       testCategoryPublicIP,
			Severity:       severityHigh,
			State:          stateActive,
			Mute:           muteUnmuted,
			FindingClass:   classMisconfig,
			HasRemediation: true,
		},
		{
			Name:         testFindingAAAName,
			ResourceName: "//container.googleapis.com/projects/p/images/x",
			ResourceType: "google.cloud.container.Image",
			Category:     "OS_VULNERABILITY",
			Severity:     severityCritical,
			State:        stateActive,
			Mute:         muteUnmuted,
			FindingClass: classVuln,
			CVEID:        "CVE-2024-9999",
			CVSSScore:    9.8,
		},
	}
}

func TestIDAndEmits(t *testing.T) {
	p := New(Options{API: &fakeAPI{}})
	if p.ID() != "gcp.scc" {
		t.Errorf("ID = %q; want gcp.scc", p.ID())
	}
	emits := p.Emits()
	want := []string{"threat_detection_service", "security_service", "vulnerability_finding"}
	if !reflect.DeepEqual(emits, want) {
		t.Errorf("Emits = %v; want %v", emits, want)
	}
}

func TestInit_NoOp(t *testing.T) {
	p := New(Options{API: &fakeAPI{}})
	if err := p.Init(context.Background(), nil); err != nil {
		t.Errorf("Init: %v", err)
	}
}

// TestCollect_AllThreeTypes_ShapeAndOrder checks that all three slots
// accepted yields one threat + one security + N findings, findings sorted
// by ID, with consistent record metadata.
func TestCollect_AllThreeTypes_ShapeAndOrder(t *testing.T) {
	fake := &fakeAPI{etdState: stateEnabled, shaState: stateEnabled, findings: twoFindings()}
	now := time.Date(2026, 6, 16, 0, 0, 0, 0, time.UTC)
	p := New(Options{API: fake, Parent: testOrg, Now: func() time.Time { return now }})

	records, err := p.Collect(context.Background(), reqAll())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if fake.parent != testOrg {
		t.Errorf("parent = %q; want %q", fake.parent, testOrg)
	}
	if len(records) != 4 {
		t.Fatalf("len = %d; want 4 (1 threat + 1 security + 2 findings)", len(records))
	}
	// Grouped by type in Emits() order: threat, security, then findings.
	if records[0].Type != EvidenceTypeThreatService || records[1].Type != EvidenceTypeSecurityService {
		t.Errorf("order = %q,%q; want threat,security first", records[0].Type, records[1].Type)
	}
	for _, r := range records {
		if r.SourceID != SourceID || !r.CollectedAt.Equal(now) || r.IdentityKey != "" {
			t.Errorf("record meta off: %+v", r)
		}
	}
	// Findings sorted by ID: aaa before zzz.
	if records[2].ID != testFindingAAAName || records[3].ID != "organizations/o/sources/s/findings/zzz" {
		t.Errorf("findings not sorted: %q, %q", records[2].ID, records[3].ID)
	}
}

func TestCollect_ThreatServicePayload(t *testing.T) {
	fake := &fakeAPI{etdState: stateEnabled}
	p := New(Options{API: fake, Parent: testOrg})
	records, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeThreatService}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	got := decodeThreat(t, &records[0])
	want := threatServicePayload{
		ID:                     "organizations/1234567890/eventThreatDetectionSettings",
		Name:                   "Event Threat Detection",
		Provider:               providerGCP,
		IsEnabled:              true,
		ServiceEnablementState: stateEnabled,
	}
	if got != want {
		t.Errorf("threat payload = %+v; want %+v", got, want)
	}
}

func TestCollect_SecurityServicePayload(t *testing.T) {
	fake := &fakeAPI{shaState: stateEnabled}
	p := New(Options{API: fake, Parent: testOrg})
	records, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeSecurityService}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	got := decodeSecurity(t, &records[0])
	want := securityServicePayload{
		ID:                     "organizations/1234567890/securityHealthAnalyticsSettings",
		Name:                   "Google Security Command Center",
		Provider:               providerGCP,
		ServiceType:            "siem",
		IsEnabled:              true,
		ServiceEnablementState: stateEnabled,
	}
	if got != want {
		t.Errorf("security payload = %+v; want %+v", got, want)
	}
}

func TestCollect_FindingPayload(t *testing.T) {
	fake := &fakeAPI{shaState: stateEnabled, findings: twoFindings()}
	p := New(Options{API: fake, Parent: testParentO})
	records, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeVulnFinding}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	// records[0] is aaa (sorted): a critical vulnerability with CVE/score.
	got := decodeVuln(t, &records[0])
	want := vulnFindingPayload{
		ID:                   testFindingAAAName,
		ResourceID:           "//container.googleapis.com/projects/p/images/x",
		ResourceType:         "google.cloud.container.Image",
		Title:                "OS_VULNERABILITY",
		Severity:             severityCritical,
		Status:               stateActive,
		CVEID:                "CVE-2024-9999",
		Score:                9.8,
		RemediationAvailable: false,
		Provider:             providerGCP,
		FindingClass:         classVuln,
	}
	if got != want {
		t.Errorf("vuln payload = %+v; want %+v", got, want)
	}
	// records[1] is zzz: a high misconfiguration with next-steps remediation.
	zzz := decodeVuln(t, &records[1])
	if zzz.Severity != severityHigh || zzz.Status != stateActive || zzz.FindingClass != classMisconfig {
		t.Errorf("zzz payload = %+v", zzz)
	}
	if !zzz.RemediationAvailable || zzz.Title != testCategoryPublicIP {
		t.Errorf("zzz remediation/title off: %+v", zzz)
	}
}

// TestCollect_ServiceStates: only ENABLED is on. Every other state reads
// is_enabled=false and is kept in service_enablement_state for the auditor.
func TestCollect_ServiceStates(t *testing.T) {
	for _, state := range []string{stateEnabled, stateDisabled, "INHERITED", "INGEST_ONLY"} {
		t.Run(state, func(t *testing.T) {
			p := New(Options{API: &fakeAPI{etdState: state, shaState: state}, Parent: testProject})
			records, err := p.Collect(context.Background(), core.SlotRequest{
				AcceptedTypes: []string{EvidenceTypeThreatService, EvidenceTypeSecurityService},
			})
			if err != nil {
				t.Fatalf("Collect: %v", err)
			}
			if len(records) != 2 {
				t.Fatalf("len = %d; want 2", len(records))
			}
			want := state == stateEnabled
			if got := decodeThreat(t, &records[0]); got.IsEnabled != want || got.ServiceEnablementState != state {
				t.Errorf("threat = %+v; want is_enabled=%v state=%s", got, want, state)
			}
			if got := decodeSecurity(t, &records[1]); got.IsEnabled != want || got.ServiceEnablementState != state {
				t.Errorf("security = %+v; want is_enabled=%v state=%s", got, want, state)
			}
		})
	}
}

// TestCollect_FindingsNeedScanner: while Security Health Analytics is off,
// "no critical findings" would pass because nothing looked. That is an error
// for both parents, with or without a leftover finding, and the message says
// what to do. With it on, an empty list is a real answer.
func TestCollect_FindingsNeedScanner(t *testing.T) {
	req := core.SlotRequest{AcceptedTypes: []string{EvidenceTypeVulnFinding}}
	for _, parent := range []string{testOrg, testProject} {
		for _, findings := range [][]Finding{nil, twoFindings()} {
			for _, state := range []string{stateDisabled, "INHERITED", "INGEST_ONLY"} {
				fake := &fakeAPI{shaState: state, findings: findings}
				records, err := New(Options{API: fake, Parent: parent}).Collect(context.Background(), req)
				if err == nil {
					t.Errorf("%s, %d findings, SHA %s: got %d records; want an error", parent, len(findings), state, len(records))
					continue
				}
				for _, want := range []string{"Security Health Analytics", parent, state, "turn it on", "new activations", "don't bind gcp.scc"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("err = %q; want it to mention %q", err, want)
					}
				}
				if fake.findCall != 0 {
					t.Errorf("SHA %s: findings listed before the guard", state)
				}
				if !sources.Terminal(err) {
					t.Errorf("SHA %s: the error is retried, but the setting does not change during a run", state)
				}
			}
		}
		records, err := New(Options{API: &fakeAPI{shaState: stateEnabled}, Parent: parent}).Collect(context.Background(), req)
		if err != nil || len(records) != 0 {
			t.Errorf("%s, SHA on, nothing found: %d records, err %v; want none and no error", parent, len(records), err)
		}
	}
}

// TestCollect_ProjectParent: record IDs carry the project in place of the
// organization, and the scope names it as the project-scoped sources do.
func TestCollect_ProjectParent(t *testing.T) {
	fake := &fakeAPI{etdState: stateEnabled, shaState: stateEnabled}
	records, err := New(Options{API: fake, Parent: testProject}).Collect(context.Background(), reqAll())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if fake.parent != testProject {
		t.Errorf("parent = %q; want %q", fake.parent, testProject)
	}
	wantIDs := []string{testProject + "/eventThreatDetectionSettings", testProject + "/securityHealthAnalyticsSettings"}
	if len(records) != len(wantIDs) {
		t.Fatalf("len = %d; want %d", len(records), len(wantIDs))
	}
	for i, id := range wantIDs {
		if records[i].ID != id {
			t.Errorf("records[%d].ID = %q; want %q", i, records[i].ID, id)
		}
		if s := records[i].Scope; s == nil || *s != (core.RecordScope{Project: testProjectID}) {
			t.Errorf("records[%d].Scope = %+v; want project example-project", i, s)
		}
	}
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]string{
		severityCritical:       severityCritical,
		severityHigh:           severityHigh,
		severityMedium:         severityMedium,
		severityLow:            severityLow,
		"SEVERITY_UNSPECIFIED": severityInformational,
		"":                     severityInformational,
		"SOMETHING_ELSE":       severityInformational,
	}
	for in, want := range cases {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestMapStatus(t *testing.T) {
	cases := []struct {
		state, mute, want string
	}{
		{stateActive, muteUnmuted, stateActive},
		{stateActive, muteMuted, statusSuppressed}, // mute wins over state
		{"INACTIVE", muteUnmuted, statusResolved},
		{"INACTIVE", muteMuted, statusSuppressed},
		{"STATE_UNSPECIFIED", "UNDEFINED", statusResolved},
		{"", "", statusResolved},
	}
	for _, c := range cases {
		if got := mapStatus(c.state, c.mute); got != c.want {
			t.Errorf("mapStatus(%q,%q) = %q; want %q", c.state, c.mute, got, c.want)
		}
	}
}

// TestCollect_Findings_ResourceTypeFallback verifies a finding whose SCC
// resource wrapper omitted a type still emits a non-empty resource_type
// (the schema requires it), and that muted/optional fields map correctly.
func TestCollect_Findings_ResourceTypeFallback(t *testing.T) {
	fake := &fakeAPI{
		shaState: stateEnabled,
		findings: []Finding{{
			Name:         "organizations/o/sources/s/findings/f1",
			ResourceName: "//foo/bar",
			ResourceType: "", // wrapper omitted it
			Severity:     severityMedium,
			State:        stateActive,
			Mute:         muteMuted,
			FindingClass: classVuln,
		}},
	}
	p := New(Options{API: fake, Parent: testParentO})
	req := core.SlotRequest{AcceptedTypes: []string{EvidenceTypeVulnFinding}}
	records, err := p.Collect(context.Background(), req)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("len = %d; want 1", len(records))
	}
	v := decodeVuln(t, &records[0])
	if v.ResourceType != resourceTypeFallback {
		t.Errorf("ResourceType = %q; want %q", v.ResourceType, resourceTypeFallback)
	}
	if v.Status != statusSuppressed {
		t.Errorf("Status = %q; want SUPPRESSED (muted)", v.Status)
	}
	if v.Severity != severityMedium {
		t.Errorf("Severity = %q; want MEDIUM", v.Severity)
	}
	if v.CVEID != "" || v.Score != 0 || v.Title != "" {
		t.Errorf("optional fields should be empty: %+v", v)
	}
}

// TestCollect_Dispatch_OnlyRequestedType verifies that a slot accepting a
// single type triggers only that type's API calls.
func TestCollect_Dispatch_OnlyRequestedType(t *testing.T) {
	// Only vulnerability_finding requested → no Event Threat Detection call;
	// Security Health Analytics is read once, for the scanner guard.
	fake := &fakeAPI{shaState: stateEnabled, findings: []Finding{{Name: "x", ResourceName: "r", ResourceType: "t", Severity: severityLow, State: stateActive, FindingClass: classVuln}}}
	p := New(Options{API: fake, Parent: testParentO})
	records, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeVulnFinding}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(records) != 1 || records[0].Type != EvidenceTypeVulnFinding {
		t.Errorf("records = %+v; want one vulnerability_finding", records)
	}
	if fake.etdCall != 0 || fake.shaCall != 1 {
		t.Errorf("service calls = %d/%d; want 0/1 when only findings requested", fake.etdCall, fake.shaCall)
	}

	// Only threat_detection_service requested → no findings call.
	fake2 := &fakeAPI{etdState: stateEnabled}
	p2 := New(Options{API: fake2, Parent: testParentO})
	records2, err := p2.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeThreatService}})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if len(records2) != 1 || records2[0].Type != EvidenceTypeThreatService {
		t.Errorf("records2 = %+v; want one threat_detection_service", records2)
	}
	if fake2.findCall != 0 || fake2.shaCall != 0 {
		t.Errorf("calls = find %d / sha %d; want 0/0", fake2.findCall, fake2.shaCall)
	}
}

func TestCollect_RejectsUnknownType(t *testing.T) {
	p := New(Options{API: &fakeAPI{}, Parent: testParentO})
	_, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{"object_storage_bucket"}})
	if err == nil {
		t.Fatal("want error when slot accepts none of the emitted types")
	}
	if !strings.Contains(err.Error(), "emitted types") {
		t.Errorf("err = %v; want mention of emitted types", err)
	}
}

func TestCollect_ErrorPropagation(t *testing.T) {
	sentinel := errors.New("boom")
	t.Run("etd", func(t *testing.T) {
		p := New(Options{API: &fakeAPI{etdErr: sentinel}, Parent: testParentO})
		if _, err := p.Collect(context.Background(), reqAll()); !errors.Is(err, sentinel) {
			t.Errorf("err = %v; want wrap of sentinel", err)
		}
	})
	t.Run("sha", func(t *testing.T) {
		p := New(Options{API: &fakeAPI{shaErr: sentinel}, Parent: testParentO})
		if _, err := p.Collect(context.Background(), reqAll()); !errors.Is(err, sentinel) {
			t.Errorf("err = %v; want wrap of sentinel", err)
		}
	})
	t.Run("findings", func(t *testing.T) {
		p := New(Options{API: &fakeAPI{shaState: stateEnabled, findErr: sentinel}, Parent: testParentO})
		if _, err := p.Collect(context.Background(), reqAll()); !errors.Is(err, sentinel) {
			t.Errorf("err = %v; want wrap of sentinel", err)
		}
	})
}

// TestCollect_KISSNoDRY verifies the plugin re-fetches every call (caches
// nothing): three Collect calls ⇒ three rounds of calls. Security Health
// Analytics is read twice per round, once as evidence and once as the guard.
func TestCollect_KISSNoDRY(t *testing.T) {
	fake := &fakeAPI{etdState: stateEnabled, shaState: stateEnabled}
	p := New(Options{API: fake, Parent: testParentO})
	for i := 0; i < 3; i++ {
		if _, err := p.Collect(context.Background(), reqAll()); err != nil {
			t.Fatalf("Collect #%d: %v", i, err)
		}
	}
	if fake.etdCall != 3 || fake.shaCall != 6 || fake.findCall != 3 {
		t.Errorf("calls = etd %d / sha %d / find %d; want 3/6/3", fake.etdCall, fake.shaCall, fake.findCall)
	}
}

// TestParseConfig: exactly one parent; the location defaults to global.
func TestParseConfig(t *testing.T) {
	const oneParent = "exactly one of organization_id or project_id"
	cases := []struct {
		name             string
		config           map[string]any
		parent, location string
		wantErr          string
	}{
		{"organization", map[string]any{keyOrg: testOrgID}, testOrg, locationGlobal, ""},
		{"project", map[string]any{keyProject: testProjectID}, testProject, locationGlobal, ""},
		{"other location", map[string]any{keyOrg: testOrgID, keyLocation: "me-central2"}, testOrg, "me-central2", ""},
		{"explicit global", map[string]any{keyProject: testProjectID, keyLocation: locationGlobal}, testProject, locationGlobal, ""},
		{"neither", map[string]any{}, "", "", oneParent},
		{"both", map[string]any{keyOrg: testOrgID, keyProject: testProjectID}, "", "", oneParent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent, location, err := parseConfig(tc.config)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v; want it to mention %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || parent != tc.parent || location != tc.location {
				t.Errorf("parseConfig = %q, %q, %v; want %q, %q", parent, location, err, tc.parent, tc.location)
			}
		})
	}
}

// TestParseConfig_BadLocation: the location becomes part of the host that
// receives the credential, so nothing that could change the host gets through.
func TestParseConfig_BadLocation(t *testing.T) {
	for _, bad := range []string{"EU", "eu.evil.example", "eu/x", "eu@x", "eu:443", "-eu", "eu-", "eu\n", " eu"} {
		if _, location, err := parseConfig(map[string]any{keyOrg: testOrgID, keyLocation: bad}); err == nil {
			t.Errorf("location %q accepted as %q", bad, location)
		}
	}
}

// TestConfigKeysRegistered: an unregistered key is reported as unknown when
// the project config loads.
func TestConfigKeysRegistered(t *testing.T) {
	got := sources.ConfigKeys(SourceID)
	for _, want := range []string{keyOrg, keyProject, keyLocation} {
		if !slices.Contains(got, want) {
			t.Errorf("config keys = %v; want %q", got, want)
		}
	}
}

// ---- real adapter: requests and response decoding ----

// reply is one canned response.
type reply struct {
	code int
	body string
}

// fakeGoogle answers by host+path (plus "#<pageToken>" when one is sent) and
// fails the test on any other request. It stands in for the transport, so
// the hosts are asserted too.
type fakeGoogle struct {
	t       *testing.T
	replies map[string]reply
	queries []string
}

func (f *fakeGoogle) RoundTrip(r *http.Request) (*http.Response, error) {
	key := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	if tok := r.URL.Query().Get("pageToken"); tok != "" {
		key += "#" + tok
	}
	rep, ok := f.replies[key]
	if !ok || r.Method != http.MethodGet {
		f.t.Errorf("unexpected request %s %s", r.Method, key)
		rep = reply{http.StatusTeapot, ""}
	}
	f.queries = append(f.queries, r.URL.RawQuery)
	return &http.Response{StatusCode: rep.code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(rep.body)), Request: r}, nil
}

func newRealSCC(t *testing.T, location string, replies map[string]reply) (*realSCC, *fakeGoogle) {
	t.Helper()
	fake := &fakeGoogle{t: t, replies: replies}
	return &realSCC{client: &http.Client{Transport: fake}, location: location}, fake
}

const (
	globalFindingsHost = "https://securitycenter.googleapis.com/v2/"
	servicesHost       = "https://securitycentermanagement.googleapis.com/v1/"
	etdPath            = "/locations/global/securityCenterServices/event-threat-detection"
	shaPath            = "/locations/global/securityCenterServices/security-health-analytics"
)

func TestRealSCC_ListFindings_Paging(t *testing.T) {
	const page1 = `{
		"listFindingsResults": [{
			"finding": {
				"name": "organizations/1234567890/sources/5/locations/global/findings/abc",
				"resourceName": "//compute.googleapis.com/projects/p/instances/i",
				"category": "PUBLIC_IP_ADDRESS",
				"severity": "HIGH",
				"state": "ACTIVE",
				"mute": "UNMUTED",
				"findingClass": "MISCONFIGURATION",
				"nextSteps": "Remove the public IP",
				"vulnerability": {"cve": {"id": "CVE-2024-1", "cvssv3": {"baseScore": 7.5}}}
			},
			"resource": {"type": "google.compute.Instance"}
		}],
		"nextPageToken": "p2"
	}`
	const page2 = `{"listFindingsResults": [{"finding": {"name": "second"}}]}`
	for _, tc := range []struct{ parent, location, url string }{
		{testOrg, locationGlobal, globalFindingsHost + testOrg + "/sources/-/locations/global/findings"},
		{testProject, locationGlobal, globalFindingsHost + testProject + "/sources/-/locations/global/findings"},
		{testOrg, "eu", "https://securitycenter.eu.rep.googleapis.com/v2/" + testOrg + "/sources/-/locations/eu/findings"},
	} {
		t.Run(tc.parent+" "+tc.location, func(t *testing.T) {
			r, fake := newRealSCC(t, tc.location, map[string]reply{
				tc.url:         {http.StatusOK, page1},
				tc.url + "#p2": {http.StatusOK, page2},
			})
			got, err := r.ListActiveFindings(context.Background(), tc.parent)
			if err != nil {
				t.Fatalf("ListActiveFindings: %v", err)
			}
			want := []Finding{{
				Name:           "organizations/1234567890/sources/5/locations/global/findings/abc",
				ResourceName:   "//compute.googleapis.com/projects/p/instances/i",
				ResourceType:   "google.compute.Instance",
				Category:       testCategoryPublicIP,
				Severity:       severityHigh,
				State:          stateActive,
				Mute:           muteUnmuted,
				FindingClass:   classMisconfig,
				CVEID:          "CVE-2024-1",
				CVSSScore:      7.5,
				HasRemediation: true,
			}, {Name: "second"}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("findings = %+v; want %+v", got, want)
			}
			if len(fake.queries) != 2 {
				t.Fatalf("requests = %d; want 2", len(fake.queries))
			}
			for _, raw := range fake.queries {
				q, err := url.ParseQuery(raw)
				if err != nil {
					t.Fatal(err)
				}
				if q.Get("pageSize") != "1000" || q.Get("filter") != `state="ACTIVE" AND (finding_class="VULNERABILITY" OR finding_class="MISCONFIGURATION")` {
					t.Errorf("query = %v", q)
				}
			}
		})
	}
}

// TestRealSCC_ServiceStates reads the effective state, never the intended
// one, and stays on the default endpoint when findings live elsewhere.
func TestRealSCC_ServiceStates(t *testing.T) {
	for _, parent := range []string{testOrg, testProject} {
		r, _ := newRealSCC(t, "eu", map[string]reply{
			servicesHost + parent + etdPath: {http.StatusOK, `{"intendedEnablementState":"INHERITED","effectiveEnablementState":"ENABLED"}`},
			servicesHost + parent + shaPath: {http.StatusOK, `{"intendedEnablementState":"ENABLED","effectiveEnablementState":"DISABLED"}`},
		})
		if got, err := r.EventThreatDetectionState(context.Background(), parent); err != nil || got != stateEnabled {
			t.Errorf("%s: etd = %q, %v; want ENABLED", parent, got, err)
		}
		if got, err := r.SecurityHealthAnalyticsState(context.Background(), parent); err != nil || got != stateDisabled {
			t.Errorf("%s: sha = %q, %v; want DISABLED", parent, got, err)
		}
	}
}

// TestRealSCC_ServiceState_Missing: a response without a state says nothing,
// so it is an error and never "disabled".
func TestRealSCC_ServiceState_Missing(t *testing.T) {
	for _, body := range []string{`{}`, `{"intendedEnablementState":"ENABLED"}`, `{"effectiveEnablementState":"ENABLEMENT_STATE_UNSPECIFIED"}`} {
		r, _ := newRealSCC(t, locationGlobal, map[string]reply{servicesHost + testProject + shaPath: {http.StatusOK, body}})
		if got, err := r.SecurityHealthAnalyticsState(context.Background(), testProject); err == nil {
			t.Errorf("body %s: state %q; want an error", body, got)
		}
	}
}

// TestRealSCC_Errors: a refused or failed call is an error, and keeps the
// googleapi type the collector reads to decide on a retry.
func TestRealSCC_Errors(t *testing.T) {
	calls := map[string]func(*realSCC) error{
		"findings": func(r *realSCC) error {
			_, err := r.ListActiveFindings(context.Background(), testProject)
			return err
		},
		"service": func(r *realSCC) error {
			_, err := r.SecurityHealthAnalyticsState(context.Background(), testProject)
			return err
		},
	}
	for name, call := range calls {
		for code, terminal := range map[int]bool{403: true, 404: true, 429: false, 503: false} {
			rep := reply{code, `{"error":{"code":` + strconv.Itoa(code) + `,"message":"refused"}}`}
			r, _ := newRealSCC(t, locationGlobal, map[string]reply{
				globalFindingsHost + testProject + "/sources/-/locations/global/findings": rep,
				servicesHost + testProject + shaPath:                                      rep,
			})
			err := call(r)
			var gErr *googleapi.Error
			if !errors.As(err, &gErr) || gErr.Code != code {
				t.Errorf("%s %d: err = %v; want a googleapi.Error", name, code, err)
				continue
			}
			if got := sources.Terminal(err); got != terminal {
				t.Errorf("%s %d: Terminal = %v; want %v", name, code, got, terminal)
			}
			hinted := strings.Contains(err.Error(), "securitycentermanagement.googleapis.com") &&
				strings.Contains(err.Error(), "roles/securitycenter.settingsViewer")
			if want := name == "service" && code == http.StatusForbidden; hinted != want {
				t.Errorf("%s %d: err = %q; names the API and role = %v, want %v", name, code, err, hinted, want)
			}
		}
	}
}
