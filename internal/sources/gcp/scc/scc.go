// Package scc implements the gcp.scc source plugin: it reads Google
// Security Command Center (SCC) and emits three cross-vendor evidence
// types so SCC-backed GCP customers satisfy the same controls as AWS
// customers with zero policy changes (Invariant #4, substitutability):
//
//   - threat_detection_service ← Event Threat Detection (ETD) enablement.
//     The GCP analog of an AWS GuardDuty detector. is_enabled is true iff
//     ETD's effectiveEnablementState is ENABLED. Satisfies the
//     threat-detection-enabled policies (SOC2 CC6.8/CC7.2, ISO A.8.7/8.16).
//
//   - security_service (service_type "siem") ← Security Health Analytics
//     (SHA) enablement. SCC is GCP's centralized security findings
//     service — the functional analog of AWS Security Hub (the "siem"
//     service_type), so it is mapped there and satisfies the
//     security-aggregation policies (SOC2 CC7.1 securityhub_enabled, ISO
//     A.8.16 security_aggregation_enabled). SHA is SCC's foundational
//     built-in detector; if SHA is ENABLED, SCC is actively producing the
//     aggregated security findings, which is the honest readable signal
//     that "centralized security monitoring" is on. (SHA is technically a
//     CSPM, but no shipped policy reads service_type "cspm"; emitting it
//     as "siem" is the substitutability-correct mapping, not a CSPM record
//     that no control consumes.)
//
//   - vulnerability_finding ← active SCC findings of class VULNERABILITY
//     or MISCONFIGURATION. The GCP analog of AWS Inspector findings.
//     Satisfies the no-critical/high-findings policies (SOC2 CC6.8/CC7.4,
//     ISO A.8.7/8.8).
//     They are read only while SHA is ENABLED: with the scanner off, "no
//     critical findings" would pass because nothing looked, so it is an
//     error instead.
//
// Parent. Every call is addressed to an organization (organization_id) or to
// one project (project_id), exactly one of them. Reading an organization
// needs organization-level IAM roles that a project-scoped CI service account
// usually lacks (docs/reference/sources.md#gcp).
//
// Two REST APIs, called through the Google auth transport because
// google.golang.org/api generates no client for either version:
//   - securitycenter v2 lists findings. Organizations that first activated
//     SCC after 2024-12-09 can use only v2.
//   - securitycentermanagement v1 reads effectiveEnablementState, the state
//     after inheritance and billing eligibility.
//
// Location. With data residency on, findings live in one location (eu, us,
// me-central2), are served only by that location's host and are not listed
// under "global". The optional location key selects it; one instance reads one
// location. Service states have no residency control and stay on "global".
//
// Auth: Application Default Credentials with CloudPlatformScope (SCC
// exposes no read-only OAuth scope; least privilege is enforced at the
// IAM layer). Per the KISS-no-DRY axiom the plugin caches nothing across
// Collect calls.
package scc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	htransport "google.golang.org/api/transport/http"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
)

// SourceID is the registered ID for the gcp.scc plugin instance.
const SourceID = "gcp.scc"

// The three cross-vendor evidence types this plugin emits.
const (
	EvidenceTypeThreatService   = "threat_detection_service"
	EvidenceTypeSecurityService = "security_service"
	EvidenceTypeVulnFinding     = "vulnerability_finding"
)

// enablementStateEnabled is the only effectiveEnablementState that means a
// service is on. DISABLED, INGEST_ONLY (findings accepted, service not on)
// and any other state read is_enabled=false.
const enablementStateEnabled = "ENABLED"

// locationGlobal is where findings live unless data residency is on, and
// where the service states always are.
const locationGlobal = "global"

// serviceTypeSIEM is the security_service category SCC maps to — the
// centralized security findings aggregation slot (the AWS Security Hub
// analog) the security-aggregation policies compare against.
const serviceTypeSIEM = "siem"

// resourceTypeFallback labels a finding whose SCC resource wrapper omits a
// type (the schema requires a non-empty resource_type).
const resourceTypeFallback = "gcp_resource"

// providerGCP is the cloud-neutral provider label every record carries.
const providerGCP = "gcp"

// Finding is the plugin-local projection of an SCC finding (decoupled from
// the SDK type so the API seam stays fakeable). The real adapter fills it
// from the v2 Finding plus its ListFindingsResult.Resource.
type Finding struct {
	Name           string // full resource name; the record ID
	ResourceName   string // affected resource path
	ResourceType   string // SCC resource wrapper type (e.g. google.compute.Instance)
	Category       string // finding category, used as the title
	Severity       string // raw SCC severity enum
	State          string // raw SCC state enum
	Mute           string // raw SCC mute enum (MUTED ⇒ SUPPRESSED)
	FindingClass   string // VULNERABILITY / MISCONFIGURATION / ...
	CVEID          string // from vulnerability.cve.id, if any
	CVSSScore      float64
	HasRemediation bool // next-steps text present
}

// API is the subset of SCC this plugin uses. Defining it as an interface
// lets tests inject a fake without hitting GCP. parent is
// "organizations/<id>" or "projects/<id>".
type API interface {
	// EventThreatDetectionState returns ETD's effective enablement state.
	EventThreatDetectionState(ctx context.Context, parent string) (string, error)
	// SecurityHealthAnalyticsState returns SHA's effective enablement state.
	SecurityHealthAnalyticsState(ctx context.Context, parent string) (string, error)
	// ListActiveFindings returns active VULNERABILITY/MISCONFIGURATION findings.
	ListActiveFindings(ctx context.Context, parent string) ([]Finding, error)
}

// Plugin is the in-process gcp.scc source.
type Plugin struct {
	api    API
	parent string
	now    func() time.Time
}

// Options is the constructor input.
type Options struct {
	API API
	// Parent is "organizations/<id>" or "projects/<id>".
	Parent string
	// Now is injected so tests can produce deterministic CollectedAt
	// values. Production callers leave it nil → time.Now().UTC().
	Now func() time.Time
}

// New constructs a Plugin around an explicit API implementation. Callers
// against real GCP should use NewFromGCP.
func New(opts Options) *Plugin {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Plugin{api: opts.API, parent: opts.Parent, now: now}
}

// NewFromGCP constructs a Plugin backed by the real SCC APIs using
// Application Default Credentials. SCC has no read-only scope, so the
// cloud-platform scope is used and access is constrained by IAM.
func NewFromGCP(ctx context.Context, parent, location string) (*Plugin, error) {
	client, _, err := htransport.NewClient(ctx, option.WithScopes("https://www.googleapis.com/auth/cloud-platform"))
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: new client: %w", err)
	}
	return New(Options{
		API:    &realSCC{client: client, location: location},
		Parent: parent,
	}), nil
}

// ID returns the registered plugin ID.
func (*Plugin) ID() string { return SourceID }

// Emits returns the evidence types this plugin can produce.
func (*Plugin) Emits() []string {
	return []string{EvidenceTypeThreatService, EvidenceTypeSecurityService, EvidenceTypeVulnFinding}
}

// Init is a no-op for this plugin — configuration is fixed at New.
func (*Plugin) Init(context.Context, map[string]any) error { return nil }

// scope stamps every record with the organization or project it came from.
// Every API call is addressed to it, so record and scope come from the same
// request by construction. Nil only when unset, which the factory rejects.
func (p *Plugin) scope() *core.RecordScope {
	kind, id, ok := strings.Cut(p.parent, "/")
	if !ok {
		return nil
	}
	if kind == "projects" {
		return &core.RecordScope{Project: id}
	}
	return &core.RecordScope{Account: id}
}

// threatServicePayload is the cross-vendor threat_detection_service shape.
type threatServicePayload struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	IsEnabled bool   `json:"is_enabled"`
	// Extra (additionalProperties): the raw state, so the is_enabled
	// derivation is auditable (e.g. INGEST_ONLY is recorded, not hidden).
	ServiceEnablementState string `json:"service_enablement_state"`
}

// securityServicePayload is the cross-vendor security_service shape.
type securityServicePayload struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	Provider               string `json:"provider"`
	ServiceType            string `json:"service_type"`
	IsEnabled              bool   `json:"is_enabled"`
	ServiceEnablementState string `json:"service_enablement_state"`
}

// vulnFindingPayload is the cross-vendor vulnerability_finding shape. The
// required fields (id, resource_id, resource_type, severity, status) are
// always emitted — the evaluator errors on a referenced-but-absent field.
type vulnFindingPayload struct {
	ID                   string  `json:"id"`
	ResourceID           string  `json:"resource_id"`
	ResourceType         string  `json:"resource_type"`
	Title                string  `json:"title,omitempty"`
	Severity             string  `json:"severity"`
	Status               string  `json:"status"`
	CVEID                string  `json:"cve_id,omitempty"`
	Score                float64 `json:"score,omitempty"`
	RemediationAvailable bool    `json:"remediation_available"`
	// Extras (additionalProperties).
	Provider     string `json:"provider"`
	FindingClass string `json:"finding_class"`
}

// Collect dispatches on which of the three emitted types the slot accepts,
// returning the union of the requested records (each group sorted by ID).
func (p *Plugin) Collect(ctx context.Context, req core.SlotRequest) ([]core.EvidenceRecord, error) {
	wantThreat := req.Accepts(EvidenceTypeThreatService)
	wantSecurity := req.Accepts(EvidenceTypeSecurityService)
	wantFindings := req.Accepts(EvidenceTypeVulnFinding)

	if !wantThreat && !wantSecurity && !wantFindings {
		return nil, fmt.Errorf("gcp.scc: slot AcceptedTypes %v does not include emitted types %q, %q, %q",
			req.AcceptedTypes, EvidenceTypeThreatService, EvidenceTypeSecurityService, EvidenceTypeVulnFinding)
	}

	var out []core.EvidenceRecord

	if wantThreat {
		rs, err := p.collectThreatService(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	if wantSecurity {
		rs, err := p.collectSecurityService(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	if wantFindings {
		rs, err := p.collectFindings(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}

	return out, nil
}

// collectThreatService emits the single Event Threat Detection record.
func (p *Plugin) collectThreatService(ctx context.Context) ([]core.EvidenceRecord, error) {
	state, err := p.api.EventThreatDetectionState(ctx, p.parent)
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: event threat detection state: %w", err)
	}
	payload := threatServicePayload{
		ID:                     p.parent + "/eventThreatDetectionSettings",
		Name:                   "Event Threat Detection",
		Provider:               providerGCP,
		IsEnabled:              state == enablementStateEnabled,
		ServiceEnablementState: state,
	}
	return p.singleRecord(EvidenceTypeThreatService, payload.ID, payload)
}

// collectSecurityService emits the single Security Command Center record
// (mapped to service_type "siem"; see the package doc).
func (p *Plugin) collectSecurityService(ctx context.Context) ([]core.EvidenceRecord, error) {
	state, err := p.api.SecurityHealthAnalyticsState(ctx, p.parent)
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: security health analytics state: %w", err)
	}
	payload := securityServicePayload{
		ID:                     p.parent + "/securityHealthAnalyticsSettings",
		Name:                   "Google Security Command Center",
		Provider:               providerGCP,
		ServiceType:            serviceTypeSIEM,
		IsEnabled:              state == enablementStateEnabled,
		ServiceEnablementState: state,
	}
	return p.singleRecord(EvidenceTypeSecurityService, payload.ID, payload)
}

// collectFindings emits one vulnerability_finding record per active
// VULNERABILITY/MISCONFIGURATION finding, sorted by ID. It refuses to answer
// while Security Health Analytics is off, even if findings exist: they may be
// left over from when it was on.
func (p *Plugin) collectFindings(ctx context.Context) ([]core.EvidenceRecord, error) {
	state, err := p.api.SecurityHealthAnalyticsState(ctx, p.parent)
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: security health analytics state: %w", err)
	}
	if state != enablementStateEnabled {
		return nil, sources.Permanent(fmt.Errorf("gcp.scc: Security Health Analytics is %s on %s, so nothing is scanning and a lack of findings proves nothing: "+
			"turn it on in Security Command Center (Google no longer offers it to new activations), or don't bind gcp.scc to the vulnerability policies", state, p.parent))
	}
	findings, err := p.api.ListActiveFindings(ctx, p.parent)
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: list findings: %w", err)
	}
	now := p.now()
	scope := p.scope()
	records := make([]core.EvidenceRecord, 0, len(findings))
	for i := range findings {
		f := findings[i]
		resourceType := f.ResourceType
		if resourceType == "" {
			resourceType = resourceTypeFallback
		}
		payload := vulnFindingPayload{
			ID:                   f.Name,
			ResourceID:           f.ResourceName,
			ResourceType:         resourceType,
			Title:                f.Category,
			Severity:             mapSeverity(f.Severity),
			Status:               mapStatus(f.State, f.Mute),
			CVEID:                f.CVEID,
			Score:                f.CVSSScore,
			RemediationAvailable: f.HasRemediation,
			Provider:             providerGCP,
			FindingClass:         f.FindingClass,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("gcp.scc: marshal finding payload: %w", err)
		}
		records = append(records, core.EvidenceRecord{
			Type:        EvidenceTypeVulnFinding,
			ID:          payload.ID,
			Payload:     body,
			SourceID:    SourceID,
			CollectedAt: now,
			Scope:       scope,
		})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

// singleRecord marshals a service-enablement payload into a one-record slice.
func (p *Plugin) singleRecord(evidenceType, id string, payload any) ([]core.EvidenceRecord, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("gcp.scc: marshal %s payload: %w", evidenceType, err)
	}
	return []core.EvidenceRecord{{
		Type:        evidenceType,
		ID:          id,
		Payload:     body,
		SourceID:    SourceID,
		CollectedAt: p.now(),
		Scope:       p.scope(),
	}}, nil
}

// mapSeverity maps SCC's severity enum to the vulnerability_finding schema
// enum (CRITICAL/HIGH/MEDIUM/LOW/INFORMATIONAL). SEVERITY_UNSPECIFIED and
// any unknown value map to INFORMATIONAL.
func mapSeverity(s string) string {
	switch s {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return s
	default:
		return "INFORMATIONAL"
	}
}

// mapStatus maps SCC's state + mute to the schema status enum. A muted
// finding is SUPPRESSED regardless of state; otherwise ACTIVE state maps
// to ACTIVE and anything else (INACTIVE / unspecified) to RESOLVED.
func mapStatus(state, mute string) string {
	if mute == "MUTED" {
		return "SUPPRESSED"
	}
	if state == "ACTIVE" {
		return "ACTIVE"
	}
	return "RESOLVED"
}

// realSCC is the production implementation of API: plain REST over an
// authenticated client.
type realSCC struct {
	client   *http.Client
	location string // where the findings live
}

// finding, resource and findingsPage are the fields read from the v2
// ListFindingsResponse.
type finding struct {
	Name          string `json:"name"`
	ResourceName  string `json:"resourceName"`
	Category      string `json:"category"`
	Severity      string `json:"severity"`
	State         string `json:"state"`
	Mute          string `json:"mute"`
	FindingClass  string `json:"findingClass"`
	NextSteps     string `json:"nextSteps"`
	Vulnerability struct {
		CVE struct {
			ID     string `json:"id"`
			CVSSv3 struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"cvssv3"`
		} `json:"cve"`
	} `json:"vulnerability"`
}

type resource struct {
	Type string `json:"type"`
}

type findingsPage struct {
	Results []struct {
		Finding  *finding `json:"finding"`
		Resource resource `json:"resource"`
	} `json:"listFindingsResults"`
	NextPageToken string `json:"nextPageToken"`
}

func (r *realSCC) EventThreatDetectionState(ctx context.Context, parent string) (string, error) {
	return r.serviceState(ctx, parent, "event-threat-detection")
}

func (r *realSCC) SecurityHealthAnalyticsState(ctx context.Context, parent string) (string, error) {
	return r.serviceState(ctx, parent, "security-health-analytics")
}

func (r *realSCC) serviceState(ctx context.Context, parent, service string) (string, error) {
	var out struct {
		EffectiveEnablementState string `json:"effectiveEnablementState"`
	}
	err := r.get(ctx, "https://securitycentermanagement.googleapis.com/v1/"+parent+
		"/locations/"+locationGlobal+"/securityCenterServices/"+service, &out)
	var gErr *googleapi.Error
	if errors.As(err, &gErr) && gErr.Code == http.StatusForbidden {
		return "", fmt.Errorf("enable the API securitycentermanagement.googleapis.com and grant roles/securitycenter.settingsViewer on %s: %w", parent, err)
	}
	if err != nil {
		return "", err
	}
	// No state is no answer; reading it as "off" would report a guess.
	if s := out.EffectiveEnablementState; s != "" && s != "ENABLEMENT_STATE_UNSPECIFIED" {
		return s, nil
	}
	return "", fmt.Errorf("%s of %s: response has no effectiveEnablementState", service, parent)
}

func (r *realSCC) ListActiveFindings(ctx context.Context, parent string) ([]Finding, error) {
	host := "securitycenter.googleapis.com"
	if r.location != locationGlobal {
		host = "securitycenter." + r.location + ".rep.googleapis.com"
	}
	query := url.Values{
		"filter":   {`state="ACTIVE" AND (finding_class="VULNERABILITY" OR finding_class="MISCONFIGURATION")`},
		"pageSize": {"1000"},
	}
	var out []Finding
	for {
		var page findingsPage
		if err := r.get(ctx, "https://"+host+"/v2/"+parent+"/sources/-/locations/"+r.location+"/findings?"+query.Encode(), &page); err != nil {
			return nil, err
		}
		for i := range page.Results {
			if res := &page.Results[i]; res.Finding != nil {
				out = append(out, toFinding(res.Finding, res.Resource))
			}
		}
		if page.NextPageToken == "" {
			return out, nil
		}
		query.Set("pageToken", page.NextPageToken)
	}
}

// get decodes a JSON response into out. A non-2xx status is a
// *googleapi.Error, as from the generated clients, so sources.Terminal
// classifies it the same way.
func (r *realSCC) get(ctx context.Context, rawURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // nothing to do about a failed close
	if err := googleapi.CheckResponse(resp); err != nil {
		return err
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// toFinding projects a v2 finding (plus its result-wrapper resource) into the
// plugin-local Finding.
func toFinding(f *finding, res resource) Finding {
	return Finding{
		Name:           f.Name,
		ResourceName:   f.ResourceName,
		ResourceType:   res.Type,
		Category:       f.Category,
		Severity:       f.Severity,
		State:          f.State,
		Mute:           f.Mute,
		FindingClass:   f.FindingClass,
		CVEID:          f.Vulnerability.CVE.ID,
		CVSSScore:      f.Vulnerability.CVE.CVSSv3.BaseScore,
		HasRemediation: f.NextSteps != "",
	}
}

var _ core.SourcePlugin = (*Plugin)(nil)
