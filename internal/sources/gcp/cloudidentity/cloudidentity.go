// Package cloudidentity implements the gcp.cloud_identity source plugin: it
// reads the Google Workspace / Cloud Identity password and 2-Step Verification
// enforcement policies through the Cloud Identity Policy API and emits
// password_policy.v2 and mfa_policy records.
//
// The plugin is named for the API, not the setting: one listing serves every
// setting type, with the same credential and the same quota of one query per
// second per customer. The listing is fetched once per run for both types.
//
// Each record is one policy that governs someone, ranked by Google's order.
// reduce.go has the rules, setting.go decodes the password value, and
// mfapolicy.go covers 2-Step Verification.
//
// Complexity is complexity_model "strength_enum", never the four per-class
// booleans: Google documents STRONG as entropy plus breach screening and says
// a strong password needs no specific number of characters of a type.
//
// A listing without a password policy gives no password record: a record made
// only of documented defaults would describe a setting the API never
// mentioned, and the consuming clauses report the gap as vacuous. mfa_policy
// differs, see mfapolicy.go.
//
// Tests inject the API interface. The cassette is hand-authored from published
// responses, because no test Workspace exists; cloudidentity_live_test.go
// checks a real one.
package cloudidentity

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
)

// EvidenceTypeID is the cross-vendor evidence type this plugin emits.
// v2 only, never v1 and never both: every record a binding returns lands
// in the same slot, so emitting two versions of one policy would double
// resources_evaluated on the wire and write two signed envelopes for one
// fact. v1 could not be filled here anyway — it requires four
// character-class booleans Google does not have.
const EvidenceTypeID = "password_policy.v2"

// SourceID is the registered ID for the gcp.cloud_identity plugin.
const SourceID = "gcp.cloud_identity"

// customerPrefix is the resource-name prefix on Policy.Customer
// ("customers/C03abc123"), stripped before the id is stamped as the
// record's scope.
const customerPrefix = "customers/"

// API is the subset of the Cloud Identity Policy API this plugin uses.
// Defining it as an interface lets tests inject a fake without hitting
// Google; the real adapter wraps *ciapi.Service and handles pagination
// and pacing.
type API interface {
	ListPolicies(ctx context.Context) ([]*ciapi.Policy, error)
}

// Plugin is the in-process gcp.cloud_identity source.
type Plugin struct {
	api API
	now func() time.Time

	// A successful listing is kept and shared by both evidence types (see
	// listing). A failed one is not kept, so the collector's retry, with
	// its backoff, calls the API again.
	listMu   sync.Mutex
	listed   bool
	policies []*ciapi.Policy
}

// Options is the constructor input.
type Options struct {
	API API
	// Now is injected so tests can produce deterministic CollectedAt
	// values. Production callers leave it nil → time.Now().UTC().
	Now func() time.Time
}

// New constructs a Plugin around an explicit API implementation. Callers
// using the real Google SDK should use NewFromGCP.
func New(opts Options) *Plugin {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Plugin{api: opts.API, now: now}
}

// NewFromGCP constructs a Plugin backed by the real Cloud Identity Policy
// API with the read-only policies scope, authenticating per auth (see
// AuthConfig). Credentials are resolved here, not at first use.
func NewFromGCP(ctx context.Context, auth AuthConfig) (*Plugin, error) {
	opts, err := clientOptions(ctx, auth)
	if err != nil {
		return nil, err
	}
	svc, err := ciapi.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("gcp.cloud_identity: new service: %w", err)
	}
	return New(Options{API: &realPolicies{svc: svc, pageInterval: minPageInterval}}), nil
}

// ID returns the registered plugin ID.
func (*Plugin) ID() string { return SourceID }

// Emits returns the evidence types this plugin can produce.
func (*Plugin) Emits() []string { return []string{EvidenceTypeID, EvidenceTypeMFAPolicy} }

// Init is a no-op for this plugin — configuration is fixed at New.
func (*Plugin) Init(context.Context, map[string]any) error { return nil }

// passwordPolicyPayload is the canonical password_policy.v2 shape as the
// Cloud Identity Policy API can fill it. The json tags match the AWS,
// Okta and Entra emitters' exactly — policies bind to the evidence type,
// never to a vendor.
//
// Nothing is a pointer because every field has an answer: the policy sets it,
// or it has Google's documented default and `defaulted` names it. That is not
// a guess: the API returned this customer's policy, and its contract defines
// an omitted field as "the default applies". The exception is the two
// complexity fields, omitted together when mapStrength does not know the value.
type passwordPolicyPayload struct {
	ID               string   `json:"id"`
	Provider         string   `json:"provider"`
	Scope            string   `json:"scope"`
	Precedence       int      `json:"precedence"`
	MinLength        int64    `json:"min_length"`
	MaxAgeDays       int64    `json:"max_age_days"`
	ReusePrevented   bool     `json:"reuse_prevented"`
	ComplexityModel  string   `json:"complexity_model,omitempty"`
	PasswordStrength string   `json:"password_strength,omitempty"`
	Defaulted        []string `json:"defaulted,omitempty"`
}

// Collect lists the customer's policies once and emits the records for
// whichever of the two types the slot accepts.
func (p *Plugin) Collect(ctx context.Context, req core.SlotRequest) ([]core.EvidenceRecord, error) {
	wantPassword, wantMFA := req.Accepts(EvidenceTypeID), req.Accepts(EvidenceTypeMFAPolicy)
	if !wantPassword && !wantMFA {
		return nil, fmt.Errorf("gcp.cloud_identity: slot AcceptedTypes %v does not include any of %q",
			req.AcceptedTypes, p.Emits())
	}
	policies, err := p.listing(ctx)
	if err != nil {
		return nil, err
	}
	var out []core.EvidenceRecord
	if wantPassword {
		rs, err := p.collectPasswordPolicies(policies)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	if wantMFA {
		rs, err := p.collectMFAPolicies(policies)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

// listing returns the customer's policy listing, fetched on first use and
// shared by every later call in the run once it has succeeded.
func (p *Plugin) listing(ctx context.Context) ([]*ciapi.Policy, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()
	if p.listed {
		return p.policies, nil
	}
	policies, err := p.api.ListPolicies(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp.cloud_identity: list policies: %w", err)
	}
	p.policies, p.listed = policies, true
	return policies, nil
}

// collectPasswordPolicies emits one record per password policy that governs
// someone.
//
// reuse_prevention_count is never emitted: Google exposes allowReuse as a bare
// boolean and documents no history depth.
func (p *Plugin) collectPasswordPolicies(policies []*ciapi.Policy) ([]core.EvidenceRecord, error) {
	ranked, err := matchPasswordPolicies(policies)
	if err != nil {
		return nil, err
	}
	now := p.now()
	records := make([]core.EvidenceRecord, 0, len(ranked))
	for i := range ranked {
		body, err := json.Marshal(payloadFor(&ranked[i], i+1))
		if err != nil {
			return nil, fmt.Errorf("gcp.cloud_identity: marshal password policy payload: %w", err)
		}
		records = append(records, core.EvidenceRecord{
			Type:        EvidenceTypeID,
			ID:          ranked[i].id,
			Payload:     body,
			SourceID:    SourceID,
			CollectedAt: now,
			Scope:       recordScope(ranked[i].customer),
		})
	}
	// ID order, like every plugin, keeps envelope bytes stable; the rank is in
	// each payload's precedence.
	sort.SliceStable(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

// payloadFor builds the record for one policy; precedence 1 wins.
func payloadFor(p *rankedPolicy[passwordSetting], precedence int) passwordPolicyPayload {
	eff := resolve(&p.setting)
	out := passwordPolicyPayload{
		ID:             p.id,
		Provider:       providerGoogle,
		Scope:          p.scope,
		Precedence:     precedence,
		MinLength:      eff.minLength,
		MaxAgeDays:     eff.maxAgeDays,
		ReusePrevented: eff.reusePrevented,
		Defaulted:      eff.defaulted,
	}
	if eff.strengthKnown {
		out.ComplexityModel = complexityStrengthEnum
		out.PasswordStrength = eff.passwordStrength
	}
	return out
}

// recordScope stamps the customer the policy was read from, which is the
// account boundary for a directory. It comes from the API's own
// Policy.Customer rather than from config: an operator-declared customer
// id could disagree with the credential's, and a provenance stamp that
// might be wrong is worse than none. Nothing is stamped when the API
// reported no customer.
func recordScope(customer string) *core.RecordScope {
	id := strings.TrimPrefix(strings.TrimSpace(customer), customerPrefix)
	if id == "" {
		return nil
	}
	return &core.RecordScope{Account: id}
}

// minPageInterval paces the listing. The Policy API's quota is 1 QPS PER
// CUSTOMER and Google does not raise it on request, so two pages fetched
// back-to-back are already over budget. A daily-cadence collector reading
// at most a handful of pages can simply wait, which is cheaper than
// discovering the limit as a 429 and spending the collector's retry
// budget on it.
const minPageInterval = time.Second

// listPageSize is the API maximum (values above 100 are clamped to 100).
// Fewer pages is the only lever that helps under a per-second quota.
const listPageSize = 100

// realPolicies is the production implementation of API.
type realPolicies struct {
	svc          *ciapi.Service
	pageInterval time.Duration
}

// ListPolicies pages the full listing, without a server-side filter: see
// matchPolicies.
func (r *realPolicies) ListPolicies(ctx context.Context) ([]*ciapi.Policy, error) {
	var out []*ciapi.Policy
	call := r.svc.Policies.List().PageSize(listPageSize)
	for page := 0; ; page++ {
		if page > 0 {
			if err := wait(ctx, r.pageInterval); err != nil {
				return nil, err
			}
		}
		resp, err := call.Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		out = append(out, resp.Policies...)
		if resp.NextPageToken == "" {
			return out, nil
		}
		call = call.PageToken(resp.NextPageToken)
	}
}

// wait sleeps for d, or returns early if the run is canceled — a
// collector that ignores cancellation during a paced listing holds the
// whole run open for as many seconds as the tenant has pages.
func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

var _ core.SourcePlugin = (*Plugin)(nil)
