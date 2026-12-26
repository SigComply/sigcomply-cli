package cloudidentity

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// mfapolicy_test.go covers the mfa_policy half of the plugin through the
// API seam. governing_test.go covers which policies become records.

// twoSV builds a 2SV enforcement policy with the given setting value.
func twoSV(name, typ string, sortOrder float64, q *ciapi.PolicyQuery, value string) *ciapi.Policy {
	p := pol(name, typ, sortOrder, q, value)
	p.Setting.Type = settingTypeTwoStepEnforcement
	return p
}

func collectMFA(t *testing.T, p *Plugin) []core.EvidenceRecord {
	t.Helper()
	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
	if err != nil {
		t.Fatalf("collect mfa_policy: %v", err)
	}
	return recs
}

func byID(t *testing.T, recs []core.EvidenceRecord) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for i := range recs {
		out[recs[i].ID] = payload(t, &recs[i])
	}
	return out
}

// Payload keys and the fake customer, named so goconst stays quiet.
const (
	keyProvider    = "provider"
	keyScope       = "scope"
	keyPrecedence  = "precedence"
	testCustomerID = "C03abc123"
)

// mfaFieldsGoogleNeverSets are the mfa_policy fields Google cannot answer: a
// policy has no display name and no exclusion list, and 2SV enforcement is
// the one mechanism, so naming it would repeat provider.
var mfaFieldsGoogleNeverSets = []string{
	"mfa_policy.name", "mfa_policy.enforced_by", "mfa_policy.has_exclusions",
}

// fixedNow is 2026-09-21T12:00:00Z.
const (
	enforcedPast   = `{"enforcedFrom":"2026-01-01T00:00:00Z"}`
	enforcedNow    = `{"enforcedFrom":"2026-09-21T12:00:00Z"}`
	enforcedFuture = `{"enforcedFrom":"2026-10-01T00:00:00Z"}`
	notEnforced    = `{}`
)

func TestMFA_Conformance(t *testing.T) {
	recs := sourcetest.RunConformance(t, &sourcetest.Options{
		Plugin: newPlugin(
			systemOther("root"),
			twoSV("policies/root", "ADMIN", 100, orgUnit("root"), enforcedPast),
			twoSV("policies/eng", "ADMIN", 300, group("eng"), enforcedPast),
		),
		Request:       core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}},
		EvidenceTypes: sourcetest.BuiltinEvidenceTypes(t),
		WantScope:     &core.RecordScope{Account: testCustomerID},
		// defaulted is only on the synthesized default record.
		OptionalFields: append([]string{"mfa_policy.defaulted"}, mfaFieldsGoogleNeverSets...),
	})
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
}

// An enforcedFrom between the epoch and the run time is enforcement in
// force. A future one is a scheduled rollout, which does not yet require
// anything, and one at (or before) the 1970 epoch is how Google stores
// enforcement turned off.
func TestMFA_EnforcedFromDecidesTheAnswer(t *testing.T) {
	got := byID(t, collectMFA(t, newPlugin(
		systemOther("root"),
		twoSV("policies/past", "ADMIN", 400, orgUnit("a"), enforcedPast),
		twoSV("policies/now", "ADMIN", 300, orgUnit("b"), enforcedNow),
		twoSV("policies/future", "ADMIN", 200, orgUnit("c"), enforcedFuture),
		twoSV("policies/off", "ADMIN", 100, orgUnit("d"), notEnforced),
		twoSV("policies/epoch", "ADMIN", 90, orgUnit("e"), epoch),
		twoSV("policies/epoch_offset", "ADMIN", 80, orgUnit("f"), `{"enforcedFrom":"1970-01-01T05:30:00+05:30"}`),
		twoSV("policies/before_epoch", "ADMIN", 70, orgUnit("g"), `{"enforcedFrom":"0001-01-01T00:00:00Z"}`),
		twoSV("policies/after_epoch", "ADMIN", 60, orgUnit("h"), `{"enforcedFrom":"1970-01-01T00:00:01Z"}`),
	)))
	want := map[string]bool{
		"policies/past": true, "policies/now": true,
		"policies/future": false, "policies/off": false,
		"policies/epoch": false, "policies/epoch_offset": false,
		"policies/before_epoch": false, "policies/after_epoch": true,
	}
	for id, w := range want {
		if got[id][keyTwoFactorRequired] != w {
			t.Errorf("%s two_factor_required = %v, want %v", id, got[id][keyTwoFactorRequired], w)
		}
	}
}

// A policy of this setting type without enforcedFrom is how an OU is left
// unenforced. It must not inherit the root's enforcement: that would turn an
// exempted OU into a pass.
func TestMFA_NoGapFillFromLowerRankedPolicies(t *testing.T) {
	got := byID(t, collectMFA(t, newPlugin(
		systemOther("root"),
		twoSV("policies/root", "ADMIN", 100, orgUnit("root"), enforcedPast),
		twoSV("policies/contractors", "ADMIN", 300, orgUnit("contractors"), notEnforced),
	)))
	if got["policies/contractors"][keyTwoFactorRequired] != false {
		t.Errorf("unenforced OU inherited enforcement: %v", got["policies/contractors"])
	}
	if got["policies/root"][keyTwoFactorRequired] != true {
		t.Errorf("root = %v, want enforced", got["policies/root"])
	}
}

func TestMFA_RankAndScopeReachTheRecord(t *testing.T) {
	got := byID(t, collectMFA(t, newPlugin(
		systemOther("root"),
		twoSV("policies/system", "SYSTEM", 50, nil, notEnforced),
		twoSV("policies/unit", "ADMIN", 100, orgUnit("sales"), enforcedPast),
		twoSV("policies/eng", "ADMIN", 300, group("eng"), enforcedPast),
	)))
	want := map[string]map[string]any{
		"policies/eng":    {keyPrecedence: float64(1), keyScope: scopeGroup},
		"policies/unit":   {keyPrecedence: float64(2), keyScope: scopeOrgUnit},
		"policies/system": {keyPrecedence: float64(3), keyScope: scopeAccount},
	}
	for id, w := range want {
		for k, v := range w {
			if got[id][k] != v {
				t.Errorf("%s %s = %v, want %v", id, k, got[id][k], v)
			}
		}
		if got[id][keyProvider] != providerGoogle {
			t.Errorf("%s provider = %v", id, got[id][keyProvider])
		}
	}
	// Nobody enforces 2SV for the rest of the customer, and the record says so.
	if got["policies/system"][keyTwoFactorRequired] != false {
		t.Errorf("system baseline = %v, want false", got["policies/system"])
	}
}

// The listing answered for this customer (it carries other settings) but no
// policy sets 2SV enforcement. Google documents the default as "Unset", which
// is "not enforced", so the answer is a defaulted false. Emitting nothing
// would let a passing GitHub org in the same slot hide a Workspace that never
// enforced 2SV.
func TestMFA_NoEnforcementPolicyIsTheDocumentedDefault(t *testing.T) {
	recs := collectMFA(t, newPlugin(
		pol("policies/pw", "ADMIN", 100, orgUnit("root"), `{"minimumLength":12}`),
	))
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	got := payload(t, &recs[0])
	want := map[string]any{
		"id":                 "customers/C03abc123/two_step_verification_enforcement/default",
		keyProvider:          providerGoogle,
		keyScope:             scopeAccount,
		keyTwoFactorRequired: false,
		"defaulted":          []any{keyTwoFactorRequired},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("payload = %#v\nwant %#v", got, want)
	}
	if recs[0].ID != want["id"] || recs[0].Scope == nil || recs[0].Scope.Account != testCustomerID {
		t.Errorf("record id/scope = %q/%+v", recs[0].ID, recs[0].Scope)
	}
}

// An empty listing is no evidence that the API answered for anyone, so
// nothing is synthesized (the package rule for both halves).
func TestMFA_EmptyListingEmitsNothing(t *testing.T) {
	if recs := collectMFA(t, newPlugin()); len(recs) != 0 {
		t.Fatalf("records = %d, want 0", len(recs))
	}
}

func TestMFA_UndecodableEnforcedFromIsAnError(t *testing.T) {
	for name, value := range map[string]string{
		"number":     `{"enforcedFrom":1700000000}`,
		"not_a_time": `{"enforcedFrom":"next tuesday"}`,
		"empty":      ``,
	} {
		t.Run(name, func(t *testing.T) {
			p := newPlugin(twoSV("policies/x", "ADMIN", 1, orgUnit("a"), value))
			_, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
			if err == nil {
				t.Fatal("Collect returned no error for an undecodable enforcedFrom")
			}
		})
	}
}

// A null or blank enforcedFrom is "not set", like every other field of the
// API.
func TestMFA_NullOrBlankEnforcedFromIsNotEnforced(t *testing.T) {
	for _, value := range []string{`{"enforcedFrom":null}`, `{"enforcedFrom":""}`, `{"enforcedFrom":"  "}`} {
		got := byID(t, collectMFA(t, newPlugin(systemOther("root"), twoSV("policies/x", "ADMIN", 1, orgUnit("a"), value))))
		if got["policies/x"][keyTwoFactorRequired] != false {
			t.Errorf("%s: payload = %v", value, got["policies/x"])
		}
	}
}

// Both halves of the plugin read one listing, and the Policy API allows one
// query per second per customer: the second slot must not list again, and
// must see the same error the first did.
func TestCollect_ListsOncePerRunForBothTypes(t *testing.T) {
	for _, order := range [][]string{{EvidenceTypeID, EvidenceTypeMFAPolicy}, {EvidenceTypeMFAPolicy, EvidenceTypeID}} {
		api := &fakeAPI{policies: []*ciapi.Policy{
			systemOther("root"),
			pol("policies/pw", "ADMIN", 100, orgUnit("root"), `{"minimumLength":12}`),
			twoSV("policies/2sv", "ADMIN", 100, orgUnit("root"), enforcedPast),
		}}
		p := New(Options{API: api, Now: func() time.Time { return fixedNow }})
		for _, typ := range order {
			recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{typ}})
			if err != nil {
				t.Fatalf("%v: collect %s: %v", order, typ, err)
			}
			if len(recs) != 1 || recs[0].Type != typ {
				t.Fatalf("%v: collect %s = %+v", order, typ, recs)
			}
		}
		if api.calls != 1 {
			t.Errorf("%v: ListPolicies called %d times, want 1", order, api.calls)
		}
	}
}

// flakyAPI fails its first listing and succeeds afterwards, like a 429 on
// the 1 QPS quota.
type flakyAPI struct {
	calls    int
	policies []*ciapi.Policy
}

func (f *flakyAPI) ListPolicies(context.Context) ([]*ciapi.Policy, error) {
	f.calls++
	if f.calls == 1 {
		return nil, errors.New("quota")
	}
	return f.policies, nil
}

// A failed listing is not kept: the collector retries Collect with
// backoff, and the retry must reach the API rather than replay the error.
func TestCollect_AFailedListingIsRetried(t *testing.T) {
	api := &flakyAPI{policies: []*ciapi.Policy{systemOther("root"), twoSV("policies/2sv", "ADMIN", 1, orgUnit("root"), enforcedPast)}}
	p := New(Options{API: api, Now: func() time.Time { return fixedNow }})
	req := core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}}
	if _, err := p.Collect(context.Background(), req); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("first collect error = %v, want the listing error", err)
	}
	recs, err := p.Collect(context.Background(), req)
	if err != nil || len(recs) != 1 {
		t.Fatalf("retry = %d records, err %v; want the listing to be fetched again", len(recs), err)
	}
	if _, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeID}}); err != nil {
		t.Fatal(err)
	}
	if api.calls != 2 {
		t.Errorf("ListPolicies called %d times, want 2 (one failure, then one shared success)", api.calls)
	}
}

// Collectors for different slots may run concurrently.
func TestCollect_ConcurrentSlotsShareOneListing(t *testing.T) {
	api := &fakeAPI{policies: []*ciapi.Policy{systemOther("root"), twoSV("policies/2sv", "ADMIN", 1, orgUnit("root"), enforcedPast)}}
	p := New(Options{API: api, Now: func() time.Time { return fixedNow }})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if api.calls != 1 {
		t.Errorf("ListPolicies called %d times, want 1", api.calls)
	}
}

func TestCollect_RejectsASlotThatWantsNeitherType(t *testing.T) {
	_, err := newPlugin().Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{"directory_user"}})
	if err == nil {
		t.Fatal("Collect accepted a slot that wants neither type")
	}
}
