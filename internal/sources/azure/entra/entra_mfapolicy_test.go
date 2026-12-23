package entra

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
	"github.com/sigcomply/sigcomply-cli/internal/sources/azure/internal/azcommon"
	"github.com/sigcomply/sigcomply-cli/internal/sources/sourcetest"
)

// entra_mfapolicy_test.go covers the mfa_policy read: security defaults
// first, then Conditional Access, one record per tenant.

// mfaFake is embedded in fakeAPI so the MFA reads have their own fields.
type mfaFake struct {
	securityDefaults    bool
	securityDefaultsErr error
	caPolicies          []ConditionalAccessPolicy
	caErr               error
	caCalls             int
}

func (f *mfaFake) SecurityDefaultsEnabled(context.Context) (bool, error) {
	return f.securityDefaults, f.securityDefaultsErr
}

func (f *mfaFake) ListConditionalAccessPolicies(context.Context) ([]ConditionalAccessPolicy, error) {
	f.caCalls++
	if f.caErr != nil {
		return nil, f.caErr
	}
	return f.caPolicies, nil
}

// Test vocabulary, named so goconst stays quiet.
const (
	mfaTestTenant     = "11111111-2222-3333-4444-555555555555"
	keyEnforcedBy     = "enforced_by"
	keyTwoFactor      = "two_factor_required"
	caStateReportOnly = "enabledForReportingButNotEnforced"
	riskHigh          = "high"
)

// writeBody serves a canned Graph body.
func writeBody(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	if _, err := w.Write([]byte(body)); err != nil {
		t.Error(err)
	}
}

func collectMFA(t *testing.T, api *fakeAPI) map[string]any {
	t.Helper()
	p := New(Options{API: api, Tenant: mfaTestTenant, Now: func() time.Time { return time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC) }})
	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1 per tenant", len(recs))
	}
	if recs[0].ID != mfaTestTenant || recs[0].Type != EvidenceTypeMFAPolicy {
		t.Errorf("record = %s/%s", recs[0].Type, recs[0].ID)
	}
	var m map[string]any
	if err := json.Unmarshal(recs[0].Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// mfaAllUsers is Microsoft's "Require MFA for all users" template, with
// the emergency-access exclusion the template recommends.
func mfaAllUsers() ConditionalAccessPolicy {
	return ConditionalAccessPolicy{
		ID: "ca-1", State: caStateEnabled,
		Conditions: caConditions{
			Users:          &caUsers{IncludeUsers: []string{caAll}, ExcludeUsers: []string{"breakglass-id"}},
			Applications:   &caApplications{IncludeApplications: []string{caAll}},
			ClientAppTypes: []string{"all"},
		},
		GrantControls: &caGrantControls{Operator: "OR", BuiltInControls: []string{caGrantMFA}},
	}
}

func TestMFA_SecurityDefaultsOnIsEnforcedAndSkipsConditionalAccess(t *testing.T) {
	api := &fakeAPI{mfaFake: mfaFake{securityDefaults: true, caErr: errors.New("P1 required")}}
	got := collectMFA(t, api)
	want := map[string]any{
		pwKeyID: mfaTestTenant, pwKeyProvider: passwordPolicyProvider, pwKeyScope: scopeAccount,
		keyTwoFactor: true, keyEnforcedBy: enforcedBySecurityDefaults,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("payload = %#v\nwant %#v", got, want)
	}
	if api.caCalls != 0 {
		t.Errorf("Conditional Access read %d times with security defaults on", api.caCalls)
	}
}

func TestMFA_ConditionalAccessForAllUsers(t *testing.T) {
	got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: []ConditionalAccessPolicy{mfaAllUsers()}}})
	want := map[string]any{
		pwKeyID: mfaTestTenant, pwKeyProvider: passwordPolicyProvider, pwKeyScope: scopeAccount,
		keyTwoFactor: true, keyEnforcedBy: enforcedByConditionalAccess, "has_exclusions": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("payload = %#v\nwant %#v", got, want)
	}
}

// With several qualifying policies, one without exclusions covers everyone.
func TestMFA_HasExclusionsIsFalseWhenAnyQualifyingPolicyExcludesNobody(t *testing.T) {
	clean := mfaAllUsers()
	clean.ID = "ca-2"
	clean.Conditions.Users = &caUsers{IncludeUsers: []string{caAll}}
	for name, order := range map[string][]ConditionalAccessPolicy{
		"excluding_first": {mfaAllUsers(), clean},
		"clean_first":     {clean, mfaAllUsers()},
	} {
		got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: order}})
		if got["has_exclusions"] != false {
			t.Errorf("%s: has_exclusions = %v, want false", name, got["has_exclusions"])
		}
	}
}

// Every kind of exclusion Graph has sets has_exclusions.
func TestMFA_EveryExclusionKindIsReported(t *testing.T) {
	for name, users := range map[string]*caUsers{
		"users":  {IncludeUsers: []string{caAll}, ExcludeUsers: []string{"u"}},
		"groups": {IncludeUsers: []string{caAll}, ExcludeGroups: []string{"g"}},
		"roles":  {IncludeUsers: []string{caAll}, ExcludeRoles: []string{"r"}},
		"guests": {IncludeUsers: []string{caAll}, ExcludeGuestsOrExternalUsers: json.RawMessage(`{"guestOrExternalUserTypes":"b2bCollaborationGuest"}`)},
	} {
		p := mfaAllUsers()
		p.Conditions.Users = users
		got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: []ConditionalAccessPolicy{p}}})
		if got["has_exclusions"] != true || got[keyTwoFactor] != true {
			t.Errorf("%s: payload = %v, want required with exclusions", name, got)
		}
	}
}

func TestMFA_AuthenticationStrengthCountsAsMFA(t *testing.T) {
	p := mfaAllUsers()
	p.GrantControls = &caGrantControls{Operator: "OR", AuthenticationStrength: &caAuthStrength{RequirementsSatisfied: "mfa"}}
	if got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: []ConditionalAccessPolicy{p}}}); got[keyTwoFactor] != true {
		t.Errorf("payload = %v", got)
	}
}

// Each case changes one thing about the qualifying template, and each one
// leaves some sign-ins without a second factor.
func TestMFA_PoliciesThatDoNotCoverEverySignIn(t *testing.T) {
	cases := map[string]func(p *ConditionalAccessPolicy){
		"report_only":        func(p *ConditionalAccessPolicy) { p.State = caStateReportOnly },
		"no_state":           func(p *ConditionalAccessPolicy) { p.State = "" },
		"one_group_only":     func(p *ConditionalAccessPolicy) { p.Conditions.Users = &caUsers{IncludeGroups: []string{"g"}} },
		"no_users_condition": func(p *ConditionalAccessPolicy) { p.Conditions.Users = nil },
		"one_app_only":       func(p *ConditionalAccessPolicy) { p.Conditions.Applications.IncludeApplications = []string{"app"} },
		"app_excluded":       func(p *ConditionalAccessPolicy) { p.Conditions.Applications.ExcludeApplications = []string{"app"} },
		"user_action": func(p *ConditionalAccessPolicy) {
			p.Conditions.Applications.IncludeUserActions = []string{"urn:user:registersecurityinfo"}
		},
		"auth_context": func(p *ConditionalAccessPolicy) {
			p.Conditions.Applications.IncludeAuthenticationContextClassReferences = []string{"c1"}
		},
		"browser_only":           func(p *ConditionalAccessPolicy) { p.Conditions.ClientAppTypes = []string{"browser"} },
		"sign_in_risk":           func(p *ConditionalAccessPolicy) { p.Conditions.SignInRiskLevels = []string{riskHigh} },
		"user_risk":              func(p *ConditionalAccessPolicy) { p.Conditions.UserRiskLevels = []string{riskHigh} },
		"service_principal_risk": func(p *ConditionalAccessPolicy) { p.Conditions.ServicePrincipalRiskLevels = []string{riskHigh} },
		"platforms": func(p *ConditionalAccessPolicy) {
			p.Conditions.Platforms = json.RawMessage(`{"includePlatforms":["android"]}`)
		},
		"locations_untrusted": func(p *ConditionalAccessPolicy) {
			p.Conditions.Locations = json.RawMessage(`{"includeLocations":["All"],"excludeLocations":["AllTrusted"]}`)
		},
		"devices": func(p *ConditionalAccessPolicy) {
			p.Conditions.Devices = json.RawMessage(`{"deviceFilter":{"mode":"include","rule":"x"}}`)
		},
		"authentication_flows": func(p *ConditionalAccessPolicy) {
			p.Conditions.AuthenticationFlows = json.RawMessage(`{"transferMethods":"deviceCodeFlow"}`)
		},
		"insider_risk": func(p *ConditionalAccessPolicy) { p.Conditions.InsiderRiskLevels = json.RawMessage(`"elevated"`) },
		"workload_identities": func(p *ConditionalAccessPolicy) {
			p.Conditions.ClientApplications = json.RawMessage(`{"includeServicePrincipals":["All"]}`)
		},
		"no_grant": func(p *ConditionalAccessPolicy) { p.GrantControls = nil },
		"block":    func(p *ConditionalAccessPolicy) { p.GrantControls.BuiltInControls = []string{"block"} },
		"mfa_or_compliant_device": func(p *ConditionalAccessPolicy) {
			p.GrantControls.BuiltInControls = []string{caGrantMFA, "compliantDevice"}
		},
		"weak_auth_strength": func(p *ConditionalAccessPolicy) {
			p.GrantControls = &caGrantControls{Operator: "AND", AuthenticationStrength: &caAuthStrength{RequirementsSatisfied: "none"}}
		},
		// Under OR, each of these is an alternative a user can satisfy
		// instead of MFA.
		"mfa_or_weak_auth_strength": func(p *ConditionalAccessPolicy) {
			p.GrantControls.AuthenticationStrength = &caAuthStrength{RequirementsSatisfied: "none"}
		},
		"mfa_or_custom_factor": func(p *ConditionalAccessPolicy) {
			p.GrantControls.CustomAuthenticationFactors = []string{"factor"}
		},
		"mfa_or_terms_of_use": func(p *ConditionalAccessPolicy) { p.GrantControls.TermsOfUse = []string{"terms"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := mfaAllUsers()
			apps := *p.Conditions.Applications
			p.Conditions.Applications = &apps
			grant := *p.GrantControls
			p.GrantControls = &grant
			mutate(&p)
			got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: []ConditionalAccessPolicy{p}}})
			want := map[string]any{
				pwKeyID: mfaTestTenant, pwKeyProvider: passwordPolicyProvider, pwKeyScope: scopeAccount, keyTwoFactor: false,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("payload = %#v\nwant %#v", got, want)
			}
		})
	}
}

// Conditions that do not narrow the policy keep it qualifying.
func TestMFA_ConditionsThatStillCoverEverySignIn(t *testing.T) {
	cases := map[string]func(p *ConditionalAccessPolicy){
		"mfa_and_compliant_device": func(p *ConditionalAccessPolicy) {
			p.GrantControls = &caGrantControls{Operator: "AND", BuiltInControls: []string{caGrantMFA, "compliantDevice"}}
		},
		"client_app_types_unset": func(p *ConditionalAccessPolicy) { p.Conditions.ClientAppTypes = nil },
		"all_locations": func(p *ConditionalAccessPolicy) {
			p.Conditions.Locations = json.RawMessage(`{"includeLocations":["All"],"excludeLocations":[]}`)
		},
		"all_platforms": func(p *ConditionalAccessPolicy) {
			p.Conditions.Platforms = json.RawMessage(`{"includePlatforms":["all"],"excludePlatforms":[]}`)
		},
		"null_conditions": func(p *ConditionalAccessPolicy) { p.Conditions.Locations = json.RawMessage(`null`) },
		"guests_excluded": func(p *ConditionalAccessPolicy) {
			p.Conditions.Users = &caUsers{IncludeUsers: []string{caAll}, ExcludeGuestsOrExternalUsers: json.RawMessage(`{"guestOrExternalUserTypes":"b2bCollaborationGuest"}`)}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := mfaAllUsers()
			mutate(&p)
			if got := collectMFA(t, &fakeAPI{mfaFake: mfaFake{caPolicies: []ConditionalAccessPolicy{p}}}); got[keyTwoFactor] != true {
				t.Errorf("payload = %v, want two_factor_required true", got)
			}
		})
	}
}

func TestMFA_NoPolicyIsNotEnforced(t *testing.T) {
	got := collectMFA(t, &fakeAPI{})
	if got[keyTwoFactor] != false || got[keyEnforcedBy] != nil || got["has_exclusions"] != nil {
		t.Errorf("payload = %v", got)
	}
}

// An unreadable answer is an error, never false: a Free tenant with
// security defaults off cannot read Conditional Access at all, and the
// plugin must not turn that into a verdict.
func TestMFA_ReadErrorsAreErrors(t *testing.T) {
	for name, api := range map[string]*fakeAPI{
		"security_defaults":  {mfaFake: mfaFake{securityDefaultsErr: errors.New("403")}},
		"conditional_access": {mfaFake: mfaFake{caErr: errors.New("403")}},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(Options{API: api, Tenant: mfaTestTenant})
			_, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
			if err == nil || !strings.Contains(err.Error(), "403") {
				t.Fatalf("err = %v, want the read error", err)
			}
		})
	}
}

// Without a verified tenant (tests and New only) the singleton still has a
// non-empty id.
func TestMFA_RecordIDFallsBackWithoutATenant(t *testing.T) {
	p := New(Options{API: &fakeAPI{}})
	recs, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
	if err != nil || len(recs) != 1 || recs[0].ID != mfaRecordIDFallback {
		t.Fatalf("recs = %+v, err = %v", recs, err)
	}
}

// TestAzureEntraMFAPolicyConformance replays a hand-authored cassette built
// from Microsoft's documented response bodies: security defaults off, and a
// Conditional Access listing with the "MFA for all users" template (using
// the built-in MFA authentication strength, expanded inline as the list
// call returns it, and an emergency-access exclusion), a report-only copy
// and a policy scoped to one application.
func TestAzureEntraMFAPolicyConformance(t *testing.T) {
	adapter := &realGraph{base: graphBaseURL, client: sourcetest.ReplayClient(t, "testdata/cassettes/mfa_policy"), cred: fakeCred{}}
	p, err := newVerifiedPlugin(context.Background(), Options{
		API: adapter, Now: func() time.Time { return time.Date(2026, 6, 28, 0, 0, 0, 0, time.UTC) },
	}, azcommon.Config{})
	if err != nil {
		t.Fatalf("newVerifiedPlugin: %v", err)
	}
	recs := sourcetest.RunConformance(t, &sourcetest.Options{
		Plugin:        p,
		Request:       core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}},
		EvidenceTypes: sourcetest.BuiltinEvidenceTypes(t),
		WantScope:     &core.RecordScope{Account: cassetteTenant},
		OptionalFields: []string{
			// One record per tenant: no rule name, nothing competes, and
			// the value is always read rather than defaulted.
			"mfa_policy.name", "mfa_policy.precedence", "mfa_policy.defaulted",
		},
	})
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	var got map[string]any
	if err := json.Unmarshal(recs[0].Payload, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		pwKeyID: cassetteTenant, pwKeyProvider: passwordPolicyProvider, pwKeyScope: scopeAccount,
		keyTwoFactor: true, keyEnforcedBy: enforcedByConditionalAccess, "has_exclusions": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("payload = %#v\nwant %#v", got, want)
	}
}

// The real adapter reads isEnabled and stops there when it is true; a
// response without isEnabled is an error rather than "off".
func TestRealGraph_SecurityDefaults(t *testing.T) {
	for name, tc := range map[string]struct {
		body    string
		want    bool
		wantErr bool
	}{
		"enabled":  {body: `{"id":"00000000-0000-0000-0000-000000000005","displayName":"Security Defaults","isEnabled":true}`, want: true},
		"no_state": {body: `{"isEnabled":false}`},
		"missing":  {body: `{"displayName":"Security Defaults"}`, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != securityDefaultsPath {
					http.NotFound(w, r)
					return
				}
				writeBody(t, w, tc.body)
			}))
			defer srv.Close()
			got, err := newRealGraph(srv.URL).SecurityDefaultsEnabled(context.Background())
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Errorf("got %v, err %v", got, err)
			}
		})
	}
}

// A license error from the Conditional Access listing reaches the caller
// with the permission and license hint.
func TestRealGraph_ConditionalAccessErrorCarriesTheHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		writeBody(t, w, `{"error":{"code":"Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}`)
	}))
	defer srv.Close()
	_, err := newRealGraph(srv.URL).ListConditionalAccessPolicies(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Policy.Read.All") || !strings.Contains(err.Error(), "P1") {
		t.Fatalf("err = %v, want the permission and license hint", err)
	}
}

// policyReadNotConsented reports whether the security defaults read was
// refused for a missing Policy.Read.All. That read needs no license, so any
// 403 means the permission; the error code differs between Graph endpoints. A
// refused Conditional Access read can also be the license, so it is not one.
// TestEntraLiveMFAPolicy skips on it.
func policyReadNotConsented(err error) bool {
	var apiErr *sources.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden &&
		strings.Contains(err.Error(), "read security defaults")
}

func TestPolicyReadNotConsented(t *testing.T) {
	const off = `{"isEnabled":false}`
	for name, tc := range map[string]struct {
		defaultsStatus int
		want           bool
	}{
		"security defaults refused":     {http.StatusForbidden, true},
		"security defaults unavailable": {http.StatusServiceUnavailable, false},
		"conditional access refused":    {http.StatusOK, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != securityDefaultsPath {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(tc.defaultsStatus)
				writeBody(t, w, off)
			}))
			defer srv.Close()
			p := New(Options{API: newRealGraph(srv.URL)})
			_, err := p.Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
			if err == nil {
				t.Fatal("want an error")
			}
			if got := policyReadNotConsented(err); got != tc.want {
				t.Errorf("policyReadNotConsented(%v) = %v, want %v", err, got, tc.want)
			}
		})
	}
}
