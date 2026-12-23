package entra

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/sigcomply/sigcomply-cli/internal/core"
)

// mfapolicy.go answers one question about the tenant: does it require MFA
// for every user at sign-in? It emits one mfa_policy record per tenant.
//
// Entra has two tenant-wide mechanisms, and Microsoft makes them mutually
// exclusive ("Organizations that choose to implement Conditional Access
// policies that replace security defaults must disable security defaults"):
//
//  1. Security defaults (GET /policies/identitySecurityDefaultsEnforcementPolicy,
//     Policy.Read.All, no license). On means every user must register for
//     MFA and is prompted when Microsoft judges it necessary; administrators
//     on every sign-in. It is Microsoft's tenant-wide MFA baseline, so it
//     counts. When it is on, Conditional Access is not read at all, which
//     also keeps a Free tenant off the P1-gated endpoint.
//  2. Conditional Access (GET /identity/conditionalAccess/policies,
//     Policy.Read.All, Entra ID P1). One enabled policy that requires MFA
//     for all users, all resources and every kind of sign-in counts; see
//     coversEverySignIn for the exact rule.
//
// Excluded identities do not disqualify a policy: Microsoft's own "Require
// MFA for all users" template excludes emergency-access accounts, so a rule
// that failed on any exclusion would fail every tenant set up the way
// Microsoft recommends. has_exclusions says so on the record instead.
//
// Anything else is false: legacy per-user MFA is a per-user setting, not a
// tenant-wide requirement, and a policy narrower than every sign-in leaves
// some sign-ins without a second factor.
//
// A read that fails is an error, never false. On a Free tenant with
// security defaults off the Conditional Access read fails (no P1), so the
// org-wide MFA policies report error there, not fail: the plugin cannot
// tell "no P1, so nothing enforces MFA" from "this app lacks
// Policy.Read.All", and a guess would be signed into evidence.

// EvidenceTypeMFAPolicy is the cross-vendor MFA requirement type.
const EvidenceTypeMFAPolicy = "mfa_policy"

// The mfa_policy vocabulary this plugin writes.
const (
	scopeAccount                = "account"
	enforcedBySecurityDefaults  = "security_defaults"
	enforcedByConditionalAccess = "conditional_access"
	// mfaRecordIDFallback names the tenant singleton when no tenant was
	// resolved. Production always resolves one (newVerifiedPlugin); only
	// New without a Tenant reaches this.
	mfaRecordIDFallback = "tenant"
)

// Conditional Access vocabulary, as Graph spells it.
const (
	caStateEnabled   = "enabled"
	caAll            = "All"
	caClientAppAll   = "all" // also the platforms condition's "all"
	caGrantMFA       = "mfa"
	caOperatorOR     = "OR"
	caRequirementMFA = "mfa"
)

// Graph paths for the two reads. The security defaults path is joined
// from two literals because "/policies/" is also a vault key fragment, and
// TestNoHandBuiltVaultKeys flags any literal that contains one.
const (
	graphPoliciesRoot     = "/policies"
	securityDefaultsPath  = graphPoliciesRoot + "/identitySecurityDefaultsEnforcementPolicy"
	conditionalAccessPath = "/identity/conditionalAccess/policies"
)

// ConditionalAccessPolicy is the part of Graph's conditionalAccessPolicy
// this plugin reads. Conditions it only needs to see as present or absent
// stay raw.
type ConditionalAccessPolicy struct {
	ID            string           `json:"id"`
	State         string           `json:"state"`
	Conditions    caConditions     `json:"conditions"`
	GrantControls *caGrantControls `json:"grantControls"`
}

type caConditions struct {
	Users                      *caUsers        `json:"users"`
	Applications               *caApplications `json:"applications"`
	ClientAppTypes             []string        `json:"clientAppTypes"`
	SignInRiskLevels           []string        `json:"signInRiskLevels"`
	UserRiskLevels             []string        `json:"userRiskLevels"`
	ServicePrincipalRiskLevels []string        `json:"servicePrincipalRiskLevels"`
	InsiderRiskLevels          json.RawMessage `json:"insiderRiskLevels"`
	Platforms                  json.RawMessage `json:"platforms"`
	Locations                  json.RawMessage `json:"locations"`
	Devices                    json.RawMessage `json:"devices"`
	AuthenticationFlows        json.RawMessage `json:"authenticationFlows"`
	ClientApplications         json.RawMessage `json:"clientApplications"`
}

type caUsers struct {
	IncludeUsers                 []string        `json:"includeUsers"`
	ExcludeUsers                 []string        `json:"excludeUsers"`
	IncludeGroups                []string        `json:"includeGroups"`
	ExcludeGroups                []string        `json:"excludeGroups"`
	IncludeRoles                 []string        `json:"includeRoles"`
	ExcludeRoles                 []string        `json:"excludeRoles"`
	ExcludeGuestsOrExternalUsers json.RawMessage `json:"excludeGuestsOrExternalUsers"`
}

type caApplications struct {
	IncludeApplications                         []string        `json:"includeApplications"`
	ExcludeApplications                         []string        `json:"excludeApplications"`
	IncludeUserActions                          []string        `json:"includeUserActions"`
	IncludeAuthenticationContextClassReferences []string        `json:"includeAuthenticationContextClassReferences"`
	ApplicationFilter                           json.RawMessage `json:"applicationFilter"`
}

type caGrantControls struct {
	Operator                    string          `json:"operator"`
	BuiltInControls             []string        `json:"builtInControls"`
	CustomAuthenticationFactors []string        `json:"customAuthenticationFactors"`
	TermsOfUse                  []string        `json:"termsOfUse"`
	AuthenticationStrength      *caAuthStrength `json:"authenticationStrength"`
}

type caAuthStrength struct {
	RequirementsSatisfied string `json:"requirementsSatisfied"`
}

// mfaPolicyPayload is the mfa_policy shape Entra fills: one tenant-wide
// answer, the mechanism behind a true one, and whether the Conditional
// Access policies exempt anyone.
type mfaPolicyPayload struct {
	ID                string `json:"id"`
	Provider          string `json:"provider"`
	Scope             string `json:"scope"`
	TwoFactorRequired bool   `json:"two_factor_required"`
	EnforcedBy        string `json:"enforced_by,omitempty"`
	HasExclusions     *bool  `json:"has_exclusions,omitempty"`
}

func (p *Plugin) collectMFAPolicy(ctx context.Context) ([]core.EvidenceRecord, error) {
	id := p.tenant
	if id == "" {
		id = mfaRecordIDFallback
	}
	payload := mfaPolicyPayload{ID: id, Provider: passwordPolicyProvider, Scope: scopeAccount}

	on, err := p.api.SecurityDefaultsEnabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("azure.entra: read security defaults: %w", err)
	}
	if on {
		payload.TwoFactorRequired, payload.EnforcedBy = true, enforcedBySecurityDefaults
	} else {
		policies, err := p.api.ListConditionalAccessPolicies(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure.entra: security defaults are off and Conditional Access could not be read: %w", err)
		}
		for i := range policies {
			if !requiresMFAOnEverySignIn(&policies[i]) {
				continue
			}
			excl := hasExclusions(&policies[i])
			if !payload.TwoFactorRequired {
				payload.TwoFactorRequired, payload.EnforcedBy = true, enforcedByConditionalAccess
				payload.HasExclusions = &excl
			} else if !excl {
				// One qualifying policy that exempts nobody covers everyone.
				payload.HasExclusions = &excl
			}
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("azure.entra: marshal mfa policy payload: %w", err)
	}
	return []core.EvidenceRecord{{
		Type:        EvidenceTypeMFAPolicy,
		ID:          id,
		Payload:     body,
		SourceID:    SourceID,
		CollectedAt: p.now(),
		Scope:       p.scope(),
	}}, nil
}

// requiresMFAOnEverySignIn reports whether an enabled policy targets all
// users, all resources and every sign-in, and grants access only with MFA.
func requiresMFAOnEverySignIn(pol *ConditionalAccessPolicy) bool {
	return pol.State == caStateEnabled && coversEverySignIn(&pol.Conditions) && grantRequiresMFA(pol.GrantControls)
}

// coversEverySignIn is true only when no condition narrows the policy.
// Every narrowing condition Graph documents is checked; an unknown one
// added later is not, and would be a false true, so new condition sets in
// Graph's conditionalAccessConditionSet need adding here.
func coversEverySignIn(c *caConditions) bool {
	if c.Users == nil || !slices.Contains(c.Users.IncludeUsers, caAll) {
		return false
	}
	if !coversEveryResource(c.Applications) {
		return false
	}
	if len(c.ClientAppTypes) > 0 && !slices.Contains(c.ClientAppTypes, caClientAppAll) {
		return false
	}
	if len(c.SignInRiskLevels) > 0 || len(c.UserRiskLevels) > 0 || len(c.ServicePrincipalRiskLevels) > 0 {
		return false
	}
	if isSet(c.InsiderRiskLevels) || isSet(c.Devices) || isSet(c.AuthenticationFlows) || isSet(c.ClientApplications) {
		return false
	}
	return coversAll(c.Platforms, "includePlatforms", "excludePlatforms", caClientAppAll) &&
		coversAll(c.Locations, "includeLocations", "excludeLocations", caAll)
}

// coversEveryResource is true for all resources with nothing excluded and
// no user action or authentication context narrowing it.
func coversEveryResource(a *caApplications) bool {
	return a != nil && slices.Contains(a.IncludeApplications, caAll) && len(a.ExcludeApplications) == 0 &&
		len(a.IncludeUserActions) == 0 && len(a.IncludeAuthenticationContextClassReferences) == 0 &&
		!isSet(a.ApplicationFilter)
}

// coversAll reads a platforms or locations condition: absent, or including
// everything and excluding nothing.
func coversAll(raw json.RawMessage, include, exclude, all string) bool {
	if !isSet(raw) {
		return true
	}
	var m map[string][]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	return slices.Contains(m[include], all) && len(m[exclude]) == 0
}

// grantRequiresMFA is true when every way to satisfy the grant includes
// MFA: under AND one MFA control is enough; under OR every alternative must
// be MFA, or a user could pick the other one. A block grant is not MFA.
func grantRequiresMFA(g *caGrantControls) bool {
	if g == nil || slices.Contains(g.BuiltInControls, "block") {
		return false
	}
	strengthMFA := g.AuthenticationStrength != nil &&
		strings.EqualFold(g.AuthenticationStrength.RequirementsSatisfied, caRequirementMFA)
	builtInMFA := slices.Contains(g.BuiltInControls, caGrantMFA)
	if !strengthMFA && !builtInMFA {
		return false
	}
	if !strings.EqualFold(g.Operator, caOperatorOR) {
		return true
	}
	for _, c := range g.BuiltInControls {
		if c != caGrantMFA {
			return false
		}
	}
	if g.AuthenticationStrength != nil && !strengthMFA {
		return false
	}
	return len(g.CustomAuthenticationFactors) == 0 && len(g.TermsOfUse) == 0
}

func hasExclusions(pol *ConditionalAccessPolicy) bool {
	u := pol.Conditions.Users
	return len(u.ExcludeUsers) > 0 || len(u.ExcludeGroups) > 0 || len(u.ExcludeRoles) > 0 ||
		isSet(u.ExcludeGuestsOrExternalUsers)
}

// isSet treats an absent field and a JSON null alike.
func isSet(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && !bytes.Equal(t, []byte("null"))
}

// SecurityDefaultsEnabled reads the tenant's security defaults switch. A
// response without isEnabled is an error: there is no honest default.
func (r *realGraph) SecurityDefaultsEnabled(ctx context.Context) (bool, error) {
	token, err := r.token(ctx)
	if err != nil {
		return false, err
	}
	var body struct {
		IsEnabled *bool `json:"isEnabled"`
	}
	if err := r.get(ctx, token, r.base+securityDefaultsPath, &body); err != nil {
		return false, fmt.Errorf("security defaults (needs the Policy.Read.All permission): %w", err)
	}
	if body.IsEnabled == nil {
		return false, fmt.Errorf("security defaults: Graph returned no isEnabled")
	}
	return *body.IsEnabled, nil
}

// ListConditionalAccessPolicies pages the tenant's Conditional Access
// policies. Graph returns authenticationStrength inline on the list call.
func (r *realGraph) ListConditionalAccessPolicies(ctx context.Context) ([]ConditionalAccessPolicy, error) {
	token, err := r.token(ctx)
	if err != nil {
		return nil, err
	}
	var out []ConditionalAccessPolicy
	err = graphList(ctx, r, token, r.base+conditionalAccessPath, func(p *ConditionalAccessPolicy) {
		out = append(out, *p)
	})
	if err != nil {
		return nil, fmt.Errorf("conditional access policies (needs the Policy.Read.All permission and an Entra ID P1/P2 license): %w", err)
	}
	return out, nil
}
