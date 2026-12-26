package cloudidentity

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	ciapi "google.golang.org/api/cloudidentity/v1"
)

// reduce.go picks the policies of one setting type that govern someone, in
// Google's order.
//
// The API returns policies, not the rule in force for a user, and leaves the
// reduction to the caller. For both settings this plugin reads, Google's
// reducer is "Max" (Policy API concepts,
// https://docs.cloud.google.com/identity/docs/concepts/policy-api-concepts):
// of the policies that apply to a user, the one with the highest sortOrder
// applies whole. So a field it omits has Google's documented default, never a
// lower-ranked policy's value, and whether a policy is ADMIN or SYSTEM does
// not matter.
//
// A policy that a higher-ranked one covers completely applies to nobody and is
// dropped: otherwise Google's built-in 8-character password policy would fail
// a customer who requires 14 everywhere. Covering is recognized only when the
// higher policy's whole query is one org-unit clause (target), on the same unit
// or on the root unit. Every other policy is kept, which can cause a false
// failure, never a false pass.
//
// An org-unit clause also matches the people in units below it, so a clause on
// the root matches everyone. Google does not say so in the API reference; the
// evidence is that:
//   - child units inherit their parent's settings (Workspace admin help, "How
//     the organizational structure works");
//   - published responses attach Google's own defaults, which hold for every
//     user, to the root unit with this one clause (cisagov/ScubaGoggles,
//     policyapi_reducer2.json);
//   - sortOrder there grows with the unit's depth (201 at the root, 202 one
//     level down, 205 four levels down), which only matters if both match.

// Canonical password_policy.v2 vocabulary this plugin emits.
const (
	providerGoogle         = "google_workspace"
	scopeAccount           = "account"
	scopeOrgUnit           = "org_unit"
	scopeGroup             = "group"
	complexityStrengthEnum = "strength_enum"
	strengthStrong         = "strong"
	strengthWeak           = "weak"
)

// The attribute names `defaulted` may carry, a closed vocabulary in the
// schema.
const (
	attrMinLength  = "min_length"
	attrMaxAgeDays = "max_age_days"
	attrReuse      = "reuse"
	attrComplexity = "complexity"
)

// Google's documented defaults for a field the winning policy omits.
const (
	defaultMinimumLength   = 8
	defaultAllowReuse      = false
	defaultExpirationDays  = 0
	defaultAllowedStrength = "STRONG"
)

// Google's allowedStrength enum, as sent on the wire.
const (
	googleStrengthStrong = "STRONG"
	googleStrengthWeak   = "WEAK"
)

// settingTypePassword is the password Setting type, matched exactly.
const settingTypePassword = "settings/security.password"

// policyTypeSystem is Policy.Type for the policies Google provides.
const policyTypeSystem = "SYSTEM"

// rankedPolicy is one policy with its decoded setting value.
type rankedPolicy[T any] struct {
	// id is the resource name ("policies/{policy}"), unique per customer.
	id string
	// customer is "customers/{customerId}" as the API reported it.
	customer  string
	sortOrder float64
	scope     string
	// unit is the org unit the API names for the policy ("orgUnits/{id}"), or
	// "" when it names none.
	unit string
	// unconditional means the policy applies to everyone in unit.
	unconditional bool
	setting       T
}

// matchPasswordPolicies returns the password policies that govern someone.
func matchPasswordPolicies(policies []*ciapi.Policy) ([]rankedPolicy[passwordSetting], error) {
	return matchPolicies(policies, settingTypePassword, decodePasswordSetting)
}

// matchPolicies decodes the policies of one setting type and returns the ones
// that govern someone, highest-ranked first. One undecodable value fails the
// whole match: the rest would look like a complete listing.
//
// The filter is client-side on purpose. A server-side filter that matched
// nothing would look like a customer without policies, and rootUnit needs the
// other setting types.
func matchPolicies[T any](policies []*ciapi.Policy, settingType string, decode func([]byte) (T, error)) ([]rankedPolicy[T], error) {
	root := rootUnit(policies)
	out := make([]rankedPolicy[T], 0, len(policies))
	for _, p := range policies {
		if p == nil || p.Setting == nil || p.Setting.Type != settingType {
			continue
		}
		setting, err := decode(p.Setting.Value)
		if err != nil {
			return nil, err
		}
		unit, unconditional := target(p.PolicyQuery)
		out = append(out, rankedPolicy[T]{
			id:            p.Name,
			customer:      p.Customer,
			sortOrder:     querySortOrder(p.PolicyQuery),
			scope:         queryScope(p.PolicyQuery),
			unit:          unit,
			unconditional: unconditional,
			setting:       setting,
		})
	}
	rank(out)
	return dropCovered(out, root), nil
}

// rootUnit returns the customer's root org unit, or "" when the listing does
// not show it. Google attaches the policies it provides to the root, so it is
// the one unit every SYSTEM policy names, whatever its setting type.
func rootUnit(policies []*ciapi.Policy) string {
	root := ""
	for _, p := range policies {
		if p == nil || p.Type != policyTypeSystem {
			continue
		}
		switch unit, _ := target(p.PolicyQuery); {
		case unit == "" || unit == root:
		case root == "":
			root = unit
		default:
			return ""
		}
	}
	return root
}

// orgUnitClause is a query that is exactly one org-unit condition, as the API
// documents and returns it. The bound variable's name varies.
var orgUnitClause = regexp.MustCompile(
	`^entity\.org_units\.exists\(\s*(?:org_unit,\s*org_unit|orgUnit,\s*orgUnit)\.org_unit_id\s*==\s*orgUnitId\('([^']+)'\)\s*\)$`)

// target returns the org unit the API names for a policy ("" for none) and
// whether the policy applies to everyone in it. The query alone shows that:
// the orgUnit and group fields are left empty when a query has several values
// for them, and nothing mirrors a license clause. So a missing query, or one
// that is not exactly the clause for that unit, counts as conditional.
func target(q *ciapi.PolicyQuery) (unit string, unconditional bool) {
	if q == nil {
		return "", false
	}
	unit = strings.TrimSpace(q.OrgUnit)
	m := orgUnitClause.FindStringSubmatch(strings.TrimSpace(q.Query))
	return unit, len(m) == 2 && unit == "orgUnits/"+m[1] && strings.TrimSpace(q.Group) == ""
}

// dropCovered removes each policy that a higher-ranked unconditional policy
// covers: one on the same org unit, or on the root. The sortOrder must be
// strictly higher, because nothing says which of two equal ones wins. ranked is
// highest first.
// Comparing with the kept policies is enough, because whatever covers a
// dropped policy covers everything that one would have.
func dropCovered[T any](ranked []rankedPolicy[T], root string) []rankedPolicy[T] {
	kept := make([]rankedPolicy[T], 0, len(ranked))
	for i := range ranked {
		p := &ranked[i]
		covered := slices.ContainsFunc(kept, func(a rankedPolicy[T]) bool {
			return a.unconditional && a.sortOrder > p.sortOrder &&
				(a.unit == p.unit || (root != "" && a.unit == root))
		})
		if !covered {
			kept = append(kept, *p)
		}
	}
	return kept
}

// queryScope maps a PolicyQuery onto the schema's scope vocabulary, narrowest
// population first. The query is read too, because the helper fields stay
// empty for a query with several values: such a policy must not be reported as
// governing the whole account. The schema has no value for "holders of a
// license", so a query with only that condition is a group of people.
func queryScope(q *ciapi.PolicyQuery) string {
	if q == nil {
		return scopeAccount
	}
	query := strings.TrimSpace(q.Query)
	switch {
	case strings.TrimSpace(q.Group) != "",
		// A negated group clause excludes people from the org unit.
		strings.Contains(strings.ReplaceAll(query, "!entity.groups.", ""), "entity.groups."):
		return scopeGroup
	case strings.TrimSpace(q.OrgUnit) != "", strings.Contains(query, "entity.org_units."):
		return scopeOrgUnit
	case query != "":
		return scopeGroup
	default:
		return scopeAccount
	}
}

func querySortOrder(q *ciapi.PolicyQuery) float64 {
	if q == nil {
		return 0
	}
	return q.SortOrder
}

// rank orders policies by sortOrder, highest (Google's winner) first, so that
// index+1 is the schema's precedence, where 1 wins. The name only keeps the
// output stable if two ever tie.
func rank[T any](ps []rankedPolicy[T]) {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].sortOrder != ps[j].sortOrder {
			return ps[i].sortOrder > ps[j].sortOrder
		}
		return ps[i].id < ps[j].id
	})
}

// effective is one password policy with every field answered.
type effective struct {
	minLength        int64
	maxAgeDays       int64
	reusePrevented   bool
	passwordStrength string
	// strengthKnown is false when Google reported an allowedStrength this
	// plugin does not recognize. See mapStrength.
	strengthKnown bool
	// defaulted names the fields the policy omits, which have Google's
	// documented default.
	defaulted []string
}

// resolve answers every field of one policy.
func resolve(ps *passwordSetting) effective {
	var eff effective

	if ps.MinimumLength != nil {
		eff.minLength = int64(*ps.MinimumLength)
	} else {
		eff.minLength = defaultMinimumLength
		eff.defaulted = append(eff.defaulted, attrMinLength)
	}

	if ps.ExpirationDuration != nil {
		eff.maxAgeDays = ps.ExpirationDuration.days()
	} else {
		eff.maxAgeDays = defaultExpirationDays
		eff.defaulted = append(eff.defaulted, attrMaxAgeDays)
	}

	// Google states the permission ("may a password be reused?"), the schema
	// the control ("is reuse prevented?").
	if ps.AllowReuse != nil {
		eff.reusePrevented = !*ps.AllowReuse
	} else {
		eff.reusePrevented = !defaultAllowReuse
		eff.defaulted = append(eff.defaulted, attrReuse)
	}

	if ps.AllowedStrength != nil {
		eff.passwordStrength, eff.strengthKnown = mapStrength(*ps.AllowedStrength)
	} else {
		eff.passwordStrength, eff.strengthKnown = mapStrength(defaultAllowedStrength)
		eff.defaulted = append(eff.defaulted, attrComplexity)
	}

	return eff
}

// mapStrength translates Google's enum into the schema's. An unrecognized
// value (a new enum arm, or ALLOWED_STRENGTH_UNSPECIFIED) is "not known": the
// caller then omits both complexity fields, so the complexity clause reports
// that it examined nothing rather than passing a value nobody could read.
func mapStrength(s string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case googleStrengthStrong:
		return strengthStrong, true
	case googleStrengthWeak:
		return strengthWeak, true
	default:
		return "", false
	}
}
