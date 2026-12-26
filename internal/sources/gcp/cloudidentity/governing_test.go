package cloudidentity

import (
	"context"
	"slices"
	"strings"
	"testing"

	ciapi "google.golang.org/api/cloudidentity/v1"
	"google.golang.org/api/googleapi"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/evaluator"
	"github.com/sigcomply/sigcomply-cli/internal/frameworks/soc2"
	"github.com/sigcomply/sigcomply-cli/internal/planner"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
)

// governing_test.go covers which policies become records: whole listings in,
// records and shipped SOC 2 verdicts out. The shapes follow published Policy
// API responses; every ID is invented.

const (
	polMinLength14 = "soc2.cc6.1.password_min_length_14"
	polOrg2FA      = "soc2.cc6.1.org_2fa_required"

	rootOU = "orgUnits/root"

	licenseClause = "entity.licenses.exists(license, license in ['/product/Google-Apps/sku/1010020027'])"
	licensed      = " && " + licenseClause
	notLicensed   = " && !" + licenseClause

	min8  = `{"minimumLength":8,"allowedStrength":"STRONG"}`
	min14 = `{"minimumLength":14}`
	epoch = `{"enforcedFrom":"1970-01-01T00:00:00Z"}`
)

func adminsQuery() *ciapi.PolicyQuery {
	const admins = "WORKSPACE_ALL_ADMIN_GROUP"
	return &ciapi.PolicyQuery{
		OrgUnit: rootOU, Group: admins,
		Query: groupClause(admins) + " && " + unitClause("root"),
	}
}

// systemOther is a SYSTEM policy of a setting this plugin does not read. It
// is what makes the root unit known.
func systemOther(unit string) *ciapi.Policy {
	p := pol("policies/other-"+unit, "SYSTEM", 101, orgUnit(unit), `{}`)
	p.Setting = &ciapi.Setting{Type: "settings/gmail.confidential_mode", Value: googleapi.RawMessage(`{}`)}
	return p
}

// assertPolicy evaluates one shipped SOC 2 policy over the records.
func assertPolicy(t *testing.T, id string, recs []core.EvidenceRecord, want core.PolicyStatus) {
	t.Helper()
	policies := soc2.Policies()
	i := slices.IndexFunc(policies, func(p core.Policy) bool { return p.ID == id }) //nolint:gocritic // signature fixed by slices
	if i < 0 {
		t.Fatalf("no policy %s", id)
	}
	res, err := evaluator.Evaluate(context.Background(), &evaluator.Input{
		Plan: &planner.RunPlan{Policies: []planner.PlannedPolicy{{
			Spec: policies[i], Parameters: map[string]any{}, ShouldEvaluate: true,
		}}},
		RecordsByPolicy: map[string]map[string][]core.EvidenceRecord{id: {"evidence": recs}},
		Now:             fixedNow,
	})
	if err != nil || len(res) != 1 {
		t.Fatalf("evaluate %s: %d results, err %v", id, len(res), err)
	}
	if res[0].Status != want || len(res[0].VacuousSlots()) != 0 {
		t.Errorf("%s = %s (vacuous %v, violations %v), want %s over real records",
			id, res[0].Status, res[0].VacuousSlots(), res[0].Violations, want)
	}
}

func assertIDs(t *testing.T, recs []core.EvidenceRecord, want ...string) {
	t.Helper()
	got := make([]string, 0, len(recs))
	for i := range recs {
		got = append(got, recs[i].ID)
	}
	if !slices.Equal(got, want) {
		t.Errorf("records = %v, want %v", got, want)
	}
}

func TestPassword_WhichPoliciesGovernSomeone(t *testing.T) {
	const admin, other = "policies/admin", "policies/other"
	for _, tc := range []struct {
		name     string
		policies []*ciapi.Policy
		want     []string
		verdict  core.PolicyStatus
	}{
		{
			// Google's own pair must not fail a customer who requires 14.
			name: "system_license_pair_under_a_root_admin_policy",
			policies: []*ciapi.Policy{
				pol("policies/system1", "SYSTEM", 101.00012, unitQuery("root", licensed), min8),
				pol("policies/system2", "SYSTEM", 101.00013, unitQuery("root", notLicensed), min8),
				pol(admin, "ADMIN", 201.00049, orgUnit("root"), min14),
			},
			want: []string{admin}, verdict: core.StatusPass,
		},
		{
			// The root policy applies in the sub-unit too, but the sub-unit's
			// own policy has the higher sortOrder, so both govern someone.
			name: "a_weaker_sub_unit_under_a_strong_root",
			policies: []*ciapi.Policy{
				systemOther("root"),
				pol(admin, "ADMIN", 201, orgUnit("root"), min14),
				pol(other, "ADMIN", 202, orgUnit("sub"), min8),
			},
			want: []string{admin, other}, verdict: core.StatusFail,
		},
		{
			name: "a_higher_root_policy_covers_a_sub_unit",
			policies: []*ciapi.Policy{
				systemOther("root"),
				pol(admin, "ADMIN", 203, orgUnit("root"), min14),
				pol(other, "ADMIN", 202, orgUnit("sub"), min8),
			},
			want: []string{admin}, verdict: core.StatusPass,
		},
		{
			// With SYSTEM policies naming two units the root is unknown, so
			// nothing shows that "root" covers "sub".
			name: "an_unknown_root_covers_only_its_own_unit",
			policies: []*ciapi.Policy{
				systemOther("root"), systemOther("elsewhere"),
				pol(admin, "ADMIN", 203, orgUnit("root"), min14),
				pol(other, "ADMIN", 202, orgUnit("sub"), min8),
				pol("policies/same", "ADMIN", 200, unitQuery("root", licensed), min8),
			},
			want: []string{admin, other}, verdict: core.StatusFail,
		},
		{
			// Google can omit orgUnit. Whoever such a policy covers, a root
			// policy that covers everyone hides it.
			name: "a_policy_without_an_org_unit_is_covered_by_the_root",
			policies: []*ciapi.Policy{
				systemOther("root"),
				pol("policies/system", "SYSTEM", 101.00125, nil, min8),
				pol(admin, "ADMIN", 201, orgUnit("root"), min14),
			},
			want: []string{admin}, verdict: core.StatusPass,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := collect(t, newPlugin(tc.policies...))
			assertIDs(t, recs, tc.want...)
			assertPolicy(t, polMinLength14, recs, tc.verdict)
			// Precedence counts the records, not the policies dropped.
			ranks := map[any]bool{}
			for _, p := range byID(t, recs) {
				ranks[p[keyPrecedence]] = true
			}
			for i := range recs {
				if !ranks[float64(i+1)] {
					t.Errorf("precedence values = %v, want 1..%d", ranks, len(recs))
				}
			}
		})
	}
}

// Each of these policies misses someone, or may, so the weaker SYSTEM policy
// on the root still governs people and must stay in the evidence.
func TestPassword_AConditionalPolicyHidesNothing(t *testing.T) {
	root := func(condition string) *ciapi.PolicyQuery { return unitQuery("root", condition) }
	for _, tc := range []struct {
		name      string
		q         *ciapi.PolicyQuery
		sortOrder float64
	}{
		{"license", root(licensed), 201},
		{"negated_license", root(notLicensed), 201},
		{"one_group", group("a"), 301},
		{"either_of_two_groups", root(" && (" + groupClause("a") + " || " + groupClause("b") + ")"), 301},
		{"negated_group", root(" && !" + groupClause("a")), 201},
		{"either_of_two_units", &ciapi.PolicyQuery{Query: unitClause("x") + " || " + unitClause("y")}, 202},
		{"another_unit", orgUnit("x"), 202},
		{"empty_query", &ciapi.PolicyQuery{OrgUnit: rootOU}, 201},
		{"nothing_named", nil, 201},
		{"unit_named_only_in_the_query", &ciapi.PolicyQuery{Query: unitClause("root")}, 201},
		{"group_field_without_a_group_clause", &ciapi.PolicyQuery{OrgUnit: rootOU, Group: "groups/a", Query: unitClause("root")}, 301},
		// Google promises no duplicates, but published responses have some.
		{"equal_sort_order", orgUnit("root"), 101},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := collect(t, newPlugin(
				pol("policies/system", "SYSTEM", 101, orgUnit("root"), min8),
				pol("policies/admin", "ADMIN", tc.sortOrder, tc.q, min14),
			))
			assertIDs(t, recs, "policies/admin", "policies/system")
			assertPolicy(t, polMinLength14, recs, core.StatusFail)
		})
	}
}

// A policy's omitted fields have Google's default even when a lower-ranked
// policy sets them: the winning policy applies whole.
func TestPassword_OmittedFieldIsTheDefaultNotTheParentsValue(t *testing.T) {
	recs := collect(t, newPlugin(
		pol("policies/root", "ADMIN", 201, orgUnit("root"), min14),
		pol("policies/sub", "ADMIN", 202, orgUnit("sub"), `{"expirationDuration":"7776000s"}`),
	))
	sub := byID(t, recs)["policies/sub"]
	if sub["min_length"] != float64(defaultMinimumLength) {
		t.Errorf("min_length = %v, want Google's default %d", sub["min_length"], defaultMinimumLength)
	}
	if d, ok := sub["defaulted"].([]any); !ok || !slices.Contains(d, any(attrMinLength)) {
		t.Errorf("defaulted = %v, want it to name %s", sub["defaulted"], attrMinLength)
	}
	assertPolicy(t, polMinLength14, recs, core.StatusFail)
}

// sortOrder is a decimal: 101.00013 outranks 101.00012.
func TestPassword_SortOrderIsDecimal(t *testing.T) {
	got := byID(t, collect(t, newPlugin(
		pol("policies/a", "SYSTEM", 101.00012, unitQuery("root", licensed), min8),
		pol("policies/b", "SYSTEM", 101.00013, unitQuery("root", notLicensed), min8),
	)))
	if got["policies/b"][keyPrecedence] != float64(1) || got["policies/a"][keyPrecedence] != float64(2) {
		t.Errorf("precedence = b %v, a %v; want 1, 2", got["policies/b"][keyPrecedence], got["policies/a"][keyPrecedence])
	}
}

func TestMFA_WhichRecordsAndVerdict(t *testing.T) {
	const (
		admin = "policies/admin"
		sys   = "policies/system"
		dflt  = "customers/" + testCustomerID + defaultRecordSuffix
	)
	for _, tc := range []struct {
		name     string
		policies []*ciapi.Policy
		want     []string
		verdict  core.PolicyStatus
	}{
		{
			// Google's admins-only policy says nothing about everyone else.
			name:     "admins_only_is_not_the_whole_company",
			policies: []*ciapi.Policy{twoSV(sys, "SYSTEM", 102, adminsQuery(), enforcedPast)},
			want:     []string{dflt, sys}, verdict: core.StatusFail,
		},
		{
			name: "root_enforcement_covers_the_admins_policy_and_the_default",
			policies: []*ciapi.Policy{
				twoSV(sys, "SYSTEM", 102, adminsQuery(), enforcedPast),
				twoSV(admin, "ADMIN", 201, orgUnit("root"), enforcedPast),
			},
			want: []string{admin}, verdict: core.StatusPass,
		},
		{
			name: "sub_unit_at_the_epoch_under_an_enforcing_root",
			policies: []*ciapi.Policy{
				systemOther("root"),
				twoSV(admin, "ADMIN", 201, orgUnit("root"), enforcedPast),
				twoSV("policies/sub", "ADMIN", 202, orgUnit("sub"), epoch),
			},
			want: []string{admin, "policies/sub"}, verdict: core.StatusFail,
		},
		{
			name: "only_a_sub_unit_enforces",
			policies: []*ciapi.Policy{
				systemOther("root"),
				twoSV("policies/sub", "ADMIN", 202, orgUnit("sub"), enforcedPast),
			},
			want: []string{dflt, "policies/sub"}, verdict: core.StatusFail,
		},
		{
			name: "a_license_condition_leaves_the_rest_at_the_default",
			policies: []*ciapi.Policy{
				systemOther("root"),
				twoSV(admin, "ADMIN", 201, unitQuery("root", licensed), enforcedPast),
			},
			want: []string{dflt, admin}, verdict: core.StatusFail,
		},
		{
			// Nothing shows whom it covers, so it cannot vouch for everyone.
			name: "a_policy_that_names_nobody_does_not_cover_the_root",
			policies: []*ciapi.Policy{
				systemOther("root"),
				twoSV(admin, "ADMIN", 201, nil, enforcedPast),
			},
			want: []string{dflt, admin}, verdict: core.StatusFail,
		},
		{
			// Every policy is conditional, so someone is left at the default
			// whatever the root is.
			name:     "unknown_root_and_only_a_group",
			policies: []*ciapi.Policy{twoSV(admin, "ADMIN", 301, group("eng"), enforcedPast)},
			want:     []string{dflt, admin}, verdict: core.StatusFail,
		},
		{
			name:     "unknown_root_and_only_a_license",
			policies: []*ciapi.Policy{twoSV(admin, "ADMIN", 201, unitQuery("a", licensed), enforcedPast)},
			want:     []string{dflt, admin}, verdict: core.StatusFail,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := collectMFA(t, newPlugin(tc.policies...))
			assertIDs(t, recs, tc.want...)
			assertPolicy(t, polOrg2FA, recs, tc.verdict)
		})
	}
}

// Nothing shows whether "a" is the top-level unit. That is an error even when
// another policy fails: a waiver of that policy would leave a pass, and "a"
// would override it if "a" is the root.
func TestMFA_UnknownRootWithAWholeUnitPolicyIsAnError(t *testing.T) {
	a := twoSV("policies/a", "ADMIN", 201, orgUnit("a"), enforcedPast)
	for name, policies := range map[string][]*ciapi.Policy{
		"every_policy_enforces":  {a},
		"another_unit_does_not":  {a, twoSV("policies/b", "ADMIN", 202, orgUnit("b"), epoch)},
		"a_lower_group_does_not": {a, twoSV("policies/sys", "SYSTEM", 102, &ciapi.PolicyQuery{Query: group("eng").Query}, epoch)},
	} {
		t.Run(name, func(t *testing.T) {
			recs, err := newPlugin(policies...).Collect(context.Background(), core.SlotRequest{AcceptedTypes: []string{EvidenceTypeMFAPolicy}})
			if err == nil {
				t.Fatalf("got %d records, want an error", len(recs))
			}
			if !strings.Contains(err.Error(), "top-level organizational unit") {
				t.Errorf("err = %q, want it to name the top-level organizational unit", err)
			}
			if !sources.Terminal(err) {
				t.Error("the error is retried, but the same listing gives the same answer")
			}
		})
	}
}

func TestRootUnit(t *testing.T) {
	noUnit := pol("policies/none", "SYSTEM", 1, nil, `{}`)
	adminElsewhere := pol("policies/admin", "ADMIN", 1, orgUnit("sub"), `{}`)
	for _, tc := range []struct {
		name     string
		policies []*ciapi.Policy
		want     string
	}{
		{"every_system_policy_agrees", []*ciapi.Policy{systemOther("root"), noUnit, nil, adminElsewhere, systemOther("root")}, rootOU},
		{"system_policies_disagree", []*ciapi.Policy{systemOther("root"), systemOther("sub"), systemOther("root")}, ""},
		{"no_system_policy_names_a_unit", []*ciapi.Policy{noUnit, adminElsewhere}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rootUnit(tc.policies); got != tc.want {
				t.Errorf("rootUnit = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTarget(t *testing.T) {
	const sub = "orgUnits/sub"
	for _, tc := range []struct {
		name          string
		q             *ciapi.PolicyQuery
		unit          string
		unconditional bool
	}{
		{"nil", nil, "", false},
		{"unit_field_and_clause", orgUnit("sub"), sub, true},
		// The REST reference spells the bound variable this way.
		{"other_variable_name", &ciapi.PolicyQuery{OrgUnit: sub, Query: "entity.org_units.exists(orgUnit,  orgUnit.org_unit_id == orgUnitId('sub'))"}, sub, true},
		{"field_and_clause_disagree", &ciapi.PolicyQuery{OrgUnit: rootOU, Query: unitClause("sub")}, rootOU, false},
		{"negated_unit", &ciapi.PolicyQuery{OrgUnit: sub, Query: "!" + unitClause("sub")}, sub, false},
		{"unparsed", &ciapi.PolicyQuery{OrgUnit: sub, Query: "true"}, sub, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if unit, unconditional := target(tc.q); unit != tc.unit || unconditional != tc.unconditional {
				t.Errorf("target = %q, %v; want %q, %v", unit, unconditional, tc.unit, tc.unconditional)
			}
		})
	}
}
