package cloudidentity

import (
	"reflect"
	"testing"

	ciapi "google.golang.org/api/cloudidentity/v1"
	"google.golang.org/api/googleapi"
)

// reduce_test.go covers the order, the scope and how a password value becomes
// record fields. governing_test.go covers which policies become records.

// pol builds one Policy resource. value is the raw setting JSON, so a
// test can express "this policy sets only minimumLength" literally,
// as the API returns it.
func pol(name, typ string, sortOrder float64, q *ciapi.PolicyQuery, value string) *ciapi.Policy {
	if q == nil {
		q = &ciapi.PolicyQuery{}
	}
	q.SortOrder = sortOrder
	return &ciapi.Policy{
		Name:        name,
		Customer:    "customers/C03abc123",
		Type:        typ,
		PolicyQuery: q,
		Setting:     &ciapi.Setting{Type: settingTypePassword, Value: googleapi.RawMessage(value)},
	}
}

// orgUnit targets everyone in a unit, the way Google writes it.
func orgUnit(id string) *ciapi.PolicyQuery { return unitQuery(id, "") }

// unitQuery targets a unit with a further condition.
func unitQuery(id, condition string) *ciapi.PolicyQuery {
	return &ciapi.PolicyQuery{OrgUnit: "orgUnits/" + id, Query: unitClause(id) + condition}
}

func unitClause(id string) string {
	return "entity.org_units.exists(org_unit, org_unit.org_unit_id == orgUnitId('" + id + "'))"
}

func groupClause(id string) string {
	return "entity.groups.exists(group, group.group_id == groupId('" + id + "'))"
}

func group(id string) *ciapi.PolicyQuery {
	q := unitQuery("root", " && "+groupClause(id))
	q.Group = "groups/" + id
	return q
}

// TestRank_HighestSortOrderWinsWhateverTheType pins the direction of the
// inversion: Google's highest sortOrder wins, the schema's precedence 1 wins.
// If it flips, every record reports the weakest policy as the governing one.
// Google documents no other factor, so a SYSTEM policy with a higher sortOrder
// outranks an administrator's.
func TestRank_HighestSortOrderWinsWhateverTheType(t *testing.T) {
	ranked, err := matchPasswordPolicies([]*ciapi.Policy{
		pol("policies/low", "ADMIN", 1, orgUnit("a"), `{}`),
		pol("policies/system", "SYSTEM", 102, nil, `{}`),
		pol("policies/high", "ADMIN", 300, group("eng"), `{}`),
		pol("policies/mid", "ADMIN", 20, orgUnit("b"), `{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(ranked))
	for i := range ranked {
		got = append(got, ranked[i].id)
	}
	want := []string{"policies/high", "policies/system", "policies/mid", "policies/low"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rank order = %v, want %v", got, want)
	}
}

// Two policies with an identical sortOrder must not reorder between runs
// — envelope bytes are signed, so unstable ordering is churn an auditor
// has to explain.
func TestRank_TiesBreakDeterministically(t *testing.T) {
	build := func() []string {
		ranked, err := matchPasswordPolicies([]*ciapi.Policy{
			pol("policies/zzz", "ADMIN", 5, orgUnit("a"), `{}`),
			pol("policies/aaa", "ADMIN", 5, orgUnit("b"), `{}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		return []string{ranked[0].id, ranked[1].id}
	}
	first, second := build(), build()
	if !reflect.DeepEqual(first, second) || first[0] != "policies/aaa" {
		t.Errorf("tie-break unstable or wrong: %v then %v", first, second)
	}
}

// TestMatch_ClientSideFilterKeepsOnlyThePasswordSetting: the listing
// carries every setting type the customer has (gmail.*, drive.*, …)
// because no server-side filter is used. Anything that is not the
// password setting must be dropped without being decoded — decoding a
// gmail setting as a password one would error the run.
func TestMatch_ClientSideFilterKeepsOnlyThePasswordSetting(t *testing.T) {
	other := &ciapi.Policy{
		Name:        "policies/gmail",
		PolicyQuery: &ciapi.PolicyQuery{},
		Setting: &ciapi.Setting{
			Type:  "settings/gmail.service_status",
			Value: googleapi.RawMessage(`{"serviceState":"ENABLED"}`),
		},
	}
	ranked, err := matchPasswordPolicies([]*ciapi.Policy{
		other,
		{Name: "policies/nil_setting"},
		nil,
		pol("policies/pw", "ADMIN", 1, nil, `{"minimumLength":12}`),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ranked) != 1 || ranked[0].id != "policies/pw" {
		t.Fatalf("matched %+v; want only policies/pw", ranked)
	}
}

func TestQueryScope(t *testing.T) {
	cases := []struct {
		name string
		q    *ciapi.PolicyQuery
		want string
	}{
		{"nil_query_governs_the_customer", nil, scopeAccount},
		{"empty_query_governs_the_customer", &ciapi.PolicyQuery{}, scopeAccount},
		{"org_unit", orgUnit("eng"), scopeOrgUnit},
		// Google sets BOTH helper fields when a query names a group inside
		// an org unit. The narrower population is the one the record
		// describes, so group wins.
		{"group_inside_an_org_unit_is_a_group", group("contractors"), scopeGroup},
		// The helper fields stay empty for a query with several values; none
		// of these governs the whole account.
		{"several_groups", unitQuery("root", " && ("+groupClause("a")+" || "+groupClause("b")+")"), scopeGroup},
		{"negated_group", unitQuery("root", " && !"+groupClause("a")), scopeOrgUnit},
		{"several_units", &ciapi.PolicyQuery{Query: unitClause("a") + " || " + unitClause("b")}, scopeOrgUnit},
		{"license_only", &ciapi.PolicyQuery{Query: licenseClause}, scopeGroup},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := queryScope(tc.q); got != tc.want {
				t.Errorf("queryScope = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestResolve_EmptyPolicyIsEveryDocumentedDefaultMarked: Google returns only explicitly-set values and its own
// contract defines an omission as "the default applies", so the value is
// reported — and every one of them is named in `defaulted` so an auditor
// reads the value AND where it came from.
func TestResolve_EmptyPolicyIsEveryDocumentedDefaultMarked(t *testing.T) {
	ranked, err := matchPasswordPolicies([]*ciapi.Policy{pol("policies/only", "ADMIN", 1, nil, `{}`)})
	if err != nil {
		t.Fatal(err)
	}
	eff := resolve(&ranked[0].setting)
	if eff.minLength != defaultMinimumLength {
		t.Errorf("min_length = %d, want %d", eff.minLength, defaultMinimumLength)
	}
	if eff.maxAgeDays != defaultExpirationDays {
		t.Errorf("max_age_days = %d, want %d", eff.maxAgeDays, defaultExpirationDays)
	}
	// allowReuse defaults to false, and the schema states the CONTROL
	// rather than the permission — so the default is "reuse IS prevented".
	if !eff.reusePrevented {
		t.Error("reuse_prevented = false, want true (allowReuse defaults false → reuse prevented)")
	}
	if eff.passwordStrength != strengthStrong || !eff.strengthKnown {
		t.Errorf("password_strength = %q/%v, want strong/true", eff.passwordStrength, eff.strengthKnown)
	}
	want := []string{attrMinLength, attrMaxAgeDays, attrReuse, attrComplexity}
	if !reflect.DeepEqual(eff.defaulted, want) {
		t.Errorf("defaulted = %v, want %v", eff.defaulted, want)
	}
}

// An explicitly-set field is never marked defaulted — the marker's only
// job is to separate "the administrator chose this" from "nobody chose
// and Google's default is in force", and a marker that fires on both says
// nothing.
func TestResolve_ExplicitValuesAreNotMarkedDefaulted(t *testing.T) {
	ranked, err := matchPasswordPolicies([]*ciapi.Policy{
		pol("policies/only", "ADMIN", 1, nil,
			`{"minimumLength":14,"expirationDuration":"7776000s","allowReuse":false,"allowedStrength":"STRONG"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	eff := resolve(&ranked[0].setting)
	if len(eff.defaulted) != 0 {
		t.Errorf("defaulted = %v, want empty", eff.defaulted)
	}
	if eff.minLength != 14 || eff.maxAgeDays != 90 || !eff.reusePrevented || eff.passwordStrength != strengthStrong {
		t.Errorf("effective = %+v; want 14/90/prevented/strong", eff)
	}
}

// An allowedStrength this plugin does not recognize — a new enum arm, or
// ALLOWED_STRENGTH_UNSPECIFIED — must report "cannot answer" rather than
// guessing `strong` (a green tick on an unread value) or erroring (a
// customer's CI broken because Google extended an enum). And it must NOT
// be marked defaulted: nothing defaulted, the value was simply unreadable.
func TestMapStrength_UnknownArmIsNotAnAnswerAndNotADefault(t *testing.T) {
	ranked, err := matchPasswordPolicies([]*ciapi.Policy{
		pol("policies/only", "ADMIN", 1, nil, `{"allowedStrength":"ALLOWED_STRENGTH_UNSPECIFIED"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	eff := resolve(&ranked[0].setting)
	if eff.strengthKnown || eff.passwordStrength != "" {
		t.Errorf("strength = %q/%v, want unknown", eff.passwordStrength, eff.strengthKnown)
	}
	for _, a := range eff.defaulted {
		if a == attrComplexity {
			t.Error("complexity marked defaulted; it was unreadable, not defaulted")
		}
	}
}

func TestMapStrength_IsCaseInsensitive(t *testing.T) {
	for _, in := range []string{"STRONG", "strong", " Strong "} {
		if got, ok := mapStrength(in); !ok || got != strengthStrong {
			t.Errorf("mapStrength(%q) = %q/%v", in, got, ok)
		}
	}
	if got, ok := mapStrength(googleStrengthWeak); !ok || got != strengthWeak {
		t.Errorf("mapStrength(WEAK) = %q/%v", got, ok)
	}
}

// A decode failure anywhere in the listing stops the whole match: the
// alternative is emitting the policies that did decode and silently
// dropping the one that did not, which reports a partial estate as a
// complete one.
func TestMatch_PropagatesADecodeFailure(t *testing.T) {
	_, err := matchPasswordPolicies([]*ciapi.Policy{
		pol("policies/ok", "ADMIN", 2, nil, `{"minimumLength":12}`),
		pol("policies/bad", "ADMIN", 1, nil, `{"expirationDuration":"90d"}`),
	})
	if err == nil {
		t.Fatal("matchPasswordPolicies succeeded; want the decode error to propagate")
	}
}
