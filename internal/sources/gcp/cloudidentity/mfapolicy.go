package cloudidentity

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
)

// mfapolicy.go turns `settings/security.two_step_verification_enforcement`
// policies into mfa_policy records: one per policy, each saying whether
// 2-Step Verification is required, now, for the population it targets.
//
// # Each policy stands on its own (no gap-filling)
//
// The password half completes each policy from the ones ranked below it,
// because a password policy is a fragment of several fields. This setting
// has ONE field, enforcedFrom, so a policy of this type that omits it can
// only be how an administrator left that OU or group unenforced (Google
// publishes no sample body that says otherwise). Filling it from the root's
// enforcement would report an exempted OU as enforced: a pass earned by a
// guess. Each record is therefore judged on its own value. If the guess is
// wrong the error is a false failure, which an operator sees and can
// question; the other direction would be a silent pass.
//
// # Scheduled is not enforced
//
// The Admin console offers "turn on enforcement from date". A future
// enforcedFrom is a rollout that has not started, so it is false; the
// record turns true on the first run after the date.
//
// # The documented default, synthesized here and not for passwords
//
// When the listing has policies (so the API answered for this customer)
// but none of them is a 2SV enforcement policy, Google's reducer table
// gives the default for enforced_from as "Unset": not enforced. The plugin
// emits that answer as one account-scope record with defaulted naming the
// field. The password half emits nothing in the same situation, and the
// difference is deliberate. A missing password record can only leave a
// clause with nothing to examine. A missing MFA record is worse: the
// org-wide MFA slot also binds GitHub's source_control_org_policy, so with
// no Google record a passing GitHub org would stand in for a Workspace
// that never enforced 2SV. A defaulted false can fail the policy but never
// pass it. An empty listing is still no evidence of anything, and emits
// nothing.
//
// # What it cannot see
//
// The API returns no organizational-unit tree, so the plugin cannot tell
// the root OU from a sub-OU or list the OUs no policy names. If the only
// 2SV policies enforce it on some OUs or groups, the records say so and the
// remaining OUs, which fall back to Google's default (not enforced), are not
// represented. Answering for them needs the Admin SDK's OU listing, a second
// scope; until then docs/reference/sources.md states the limit.
//
// The same missing tree decides how a Google SYSTEM policy is treated. If
// Google returns a SYSTEM 2SV policy without enforcedFrom, it reads false
// even when an administrator's root-OU policy enforces 2SV for everyone,
// because the plugin cannot tell the root OU from a sub-OU and so cannot
// tell that the baseline governs nobody. That is a false failure, the
// direction this file chooses over a false pass. Whether Google returns
// such a policy at all is unverified; TestCloudIdentityLiveMFA logs it.
//
// Not read: the enrollment grace period, the allowed factor set and the
// other 2SV settings. They are separate setting types, mfa_policy has no
// field for them and no clause asks.

// EvidenceTypeMFAPolicy is the cross-vendor MFA requirement type.
const EvidenceTypeMFAPolicy = "mfa_policy"

// settingTypeTwoStepEnforcement is the 2SV enforcement setting type,
// matched exactly for the same reason as settingTypePassword.
const settingTypeTwoStepEnforcement = "settings/security.two_step_verification_enforcement"

// keyTwoFactorRequired is the mfa_policy field the org-wide MFA clause
// reads, and the one name `defaulted` may carry.
const keyTwoFactorRequired = "two_factor_required"

// defaultRecordSuffix names the synthesized default record under the
// customer resource, so two customers never share an ID.
const defaultRecordSuffix = "/two_step_verification_enforcement/default"

// mfaPolicyPayload is the mfa_policy shape Google can fill. precedence is
// set on per-policy records and omitted on the default one, which competes
// with nothing.
type mfaPolicyPayload struct {
	ID                string   `json:"id"`
	Provider          string   `json:"provider"`
	Scope             string   `json:"scope"`
	Precedence        int      `json:"precedence,omitempty"`
	TwoFactorRequired bool     `json:"two_factor_required"`
	Defaulted         []string `json:"defaulted,omitempty"`
}

// twoStepEnforcement is the decoded setting value. A pointer so absent and
// null both mean "not set".
type twoStepEnforcement struct {
	EnforcedFrom *string `json:"enforcedFrom"`
}

// enforcedAt reports whether the policy requires 2SV at now. A present
// enforcedFrom that is not an RFC 3339 timestamp is an error, never false:
// it is the one field, and guessing it would decide the verdict.
func (s twoStepEnforcement) enforcedAt(now time.Time) (bool, error) {
	// Absent, null and blank all mean "not set", which is Google's
	// documented "Unset": not enforced.
	if s.EnforcedFrom == nil || strings.TrimSpace(*s.EnforcedFrom) == "" {
		return false, nil
	}
	from, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*s.EnforcedFrom))
	if err != nil {
		return false, fmt.Errorf("%w: enforcedFrom %q is not an RFC 3339 timestamp", errDecodeMFA, *s.EnforcedFrom)
	}
	return !from.After(now), nil
}

// errDecodeMFA is the sentinel for an undecodable 2SV enforcement value.
var errDecodeMFA = fmt.Errorf("gcp.cloud_identity: undecodable %s value", settingTypeTwoStepEnforcement)

func decodeTwoStepEnforcement(raw []byte) (twoStepEnforcement, error) {
	var s twoStepEnforcement
	if len(raw) == 0 {
		return s, fmt.Errorf("%w: empty value", errDecodeMFA)
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return twoStepEnforcement{}, fmt.Errorf("%w: %w", errDecodeMFA, err)
	}
	return s, nil
}

// collectMFAPolicies builds the mfa_policy records from one listing.
func (p *Plugin) collectMFAPolicies(policies []*ciapi.Policy) ([]core.EvidenceRecord, error) {
	type matched struct {
		ranked rankedPolicy
		value  twoStepEnforcement
	}
	var ms []matched
	for _, pol := range policies {
		if pol == nil || pol.Setting == nil || pol.Setting.Type != settingTypeTwoStepEnforcement {
			continue
		}
		v, err := decodeTwoStepEnforcement(pol.Setting.Value)
		if err != nil {
			return nil, err
		}
		ms = append(ms, matched{
			ranked: rankedPolicy{
				id:        pol.Name,
				customer:  pol.Customer,
				system:    pol.Type == policyTypeSystem,
				sortOrder: querySortOrder(pol.PolicyQuery),
				scope:     queryScope(pol.PolicyQuery),
			},
			value: v,
		})
	}
	now := p.now()

	if len(ms) == 0 {
		return defaultMFARecord(policies, now)
	}

	ranked := make([]rankedPolicy, len(ms))
	values := make(map[string]twoStepEnforcement, len(ms))
	for i := range ms {
		ranked[i] = ms[i].ranked
		values[ms[i].ranked.id] = ms[i].value
	}
	rank(ranked)

	records := make([]core.EvidenceRecord, 0, len(ranked))
	for i := range ranked {
		enforced, err := values[ranked[i].id].enforcedAt(now)
		if err != nil {
			return nil, err
		}
		rec, err := mfaRecord(&mfaPolicyPayload{
			ID:                ranked[i].id,
			Provider:          providerGoogle,
			Scope:             ranked[i].scope,
			Precedence:        i + 1,
			TwoFactorRequired: enforced,
		}, ranked[i].customer, now)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

// defaultMFARecord emits Google's documented default when the listing
// answered for a customer but set no 2SV enforcement, and nothing when the
// listing was empty. See the file comment for why this half synthesizes
// and the password half does not.
func defaultMFARecord(policies []*ciapi.Policy, now time.Time) ([]core.EvidenceRecord, error) {
	customer := ""
	for _, pol := range policies {
		if pol != nil && strings.TrimSpace(pol.Customer) != "" {
			customer = strings.TrimSpace(pol.Customer)
			break
		}
	}
	if customer == "" {
		// No policy, or none naming its customer: nothing shows which
		// customer the API answered for, so there is nothing to say.
		return nil, nil
	}
	rec, err := mfaRecord(&mfaPolicyPayload{
		ID:                customer + defaultRecordSuffix,
		Provider:          providerGoogle,
		Scope:             scopeAccount,
		TwoFactorRequired: false,
		Defaulted:         []string{keyTwoFactorRequired},
	}, customer, now)
	if err != nil {
		return nil, err
	}
	return []core.EvidenceRecord{rec}, nil
}

func mfaRecord(payload *mfaPolicyPayload, customer string, now time.Time) (core.EvidenceRecord, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return core.EvidenceRecord{}, fmt.Errorf("gcp.cloud_identity: marshal mfa policy payload: %w", err)
	}
	return core.EvidenceRecord{
		Type:        EvidenceTypeMFAPolicy,
		ID:          payload.ID,
		Payload:     body,
		SourceID:    SourceID,
		CollectedAt: now,
		Scope:       recordScope(customer),
	}, nil
}
