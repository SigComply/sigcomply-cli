package cloudidentity

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	ciapi "google.golang.org/api/cloudidentity/v1"

	"github.com/sigcomply/sigcomply-cli/internal/core"
	"github.com/sigcomply/sigcomply-cli/internal/sources"
)

// mfapolicy.go turns `settings/security.two_step_verification_enforcement`
// policies into mfa_policy records, each saying whether 2-Step Verification is
// required, now, for the people the policy governs (reduce.go).
//
// Whoever no policy covers has Google's documented default, "Unset": not
// enforced. collectMFAPolicies adds one account-scope record for them, with
// `defaulted` naming the field. Without it, Google's own admins-only policy
// would pass for the whole company, and in the slot this type shares with
// source_control_org_policy a passing GitHub organization would stand in for a
// Workspace that never enforced 2SV. The record can fail the policy, never
// pass it.
//
// When the root unit is unknown (rootUnit) and some policy covers a whole org
// unit, that unit may be the root. If every policy enforces 2SV, the verdict
// depends on it, so collection fails with an error; otherwise the default
// record is left out, because the policy fails without it.
//
// The enrollment grace period, the allowed factors and the other 2SV settings
// are separate setting types that no clause asks about; they are not read.

// EvidenceTypeMFAPolicy is the cross-vendor MFA requirement type.
const EvidenceTypeMFAPolicy = "mfa_policy"

// settingTypeTwoStepEnforcement is the 2SV enforcement setting type, matched
// exactly.
const settingTypeTwoStepEnforcement = "settings/security.two_step_verification_enforcement"

// keyTwoFactorRequired is the mfa_policy field the org-wide MFA clause
// reads, and the one name `defaulted` may carry.
const keyTwoFactorRequired = "two_factor_required"

// defaultRecordSuffix names the synthesized default record under the
// customer resource, so two customers never share an ID.
const defaultRecordSuffix = "/two_step_verification_enforcement/default"

// mfaPolicyPayload is the mfa_policy shape Google can fill. precedence is set
// on per-policy records only: the default record is no policy, and applies
// where none does.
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
	// Google stores enforcement turned off as the 1970 epoch, and a future
	// date is a rollout that has not started.
	return from.After(time.Unix(0, 0)) && !from.After(now), nil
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
	now := p.now()
	ranked, err := matchPolicies(policies, settingTypeTwoStepEnforcement, func(raw []byte) (bool, error) {
		v, err := decodeTwoStepEnforcement(raw)
		if err != nil {
			return false, err
		}
		return v.enforcedAt(now)
	})
	if err != nil {
		return nil, err
	}

	root := rootUnit(policies)
	if root == "" && dependsOnRoot(ranked) {
		return nil, sources.Permanent(errors.New("gcp.cloud_identity: the policies do not show which unit is the top-level organizational unit, " +
			"so whether 2-Step Verification is enforced for everyone is unknown: check it in the Google Admin console"))
	}

	records := make([]core.EvidenceRecord, 0, len(ranked)+1)
	for i := range ranked {
		rec, err := mfaRecord(&mfaPolicyPayload{
			ID:                ranked[i].id,
			Provider:          providerGoogle,
			Scope:             ranked[i].scope,
			Precedence:        i + 1,
			TwoFactorRequired: ranked[i].setting,
		}, ranked[i].customer, now)
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	// Without a customer (an empty listing) nothing shows whom the API
	// answered for, so there is nothing to say.
	if customer := listingCustomer(policies); customer != "" && defaultApplies(ranked, root) {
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
		records = append(records, rec)
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	return records, nil
}

// dependsOnRoot reports whether the verdict hangs on which unit is the
// root: every policy enforces, and one covers a whole unit that may or may not
// be the root. If one does not enforce, or all are conditional, someone is
// unenforced whatever the root is.
func dependsOnRoot(ranked []rankedPolicy[bool]) bool {
	covers := false
	for i := range ranked {
		if !ranked[i].setting {
			return false
		}
		covers = covers || ranked[i].unconditional
	}
	return covers
}

// defaultApplies reports whether Google's default governs someone: no policy
// covers the root unit. With the root unknown, any policy that covers a whole
// unit might.
func defaultApplies(ranked []rankedPolicy[bool], root string) bool {
	for i := range ranked {
		if ranked[i].unconditional && (root == "" || ranked[i].unit == root) {
			return false
		}
	}
	return true
}

// listingCustomer returns the "customers/{id}" the listing answered for.
func listingCustomer(policies []*ciapi.Policy) string {
	for _, p := range policies {
		if p != nil && strings.TrimSpace(p.Customer) != "" {
			return strings.TrimSpace(p.Customer)
		}
	}
	return ""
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
