package cloudidentity

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// setting.go decodes the value of a `settings/security.password` Setting.
//
// The API documents the value as an untyped object, and the Go client hands it
// over raw. Published responses show minimumLength as a number and
// expirationDuration as a Duration string ("0s", "2592000s"); Google documents
// neither encoding, so the decoders also take the other form.
//
// Anything else is an error, never a zero: max_age_days 0 means "observed: no
// expiry", which soc2.cc6.1.password_expiry_90d passes, so a decode bug would
// show up as a green tick.
//
// Every field is a pointer because the API returns only the fields a policy
// sets. reduce.go gives an omitted one Google's documented default.

// errDecode is the sentinel for a password setting field that did not decode.
var errDecode = errors.New("gcp.cloud_identity: undecodable settings/security.password value")

// passwordSetting is the decoded value. MaximumLength and
// EnforceRequirementsAtLogin have no password_policy.v2 field; they are decoded
// so that a change in their shape is noticed.
type passwordSetting struct {
	MinimumLength              *flexInt      `json:"minimumLength"`
	MaximumLength              *flexInt      `json:"maximumLength"`
	AllowedStrength            *string       `json:"allowedStrength"`
	AllowReuse                 *bool         `json:"allowReuse"`
	ExpirationDuration         *flexDuration `json:"expirationDuration"`
	EnforceRequirementsAtLogin *bool         `json:"enforceRequirementsAtLogin"`
}

// decodePasswordSetting decodes one Setting value. Unknown fields are ignored,
// so a new Google attribute does not break a run; a known field in an
// undecodable shape is an error.
func decodePasswordSetting(raw []byte) (passwordSetting, error) {
	var ps passwordSetting
	if len(raw) == 0 {
		return ps, fmt.Errorf("%w: empty value", errDecode)
	}
	if err := json.Unmarshal(raw, &ps); err != nil {
		return passwordSetting{}, err
	}
	return ps, nil
}

// flexInt is an integer decoded from a JSON number or, as the proto3 mapping
// writes int64, a JSON string.
type flexInt int64

// UnmarshalJSON accepts 8, "8" and 8.0. For a JSON null encoding/json leaves
// the *flexInt nil, so null and absent both mean "not set".
func (v *flexInt) UnmarshalJSON(b []byte) error {
	text := strings.TrimSpace(string(b))
	if text == nullLiteral {
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("%w: integer field: %s", errDecode, text)
		}
		text = strings.TrimSpace(s)
	}
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		*v = flexInt(n)
		return nil
	}
	// A whole-numbered float ("8.0") is the same integer; a fractional one
	// is not an integer at all and is rejected rather than truncated,
	// because truncating is how a wrong number gets signed into evidence.
	if f, err := strconv.ParseFloat(text, 64); err == nil && f == math.Trunc(f) && !math.IsInf(f, 0) {
		*v = flexInt(int64(f))
		return nil
	}
	return fmt.Errorf("%w: integer field: %s", errDecode, text)
}

// nullLiteral is the JSON null token, compared as raw bytes.
const nullLiteral = "null"

// secondsPerDay converts an expiry duration into the schema's days.
const secondsPerDay = 86400

// flexDuration is `expirationDuration`: a protobuf Duration string ("7776000s",
// "7776000.500s") or a bare number of seconds.
type flexDuration struct {
	// Seconds is float64 rather than int64 because the protobuf Duration
	// grammar allows up to nine fractional digits. Every real expiry is a
	// whole number of days, so the fraction only ever matters as something
	// not to silently discard.
	Seconds float64
}

// UnmarshalJSON accepts "7776000s", "7776000", 7776000 and 7776000.5.
func (d *flexDuration) UnmarshalJSON(b []byte) error {
	text := strings.TrimSpace(string(b))
	if text == nullLiteral {
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return fmt.Errorf("%w: expirationDuration: %s", errDecode, text)
		}
		// The trailing "s" is the Duration grammar's unit marker and is
		// the only unit it defines — there is no "7776000m" to mishandle.
		text = strings.TrimSuffix(strings.TrimSpace(s), "s")
	}
	secs, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) {
		return fmt.Errorf("%w: expirationDuration: %s", errDecode, strings.TrimSpace(string(b)))
	}
	if secs < 0 {
		return fmt.Errorf("%w: expirationDuration is negative: %s", errDecode, strings.TrimSpace(string(b)))
	}
	d.Seconds = secs
	return nil
}

// days converts the duration to whole days, ROUNDING UP.
//
// The direction is load-bearing, not a style choice. Truncation would map
// any sub-day expiry to 0, and 0 in password_policy.v2 does not mean
// "very short" — it means "no expiry", which the expiry clause passes.
// So truncating turns the strictest possible rotation policy into the
// weakest-looking one, and into a pass. Rounding up can only ever report
// an expiry slightly LONGER than the truth, which errs toward failing the
// 90-day clause: the recoverable direction.
//
// An exact zero stays zero, because there it really is Google's
// "passwords never expire".
func (d flexDuration) days() int64 {
	if d.Seconds <= 0 {
		return 0
	}
	return int64(math.Ceil(d.Seconds / secondsPerDay))
}
