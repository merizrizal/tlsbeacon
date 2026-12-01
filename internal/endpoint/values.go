package endpoint

import (
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Nanoseconds is an exact duration count in nanoseconds. It is produced only by
// parseDuration or by the create defaults. All arithmetic on it is exact; no
// floating-point value is used.
type Nanoseconds int64

// Field values name the non-host inputs and the fields that an edit changes.
const (
	FieldLabel        Field = "label"
	FieldPort         Field = "port"
	FieldTrustProfile Field = "trust profile"
	FieldTrustVersion Field = "trust version"
	FieldInterval     Field = "interval"
	FieldEnabled      Field = "enabled"
	FieldWarning      Field = "warning threshold"
	FieldCritical     Field = "critical threshold"
)

// Reasons for the value rules. The sequence continues from normalize.go.
const (
	ReasonInvalidUTF8 Reason = ReasonZoneInIdentity + iota + 1
	ReasonPortSyntax
	ReasonPortRange
	ReasonDurationSyntax
	ReasonDurationUnit
	ReasonDurationNotExact
	ReasonDurationOverflow
	ReasonNonPositive
	ReasonThresholdOrder
)

// Create defaults (S10 section 3.2). A day is exactly 24 hours.
const (
	defaultInterval Nanoseconds = 3600 * 1000000000
	defaultWarning  Nanoseconds = 30 * 86400 * 1000000000
	defaultCritical Nanoseconds = 7 * 86400 * 1000000000
)

// durationUnits maps the accepted unit suffixes, which are case-sensitive, to
// their length in nanoseconds.
var durationUnits = map[string]Nanoseconds{
	"ns": 1,
	"us": 1000,
	"ms": 1000000,
	"s":  1000000000,
	"m":  60000000000,
	"h":  3600000000000,
	"d":  86400000000000,
}

// Endpoint is one effective endpoint configuration. Only Create and Patch
// return one; the zero Endpoint is not a valid endpoint.
type Endpoint struct {
	label        string
	host         ConnectionHost
	port         uint16
	identity     ExpectedIdentity
	trustProfile string
	trustVersion string
	interval     Nanoseconds
	enabled      bool
	warning      Nanoseconds
	critical     Nanoseconds
}

// Label returns the label, with its exact bytes.
func (e Endpoint) Label() string { return e.label }

// ConnectionHost returns the validated connection host.
func (e Endpoint) ConnectionHost() ConnectionHost { return e.host }

// Port returns the TCP port, from 1 to 65535.
func (e Endpoint) Port() uint16 { return e.port }

// ExpectedIdentity returns the validated expected identity.
func (e Endpoint) ExpectedIdentity() ExpectedIdentity { return e.identity }

// TrustProfile returns the selected trust profile ID, opaque to this package.
func (e Endpoint) TrustProfile() string { return e.trustProfile }

// TrustVersion returns the selected immutable trust version, opaque to this package.
func (e Endpoint) TrustVersion() string { return e.trustVersion }

// Interval returns the effective check interval in nanoseconds.
func (e Endpoint) Interval() Nanoseconds { return e.interval }

// Enabled reports whether monitoring is enabled. It claims no running monitor.
func (e Endpoint) Enabled() bool { return e.enabled }

// Warning returns the effective warning threshold in nanoseconds.
func (e Endpoint) Warning() Nanoseconds { return e.warning }

// Critical returns the effective critical threshold in nanoseconds.
func (e Endpoint) Critical() Nanoseconds { return e.critical }

// CreateInput is the operator's raw input for a new endpoint. An optional field
// that is nil takes its create default.
type CreateInput struct {
	Label            string
	ConnectionHost   string
	Port             string
	ExpectedIdentity string
	TrustProfile     string
	TrustVersion     string
	Interval         *string
	Enabled          *bool
	Warning          *string
	Critical         *string
}

// PatchInput is a partial edit. A nil field is omitted and keeps its stored
// value, not its create default.
type PatchInput struct {
	Label            *string
	ConnectionHost   *string
	Port             *string
	ExpectedIdentity *string
	TrustProfile     *string
	TrustVersion     *string
	Interval         *string
	Enabled          *bool
	Warning          *string
	Critical         *string
}

// Outcome is the result of an edit.
type Outcome int

const (
	// OutcomeUnchanged means no canonical field changed. The edit needs no write.
	OutcomeUnchanged Outcome = iota + 1
	// OutcomeUpdated means at least one canonical field changed.
	OutcomeUpdated
)

// Decision describes what a patch changes. It is a pure result and performs no
// write.
type Decision struct {
	Outcome Outcome
	// ChangedFields lists the canonically changed fields in a fixed order. It is
	// nil when Outcome is OutcomeUnchanged.
	ChangedFields []Field
	// MonitoringIdentityChanged is true when the connection host, port, expected
	// identity or trust selection changed, including a return to an earlier value.
	MonitoringIdentityChanged bool
	// WriteRequired is true exactly when Outcome is OutcomeUpdated.
	WriteRequired bool
}

// Create validates a new endpoint and returns its effective values. On error it
// returns the zero Endpoint. It checks no uniqueness, generates no identifier,
// reads no clock and performs no write.
func Create(in CreateInput) (Endpoint, error) {
	label, err := parseText(FieldLabel, in.Label)
	if err != nil {
		return Endpoint{}, err
	}
	host, err := ParseConnectionHost(in.ConnectionHost)
	if err != nil {
		return Endpoint{}, err
	}
	port, err := parsePort(in.Port)
	if err != nil {
		return Endpoint{}, err
	}
	identity, err := ParseExpectedIdentity(in.ExpectedIdentity)
	if err != nil {
		return Endpoint{}, err
	}
	profile, err := parseText(FieldTrustProfile, in.TrustProfile)
	if err != nil {
		return Endpoint{}, err
	}
	version, err := parseText(FieldTrustVersion, in.TrustVersion)
	if err != nil {
		return Endpoint{}, err
	}
	interval := defaultInterval
	if in.Interval != nil {
		if interval, err = parseDuration(FieldInterval, *in.Interval); err != nil {
			return Endpoint{}, err
		}
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	warning := defaultWarning
	if in.Warning != nil {
		if warning, err = parseDuration(FieldWarning, *in.Warning); err != nil {
			return Endpoint{}, err
		}
	}
	critical := defaultCritical
	if in.Critical != nil {
		if critical, err = parseDuration(FieldCritical, *in.Critical); err != nil {
			return Endpoint{}, err
		}
	}
	if err := checkThresholds(warning, critical); err != nil {
		return Endpoint{}, err
	}
	return Endpoint{
		label:        label,
		host:         host,
		port:         port,
		identity:     identity,
		trustProfile: profile,
		trustVersion: version,
		interval:     interval,
		enabled:      enabled,
		warning:      warning,
		critical:     critical,
	}, nil
}

// Patch applies an edit to a stored endpoint and decides what it changes. Each
// canonical field is compared with the stored value. A canonically unchanged
// field keeps its stored display spelling. On any error, Patch returns the zero
// Endpoint and the zero Decision.
func Patch(stored Endpoint, in PatchInput) (Endpoint, Decision, error) {
	next := stored
	var changed []Field

	if in.Label != nil {
		label, err := parseText(FieldLabel, *in.Label)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if label != stored.label {
			next.label = label
			changed = append(changed, FieldLabel)
		}
	}
	if in.ConnectionHost != nil {
		host, err := ParseConnectionHost(*in.ConnectionHost)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if !sameHost(host, stored.host) {
			next.host = host
			changed = append(changed, FieldConnectionHost)
		}
	}
	if in.Port != nil {
		port, err := parsePort(*in.Port)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if port != stored.port {
			next.port = port
			changed = append(changed, FieldPort)
		}
	}
	if in.ExpectedIdentity != nil {
		identity, err := ParseExpectedIdentity(*in.ExpectedIdentity)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if !sameIdentity(identity, stored.identity) {
			next.identity = identity
			changed = append(changed, FieldExpectedIdentity)
		}
	}
	if in.TrustProfile != nil {
		profile, err := parseText(FieldTrustProfile, *in.TrustProfile)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if profile != stored.trustProfile {
			next.trustProfile = profile
			changed = append(changed, FieldTrustProfile)
		}
	}
	if in.TrustVersion != nil {
		version, err := parseText(FieldTrustVersion, *in.TrustVersion)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if version != stored.trustVersion {
			next.trustVersion = version
			changed = append(changed, FieldTrustVersion)
		}
	}
	if in.Interval != nil {
		interval, err := parseDuration(FieldInterval, *in.Interval)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if interval != stored.interval {
			next.interval = interval
			changed = append(changed, FieldInterval)
		}
	}
	if in.Enabled != nil && *in.Enabled != stored.enabled {
		next.enabled = *in.Enabled
		changed = append(changed, FieldEnabled)
	}
	if in.Warning != nil {
		warning, err := parseDuration(FieldWarning, *in.Warning)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if warning != stored.warning {
			next.warning = warning
			changed = append(changed, FieldWarning)
		}
	}
	if in.Critical != nil {
		critical, err := parseDuration(FieldCritical, *in.Critical)
		if err != nil {
			return Endpoint{}, Decision{}, err
		}
		if critical != stored.critical {
			next.critical = critical
			changed = append(changed, FieldCritical)
		}
	}
	// The threshold rule applies to the merged values, so a patch is checked
	// against the stored value of the other threshold.
	if err := checkThresholds(next.warning, next.critical); err != nil {
		return Endpoint{}, Decision{}, err
	}
	if len(changed) == 0 {
		return stored, Decision{Outcome: OutcomeUnchanged}, nil
	}
	return next, Decision{
		Outcome:                   OutcomeUpdated,
		ChangedFields:             changed,
		MonitoringIdentityChanged: monitoringIdentityChanged(changed),
		WriteRequired:             true,
	}, nil
}

// sameHost compares the canonical connection host: its text, kind and scope.
// Display spelling is not compared.
func sameHost(a, b ConnectionHost) bool {
	return a.canonical == b.canonical && a.kind == b.kind && a.zone == b.zone
}

// sameIdentity compares the canonical expected identity: its text and kind.
func sameIdentity(a, b ExpectedIdentity) bool {
	return a.canonical == b.canonical && a.kind == b.kind
}

// monitoringIdentityChanged reports whether a change of the given fields creates
// a new monitoring identity. Label, interval, thresholds and enabled state do not.
func monitoringIdentityChanged(changed []Field) bool {
	for _, f := range changed {
		switch f {
		case FieldConnectionHost, FieldPort, FieldExpectedIdentity, FieldTrustProfile, FieldTrustVersion:
			return true
		}
	}
	return false
}

// checkThresholds enforces 0 < critical < warning on effective values.
func checkThresholds(warning, critical Nanoseconds) error {
	if critical <= 0 {
		return newError(FieldCritical, nanosecondText(critical), ReasonNonPositive, "the critical threshold must be greater than zero")
	}
	if warning <= 0 {
		return newError(FieldWarning, nanosecondText(warning), ReasonNonPositive, "the warning threshold must be greater than zero")
	}
	if critical >= warning {
		return newError(FieldCritical, nanosecondText(critical), ReasonThresholdOrder, "the critical threshold must be shorter than the warning threshold")
	}
	return nil
}

func nanosecondText(n Nanoseconds) string {
	return strconv.FormatInt(int64(n), 10) + "ns"
}

// parseText checks a text input. The value keeps its exact bytes. It must be
// valid UTF-8 and must not be blank, meaning empty or only Unicode white space.
// Control characters are accepted because output is escaped on display.
func parseText(field Field, raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", newError(field, raw, ReasonInvalidUTF8, "enter text in valid UTF-8")
	}
	if strings.TrimFunc(raw, unicode.IsSpace) == "" {
		return "", newError(field, raw, ReasonEmpty, "enter a value that is not blank")
	}
	return raw, nil
}

// parsePort accepts only ASCII digits with no leading zero, in the range 1 to
// 65535.
func parsePort(raw string) (uint16, error) {
	if raw == "" {
		return 0, newError(FieldPort, raw, ReasonEmpty, "enter a TCP port from 1 to 65535")
	}
	if !isDecimal(raw) {
		return 0, newError(FieldPort, raw, ReasonPortSyntax, "use digits only, with no sign, space or decimal point")
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, newError(FieldPort, raw, ReasonPortSyntax, "leading zeros are not accepted")
	}
	v, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || v == 0 {
		return 0, newError(FieldPort, raw, ReasonPortRange, "enter a TCP port from 1 to 65535")
	}
	return uint16(v), nil
}

// parseDuration accepts exactly one decimal number followed by one unit, such as
// 90s or 1.5d. There is no sign, space, exponent or compound form. The result is
// exact: a value that is not a whole number of nanoseconds is rejected, not
// rounded. The result must be positive and must fit in an int64.
func parseDuration(field Field, raw string) (Nanoseconds, error) {
	if raw == "" {
		return 0, newError(field, raw, ReasonEmpty, "enter a duration such as 1h, 30m or 1.5d")
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= ' ' || c == 0x7f || c >= utf8.RuneSelf {
			return 0, newError(field, raw, ReasonDurationSyntax, "use one number and one unit, with no spaces, signs or exponents")
		}
	}
	split := 0
	for split < len(raw) && ('0' <= raw[split] && raw[split] <= '9' || raw[split] == '.') {
		split++
	}
	number, unit := raw[:split], raw[split:]
	if !validDecimal(number) {
		return 0, newError(field, raw, ReasonDurationSyntax, "write digits, optionally a decimal point and more digits, before the unit, such as 1.5h")
	}
	unitNs, ok := durationUnits[unit]
	if !ok {
		return 0, newError(field, raw, ReasonDurationUnit, "use exactly one unit: ns, us, ms, s, m, h or d; units are case-sensitive")
	}
	intPart, frac, _ := strings.Cut(number, ".")
	digits, _ := new(big.Int).SetString(intPart+frac, 10)
	numerator := new(big.Int).Mul(digits, big.NewInt(int64(unitNs)))
	scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(len(frac))), nil)
	quotient, remainder := new(big.Int).QuoRem(numerator, scale, new(big.Int))
	if remainder.Sign() != 0 {
		return 0, newError(field, raw, ReasonDurationNotExact, "the value is not a whole number of nanoseconds")
	}
	if !quotient.IsInt64() {
		return 0, newError(field, raw, ReasonDurationOverflow, "the value is too large for a nanosecond count")
	}
	if quotient.Sign() <= 0 {
		return 0, newError(field, raw, ReasonNonPositive, "the value must be greater than zero")
	}
	return Nanoseconds(quotient.Int64()), nil
}

// validDecimal reports whether s is digits, optionally followed by one decimal
// point and at least one digit. It has no sign and no exponent.
func validDecimal(s string) bool {
	intPart, frac, hasPoint := strings.Cut(s, ".")
	if !isDecimal(intPart) {
		return false
	}
	if !hasPoint {
		return true
	}
	return isDecimal(frac)
}
