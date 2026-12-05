// Package assessment interprets captured certificate evidence at one supplied instant.
//
// The package is pure: it performs no I/O, reads no clock and starts no goroutines. Remaining
// lifetime is an exact signed integer count of nanoseconds computed with math/big, so it never
// saturates, overflows or rounds for any X.509 date.
package assessment

import (
	"errors"
	"math/big"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
)

// LeafTime is the leaf certificate's validity interval at the assessment instant.
type LeafTime string

const (
	// LeafTimeValid means notBefore <= instant <= notAfter, inclusive at both ends.
	LeafTimeValid LeafTime = "valid"
	// LeafTimeNotYetValid means the instant is before notBefore, whatever its expiry band.
	LeafTimeNotYetValid LeafTime = "not_yet_valid"
	// LeafTimeExpired means the instant is after notAfter.
	LeafTimeExpired LeafTime = "expired"
)

// Expiry is the expiry band of the observed leaf at the assessment instant.
type Expiry string

const (
	ExpiryNormal   Expiry = "normal"
	ExpiryWarning  Expiry = "warning"
	ExpiryCritical Expiry = "critical"
	ExpiryExpired  Expiry = "expired"
)

// ErrInvalidThresholds reports a threshold pair that does not satisfy 0 < critical < warning.
var ErrInvalidThresholds = errors.New("assessment: thresholds must satisfy 0 < critical < warning")

// ErrUnsetThresholds reports a Thresholds value that was not built by NewThresholds or
// DefaultThresholds. Such a value is never classified silently with zero thresholds.
var ErrUnsetThresholds = errors.New("assessment: thresholds were not built by NewThresholds or DefaultThresholds")

const nanosPerSecond int64 = 1000000000

// Thresholds are exact expiry thresholds in nanoseconds with 0 < critical < warning.
type Thresholds struct {
	warning  endpoint.Nanoseconds
	critical endpoint.Nanoseconds
	set      bool
}

// NewThresholds returns validated exact thresholds. Zero, negative, equal and reversed pairs are
// rejected with ErrInvalidThresholds; nothing is rounded or defaulted.
func NewThresholds(warning, critical endpoint.Nanoseconds) (Thresholds, error) {
	if critical <= 0 || critical >= warning {
		return Thresholds{}, ErrInvalidThresholds
	}
	return Thresholds{warning: warning, critical: critical, set: true}, nil
}

// DefaultThresholds returns the approved defaults: warning 30 days and critical 7 days, where a
// day is exactly 24 hours.
func DefaultThresholds() Thresholds {
	return Thresholds{
		warning:  30 * 24 * 60 * 60 * 1000000000,
		critical: 7 * 24 * 60 * 60 * 1000000000,
		set:      true,
	}
}

// TimeAssessment is the independent time and expiry result for one leaf at one instant.
type TimeAssessment struct {
	LeafTime LeafTime
	Expiry   Expiry
	// RemainingNanoseconds is notAfter minus the instant in exact signed nanoseconds, written as
	// a decimal integer. It is negative after notAfter and is never rounded for display.
	RemainingNanoseconds string
}

// AssessTime classifies the leaf validity interval and the expiry band at instant at. Every
// result uses the single instant passed in; the function never reads the current time.
//
// Rules: valid exactly when notBefore <= at <= notAfter; not_yet_valid when at < notBefore;
// expired when at > notAfter. The expiry band is expired when at > notAfter, otherwise critical
// when remaining <= critical, otherwise warning when remaining <= warning, otherwise normal.
// These rules also apply to a reversed interval (notAfter before notBefore): not_yet_valid
// takes precedence when at < notBefore, and otherwise the leaf is expired when at > notAfter.
func AssessTime(notBefore, notAfter, at time.Time, th Thresholds) (TimeAssessment, error) {
	if !th.set {
		return TimeAssessment{}, ErrUnsetThresholds
	}
	remaining := remainingNanoseconds(notAfter, at)
	return TimeAssessment{
		LeafTime:             classifyLeafTime(notBefore, notAfter, at),
		Expiry:               classifyExpiry(notAfter, at, remaining, th),
		RemainingNanoseconds: remaining.String(),
	}, nil
}

func classifyLeafTime(notBefore, notAfter, at time.Time) LeafTime {
	if at.Before(notBefore) {
		return LeafTimeNotYetValid
	}
	if at.After(notAfter) {
		return LeafTimeExpired
	}
	return LeafTimeValid
}

func classifyExpiry(notAfter, at time.Time, remaining *big.Int, th Thresholds) Expiry {
	if at.After(notAfter) {
		return ExpiryExpired
	}
	if remaining.Cmp(big.NewInt(int64(th.critical))) <= 0 {
		return ExpiryCritical
	}
	if remaining.Cmp(big.NewInt(int64(th.warning))) <= 0 {
		return ExpiryWarning
	}
	return ExpiryNormal
}

// remainingNanoseconds returns notAfter - at exactly. Unix seconds and the nanosecond part are
// both integers, so the sum is exact for any time.Time and cannot saturate like time.Time.Sub.
func remainingNanoseconds(notAfter, at time.Time) *big.Int {
	remaining := big.NewInt(notAfter.Unix())
	remaining.Sub(remaining, big.NewInt(at.Unix()))
	remaining.Mul(remaining, big.NewInt(nanosPerSecond))
	return remaining.Add(remaining, big.NewInt(int64(notAfter.Nanosecond()-at.Nanosecond())))
}
