package assessment

import (
	"crypto/x509"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/testfixture"
)

// parsedValidity issues a leaf with the requested validity and returns its validity as an X.509
// parser reads it back. X.509 times are whole seconds, so boundary tests must use these values
// rather than the template values passed to the issuer.
func parsedValidity(t *testing.T, notBefore, notAfter time.Time) (time.Time, time.Time) {
	t.Helper()
	ca, err := testfixture.NewCA("assessment test CA")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	leaf, err := ca.Leaf(testfixture.LeafOptions{
		DNSNames:  []string{"assessment.test"},
		NotBefore: notBefore,
		NotAfter:  notAfter,
	})
	if err != nil {
		t.Fatalf("Leaf: %v", err)
	}
	cert, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert.NotBefore, cert.NotAfter
}

// timeCase is one exact expectation for AssessTime.
type timeCase struct {
	name      string
	at        time.Time
	leaf      LeafTime
	expiry    Expiry
	remaining string
}

func runTimeCases(t *testing.T, notBefore, notAfter time.Time, th Thresholds, cases []timeCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AssessTime(notBefore, notAfter, tc.at, th)
			if err != nil {
				t.Fatalf("AssessTime: %v", err)
			}
			want := TimeAssessment{LeafTime: tc.leaf, Expiry: tc.expiry, RemainingNanoseconds: tc.remaining}
			if got != want {
				t.Fatalf("AssessTime(at=%s) = %+v, want %+v", tc.at.Format(time.RFC3339Nano), got, want)
			}
		})
	}
}

func mustThresholds(t *testing.T, warning, critical endpoint.Nanoseconds) Thresholds {
	t.Helper()
	th, err := NewThresholds(warning, critical)
	if err != nil {
		t.Fatalf("NewThresholds(%d, %d): %v", warning, critical, err)
	}
	return th
}

// Validity 2026-01-01T00:00:00Z to 2027-01-01T00:00:00Z is 31536000 seconds, so its exact
// remaining value at notBefore is 31536000000000000 nanoseconds.
func TestNotBeforeBoundary(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"one nanosecond before notBefore is not yet valid", nb.Add(-time.Nanosecond), LeafTimeNotYetValid, ExpiryNormal, "31536000000000001"},
		{"exactly notBefore is valid", nb, LeafTimeValid, ExpiryNormal, "31536000000000000"},
		{"one nanosecond after notBefore is valid", nb.Add(time.Nanosecond), LeafTimeValid, ExpiryNormal, "31535999999999999"},
	})
}

func TestNotAfterBoundary(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"999999999 nanoseconds before notAfter is valid and critical", na.Add(-999999999 * time.Nanosecond), LeafTimeValid, ExpiryCritical, "999999999"},
		{"one nanosecond before notAfter is valid and critical", na.Add(-time.Nanosecond), LeafTimeValid, ExpiryCritical, "1"},
		{"exactly notAfter is valid and critical with zero remaining", na, LeafTimeValid, ExpiryCritical, "0"},
		{"one nanosecond after notAfter is expired", na.Add(time.Nanosecond), LeafTimeExpired, ExpiryExpired, "-1"},
	})
}

func TestDefaultExpiryThresholdBoundaries(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"exactly 30 days remaining is warning", na.Add(-30 * 24 * time.Hour), LeafTimeValid, ExpiryWarning, "2592000000000000"},
		{"one nanosecond above the warning threshold is normal", na.Add(-30*24*time.Hour - time.Nanosecond), LeafTimeValid, ExpiryNormal, "2592000000000001"},
		{"one nanosecond below the warning threshold is warning", na.Add(-30*24*time.Hour + time.Nanosecond), LeafTimeValid, ExpiryWarning, "2591999999999999"},
		{"exactly 7 days remaining is critical", na.Add(-7 * 24 * time.Hour), LeafTimeValid, ExpiryCritical, "604800000000000"},
		{"one nanosecond above the critical threshold is warning", na.Add(-7*24*time.Hour - time.Nanosecond), LeafTimeValid, ExpiryWarning, "604800000000001"},
		{"one nanosecond below the critical threshold is critical", na.Add(-7*24*time.Hour + time.Nanosecond), LeafTimeValid, ExpiryCritical, "604799999999999"},
	})
}

func TestCustomExpiryThresholdBoundaries(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	th := mustThresholds(t, 36*3600*1000000000, 12*3600*1000000000)
	runTimeCases(t, nb, na, th, []timeCase{
		{"custom exactly 36 hours remaining is warning", na.Add(-36 * time.Hour), LeafTimeValid, ExpiryWarning, "129600000000000"},
		{"custom one nanosecond above warning is normal", na.Add(-36*time.Hour - time.Nanosecond), LeafTimeValid, ExpiryNormal, "129600000000001"},
		{"custom one nanosecond below warning is warning", na.Add(-36*time.Hour + time.Nanosecond), LeafTimeValid, ExpiryWarning, "129599999999999"},
		{"custom exactly 12 hours remaining is critical", na.Add(-12 * time.Hour), LeafTimeValid, ExpiryCritical, "43200000000000"},
		{"custom one nanosecond above critical is warning", na.Add(-12*time.Hour - time.Nanosecond), LeafTimeValid, ExpiryWarning, "43200000000001"},
		{"custom one nanosecond below critical is critical", na.Add(-12*time.Hour + time.Nanosecond), LeafTimeValid, ExpiryCritical, "43199999999999"},
	})
}

func TestThresholdValidation(t *testing.T) {
	valid := []struct {
		name              string
		warning, critical endpoint.Nanoseconds
	}{
		{"defaults", 2592000000000000, 604800000000000},
		{"custom", 129600000000000, 43200000000000},
		{"one nanosecond apart", 2, 1},
	}
	for _, tc := range valid {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			if _, err := NewThresholds(tc.warning, tc.critical); err != nil {
				t.Fatalf("NewThresholds(%d, %d) error = %v, want nil", tc.warning, tc.critical, err)
			}
		})
	}

	invalid := []struct {
		name              string
		warning, critical endpoint.Nanoseconds
	}{
		{"critical zero", 2592000000000000, 0},
		{"critical negative", 2592000000000000, -1},
		{"both zero", 0, 0},
		{"warning zero with positive critical", 0, 1},
		{"both negative", -1, -2},
		{"equal", 604800000000000, 604800000000000},
		{"reversed", 604800000000000, 2592000000000000},
	}
	for _, tc := range invalid {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := NewThresholds(tc.warning, tc.critical)
			if !errors.Is(err, ErrInvalidThresholds) {
				t.Fatalf("NewThresholds(%d, %d) error = %v, want ErrInvalidThresholds", tc.warning, tc.critical, err)
			}
		})
	}

	t.Run("zero-value thresholds are not accepted silently", func(t *testing.T) {
		nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		na := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		if _, err := AssessTime(nb, na, nb, Thresholds{}); !errors.Is(err, ErrUnsetThresholds) {
			t.Fatalf("AssessTime with zero Thresholds error = %v, want ErrUnsetThresholds", err)
		}
	})
}

// Not-yet-valid is invalid whatever its expiry band. Its band can be normal, or even critical.
func TestNotYetValidStaysInvalidWhateverTheExpiryBand(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 12, 6, 0, 0, 0, 0, time.UTC))
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"distant expiry is not yet valid with normal band", time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), LeafTimeNotYetValid, ExpiryNormal, "31622400000000000"},
	})

	nb2, na2 := parsedValidity(t,
		time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	runTimeCases(t, nb2, na2, DefaultThresholds(), []timeCase{
		{"short lifetime is not yet valid with critical band", time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), LeafTimeNotYetValid, ExpiryCritical, "604800000000000"},
	})
}

// A leaf valid through year 9999 keeps an exact nanosecond remaining value. The instant carries
// a nanosecond part, so the expected value depends on nanosecond arithmetic, not only on seconds.
// Expected = (unix(9999-12-31T23:59:59Z) - unix(2026-12-05T00:00:00Z)) * 1e9 - 123456789, where
// unix(9999-12-31T23:59:59Z) = 253402300799 and unix(2026-12-05T00:00:00Z) = 1796428800.
func TestFarFutureLeafRemainingIsExact(t *testing.T) {
	nb, na := parsedValidity(t,
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"notAfter in year 9999 keeps exact remaining nanoseconds", time.Date(2026, 12, 5, 0, 0, 0, 123456789, time.UTC), LeafTimeValid, ExpiryNormal, "251605871998876543211"},
	})
}

// A leaf whose notAfter is long before the instant has a negative remaining value whose magnitude
// exceeds int64 nanoseconds. The test asserts that it really overflows int64, so it exercises
// the arbitrary-precision path rather than a value a time.Duration could hold.
func TestFarPastLeafRemainingExceedsInt64(t *testing.T) {
	// The fixture treats a zero time as "use the default window", and time.Date(1, 1, 1, ...) UTC
	// is exactly the zero time, so notBefore starts on 2 January to keep the requested validity.
	nb, na := parsedValidity(t,
		time.Date(1, 1, 2, 0, 0, 0, 0, time.UTC),
		time.Date(1, 6, 1, 0, 0, 0, 0, time.UTC))
	const want = "-63918979200000000000"
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"notAfter in year 1 gives a negative exact remaining value", time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), LeafTimeExpired, ExpiryExpired, want},
	})
	if _, err := strconv.ParseInt(want, 10, 64); err == nil {
		t.Fatalf("expected remaining %s fits int64; the case does not exercise overflow", want)
	}
}

// Reversed interval (notAfter before notBefore). No source states a rule. The recorded rule is:
// not_yet_valid when at < notBefore, otherwise expired when at > notAfter, with expiry computed
// from notAfter - at as usual.
func TestReversedIntervalRule(t *testing.T) {
	nb := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	na := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	runTimeCases(t, nb, na, DefaultThresholds(), []timeCase{
		{"before notBefore and after notAfter is not yet valid with expired band", time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), LeafTimeNotYetValid, ExpiryExpired, "-13046400000000000"},
		{"exactly notAfter is not yet valid with critical zero band", na, LeafTimeNotYetValid, ExpiryCritical, "0"},
		{"exactly notBefore is expired", nb, LeafTimeExpired, ExpiryExpired, "-31536000000000000"},
		{"after notBefore is expired", time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), LeafTimeExpired, ExpiryExpired, "-44582400000000000"},
	})
}
