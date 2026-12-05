package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// sampleText is a canonical policy with two rules and one metadata extension.
// TestDecodeAcceptsCanonicalSamples checks that it decodes to itself.
const sampleText = "policy format=1 classification=1\n" +
	"rule kind=allow prefix=10.0.0.0/8 ports=443-443 acks=private target=- zone=-\n" +
	"rule kind=deny prefix=192.0.2.0/24 ports=25-25 acks=- target=- zone=-\n" +
	"metadata-extension prefix=8.8.4.4/32\n"

// linkLocalText is a canonical policy with one scoped link-local allow rule.
const linkLocalText = "policy format=1 classification=1\n" +
	"rule kind=allow prefix=fe80::/10 ports=443-443 acks=link-local target=- zone=eth0\n"

func sha(text string) [32]byte { return sha256.Sum256([]byte(text)) }

// assertUnusable requires that a failed decode returned a policy that carries no
// text or digest and that Authorize rejects it, so it can never allow anything.
func assertUnusable(t *testing.T, p Policy) {
	t.Helper()
	if p.CanonicalText() != "" || p.Digest() != ([32]byte{}) {
		t.Errorf("failed decode returned a usable policy with text %q", p.CanonicalText())
	}
	if _, err := Authorize(p, mustAddr(t, "8.8.8.8"), "", 443); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("failed decode: Authorize want ErrInvalidPolicy, got %v", err)
	}
}

func TestDecodeAcceptsCanonicalSamples(t *testing.T) {
	for name, text := range map[string]string{
		"sample":     sampleText,
		"link-local": linkLocalText,
		"empty":      "policy format=1 classification=1\n",
	} {
		p, err := DecodePolicy(text, sha(text))
		if err != nil {
			t.Fatalf("%s: canonical text rejected: %v", name, err)
		}
		if p.CanonicalText() != text || p.Digest() != sha(text) {
			t.Errorf("%s: decoded policy does not reproduce its text and digest", name)
		}
	}
}

// roundTripRules are valid rules that cover every field the canonical text
// encodes: both kinds, prefixes of several classes, merged port ranges, every
// acknowledgment shape, targets and zones of several shapes.
func roundTripRules(t *testing.T) []Rule {
	t.Helper()
	specs := []struct {
		kind   RuleKind
		prefix string
		ports  []PortRange
		acks   ClassSet
		target string
		zone   string
	}{
		{RuleAllow, "0.0.0.0/0", ports443(), 0, "", ""},
		{RuleAllow, "0.0.0.0/0", []PortRange{{Lo: 1, Hi: 65535}}, allAcks, "", ""},
		{RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", ""},
		{RuleAllow, "10.0.0.0/24", []PortRange{{Lo: 80, Hi: 95}, {Lo: 96, Hi: 100}, {Lo: 443, Hi: 443}}, ClassPrivate, "10.0.0.5", ""},
		{RuleDeny, "10.0.0.0/8", ports443(), 0, "", ""},
		{RuleDeny, "10.0.0.5/32", ports443(), 0, "", ""},
		{RuleAllow, "169.254.0.0/16", ports443(), ClassLinkLocal, "", ""},
		{RuleAllow, "169.254.169.254/32", ports443(), ClassLinkLocal | ClassMetadata, "", ""},
		{RuleAllow, "8.8.0.0/16", ports443(), ClassMetadata, "", ""},
		{RuleAllow, "8.8.8.0/24", ports443(), 0, "8.8.8.8", ""},
		{RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "eth0"},
		{RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "eth1"},
		{RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", ""},
		{RuleDeny, "fe80::/10", ports443(), 0, "", "eth0"},
		{RuleDeny, "fe80::/10", ports443(), 0, "", ""},
		{RuleAllow, "fe80::/64", ports443(), ClassLinkLocal, "", "--"},
		{RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "a-"},
		{RuleAllow, "::/0", ports443(), allAcks, "2001:db8::1", ""},
		{RuleAllow, "2001:db8::/32", ports443(), ClassSpecialUse, "", ""},
		{RuleAllow, "fc00::/7", ports443(), ClassPrivate, "", ""},
		{RuleAllow, "::1/128", ports443(), ClassLoopback, "", ""},
		{RuleDeny, "8.8.4.4/32", ports443(), 0, "", ""},
		{RuleAllow, "100.64.0.0/10", ports443(), ClassSpecialUse, "", ""},
		{RuleAllow, "127.0.0.0/8", ports443(), ClassLoopback, "", ""},
	}
	out := make([]Rule, 0, len(specs))
	for _, s := range specs {
		out = append(out, mustRule(t, s.kind, s.prefix, s.ports, s.acks, s.target, s.zone))
	}
	return out
}

// roundTripPolicies builds every single rule, every pair, every aligned triple
// and the full set, each with three metadata-extension sets.
func roundTripPolicies(t *testing.T, rules []Rule) []Policy {
	t.Helper()
	extSets := [][]netip.Prefix{
		nil,
		{mustPrefix("8.8.4.4/32")},
		{mustPrefix("100.100.100.200/32"), mustPrefix("1.1.1.1/32")},
	}
	var out []Policy
	add := func(rs []Rule) {
		for _, exts := range extSets {
			out = append(out, mustPolicy(t, rs, exts...))
		}
	}
	add(nil)
	for i := range rules {
		add(rules[i : i+1])
	}
	for i := range rules {
		for j := i + 1; j < len(rules); j++ {
			add([]Rule{rules[i], rules[j]})
		}
	}
	for i := 0; i+3 <= len(rules); i += 3 {
		add(rules[i : i+3])
	}
	add(rules)
	return out
}

// TestDecodeRoundTripPreservesDecisions decodes the canonical text of every
// generated policy. The decoded policy must have the same text, digest and
// Authorize decision as the original for every generated candidate, not only the
// same text.
func TestDecodeRoundTripPreservesDecisions(t *testing.T) {
	policies := roundTripPolicies(t, roundTripRules(t))
	if len(policies) < 500 {
		t.Fatalf("generated only %d policies", len(policies))
	}
	t.Logf("round-tripped %d generated policies", len(policies))
	addrs := []string{"10.0.0.5", "10.1.2.3", "8.8.8.8", "8.8.4.4", "100.100.100.200",
		"169.254.1.1", "169.254.169.254", "127.0.0.1", "100.64.0.1", "fe80::1", "fe80::2",
		"2001:db8::1", "::1", "fd00::1", "::ffff:10.0.0.5"}
	scopes := []string{"", "eth0", "eth1", "-", "--"}
	ports := []uint16{443, 80, 65535}
	for n, p := range policies {
		text, digest := p.CanonicalText(), p.Digest()
		d, err := DecodePolicy(text, digest)
		if err != nil {
			t.Fatalf("policy %d: its own canonical text did not decode: %v\n%s", n, err, text)
		}
		if d.CanonicalText() != text || d.Digest() != digest || !Equivalent(d, p) {
			t.Fatalf("policy %d: decoded policy has different text or digest\n%s", n, text)
		}
		for _, a := range addrs {
			addr := mustAddr(t, a)
			for _, s := range scopes {
				for _, port := range ports {
					wantD, wantErr := Authorize(p, addr, s, port)
					gotD, gotErr := Authorize(d, addr, s, port)
					if wantD != gotD || fmt.Sprint(wantErr) != fmt.Sprint(gotErr) {
						t.Fatalf("policy %d, %s scope %q port %d: original %+v (%v), decoded %+v (%v)\n%s",
							n, a, s, port, wantD, wantErr, gotD, gotErr, text)
					}
				}
			}
		}
	}
}

// TestDecodeRejectsNonCanonicalText checks that every variant that is not the
// exact canonical form is rejected, and that the failure returns no usable policy.
func TestDecodeRejectsNonCanonicalText(t *testing.T) {
	const (
		header    = "policy format=1 classification=1"
		allowLine = "rule kind=allow prefix=10.0.0.0/8 ports=443-443 acks=private target=- zone=-"
		denyLine  = "rule kind=deny prefix=192.0.2.0/24 ports=25-25 acks=- target=- zone=-"
		extLine   = "metadata-extension prefix=8.8.4.4/32"
	)
	join := func(lines ...string) string { return strings.Join(lines, "\n") + "\n" }
	rep := func(s, old, repl string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("variant base lacks %q", old)
		}
		return strings.Replace(s, old, repl, 1)
	}
	if join(header, allowLine, denyLine, extLine) != sampleText {
		t.Fatal("sample text does not match its line parts")
	}
	sampleDigest := sha(sampleText)
	lsDigest := sha(linkLocalText)

	cases := []struct {
		name   string
		text   string
		digest [32]byte
		want   error
	}{
		{"no final newline", strings.TrimSuffix(sampleText, "\n"), sampleDigest, ErrInvalidEncoding},
		{"carriage return in header", rep(sampleText, header+"\n", header+"\r\n"), sampleDigest, ErrInvalidEncoding},
		{"byte order mark", "\uFEFF" + sampleText, sampleDigest, ErrInvalidEncoding},
		{"blank line after header", join(header, "", allowLine, denyLine, extLine), sampleDigest, ErrInvalidEncoding},
		{"blank line at end", sampleText + "\n", sampleDigest, ErrInvalidEncoding},
		{"leading space", " " + sampleText, sampleDigest, ErrInvalidEncoding},
		{"trailing space on a rule", rep(sampleText, "zone=-\n", "zone=- \n"), sampleDigest, ErrInvalidEncoding},
		{"space after header", rep(sampleText, header+"\n", header+" \n"), sampleDigest, ErrInvalidEncoding},
		{"fields out of order", rep(sampleText, "ports=443-443 acks=private", "acks=private ports=443-443"), sampleDigest, ErrInvalidEncoding},
		{"unsorted rule lines", join(header, denyLine, allowLine, extLine), sampleDigest, ErrInvalidEncoding},
		{"duplicate rule line", join(header, allowLine, allowLine, denyLine, extLine), sampleDigest, ErrInvalidEncoding},
		{"metadata line before a rule", join(header, extLine, allowLine, denyLine), sampleDigest, ErrInvalidEncoding},
		{"duplicate metadata line", join(header, allowLine, denyLine, extLine, extLine), sampleDigest, ErrInvalidEncoding},
		{"unknown line type", join(header, allowLine, denyLine, "garbage"), sampleDigest, ErrInvalidEncoding},
		{"unknown kind", rep(sampleText, "kind=allow", "kind=grant"), sampleDigest, ErrInvalidEncoding},
		{"unknown field name", rep(sampleText, "target=-", "tgt=-"), sampleDigest, ErrInvalidEncoding},
		{"unknown acknowledgment", rep(sampleText, "acks=private", "acks=bogus"), sampleDigest, ErrInvalidEncoding},
		{"public as acknowledgment", rep(sampleText, "acks=private", "acks=public"), sampleDigest, ErrInvalidEncoding},
		{"upper-case acknowledgment", rep(sampleText, "acks=private", "acks=PRIVATE"), sampleDigest, ErrInvalidEncoding},
		{"duplicate acknowledgment", rep(sampleText, "acks=private", "acks=private,private"), sampleDigest, ErrInvalidEncoding},
		{"unmerged port ranges", rep(sampleText, "ports=443-443", "ports=443-443,443-443"), sampleDigest, ErrInvalidEncoding},
		{"port with leading zero", rep(sampleText, "ports=443-443", "ports=0443-443"), sampleDigest, ErrInvalidEncoding},
		{"port zero", rep(sampleText, "ports=443-443", "ports=0-443"), sampleDigest, ErrInvalidEncoding},
		{"host bits set", rep(sampleText, "prefix=10.0.0.0/8", "prefix=10.0.0.1/8"), sampleDigest, ErrInvalidEncoding},
		{"zone on non-link-local prefix", rep(sampleText, "acks=private target=- zone=-", "acks=private target=- zone=eth0"), sampleDigest, ErrInvalidEncoding},
		{"target outside prefix", rep(sampleText, "acks=private target=- zone=-", "acks=private target=11.0.0.1 zone=-"), sampleDigest, ErrInvalidEncoding},
		{"deny with acknowledgment", rep(sampleText, "kind=deny prefix=192.0.2.0/24 ports=25-25 acks=-", "kind=deny prefix=192.0.2.0/24 ports=25-25 acks=private"), sampleDigest, ErrInvalidEncoding},
		{"ipv4-mapped prefix", join(header, "rule kind=allow prefix=::ffff:10.0.0.0/104 ports=443-443 acks=- target=- zone=-", extLine), sampleDigest, ErrInvalidEncoding},
		{"metadata extension not masked", rep(sampleText, "prefix=8.8.4.4/32", "prefix=8.8.4.4/16"), sampleDigest, ErrInvalidEncoding},
		{"upper-case ipv6 prefix", rep(linkLocalText, "prefix=fe80::/10", "prefix=FE80::/10"), lsDigest, ErrInvalidEncoding},
		{"ipv6 target with zone", rep(linkLocalText, "acks=link-local target=-", "acks=link-local target=fe80::1%eth0"), lsDigest, ErrInvalidEncoding},
		{"empty text", "", sampleDigest, ErrInvalidEncoding},
		{"newline only", "\n", sampleDigest, ErrInvalidEncoding},
		{"text longer than the bound", strings.Repeat("x", maxEncodingBytes+1), sampleDigest, ErrInvalidEncoding},
		{"stale classification version", rep(sampleText, "classification=1", "classification=0"), sampleDigest, ErrUnsupportedVersion},
		{"future format version", rep(sampleText, "format=1", "format=2"), sampleDigest, ErrUnsupportedVersion},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := DecodePolicy(c.text, c.digest)
			if !errors.Is(err, c.want) {
				t.Fatalf("error %v, want %v", err, c.want)
			}
			assertUnusable(t, p)
		})
	}
}

// TestDecodeVersionErrorNamesBothVersions checks that a stale or future header
// reports the stored and the supported versions and tells the operator to replace
// the policy.
func TestDecodeVersionErrorNamesBothVersions(t *testing.T) {
	cases := []struct {
		text string
		want []string
	}{
		{strings.Replace(sampleText, "classification=1", "classification=0", 1),
			[]string{"stored format=1 classification=0", "supported format=1 classification=1", "replace the policy"}},
		{strings.Replace(sampleText, "format=1", "format=2", 1),
			[]string{"stored format=2 classification=1", "supported format=1 classification=1", "replace the policy"}},
	}
	for _, c := range cases {
		_, err := DecodePolicy(c.text, sha(sampleText))
		if !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("error %v, want ErrUnsupportedVersion", err)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("error %q does not contain %q", err.Error(), w)
			}
		}
	}
}

// TestDecodeDigestMustMatch checks that a stored digest that differs from the
// rebuilt digest is rejected, even when the text is canonical.
func TestDecodeDigestMustMatch(t *testing.T) {
	wrong := sha(linkLocalText)
	p, err := DecodePolicy(sampleText, wrong)
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("error %v, want ErrDigestMismatch", err)
	}
	assertUnusable(t, p)

	flipped := sha(sampleText)
	flipped[0] ^= 0x01
	p, err = DecodePolicy(sampleText, flipped)
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("one-bit digest change: error %v, want ErrDigestMismatch", err)
	}
	assertUnusable(t, p)
}

// TestDecodeStoredZoneDashDecodesAsNoZone checks the documented consequence for a
// stored rule whose zone is "-": its text is byte-identical to a zoneless rule, so
// it decodes as a zoneless rule. It grants an unscoped candidate and no scope.
func TestDecodeStoredZoneDashDecodesAsNoZone(t *testing.T) {
	stored := "policy format=1 classification=1\n" +
		"rule kind=allow prefix=fe80::/10 ports=443-443 acks=link-local target=- zone=-\n"
	p, err := DecodePolicy(stored, sha(stored))
	if err != nil {
		t.Fatalf("stored zone - rule rejected: %v", err)
	}
	zoneless := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "")})
	if !Equivalent(p, zoneless) {
		t.Fatalf("stored zone - rule is not equivalent to the zoneless rule")
	}
	expectDecision(t, "stored zone - allows unscoped candidate", authorize(t, "dash", p, "fe80::1", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLinkLocal})
	expectDecision(t, "stored zone - grants no scope", authorize(t, "dash-scope", p, "fe80::1", "eth0", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassLinkLocal})
}

// FuzzDecodePolicy checks that the decoder never panics, that every failure
// returns no usable policy, and that every accepted input re-encodes to itself.
func FuzzDecodePolicy(f *testing.F) {
	for _, text := range []string{
		"policy format=1 classification=1\n",
		sampleText,
		linkLocalText,
	} {
		sum := sha(text)
		f.Add(text, sum[:])
	}
	f.Add(sampleText, make([]byte, 32))
	f.Fuzz(func(t *testing.T, text string, digest []byte) {
		if len(digest) != 32 {
			return
		}
		var d [32]byte
		copy(d[:], digest)
		p, err := DecodePolicy(text, d)
		if err != nil {
			assertUnusable(t, p)
			return
		}
		if p.CanonicalText() != text || p.Digest() != d {
			t.Fatalf("accepted text does not re-encode to itself: %q", text)
		}
		again, err := DecodePolicy(p.CanonicalText(), p.Digest())
		if err != nil || !Equivalent(again, p) {
			t.Fatalf("accepted policy does not decode from its own encoding: %v", err)
		}
	})
}
