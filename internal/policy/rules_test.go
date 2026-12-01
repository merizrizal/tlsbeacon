package policy

import (
	"crypto/sha256"
	"errors"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	docBegin = "<!-- BEGIN CLASSIFICATION TABLE -->"
	docEnd   = "<!-- END CLASSIFICATION TABLE -->"

	allAcks = ClassPrivate | ClassLoopback | ClassLinkLocal | ClassSpecialUse | ClassMetadata
)

func ports443() []PortRange {
	return []PortRange{{Lo: 443, Hi: 443}}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return a
}

func mustRule(t *testing.T, kind RuleKind, prefix string, ports []PortRange, acks ClassSet, target, zone string) Rule {
	t.Helper()
	var tgt netip.Addr
	if target != "" {
		tgt = mustAddr(t, target)
	}
	r, err := NewRule(kind, mustPrefix(prefix), ports, acks, tgt, zone)
	if err != nil {
		t.Fatalf("NewRule(%v, %s): %v", kind, prefix, err)
	}
	return r
}

func mustPolicy(t *testing.T, rules []Rule, exts ...netip.Prefix) Policy {
	t.Helper()
	p, err := NewPolicy(rules, exts)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	return p
}

func authorize(t *testing.T, label string, p Policy, addr, zone string, port uint16) Decision {
	t.Helper()
	d, err := Authorize(p, mustAddr(t, addr), zone, port)
	if err != nil {
		t.Fatalf("%s: Authorize(%s, zone %q, port %d): unexpected error: %v", label, addr, zone, port, err)
	}
	return d
}

type want struct {
	allowed bool
	reason  Reason
	index   int
	classes ClassSet
}

func expectDecision(t *testing.T, label string, got Decision, w want) {
	t.Helper()
	if got.Allowed != w.allowed || got.Reason != w.reason || got.RuleIndex != w.index || got.Classes != w.classes {
		t.Errorf("%s: got {allowed:%v reason:%s index:%d classes:%s}, want {allowed:%v reason:%s index:%d classes:%s}",
			label, got.Allowed, got.Reason, got.RuleIndex, got.Classes,
			w.allowed, w.reason, w.index, w.classes)
	}
}

func expectInvalidCandidate(t *testing.T, label string, p Policy, addr, zone string, port uint16) {
	t.Helper()
	_, err := Authorize(p, mustAddr(t, addr), zone, port)
	if !errors.Is(err, ErrInvalidCandidate) {
		t.Errorf("%s: want ErrInvalidCandidate, got %v", label, err)
	}
}

// TestClassificationOverlapsAreOnlyDocumentedExclusions checks that table entries
// overlap only where an entry lists the inner prefix as an exclusion.
func TestClassificationOverlapsAreOnlyDocumentedExclusions(t *testing.T) {
	table := ClassificationTable()
	overlaps := 0
	for i := range table {
		for j := i + 1; j < len(table); j++ {
			if !table[i].Prefix.Overlaps(table[j].Prefix) {
				continue
			}
			overlaps++
			outer, inner := table[i], table[j]
			if inner.Prefix.Bits() < outer.Prefix.Bits() {
				outer, inner = inner, outer
			}
			if !(outer.Prefix.Bits() <= inner.Prefix.Bits() && outer.Prefix.Contains(inner.Prefix.Addr())) {
				t.Errorf("%s and %s overlap without containment", outer.Prefix, inner.Prefix)
				continue
			}
			excluded := false
			for _, e := range outer.Except {
				if e == inner.Prefix {
					excluded = true
				}
			}
			if !excluded {
				t.Errorf("%s lies inside %s but is not a documented exclusion", inner.Prefix, outer.Prefix)
			}
		}
	}
	if overlaps != 1 {
		t.Errorf("found %d overlapping pairs, want exactly the ::1/128 exclusion inside ::/96", overlaps)
	}
}

type probe struct {
	addr    string
	classes ClassSet
	invalid bool
}

// TestClassificationBoundaries checks the first, last, and neighbouring addresses
// of every table entry. Expected classes are literal values from the table.
func TestClassificationBoundaries(t *testing.T) {
	empty := mustPolicy(t, nil)
	cases := []struct {
		entry  string
		probes []probe
	}{
		{"0.0.0.0/8", []probe{
			{"0.0.0.0", 0, true},
			{"0.0.0.1", ClassSpecialUse, false},
			{"0.255.255.255", ClassSpecialUse, false},
			{"1.0.0.0", ClassPublic, false},
		}},
		{"10.0.0.0/8", []probe{
			{"9.255.255.255", ClassPublic, false},
			{"10.0.0.0", ClassPrivate, false},
			{"10.255.255.255", ClassPrivate, false},
			{"11.0.0.0", ClassPublic, false},
		}},
		{"100.64.0.0/10", []probe{
			{"100.63.255.255", ClassPublic, false},
			{"100.64.0.0", ClassSpecialUse, false},
			{"100.127.255.255", ClassSpecialUse, false},
			{"100.128.0.0", ClassPublic, false},
		}},
		{"127.0.0.0/8", []probe{
			{"126.255.255.255", ClassPublic, false},
			{"127.0.0.0", ClassLoopback, false},
			{"127.255.255.255", ClassLoopback, false},
			{"128.0.0.0", ClassPublic, false},
		}},
		{"169.254.0.0/16", []probe{
			{"169.253.255.255", ClassPublic, false},
			{"169.254.0.0", ClassLinkLocal, false},
			{"169.254.255.255", ClassLinkLocal, false},
			{"169.255.0.0", ClassPublic, false},
		}},
		{"172.16.0.0/12", []probe{
			{"172.15.255.255", ClassPublic, false},
			{"172.16.0.0", ClassPrivate, false},
			{"172.31.255.255", ClassPrivate, false},
			{"172.32.0.0", ClassPublic, false},
		}},
		{"192.0.0.0/24", []probe{
			{"191.255.255.255", ClassPublic, false},
			{"192.0.0.0", ClassSpecialUse, false},
			{"192.0.0.255", ClassSpecialUse, false},
			{"192.0.1.0", ClassPublic, false},
		}},
		{"192.0.2.0/24", []probe{
			{"192.0.1.255", ClassPublic, false},
			{"192.0.2.0", ClassSpecialUse, false},
			{"192.0.2.255", ClassSpecialUse, false},
			{"192.0.3.0", ClassPublic, false},
		}},
		{"192.88.99.0/24", []probe{
			{"192.88.98.255", ClassPublic, false},
			{"192.88.99.0", ClassSpecialUse, false},
			{"192.88.99.255", ClassSpecialUse, false},
			{"192.88.100.0", ClassPublic, false},
		}},
		{"192.168.0.0/16", []probe{
			{"192.167.255.255", ClassPublic, false},
			{"192.168.0.0", ClassPrivate, false},
			{"192.168.255.255", ClassPrivate, false},
			{"192.169.0.0", ClassPublic, false},
		}},
		{"198.18.0.0/15", []probe{
			{"198.17.255.255", ClassPublic, false},
			{"198.18.0.0", ClassSpecialUse, false},
			{"198.19.255.255", ClassSpecialUse, false},
			{"198.20.0.0", ClassPublic, false},
		}},
		{"198.51.100.0/24", []probe{
			{"198.51.99.255", ClassPublic, false},
			{"198.51.100.0", ClassSpecialUse, false},
			{"198.51.100.255", ClassSpecialUse, false},
			{"198.51.101.0", ClassPublic, false},
		}},
		{"203.0.113.0/24", []probe{
			{"203.0.112.255", ClassPublic, false},
			{"203.0.113.0", ClassSpecialUse, false},
			{"203.0.113.255", ClassSpecialUse, false},
			{"203.0.114.0", ClassPublic, false},
		}},
		{"240.0.0.0/4", []probe{
			{"239.255.255.255", 0, true},
			{"240.0.0.0", ClassSpecialUse, false},
			{"255.255.255.254", ClassSpecialUse, false},
			{"255.255.255.255", 0, true},
		}},
		{"::1/128", []probe{
			{"::", 0, true},
			{"::1", ClassLoopback, false},
			{"::2", ClassSpecialUse, false},
		}},
		{"::/96 excluding ::/128 and ::1/128", []probe{
			{"::", 0, true},
			{"::2", ClassSpecialUse, false},
			{"::ffff:ffff", ClassSpecialUse, false},
			{"::1:0:0", ClassPublic, false},
		}},
		{"64:ff9b::/96", []probe{
			{"64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"64:ff9b::", ClassSpecialUse, false},
			{"64:ff9b::ffff:ffff", ClassSpecialUse, false},
			{"64:ff9b::1:0:0", ClassPublic, false},
		}},
		{"64:ff9b:1::/48", []probe{
			{"64:ff9b:0:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"64:ff9b:1::", ClassSpecialUse, false},
			{"64:ff9b:1:ffff:ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"64:ff9b:2::", ClassPublic, false},
		}},
		{"100::/64", []probe{
			{"0:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"100::", ClassSpecialUse, false},
			{"100::ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"100:0:0:1::", ClassPublic, false},
		}},
		{"2001::/23", []probe{
			{"2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"2001::", ClassSpecialUse, false},
			{"2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"2001:200::", ClassPublic, false},
		}},
		{"2001:db8::/32", []probe{
			{"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"2001:db8::", ClassSpecialUse, false},
			{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"2001:db9::", ClassPublic, false},
		}},
		{"2002::/16", []probe{
			{"2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"2002::", ClassSpecialUse, false},
			{"2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"2003::", ClassPublic, false},
		}},
		{"fc00::/7", []probe{
			{"fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"fc00::", ClassPrivate, false},
			{"fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPrivate, false},
			{"fe00::", ClassPublic, false},
		}},
		{"fe80::/10", []probe{
			{"fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPublic, false},
			{"fe80::", ClassLinkLocal, false},
			{"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassLinkLocal, false},
			{"fec0::", ClassSpecialUse, false},
		}},
		{"fec0::/10", []probe{
			{"febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassLinkLocal, false},
			{"fec0::", ClassSpecialUse, false},
			{"feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassSpecialUse, false},
			{"ff00::", 0, true},
		}},
	}
	if len(cases) != len(ClassificationTable()) {
		t.Fatalf("boundary cases cover %d entries, table has %d", len(cases), len(ClassificationTable()))
	}
	for _, c := range cases {
		for _, pr := range c.probes {
			label := c.entry + " probe " + pr.addr
			d, err := Authorize(empty, mustAddr(t, pr.addr), "", 443)
			if pr.invalid {
				if !errors.Is(err, ErrInvalidCandidate) {
					t.Errorf("%s: want ErrInvalidCandidate, got err=%v decision=%+v", label, err, d)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: unexpected error %v", label, err)
				continue
			}
			if d.Classes != pr.classes {
				t.Errorf("%s: classes %s, want %s", label, d.Classes, pr.classes)
			}
		}
	}
}

func TestBuiltInMetadataMatrix(t *testing.T) {
	cases := []struct {
		addr    string
		prefix  string
		partial ClassSet
		classes ClassSet
	}{
		{"169.254.169.254", "169.254.169.254/32", ClassLinkLocal, ClassLinkLocal | ClassMetadata},
		{"169.254.170.2", "169.254.170.2/32", ClassLinkLocal, ClassLinkLocal | ClassMetadata},
		{"100.100.100.200", "100.100.100.200/32", ClassSpecialUse, ClassSpecialUse | ClassMetadata},
		{"fd00:ec2::254", "fd00:ec2::254/128", ClassPrivate, ClassPrivate | ClassMetadata},
	}
	for _, c := range cases {
		t.Run(c.addr, func(t *testing.T) {
			deny := func(acks ClassSet) Policy {
				return mustPolicy(t, []Rule{mustRule(t, RuleAllow, c.prefix, ports443(), acks, "", "")})
			}
			missing := want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: c.classes}
			expectDecision(t, "no acknowledgment", authorize(t, "none", deny(0), c.addr, "", 443), missing)
			expectDecision(t, "protected class only", authorize(t, "partial", deny(c.partial), c.addr, "", 443), missing)
			expectDecision(t, "metadata only", authorize(t, "meta", deny(ClassMetadata), c.addr, "", 443), missing)
			expectDecision(t, "full acknowledgment", authorize(t, "full", deny(c.partial|ClassMetadata), c.addr, "", 443),
				want{allowed: true, reason: ReasonAllowed, index: 0, classes: c.classes})
		})
	}
}

func TestBroadGrantsWithoutMetadata(t *testing.T) {
	linkLocal := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "169.254.0.0/16", ports443(), ClassLinkLocal, "", "")})
	expectDecision(t, "link-local host", authorize(t, "ll", linkLocal, "169.254.1.1", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLinkLocal})
	expectDecision(t, "metadata inside broad link-local grant", authorize(t, "ll-meta", linkLocal, "169.254.169.254", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassLinkLocal | ClassMetadata})

	withoutMetadata := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "0.0.0.0/0", ports443(),
		ClassPrivate|ClassLoopback|ClassLinkLocal|ClassSpecialUse, "", "")})
	expectDecision(t, "public with no acknowledgment", authorize(t, "pub", withoutMetadata, "8.8.8.8", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPublic})
	expectDecision(t, "metadata without acknowledgment", authorize(t, "meta", withoutMetadata, "169.254.169.254", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassLinkLocal | ClassMetadata})

	withMetadata := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "0.0.0.0/0", ports443(), allAcks, "", "")})
	expectDecision(t, "metadata with acknowledgment", authorize(t, "meta-ack", withMetadata, "169.254.169.254", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLinkLocal | ClassMetadata})
}

func TestPublicNeedsOnlyAGrant(t *testing.T) {
	grant := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "0.0.0.0/0", ports443(), 0, "", "")})
	expectDecision(t, "public granted", authorize(t, "granted", grant, "8.8.8.8", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPublic})

	private := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")})
	expectDecision(t, "public without grant", authorize(t, "no-grant", private, "8.8.8.8", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPublic})

	wrongPort := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "0.0.0.0/0", []PortRange{{Lo: 80, Hi: 80}}, 0, "", "")})
	expectDecision(t, "public wrong port", authorize(t, "port", wrongPort, "8.8.8.8", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPublic})
}

func TestPrivateRequiresAcknowledgment(t *testing.T) {
	bare := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), 0, "", "")})
	expectDecision(t, "ipv4 private without acknowledgment", authorize(t, "v4", bare, "10.1.2.3", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassPrivate})

	acked := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")})
	expectDecision(t, "ipv4 private with acknowledgment", authorize(t, "v4-ack", acked, "10.1.2.3", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})

	ula := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fc00::/7", ports443(), 0, "", "")})
	expectDecision(t, "ula without acknowledgment", authorize(t, "ula", ula, "fd00::1", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassPrivate})

	ulaAcked := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fc00::/7", ports443(), ClassPrivate, "", "")})
	expectDecision(t, "ula with acknowledgment", authorize(t, "ula-ack", ulaAcked, "fd00::1", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})
}

func TestLoopbackRequiresAcknowledgment(t *testing.T) {
	bare := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "127.0.0.1/32", ports443(), 0, "", "")})
	expectDecision(t, "ipv4 loopback without acknowledgment", authorize(t, "lo4", bare, "127.0.0.1", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassLoopback})

	acked := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "127.0.0.1/32", ports443(), ClassLoopback, "", "")})
	expectDecision(t, "ipv4 loopback with acknowledgment", authorize(t, "lo4-ack", acked, "127.0.0.1", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLoopback})

	v6 := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "::1/128", ports443(), ClassLoopback, "", "")})
	expectDecision(t, "ipv6 loopback with acknowledgment", authorize(t, "lo6", v6, "::1", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLoopback})

	v6bare := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "::1/128", ports443(), 0, "", "")})
	expectDecision(t, "ipv6 loopback without acknowledgment", authorize(t, "lo6-bare", v6bare, "::1", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassLoopback})
}

func TestPortBoundaries(t *testing.T) {
	full := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "0.0.0.0/0", []PortRange{{Lo: 1, Hi: 65535}}, 0, "", "")})
	expectDecision(t, "port 1", authorize(t, "p1", full, "8.8.8.8", "", 1),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPublic})
	expectDecision(t, "port 65535", authorize(t, "p65535", full, "8.8.8.8", "", 65535),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPublic})
	expectInvalidCandidate(t, "port 0", full, "8.8.8.8", "", 0)

	if _, err := NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), []PortRange{{Lo: 0, Hi: 443}}, 0, netip.Addr{}, ""); !errors.Is(err, ErrInvalidRule) {
		t.Errorf("range starting at port 0: want ErrInvalidRule, got %v", err)
	}
	if _, err := NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), []PortRange{{Lo: 443, Hi: 80}}, 0, netip.Addr{}, ""); !errors.Is(err, ErrInvalidRule) {
		t.Errorf("reversed range: want ErrInvalidRule, got %v", err)
	}
}

func TestInvalidDestinationsAreNeverAuthorized(t *testing.T) {
	broad := mustPolicy(t, []Rule{
		mustRule(t, RuleAllow, "0.0.0.0/0", ports443(), allAcks, "", ""),
		mustRule(t, RuleAllow, "::/0", ports443(), allAcks, "", ""),
	})
	for _, a := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
		"::ffff:0.0.0.0", "239.255.255.255", "ff00::"} {
		expectInvalidCandidate(t, a, broad, a, "", 443)
	}
	_, err := Authorize(Policy{}, mustAddr(t, "8.8.8.8"), "", 443)
	if !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("zero policy: want ErrInvalidPolicy, got %v", err)
	}
}

func TestMappedIPv4Forms(t *testing.T) {
	bare := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), 0, "", "")})
	expectDecision(t, "mapped private without acknowledgment", authorize(t, "m1", bare, "::ffff:10.1.2.3", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassPrivate})

	acked := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")})
	expectDecision(t, "mapped private with acknowledgment", authorize(t, "m2", acked, "::ffff:10.1.2.3", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})

	meta := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "169.254.169.254/32", ports443(), ClassLinkLocal, "", "")})
	expectDecision(t, "mapped metadata needs metadata", authorize(t, "m3", meta, "::ffff:169.254.169.254", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassLinkLocal | ClassMetadata})

	v6only := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "::/0", ports443(), allAcks, "", "")})
	expectDecision(t, "ipv6 rule does not match mapped ipv4", authorize(t, "m4", v6only, "::ffff:8.8.8.8", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPublic})
}

func TestZoneScopes(t *testing.T) {
	zoned := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "eth0")})
	expectDecision(t, "matching zone", authorize(t, "zone-ok", zoned, "fe80::1", "eth0", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassLinkLocal})
	expectDecision(t, "zone mismatch", authorize(t, "zone-other", zoned, "fe80::1", "eth1", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassLinkLocal})
	expectDecision(t, "zone missing", authorize(t, "zone-none", zoned, "fe80::1", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassLinkLocal})
	expectDecision(t, "zone with wrong port", authorize(t, "zone-port", zoned, "fe80::1", "eth0", 80),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassLinkLocal})

	expectInvalidCandidate(t, "zone on ipv4", zoned, "10.0.0.1", "eth0", 443)
	expectInvalidCandidate(t, "zone on global ipv6", zoned, "2001:db8::1", "eth0", 443)
	expectInvalidCandidate(t, "zone on mapped ipv4", zoned, "::ffff:10.0.0.1", "eth0", 443)
	expectInvalidCandidate(t, "invalid zone text", zoned, "fe80::1", "bad zone", 443)
	expectInvalidCandidate(t, "zone longer than 15 bytes", zoned, "fe80::1", "abcdefghijklmnop", 443)
	expectInvalidCandidate(t, "embedded zone in address", zoned, "fe80::1%eth0", "", 443)
}

func TestDenyPrecedenceIsIndependentOfOrder(t *testing.T) {
	allow := mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")
	deny := mustRule(t, RuleDeny, "10.0.0.0/8", ports443(), 0, "", "")
	forward := mustPolicy(t, []Rule{allow, deny})
	reverse := mustPolicy(t, []Rule{deny, allow})
	if !Equivalent(forward, reverse) {
		t.Errorf("same rules in different order are not equivalent")
	}
	for _, p := range []Policy{forward, reverse} {
		expectDecision(t, "deny overrides acknowledged allow", authorize(t, "deny", p, "10.1.2.3", "", 443),
			want{allowed: false, reason: ReasonDenied, index: 1, classes: ClassPrivate})
	}

	otherPort := mustRule(t, RuleDeny, "10.0.0.0/8", []PortRange{{Lo: 25, Hi: 25}}, 0, "", "")
	p := mustPolicy(t, []Rule{allow, otherPort})
	expectDecision(t, "deny on another port does not apply", authorize(t, "other", p, "10.1.2.3", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})
}

func TestOverlappingGrantsSelectAcknowledgedRule(t *testing.T) {
	bare := mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), 0, "", "")
	acked := mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")
	forward := mustPolicy(t, []Rule{bare, acked})
	reverse := mustPolicy(t, []Rule{acked, bare})
	for _, p := range []Policy{forward, reverse} {
		expectDecision(t, "acknowledged rule authorizes", authorize(t, "overlap", p, "10.1.2.3", "", 443),
			want{allowed: true, reason: ReasonAllowed, index: 1, classes: ClassPrivate})
	}
}

func TestTargetNarrowing(t *testing.T) {
	p := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/24", ports443(), ClassPrivate, "10.0.0.5", "")})
	expectDecision(t, "narrowed target", authorize(t, "target", p, "10.0.0.5", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})
	expectDecision(t, "neighbour of narrowed target", authorize(t, "neighbour", p, "10.0.0.6", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPrivate})
}

func TestMetadataExtension(t *testing.T) {
	ext := mustPrefix("8.8.4.4/32")
	bare := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "8.8.0.0/16", ports443(), 0, "", "")}, ext)
	expectDecision(t, "extension requires metadata", authorize(t, "ext", bare, "8.8.4.4", "", 443),
		want{allowed: false, reason: ReasonMissingAcknowledgment, index: -1, classes: ClassMetadata})

	acked := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "8.8.0.0/16", ports443(), ClassMetadata, "", "")}, ext)
	expectDecision(t, "extension with metadata", authorize(t, "ext-ack", acked, "8.8.4.4", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassMetadata})

	expectDecision(t, "neighbour of extension stays public", authorize(t, "neighbour", bare, "8.8.4.5", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPublic})
}

func TestEmptyAndZeroPolicies(t *testing.T) {
	empty, err := NewPolicy(nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy(nil, nil): %v", err)
	}
	expectDecision(t, "empty policy denies", authorize(t, "empty", empty, "8.8.8.8", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPublic})

	var zero Policy
	if _, err := Authorize(zero, mustAddr(t, "8.8.8.8"), "", 443); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("zero policy: want ErrInvalidPolicy, got %v", err)
	}
	if Equivalent(zero, empty) || Equivalent(zero, zero) || Equivalent(empty, zero) {
		t.Errorf("zero policy must not be equivalent to any policy")
	}
	if !Equivalent(empty, mustPolicy(t, nil)) {
		t.Errorf("two empty policies must be equivalent")
	}
}

func TestRuleValidation(t *testing.T) {
	cases := []struct {
		name  string
		build func() (Rule, error)
	}{
		{"unmasked prefix", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.1.2.3/8"), ports443(), 0, netip.Addr{}, "")
		}},
		{"ipv4-mapped prefix", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("::ffff:0:0/96"), ports443(), 0, netip.Addr{}, "")
		}},
		{"nil port ranges", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), nil, 0, netip.Addr{}, "")
		}},
		{"empty port ranges", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), []PortRange{}, 0, netip.Addr{}, "")
		}},
		{"port range starting at zero", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), []PortRange{{Lo: 0, Hi: 443}}, 0, netip.Addr{}, "")
		}},
		{"port range reversed", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), []PortRange{{Lo: 443, Hi: 80}}, 0, netip.Addr{}, "")
		}},
		{"deny rule with acknowledgment", func() (Rule, error) {
			return NewRule(RuleDeny, mustPrefix("10.0.0.0/8"), ports443(), ClassPrivate, netip.Addr{}, "")
		}},
		{"target outside prefix", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), ports443(), 0, mustAddr(t, "11.0.0.1"), "")
		}},
		{"mapped target", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("::/0"), ports443(), 0, mustAddr(t, "::ffff:10.0.0.1"), "")
		}},
		{"target is a multicast destination", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), ports443(), 0, mustAddr(t, "224.0.0.1"), "")
		}},
		{"zone on ipv4 prefix", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("10.0.0.0/8"), ports443(), 0, netip.Addr{}, "eth0")
		}},
		{"zone on global ipv6 prefix", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("2001:db8::/32"), ports443(), 0, netip.Addr{}, "eth0")
		}},
		{"zone on prefix wider than fe80::/10", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/9"), ports443(), 0, netip.Addr{}, "eth0")
		}},
		{"zone with a space", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/10"), ports443(), 0, netip.Addr{}, "eth 0")
		}},
		{"zone longer than 15 bytes", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/10"), ports443(), 0, netip.Addr{}, "abcdefghijklmnop")
		}},
		{"public as acknowledgment", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), ports443(), ClassPublic, netip.Addr{}, "")
		}},
		{"acknowledgment outside the set", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), ports443(), ClassSet(0x80), netip.Addr{}, "")
		}},
		{"zero rule kind", func() (Rule, error) {
			return NewRule(RuleKind(0), mustPrefix("0.0.0.0/0"), ports443(), 0, netip.Addr{}, "")
		}},
		{"unknown rule kind", func() (Rule, error) {
			return NewRule(RuleKind(9), mustPrefix("0.0.0.0/0"), ports443(), 0, netip.Addr{}, "")
		}},
	}
	for _, c := range cases {
		if _, err := c.build(); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("%s: want ErrInvalidRule, got %v", c.name, err)
		}
	}

	valid := []struct {
		name  string
		build func() (Rule, error)
	}{
		{"zone on fe80::/10", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/10"), ports443(), ClassLinkLocal, netip.Addr{}, "eth0")
		}},
		{"15-byte zone", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/10"), ports443(), ClassLinkLocal, netip.Addr{}, "abcdefghijklmno")
		}},
		{"zone with digits dot underscore", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("fe80::/10"), ports443(), ClassLinkLocal, netip.Addr{}, "eth.0_1-x")
		}},
		{"single-port boundary at 1", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), []PortRange{{Lo: 1, Hi: 1}}, 0, netip.Addr{}, "")
		}},
		{"single-port boundary at 65535", func() (Rule, error) {
			return NewRule(RuleAllow, mustPrefix("0.0.0.0/0"), []PortRange{{Lo: 65535, Hi: 65535}}, 0, netip.Addr{}, "")
		}},
		{"deny rule without acknowledgment", func() (Rule, error) {
			return NewRule(RuleDeny, mustPrefix("10.0.0.0/8"), ports443(), 0, netip.Addr{}, "")
		}},
	}
	for _, c := range valid {
		if _, err := c.build(); err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
	}

	if _, err := NewPolicy([]Rule{{}}, nil); !errors.Is(err, ErrInvalidRule) {
		t.Errorf("zero Rule passed to NewPolicy: want ErrInvalidRule, got %v", err)
	}
}

func TestExtensionValidation(t *testing.T) {
	cases := []struct {
		name string
		ext  netip.Prefix
	}{
		{"unmasked extension", mustPrefix("8.8.4.4/16")},
		{"ipv4-mapped extension", mustPrefix("::ffff:0:0/96")},
		{"zero extension", netip.Prefix{}},
	}
	for _, c := range cases {
		if _, err := NewPolicy(nil, []netip.Prefix{c.ext}); !errors.Is(err, ErrInvalidExtension) {
			t.Errorf("%s: want ErrInvalidExtension, got %v", c.name, err)
		}
	}
	if _, err := NewPolicy(nil, []netip.Prefix{mustPrefix("8.8.4.4/32")}); err != nil {
		t.Errorf("valid extension: unexpected error %v", err)
	}
}

func TestCanonicalIdentity(t *testing.T) {
	r1 := mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "", "")
	r2 := mustRule(t, RuleAllow, "0.0.0.0/0", ports443(), 0, "", "")
	r3 := mustRule(t, RuleDeny, "192.0.2.0/24", []PortRange{{Lo: 25, Hi: 25}}, 0, "", "")
	base := mustPolicy(t, []Rule{r1, r2, r3})

	permuted := mustPolicy(t, []Rule{r3, r1, r2})
	duplicated := mustPolicy(t, []Rule{r1, r2, r1, r3, r3})
	if !Equivalent(base, permuted) || base.Digest() != permuted.Digest() {
		t.Errorf("permuted rules must be equivalent with the same digest")
	}
	if !Equivalent(base, duplicated) || base.Digest() != duplicated.Digest() {
		t.Errorf("duplicate rules must collapse to the same digest")
	}
	if !Equivalent(base, mustPolicy(t, []Rule{r1, r2, r3})) {
		t.Errorf("rebuilt identical policy must be equivalent")
	}

	mutations := map[string]Policy{
		"kind":            mustPolicy(t, []Rule{mustRule(t, RuleDeny, "10.0.0.0/8", ports443(), 0, "", ""), r2, r3}),
		"prefix":          mustPolicy(t, []Rule{mustRule(t, RuleAllow, "172.16.0.0/12", ports443(), ClassPrivate, "", ""), r2, r3}),
		"port":            mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", []PortRange{{Lo: 444, Hi: 444}}, ClassPrivate, "", ""), r2, r3}),
		"acknowledgment":  mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate|ClassLoopback, "", ""), r2, r3}),
		"target":          mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", ports443(), ClassPrivate, "10.0.0.5", ""), r2, r3}),
		"extension added": mustPolicy(t, []Rule{r1, r2, r3}, mustPrefix("8.8.4.4/32")),
	}
	for name, m := range mutations {
		if Equivalent(base, m) || base.Digest() == m.Digest() {
			t.Errorf("changing %s must change the canonical identity", name)
		}
	}

	zoneEth0 := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "eth0")})
	zoneEth1 := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "fe80::/10", ports443(), ClassLinkLocal, "", "eth1")})
	if Equivalent(zoneEth0, zoneEth1) {
		t.Errorf("changing the zone must change the canonical identity")
	}

	extA := mustPolicy(t, []Rule{r1}, mustPrefix("8.8.4.4/32"))
	extB := mustPolicy(t, []Rule{r1}, mustPrefix("8.8.4.5/32"))
	if Equivalent(extA, extB) {
		t.Errorf("different metadata extensions must not be equivalent")
	}
	if !Equivalent(extA, mustPolicy(t, []Rule{r1}, mustPrefix("8.8.4.4/32"))) {
		t.Errorf("identical metadata extensions must be equivalent")
	}

	merged := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", []PortRange{{Lo: 80, Hi: 95}}, ClassPrivate, "", "")})
	overlapping := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", []PortRange{{Lo: 80, Hi: 90}, {Lo: 85, Hi: 95}}, ClassPrivate, "", "")})
	adjacent := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", []PortRange{{Lo: 91, Hi: 95}, {Lo: 80, Hi: 90}}, ClassPrivate, "", "")})
	gapped := mustPolicy(t, []Rule{mustRule(t, RuleAllow, "10.0.0.0/8", []PortRange{{Lo: 80, Hi: 90}, {Lo: 92, Hi: 95}}, ClassPrivate, "", "")})
	if !Equivalent(merged, overlapping) || !Equivalent(merged, adjacent) {
		t.Errorf("overlapping and adjacent port ranges must canonicalize to one range")
	}
	if Equivalent(merged, gapped) {
		t.Errorf("a gap between port ranges must remain significant")
	}
}

func TestImmutability(t *testing.T) {
	ports := ports443()
	rule := mustRule(t, RuleAllow, "10.0.0.0/8", ports, ClassPrivate, "", "")
	exts := []netip.Prefix{mustPrefix("8.8.4.4/32")}
	rules := []Rule{rule}
	p := mustPolicy(t, rules, exts...)
	before := p.Digest()

	ports[0].Lo = 80
	rule.ports[0].Lo = 25
	rules[0] = Rule{}
	exts[0] = mustPrefix("1.1.1.1/32")

	if p.Digest() != before {
		t.Errorf("mutating caller slices changed the policy digest")
	}
	expectDecision(t, "rule still applies after caller mutation", authorize(t, "still", p, "10.1.2.3", "", 443),
		want{allowed: true, reason: ReasonAllowed, index: 0, classes: ClassPrivate})
	expectDecision(t, "extension still applies after caller mutation", authorize(t, "ext", p, "8.8.4.4", "", 443),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassMetadata})
	expectDecision(t, "original port range is unchanged", authorize(t, "port", p, "10.1.2.3", "", 80),
		want{allowed: false, reason: ReasonNoGrant, index: -1, classes: ClassPrivate})
}

// TestDocumentedTableMatchesTable parses the table between the markers in
// docs/network-policy.md and compares it with the exported table.
func TestDocumentedTableMatchesTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "network-policy.md"))
	if err != nil {
		t.Fatalf("read network-policy document: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	begin, end := -1, -1
	for i, line := range lines {
		switch strings.TrimSpace(line) {
		case docBegin:
			if begin != -1 {
				t.Fatalf("duplicate begin marker at line %d", i+1)
			}
			begin = i
		case docEnd:
			if end != -1 {
				t.Fatalf("duplicate end marker at line %d", i+1)
			}
			end = i
		}
	}
	if begin < 0 || end < begin {
		t.Fatalf("classification table markers missing or out of order: begin=%d end=%d", begin, end)
	}

	version := -1
	var rows [][]string
	for _, line := range lines[begin+1 : end] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Classification table version:") {
			v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "Classification table version:")))
			if err != nil {
				t.Fatalf("version line %q: %v", trimmed, err)
			}
			version = v
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := strings.Split(trimmed, "|")
		if len(cells) != 8 {
			t.Errorf("table line has %d columns, want 6: %q", len(cells)-2, trimmed)
			continue
		}
		row := make([]string, 6)
		for i := range row {
			row[i] = strings.TrimSpace(cells[i+1])
		}
		if row[0] == "Prefix" || strings.HasPrefix(row[0], "---") {
			continue
		}
		rows = append(rows, row)
	}

	if version != ClassificationTableVersion {
		t.Errorf("documented table version %d, want %d", version, ClassificationTableVersion)
	}
	table := ClassificationTable()
	if len(rows) != len(table) {
		t.Fatalf("documented %d rows, exported table has %d", len(rows), len(table))
	}
	for i, e := range table {
		var excepts []string
		for _, x := range e.Except {
			excepts = append(excepts, x.String())
		}
		exceptText := "-"
		if len(excepts) > 0 {
			exceptText = strings.Join(excepts, ", ")
		}
		row := rows[i]
		if row[0] != e.Prefix.String() || row[1] != e.Classes.String() || row[2] != e.Name ||
			row[3] != e.Reference || row[4] != exceptText {
			t.Errorf("row %d: documented %q, exported %q %q %q %q %q", i+1,
				row[:5], e.Prefix.String(), e.Classes.String(), e.Name, e.Reference, exceptText)
		}
		if row[5] != "UNVERIFIED" && row[5] != "VERIFIED" {
			t.Errorf("row %d verification status %q is not UNVERIFIED or VERIFIED", i+1, row[5])
		}
	}
}

// TestCanonicalTextMatchesDigest checks that the canonical text is exactly what the digest hashes, and that the zero
// policy has neither text nor a digest.
func TestCanonicalTextMatchesDigest(t *testing.T) {
	var zero Policy
	if got := zero.CanonicalText(); got != "" {
		t.Fatalf("zero policy text = %q, want empty", got)
	}
	if zero.Digest() != ([32]byte{}) {
		t.Fatal("zero policy digest is not the zero array")
	}
	policies := map[string]Policy{
		"empty":     mustPolicy(t, nil),
		"rule":      mustPolicy(t, []Rule{mustRule(t, RuleAllow, "8.8.8.0/24", ports443(), 0, "", "")}),
		"extension": mustPolicy(t, nil, netip.MustParsePrefix("100.64.0.0/10")),
	}
	for name, p := range policies {
		text := p.CanonicalText()
		if text == "" {
			t.Fatalf("%s: valid policy has empty canonical text", name)
		}
		if sha256.Sum256([]byte(text)) != p.Digest() {
			t.Fatalf("%s: sha256(CanonicalText()) differs from Digest()", name)
		}
	}
}

// TestPackageDiscipline parses rules.go and checks that its imports are on the
// allowlist and that no forbidden or internal package is imported.
func TestPackageDiscipline(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "rules.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse rules.go: %v", err)
	}
	if file.Name.Name != "policy" {
		t.Errorf("package name %q, want policy", file.Name.Name)
	}
	allowed := map[string]bool{
		"crypto/sha256": true, "errors": true, "fmt": true, "net/netip": true,
		"sort": true, "strconv": true, "strings": true,
	}
	forbidden := map[string]bool{
		"time": true, "math/rand": true, "crypto/rand": true, "crypto/x509": true, "crypto/tls": true,
		"os": true, "os/exec": true, "io": true, "io/fs": true, "net": true, "net/http": true,
		"path/filepath": true, "syscall": true, "unsafe": true, "runtime": true, "context": true,
		"sync": true, "log": true,
	}
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatalf("import path %s: %v", imp.Path.Value, err)
		}
		if strings.Contains(path, "internal/") {
			t.Errorf("rules.go imports internal package %q", path)
		}
		if forbidden[path] {
			t.Errorf("rules.go imports forbidden package %q", path)
		}
		if !allowed[path] {
			t.Errorf("rules.go imports %q, which is not on the allowlist", path)
		}
	}
}
