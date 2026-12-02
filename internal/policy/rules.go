// Package policy decides whether a numeric TCP destination may be contacted.
//
// The package is a pure authorization seam. It performs no network access, name
// resolution, dialing, clock read, environment read, goroutine creation or file
// I/O. A destination is a numeric address, a port and, for an IPv6 link-local
// address only, an optional interface scope. Hostnames are not accepted. Every
// candidate without a matching grant is denied, and an error is never a decision
// to allow.
//
// The classification table, its version and the limitations of this seam are
// documented in docs/network-policy.md.
package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

var (
	// ErrInvalidPolicy reports a Policy that NewPolicy did not build. The zero
	// value is such a policy. It is an error, not an empty policy.
	ErrInvalidPolicy = errors.New("policy was not validly constructed")

	// ErrInvalidCandidate reports a destination that cannot be a direct TLS
	// target: an invalid address, port zero, an unacceptable zone, or an
	// unspecified, multicast or broadcast address.
	ErrInvalidCandidate = errors.New("candidate destination is invalid")

	// ErrInvalidRule reports a rule that NewRule or NewPolicy rejected.
	ErrInvalidRule = errors.New("rule is invalid")

	// ErrInvalidExtension reports a metadata extension that NewPolicy rejected.
	ErrInvalidExtension = errors.New("metadata extension is invalid")
)

// ClassSet is a set of address classes. ClassPublic means that no special class
// matched. Every other member is a protected class, and an authorizing rule must
// acknowledge each protected class in the candidate's set by name.
type ClassSet uint8

const (
	ClassPublic ClassSet = 1 << iota
	ClassPrivate
	ClassLoopback
	ClassLinkLocal
	ClassSpecialUse
	ClassMetadata
)

// acknowledgeable is the set of classes that a rule may acknowledge.
const acknowledgeable = ClassPrivate | ClassLoopback | ClassLinkLocal | ClassSpecialUse | ClassMetadata

// classNames lists the class names in canonical order. The same order is used
// for acknowledgment names in the canonical encoding.
var classNames = []struct {
	class ClassSet
	name  string
}{
	{ClassPublic, "public"},
	{ClassLinkLocal, "link-local"},
	{ClassLoopback, "loopback"},
	{ClassMetadata, "metadata"},
	{ClassPrivate, "private"},
	{ClassSpecialUse, "special-use"},
}

// String returns the class names in the set, separated by commas, or "none".
func (s ClassSet) String() string {
	var names []string
	for _, c := range classNames {
		if s&c.class != 0 {
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ",")
}

// acknowledgments returns the acknowledgment names of the protected classes in
// the set, in canonical order.
func (s ClassSet) acknowledgments() []string {
	var names []string
	for _, c := range classNames {
		if c.class != ClassPublic && s&c.class != 0 {
			names = append(names, c.name)
		}
	}
	return names
}

// ClassificationTableVersion identifies the classification table and the
// built-in metadata overlay. A change to either requires a new version.
const ClassificationTableVersion = 1

// TableEntry is one row of the classification table. Except lists prefixes
// inside Prefix that the entry does not cover.
type TableEntry struct {
	Prefix    netip.Prefix
	Classes   ClassSet
	Name      string
	Reference string
	Except    []netip.Prefix
}

func mustPrefix(s string) netip.Prefix {
	return netip.MustParsePrefix(s)
}

// classificationTable is ordered as it is documented. Addresses that match no
// entry and no overlay are ClassPublic.
var classificationTable = []TableEntry{
	{mustPrefix("0.0.0.0/8"), ClassSpecialUse, "this-network", "RFC 791; RFC 1122", nil},
	{mustPrefix("10.0.0.0/8"), ClassPrivate, "rfc1918-10", "RFC 1918", nil},
	{mustPrefix("100.64.0.0/10"), ClassSpecialUse, "shared-address-space", "RFC 6598", nil},
	{mustPrefix("127.0.0.0/8"), ClassLoopback, "loopback-v4", "RFC 1122", nil},
	{mustPrefix("169.254.0.0/16"), ClassLinkLocal, "link-local-v4", "RFC 3927", nil},
	{mustPrefix("172.16.0.0/12"), ClassPrivate, "rfc1918-172-16", "RFC 1918", nil},
	{mustPrefix("192.0.0.0/24"), ClassSpecialUse, "ietf-protocol-assignments-v4", "RFC 6890", nil},
	{mustPrefix("192.0.2.0/24"), ClassSpecialUse, "documentation-test-net-1", "RFC 5737", nil},
	{mustPrefix("192.88.99.0/24"), ClassSpecialUse, "6to4-relay-anycast-deprecated", "RFC 7526", nil},
	{mustPrefix("192.168.0.0/16"), ClassPrivate, "rfc1918-192-168", "RFC 1918", nil},
	{mustPrefix("198.18.0.0/15"), ClassSpecialUse, "benchmarking-v4", "RFC 2544", nil},
	{mustPrefix("198.51.100.0/24"), ClassSpecialUse, "documentation-test-net-2", "RFC 5737", nil},
	{mustPrefix("203.0.113.0/24"), ClassSpecialUse, "documentation-test-net-3", "RFC 5737", nil},
	{mustPrefix("240.0.0.0/4"), ClassSpecialUse, "reserved-v4", "RFC 1112", nil},
	{mustPrefix("::1/128"), ClassLoopback, "loopback-v6", "RFC 4291", nil},
	{mustPrefix("::/96"), ClassSpecialUse, "ipv4-compatible-deprecated", "RFC 4291",
		[]netip.Prefix{mustPrefix("::/128"), mustPrefix("::1/128")}},
	{mustPrefix("64:ff9b::/96"), ClassSpecialUse, "nat64-well-known", "RFC 6052", nil},
	{mustPrefix("64:ff9b:1::/48"), ClassSpecialUse, "nat64-local-use", "RFC 8215", nil},
	{mustPrefix("100::/64"), ClassSpecialUse, "discard-only", "RFC 6666", nil},
	{mustPrefix("2001::/23"), ClassSpecialUse, "ietf-protocol-assignments-v6", "RFC 2928", nil},
	{mustPrefix("2001:db8::/32"), ClassSpecialUse, "documentation-v6", "RFC 3849", nil},
	{mustPrefix("2002::/16"), ClassSpecialUse, "6to4", "RFC 3056", nil},
	{mustPrefix("fc00::/7"), ClassPrivate, "unique-local", "RFC 4193", nil},
	{mustPrefix("fe80::/10"), ClassLinkLocal, "link-local-v6", "RFC 4291", nil},
	{mustPrefix("fec0::/10"), ClassSpecialUse, "site-local-deprecated", "RFC 3879", nil},
}

// builtInMetadata is always present and cannot be removed by any policy.
var builtInMetadata = []netip.Prefix{
	mustPrefix("169.254.169.254/32"),
	mustPrefix("169.254.170.2/32"),
	mustPrefix("100.100.100.200/32"),
	mustPrefix("fd00:ec2::254/128"),
}

var (
	linkLocalUnicastPrefix = mustPrefix("fe80::/10")
	broadcastAddr          = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

// ClassificationTable returns a copy of the ordered classification table.
// Changing the returned slice does not change the seam.
func ClassificationTable() []TableEntry {
	out := make([]TableEntry, len(classificationTable))
	for i, e := range classificationTable {
		e.Except = append([]netip.Prefix(nil), e.Except...)
		out[i] = e
	}
	return out
}

// RuleKind is the effect of a rule.
type RuleKind int

const (
	// RuleAllow grants a destination when its acknowledgments are sufficient.
	RuleAllow RuleKind = iota + 1
	// RuleDeny refuses a destination. Deny rules take precedence over allow rules.
	RuleDeny
)

// String returns the lower-case name of the kind.
func (k RuleKind) String() string {
	switch k {
	case RuleAllow:
		return "allow"
	case RuleDeny:
		return "deny"
	}
	return "invalid"
}

// PortRange is an inclusive TCP port range.
type PortRange struct {
	Lo, Hi uint16
}

// Rule is a validated allow or deny rule. Only NewRule builds a valid Rule. The
// zero value is invalid.
type Rule struct {
	valid  bool
	kind   RuleKind
	prefix netip.Prefix
	ports  []PortRange
	acks   ClassSet
	target netip.Addr
	zone   string
}

// NewRule validates and copies a rule. A zero target means that the rule is not
// narrowed to one address. An empty zone means that the rule is not narrowed to
// one interface scope. The zone text "-" is rejected, because the canonical text
// writes an absent zone as "-" and the two must stay distinct.
func NewRule(kind RuleKind, prefix netip.Prefix, ports []PortRange, acks ClassSet, target netip.Addr, zone string) (Rule, error) {
	if kind != RuleAllow && kind != RuleDeny {
		return Rule{}, ruleError("kind must be allow or deny")
	}
	if !prefix.IsValid() {
		return Rule{}, ruleError("prefix is not valid")
	}
	if prefix != prefix.Masked() {
		return Rule{}, ruleError("prefix has host bits set")
	}
	if prefix.Addr().Is4In6() {
		return Rule{}, ruleError("prefix uses an IPv4-mapped IPv6 address")
	}
	canonPorts, err := canonicalPorts(ports)
	if err != nil {
		return Rule{}, err
	}
	if acks&^acknowledgeable != 0 {
		return Rule{}, ruleError("acknowledgments must be protected classes other than public")
	}
	if kind == RuleDeny && acks != 0 {
		return Rule{}, ruleError("deny rules must not carry acknowledgments")
	}
	if target.IsValid() && (target.Is4In6() || !prefix.Contains(target) || invalidDestination(target)) {
		return Rule{}, ruleError("target must be a valid destination inside the prefix")
	}
	if zone != "" {
		if !prefix.Addr().Is6() || prefix.Bits() < linkLocalUnicastPrefix.Bits() || !linkLocalUnicastPrefix.Contains(prefix.Addr()) {
			return Rule{}, ruleError("zone narrowing requires an IPv6 prefix inside fe80::/10")
		}
		if zone == "-" {
			return Rule{}, ruleError("zone text - is the canonical absent-zone marker and cannot name a zone")
		}
		if !validZone(zone) {
			return Rule{}, ruleError("zone text must be 1 to 15 ASCII letters, digits, dots, hyphens or underscores")
		}
	}
	return Rule{valid: true, kind: kind, prefix: prefix, ports: canonPorts, acks: acks, target: target, zone: zone}, nil
}

// canonicalPorts returns a sorted copy in which overlapping and adjacent ranges
// are merged.
func canonicalPorts(in []PortRange) ([]PortRange, error) {
	if len(in) == 0 {
		return nil, ruleError("at least one port range is required")
	}
	sorted := append([]PortRange(nil), in...)
	for _, r := range sorted {
		if r.Lo == 0 || r.Lo > r.Hi {
			return nil, ruleError("port range must satisfy 1 <= Lo <= Hi <= 65535")
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Lo != sorted[j].Lo {
			return sorted[i].Lo < sorted[j].Lo
		}
		return sorted[i].Hi < sorted[j].Hi
	})
	merged := []PortRange{sorted[0]}
	for _, r := range sorted[1:] {
		last := &merged[len(merged)-1]
		if int(r.Lo) <= int(last.Hi)+1 {
			if r.Hi > last.Hi {
				last.Hi = r.Hi
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// canonical returns the one-line canonical form of the rule. Its field order is
// kind, prefix, sorted port ranges, sorted acknowledgments, target and zone.
func (r Rule) canonical() string {
	var b strings.Builder
	b.WriteString("rule kind=")
	b.WriteString(r.kind.String())
	b.WriteString(" prefix=")
	b.WriteString(r.prefix.String())
	b.WriteString(" ports=")
	for i, pr := range r.ports {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(pr.Lo)) + "-" + strconv.Itoa(int(pr.Hi)))
	}
	b.WriteString(" acks=")
	if names := r.acks.acknowledgments(); len(names) == 0 {
		b.WriteString("-")
	} else {
		b.WriteString(strings.Join(names, ","))
	}
	b.WriteString(" target=")
	if r.target.IsValid() {
		b.WriteString(r.target.String())
	} else {
		b.WriteString("-")
	}
	b.WriteString(" zone=")
	if r.zone != "" {
		b.WriteString(r.zone)
	} else {
		b.WriteString("-")
	}
	return b.String()
}

// Policy is an immutable canonical set of rules and metadata extensions. Only
// NewPolicy builds a valid Policy. The zero value is invalid.
type Policy struct {
	valid    bool
	rules    []Rule
	exts     []netip.Prefix
	encoding string
}

// policyFormatVersion names the canonical encoding format.
const policyFormatVersion = 1

// NewPolicy copies and canonicalizes rules and metadata extensions. Rules are
// sorted by their canonical line, and identical rules collapse into one. Empty
// inputs produce a valid policy that denies every candidate.
func NewPolicy(rules []Rule, metadataExtensions []netip.Prefix) (Policy, error) {
	type ruleItem struct {
		line string
		rule Rule
	}
	items := make([]ruleItem, 0, len(rules))
	for _, r := range rules {
		if !r.valid {
			return Policy{}, ruleError("rule was not built by NewRule")
		}
		r.ports = append([]PortRange(nil), r.ports...)
		items = append(items, ruleItem{line: r.canonical(), rule: r})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].line < items[j].line })
	canonRules := make([]Rule, 0, len(items))
	lines := make([]string, 0, len(items))
	for i, item := range items {
		if i > 0 && item.line == items[i-1].line {
			continue
		}
		canonRules = append(canonRules, item.rule)
		lines = append(lines, item.line)
	}

	exts := make([]netip.Prefix, 0, len(metadataExtensions))
	for _, x := range metadataExtensions {
		if !x.IsValid() || x != x.Masked() || x.Addr().Is4In6() {
			return Policy{}, fmt.Errorf("%w: prefix must be valid, masked and not IPv4-mapped", ErrInvalidExtension)
		}
		exts = append(exts, x)
	}
	sort.Slice(exts, func(i, j int) bool { return exts[i].String() < exts[j].String() })
	canonExts := make([]netip.Prefix, 0, len(exts))
	for i, x := range exts {
		if i > 0 && x == exts[i-1] {
			continue
		}
		canonExts = append(canonExts, x)
	}

	return Policy{valid: true, rules: canonRules, exts: canonExts, encoding: encodePolicy(lines, canonExts)}, nil
}

// encodePolicy returns the canonical text that Digest hashes and Equivalent
// compares. It names the format and classification-table versions first.
func encodePolicy(ruleLines []string, exts []netip.Prefix) string {
	var b strings.Builder
	b.WriteString("policy format=" + strconv.Itoa(policyFormatVersion) +
		" classification=" + strconv.Itoa(ClassificationTableVersion) + "\n")
	for _, line := range ruleLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for _, x := range exts {
		b.WriteString("metadata-extension prefix=" + x.String() + "\n")
	}
	return b.String()
}

// Digest returns the SHA-256 digest of the canonical encoding. A policy that
// NewPolicy did not build has the zero digest.
func (p Policy) Digest() [32]byte {
	if !p.valid {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(p.encoding))
}

// CanonicalText returns the canonical text that Digest hashes. It returns the
// empty string for a policy that NewPolicy did not build, including the zero
// value, so an empty result never identifies a valid policy.
func (p Policy) CanonicalText() string {
	if !p.valid {
		return ""
	}
	return p.encoding
}

// Equivalent reports whether two policies have the same canonical encoding. A
// zero policy is not equivalent to any policy, including another zero policy.
func Equivalent(a, b Policy) bool {
	return a.valid && b.valid && a.encoding == b.encoding
}

// Reason explains a decision.
type Reason string

const (
	// ReasonAllowed means that an allow rule authorized the candidate.
	ReasonAllowed Reason = "allowed"
	// ReasonDenied means that a deny rule matched the candidate.
	ReasonDenied Reason = "denied"
	// ReasonMissingAcknowledgment means that an allow rule matched the candidate
	// but lacked a required acknowledgment and no other rule authorized it.
	ReasonMissingAcknowledgment Reason = "missing_acknowledgment"
	// ReasonNoGrant means that no rule matched the candidate.
	ReasonNoGrant Reason = "no_grant"
)

// Decision is the result of Authorize. RuleIndex is the position of the rule
// that decided the result in canonical order, or -1 when no rule decided it.
type Decision struct {
	Allowed   bool
	Reason    Reason
	RuleIndex int
	Classes   ClassSet
}

// Authorize decides whether the numeric destination may be contacted. The
// address must not carry an embedded zone; the scope is passed separately and is
// used only for IPv6 link-local candidates. An error is returned for an invalid
// policy or an invalid candidate, and no decision is returned with it.
func Authorize(p Policy, addr netip.Addr, zone string, port uint16) (Decision, error) {
	if !p.valid {
		return Decision{}, ErrInvalidPolicy
	}
	dest, err := validateCandidate(addr, zone, port)
	if err != nil {
		return Decision{}, err
	}
	classes := p.classify(dest)
	required := classes &^ ClassPublic

	for i, r := range p.rules {
		if r.kind == RuleDeny && r.matches(dest, zone, port) {
			return Decision{Allowed: false, Reason: ReasonDenied, RuleIndex: i, Classes: classes}, nil
		}
	}

	granted := false
	for i, r := range p.rules {
		if r.kind != RuleAllow || !r.matches(dest, zone, port) {
			continue
		}
		granted = true
		if required&^r.acks == 0 {
			return Decision{Allowed: true, Reason: ReasonAllowed, RuleIndex: i, Classes: classes}, nil
		}
	}
	if granted {
		return Decision{Allowed: false, Reason: ReasonMissingAcknowledgment, RuleIndex: -1, Classes: classes}, nil
	}
	return Decision{Allowed: false, Reason: ReasonNoGrant, RuleIndex: -1, Classes: classes}, nil
}

// validateCandidate checks the candidate and returns its IPv4 form when it is
// IPv4-mapped IPv6.
func validateCandidate(addr netip.Addr, zone string, port uint16) (netip.Addr, error) {
	if !addr.IsValid() {
		return netip.Addr{}, candidateError("address is not valid")
	}
	if addr.Zone() != "" {
		return netip.Addr{}, candidateError("address carries an embedded zone; pass the scope separately")
	}
	if port == 0 {
		return netip.Addr{}, candidateError("port must be between 1 and 65535")
	}
	dest := addr.Unmap()
	if zone != "" {
		if !validZone(zone) {
			return netip.Addr{}, candidateError("zone text is not valid")
		}
		if !dest.Is6() || !dest.IsLinkLocalUnicast() {
			return netip.Addr{}, candidateError("a zone requires an IPv6 link-local unicast address")
		}
	}
	if invalidDestination(dest) {
		return netip.Addr{}, candidateError("address is unspecified, multicast or broadcast")
	}
	return dest, nil
}

// classify returns the class set of an unmapped destination.
func (p Policy) classify(dest netip.Addr) ClassSet {
	var set ClassSet
	for _, e := range classificationTable {
		if e.Prefix.Contains(dest) && !anyContains(e.Except, dest) {
			set |= e.Classes
		}
	}
	for _, m := range builtInMetadata {
		if m.Contains(dest) {
			set |= ClassMetadata
		}
	}
	for _, x := range p.exts {
		if x.Contains(dest) {
			set |= ClassMetadata
		}
	}
	if set == 0 {
		return ClassPublic
	}
	return set
}

// matches reports whether the rule covers the unmapped destination, port and
// scope. An allow rule matches only the same scope, so a rule without a zone
// matches only a candidate without a scope. A deny rule without a zone matches
// every scope, so a scope can never bypass a deny.
func (r Rule) matches(dest netip.Addr, zone string, port uint16) bool {
	if !r.prefix.Contains(dest) || !portIn(r.ports, port) {
		return false
	}
	if r.target.IsValid() && r.target != dest {
		return false
	}
	if r.kind == RuleAllow {
		return r.zone == zone
	}
	return r.zone == "" || r.zone == zone
}

func portIn(ranges []PortRange, port uint16) bool {
	for _, r := range ranges {
		if port >= r.Lo && port <= r.Hi {
			return true
		}
	}
	return false
}

func anyContains(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// invalidDestination reports addresses that are never a direct unicast target.
func invalidDestination(a netip.Addr) bool {
	return a.IsUnspecified() || a.IsMulticast() || a == broadcastAddr
}

// validZone reports whether zone is 1 to 15 bytes from ASCII letters, digits,
// dots, hyphens and underscores. That matches the Linux interface-name limit.
func validZone(zone string) bool {
	if len(zone) < 1 || len(zone) > 15 {
		return false
	}
	for i := 0; i < len(zone); i++ {
		c := zone[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func ruleError(msg string) error {
	return fmt.Errorf("%w: %s", ErrInvalidRule, msg)
}

func candidateError(msg string) error {
	return fmt.Errorf("%w: %s", ErrInvalidCandidate, msg)
}
