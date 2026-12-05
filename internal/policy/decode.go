package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// The decoder rebuilds a Policy from stored canonical text. It is strict on
// purpose. The rebuilt canonical text must equal the input byte for byte, so an
// accepted input is exactly the text that NewPolicy produces. Any other input is
// rejected, including a different field order, an unsorted or duplicate line, an
// unmerged port range, a different letter case or a missing final newline.

var (
	// ErrInvalidEncoding reports stored policy text that is not in the exact
	// canonical form, or that does not rebuild to a valid policy.
	ErrInvalidEncoding = errors.New("stored policy text is not in canonical form")

	// ErrUnsupportedVersion reports stored policy text written for another
	// canonical-format or classification-table version. The operator must
	// replace the policy.
	ErrUnsupportedVersion = errors.New("stored policy version is not supported")

	// ErrDigestMismatch reports stored policy text whose rebuilt digest differs
	// from the stored digest.
	ErrDigestMismatch = errors.New("stored policy digest does not match its text")
)

// maxEncodingBytes bounds the text that DecodePolicy accepts. The bound is
// checked before any parsing.
const maxEncodingBytes = 1 << 20

// ruleFieldKeys are the rule-line fields after the leading "rule" word, in their
// fixed canonical order.
var ruleFieldKeys = [6]string{"kind=", "prefix=", "ports=", "acks=", "target=", "zone="}

// DecodePolicy rebuilds a Policy from its stored canonical text and stored digest.
// It succeeds only when the rebuilt canonical text equals text byte for byte and
// the rebuilt digest equals digest. On failure it returns the zero Policy, which
// Authorize rejects with ErrInvalidPolicy, and an error that wraps one of
// ErrInvalidEncoding, ErrUnsupportedVersion, ErrDigestMismatch, ErrInvalidRule or
// ErrInvalidExtension. A failure never yields an empty or allow-all policy. Error
// messages name fields and line numbers and never echo the input.
func DecodePolicy(text string, digest [32]byte) (Policy, error) {
	if len(text) > maxEncodingBytes {
		return Policy{}, encodingError(fmt.Sprintf("text is longer than %d bytes", maxEncodingBytes))
	}
	if !strings.HasSuffix(text, "\n") {
		return Policy{}, encodingError("text does not end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if err := checkHeader(lines[0]); err != nil {
		return Policy{}, err
	}

	var rules []Rule
	var exts []netip.Prefix
	for i := 1; i < len(lines); i++ {
		line, lineNo := lines[i], i+1
		switch {
		case strings.HasPrefix(line, "rule "):
			if len(exts) > 0 {
				return Policy{}, encodingError(fmt.Sprintf("line %d is a rule line after a metadata-extension line", lineNo))
			}
			r, err := decodeRule(line, lineNo)
			if err != nil {
				return Policy{}, err
			}
			rules = append(rules, r)
		case strings.HasPrefix(line, "metadata-extension "):
			x, err := decodeExtension(line, lineNo)
			if err != nil {
				return Policy{}, err
			}
			exts = append(exts, x)
		default:
			return Policy{}, encodingError(fmt.Sprintf("line %d is neither a rule nor a metadata-extension line", lineNo))
		}
	}

	p, err := NewPolicy(rules, exts)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %w", ErrInvalidEncoding, err)
	}
	if p.CanonicalText() != text {
		return Policy{}, encodingError("text is not the canonical form of the policy it describes")
	}
	if p.Digest() != digest {
		return Policy{}, fmt.Errorf("%w: rebuilt digest differs from the stored digest", ErrDigestMismatch)
	}
	return p, nil
}

// encodingError returns an error that wraps ErrInvalidEncoding.
func encodingError(msg string) error {
	return fmt.Errorf("%w: %s", ErrInvalidEncoding, msg)
}

// canonicalHeader is the first line that encodePolicy writes.
func canonicalHeader() string {
	return "policy format=" + strconv.Itoa(policyFormatVersion) +
		" classification=" + strconv.Itoa(ClassificationTableVersion)
}

// checkHeader accepts only the exact header of this format and classification
// version. A header that names another version gets its own error, which names
// the stored and the supported versions.
func checkHeader(line string) error {
	if line == canonicalHeader() {
		return nil
	}
	if format, class, ok := parseHeaderVersions(line); ok &&
		(format != policyFormatVersion || class != ClassificationTableVersion) {
		return fmt.Errorf("%w: stored format=%d classification=%d, supported format=%d classification=%d; replace the policy",
			ErrUnsupportedVersion, format, class, policyFormatVersion, ClassificationTableVersion)
	}
	return encodingError("the header is not " + canonicalHeader())
}

// parseHeaderVersions reads the format and classification numbers from a header
// line of the form "policy format=N classification=M".
func parseHeaderVersions(line string) (format, class uint64, ok bool) {
	fields := strings.Split(line, " ")
	if len(fields) != 3 || fields[0] != "policy" {
		return 0, 0, false
	}
	fv, okFormat := strings.CutPrefix(fields[1], "format=")
	cv, okClass := strings.CutPrefix(fields[2], "classification=")
	if !okFormat || !okClass {
		return 0, 0, false
	}
	format, errFormat := strconv.ParseUint(fv, 10, 32)
	class, errClass := strconv.ParseUint(cv, 10, 32)
	if errFormat != nil || errClass != nil {
		return 0, 0, false
	}
	return format, class, true
}

// decodeRule parses one canonical rule line and builds it through NewRule.
func decodeRule(line string, lineNo int) (Rule, error) {
	fields := strings.Split(line, " ")
	if len(fields) != 1+len(ruleFieldKeys) || fields[0] != "rule" {
		return Rule{}, encodingError(fmt.Sprintf("line %d does not have the rule fields in canonical order", lineNo))
	}
	var v [6]string
	for i, key := range ruleFieldKeys {
		value, ok := strings.CutPrefix(fields[i+1], key)
		if !ok {
			return Rule{}, encodingError(fmt.Sprintf("line %d: field %d is not %s", lineNo, i+1, key))
		}
		v[i] = value
	}

	var kind RuleKind
	switch v[0] {
	case "allow":
		kind = RuleAllow
	case "deny":
		kind = RuleDeny
	default:
		return Rule{}, encodingError(fmt.Sprintf("line %d: kind is neither allow nor deny", lineNo))
	}
	prefix, err := netip.ParsePrefix(v[1])
	if err != nil {
		return Rule{}, encodingError(fmt.Sprintf("line %d: prefix is not a valid prefix", lineNo))
	}
	ports, ok := parsePorts(v[2])
	if !ok {
		return Rule{}, encodingError(fmt.Sprintf("line %d: ports are not decimal lo-hi ranges", lineNo))
	}
	acks, ok := parseAcks(v[3])
	if !ok {
		return Rule{}, encodingError(fmt.Sprintf("line %d: acknowledgments are not protected class names", lineNo))
	}
	var target netip.Addr
	if v[4] != "-" {
		if strings.Contains(v[4], "%") {
			return Rule{}, encodingError(fmt.Sprintf("line %d: target carries a zone", lineNo))
		}
		target, err = netip.ParseAddr(v[4])
		if err != nil {
			return Rule{}, encodingError(fmt.Sprintf("line %d: target is not an address", lineNo))
		}
	}
	zone := v[5]
	if zone == "-" {
		// The absent-zone marker. NewRule rejects "-" as a zone, so the text
		// "-" can only be this marker and decodes as no zone.
		zone = ""
	}
	r, err := NewRule(kind, prefix, ports, acks, target, zone)
	if err != nil {
		return Rule{}, fmt.Errorf("%w: line %d: %w", ErrInvalidEncoding, lineNo, err)
	}
	return r, nil
}

// decodeExtension parses one canonical metadata-extension line.
func decodeExtension(line string, lineNo int) (netip.Prefix, error) {
	fields := strings.Split(line, " ")
	if len(fields) != 2 || fields[0] != "metadata-extension" {
		return netip.Prefix{}, encodingError(fmt.Sprintf("line %d is not a metadata-extension line", lineNo))
	}
	value, ok := strings.CutPrefix(fields[1], "prefix=")
	if !ok {
		return netip.Prefix{}, encodingError(fmt.Sprintf("line %d: field is not prefix=", lineNo))
	}
	x, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, encodingError(fmt.Sprintf("line %d: prefix is not a valid prefix", lineNo))
	}
	return x, nil
}

// parsePorts reads a comma-separated list of decimal lo-hi ranges. Range validity
// and merging are checked later, by NewRule and by the byte comparison.
func parsePorts(s string) ([]PortRange, bool) {
	parts := strings.Split(s, ",")
	out := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		lo, hi, ok := strings.Cut(part, "-")
		if !ok {
			return nil, false
		}
		l, errLo := strconv.ParseUint(lo, 10, 16)
		h, errHi := strconv.ParseUint(hi, 10, 16)
		if errLo != nil || errHi != nil {
			return nil, false
		}
		out = append(out, PortRange{Lo: uint16(l), Hi: uint16(h)})
	}
	return out, true
}

// parseAcks reads a comma-separated list of protected class names, or "-" for an
// empty set. The public class is not an acknowledgment and is rejected.
func parseAcks(s string) (ClassSet, bool) {
	if s == "-" {
		return 0, true
	}
	var acks ClassSet
	for _, name := range strings.Split(s, ",") {
		class, ok := protectedClassNamed(name)
		if !ok {
			return 0, false
		}
		acks |= class
	}
	return acks, true
}

// protectedClassNamed returns the class for an acknowledgment name.
func protectedClassNamed(name string) (ClassSet, bool) {
	for _, c := range classNames {
		if c.class != ClassPublic && c.name == name {
			return c.class, true
		}
	}
	return 0, false
}
