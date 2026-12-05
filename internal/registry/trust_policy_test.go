package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/trust"
)

func TestRootSetEncodingIsLengthDelimitedBigEndian(t *testing.T) {
	got, err := encodeRootSetDER([][]byte{{0x30, 0x01}, {0x30, 0x02, 0x03}})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want := []byte{0, 0, 0, 2, 0x30, 0x01, 0, 0, 0, 3, 0x30, 0x02, 0x03}
	if !bytes.Equal(got, want) {
		t.Fatalf("encoding %x, want %x", got, want)
	}
}

func TestRootSetRoundTripKeepsOrderAndBytes(t *testing.T) {
	roots := [][]byte{{1}, {2, 2}, {3, 3, 3}}
	enc, err := encodeRootSetDER(roots)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	dec, err := decodeRootSetDER(enc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !sameRootSet(dec, roots) {
		t.Fatalf("round trip = %x, want %x", dec, roots)
	}
}

func TestRootSetDecodingRefusesMalformedInput(t *testing.T) {
	valid, err := encodeRootSetDER([][]byte{{0xAA}, {0xBB, 0xCC}})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	cases := map[string][]byte{
		"empty":                nil,
		"trailing byte":        append(append([]byte(nil), valid...), 0x00),
		"partial length field": {0, 0},
		"length overruns":      {0, 0, 0, 9, 0xAA},
		"zero-length root":     {0, 0, 0, 0},
	}
	for name, data := range cases {
		if _, err := decodeRootSetDER(data); err == nil {
			t.Fatalf("%s: decoded without error", name)
		}
	}
}

func TestRootSetEncodingRefusesEmptySetAndEmptyRoots(t *testing.T) {
	if _, err := encodeRootSetDER(nil); codeOf(err) != CodeConfiguration {
		t.Fatalf("empty set: code %q, want %q", codeOf(err), CodeConfiguration)
	}
	if _, err := encodeRootSetDER([][]byte{{}}); codeOf(err) != CodeConfiguration {
		t.Fatalf("empty root: code %q, want %q", codeOf(err), CodeConfiguration)
	}
}

func TestCanonicalOrderRequiresStrictAscent(t *testing.T) {
	if !isCanonicalOrder([][]byte{{1}, {2}}) {
		t.Fatal("ascending set refused")
	}
	if isCanonicalOrder([][]byte{{2}, {1}}) {
		t.Fatal("descending set accepted")
	}
	if isCanonicalOrder([][]byte{{1}, {1}}) {
		t.Fatal("duplicate accepted")
	}
	if isCanonicalOrder(nil) {
		t.Fatal("empty set accepted")
	}
}

func TestStoredModeNamesMatchTrustModes(t *testing.T) {
	if got, err := storedMode(trust.ModeSystem); err != nil || got != "system" {
		t.Fatalf("system: %q, %v", got, err)
	}
	if got, err := storedMode(trust.ModeCustom); err != nil || got != "custom" {
		t.Fatalf("custom: %q, %v", got, err)
	}
	if _, err := storedMode(trust.Mode(0)); codeOf(err) != CodeConfiguration {
		t.Fatalf("zero mode: code %q, want %q", codeOf(err), CodeConfiguration)
	}
}

func TestProfileIDRules(t *testing.T) {
	accepted := []string{"p", strings.Repeat("a", 128), strings.Repeat("é", 128)}
	refused := []string{"", strings.Repeat("a", 129), "bad\x00id", "bad\xffid"}
	for _, id := range accepted {
		if err := validateProfileID(id); err != nil {
			t.Fatalf("%q refused: %v", id, err)
		}
	}
	for _, id := range refused {
		if codeOf(validateProfileID(id)) != CodeConfiguration {
			t.Fatalf("%q accepted", id)
		}
	}
}

func TestVersionIdentifiersAreCanonicalDecimal(t *testing.T) {
	for _, s := range []string{"1", "2", "10"} {
		if _, ok := versionNumber(s); !ok {
			t.Fatalf("%q refused", s)
		}
	}
	for _, s := range []string{"", "0", "01", "+1", "-1", "1.0", " 1", "x"} {
		if _, ok := versionNumber(s); ok {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestNextVersionIsOneMoreThanTheHighest(t *testing.T) {
	if got, err := nextVersion(nil); err != nil || got != "1" {
		t.Fatalf("first version = %q, %v; want 1", got, err)
	}
	got, err := nextVersion([]TrustVersion{{Version: "2"}, {Version: "10"}, {Version: "9"}})
	if err != nil || got != "11" {
		t.Fatalf("next after 2, 10, 9 = %q, %v; want 11", got, err)
	}
}

func TestPolicyIdentityRequiresAValidPolicy(t *testing.T) {
	if _, _, err := policyIdentity(policy.Policy{}); codeOf(err) != CodeConfiguration {
		t.Fatalf("zero policy: code %q, want %q", codeOf(err), CodeConfiguration)
	}
	p, err := policy.NewPolicy(nil, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	text, digest, err := policyIdentity(p)
	if err != nil {
		t.Fatalf("valid policy refused: %v", err)
	}
	d := p.Digest()
	if digest != hex.EncodeToString(d[:]) || sha256.Sum256([]byte(text)) != d {
		t.Fatal("identity does not match the digest of the canonical text")
	}
}

// TestUnsafeOperationsRefuseBeforeTouchingTheDatabase uses a registry with no connection. Each call must refuse before
// it reads the connection, so a reached connection would panic the test.
func TestUnsafeOperationsRefuseBeforeTouchingTheDatabase(t *testing.T) {
	var r Registry
	if _, err := r.ImportTrust(context.Background(), trust.Snapshot{}); codeOf(err) != CodeConfiguration {
		t.Fatalf("zero snapshot: code %q, want %q", codeOf(err), CodeConfiguration)
	}
	if _, err := r.ReplacePolicy(context.Background(), policy.Policy{}); codeOf(err) != CodeConfiguration {
		t.Fatalf("zero policy: code %q, want %q", codeOf(err), CodeConfiguration)
	}
}

// sameRootSet reports whether two root sets hold the same DER values in the same order.
func sameRootSet(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
