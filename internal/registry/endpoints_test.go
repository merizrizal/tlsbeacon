package registry

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
)

// endpointSpellingCases returns valid creation inputs whose spellings cover every host and identity form that a stored
// row can hold: a scoped link-local address, an IPv4-mapped address, a DNS name with a trailing dot and mixed case, an
// IP connection with a distinct DNS identity, a global IPv6 address, and whitespace around the input. The trust
// selection is left for the caller to set.
func endpointSpellingCases() []endpoint.CreateInput {
	base := func(label, host, identity string) endpoint.CreateInput {
		return endpoint.CreateInput{Label: label, ConnectionHost: host, Port: "443", ExpectedIdentity: identity}
	}
	return []endpoint.CreateInput{
		base("scoped-bracketed", "[fe80::1%eth0]", "example.test"),
		base("scoped-bare", "fe80::1%eth0", "example.test"),
		base("ipv4-mapped", "::ffff:127.0.0.1", "127.0.0.1"),
		base("dns-trailing-dot", "Example.TEST.", "EXAMPLE.test"),
		base("ip-with-dns-identity", "127.0.0.1", "Example.TEST"),
		base("ipv6-global", "2001:DB8::1", "2001:db8::1"),
		base("padded-input", "  example.test  ", "example.test"),
	}
}

// TestKindNameStoresFamiliesAsDnsOrIp: DNS names are stored as dns, and both IP families are stored as ip, with the
// family derived from the canonical text on restore.
func TestKindNameStoresFamiliesAsDnsOrIp(t *testing.T) {
	if kindName(endpoint.KindDNSName) != "dns" || kindName(endpoint.KindIPv4) != "ip" || kindName(endpoint.KindIPv6) != "ip" {
		t.Fatalf("kind names: dns=%q ipv4=%q ipv6=%q", kindName(endpoint.KindDNSName), kindName(endpoint.KindIPv4), kindName(endpoint.KindIPv6))
	}
}

// TestRestoreRebuildsExactlyWhatWasStored: each stored spelling rebuilds an endpoint equal to the one that was created,
// including its display spelling, its canonical identity, and its scope.
func TestRestoreRebuildsExactlyWhatWasStored(t *testing.T) {
	for _, in := range endpointSpellingCases() {
		in.TrustProfile, in.TrustVersion = "pure-profile", "1"
		ep, err := endpoint.Create(in)
		if err != nil {
			t.Fatalf("%s: create: %v", in.Label, err)
		}
		restored, err := restoreEndpoint(rowFromEndpoint(ep, "reg-pure", "mon-pure", 1))
		if err != nil {
			t.Fatalf("%s: restore: %v", in.Label, err)
		}
		if restored != ep {
			t.Fatalf("%s: restored %+v, want %+v", in.Label, restored, ep)
		}
	}
}

// TestRestoreRefusesEachMismatchedColumn: any stored column that differs from what the stored spelling rebuilds is a
// verification failure. Nothing is repaired.
func TestRestoreRefusesEachMismatchedColumn(t *testing.T) {
	in := endpointSpellingCases()[0]
	in.TrustProfile, in.TrustVersion = "pure-profile", "1"
	ep, err := endpoint.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	good := rowFromEndpoint(ep, "reg-pure", "mon-pure", 1)
	if _, err := restoreEndpoint(good); err != nil {
		t.Fatalf("the unmodified row must restore: %v", err)
	}
	mutations := map[string]func(*endpointRow){
		"canonical host":     func(r *endpointRow) { r.hostCanonical = "fe80::2" },
		"host kind":          func(r *endpointRow) { r.hostKind = "dns" },
		"missing zone":       func(r *endpointRow) { r.hostZone = "" },
		"host display":       func(r *endpointRow) { r.hostDisplay = r.hostDisplay + " " },
		"canonical identity": func(r *endpointRow) { r.identityCanonical = "other.test" },
		"identity kind":      func(r *endpointRow) { r.identityKind = "ip" },
		"zero port":          func(r *endpointRow) { r.port = 0 },
		"zero interval":      func(r *endpointRow) { r.intervalNs = 0 },
		"threshold order":    func(r *endpointRow) { r.criticalNs = r.warningNs },
		"blank label":        func(r *endpointRow) { r.label = "" },
		"blank trust":        func(r *endpointRow) { r.trustProfile = "" },
	}
	for name, mutate := range mutations {
		row := good
		mutate(&row)
		if _, err := restoreEndpoint(row); !errors.Is(err, errCorrupt) {
			t.Fatalf("%s: restore error %v, want a verification failure", name, err)
		}
	}
}

// TestOpaqueIdentifiersHavePrefixAndShape: an identifier is the prefix and 32 lowercase hexadecimal characters, and two
// draws differ.
func TestOpaqueIdentifiersHavePrefixAndShape(t *testing.T) {
	for _, prefix := range []string{registrationPrefix, monitoringPrefix} {
		id, err := newOpaqueID(prefix)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(id, prefix) || len(id) != len(prefix)+2*idRandomBytes || !onlyLowerHex(id[len(prefix):]) {
			t.Fatalf("identifier %q has the wrong shape", id)
		}
		if len(id) > maxRegistrationIDChars {
			t.Fatalf("identifier %q exceeds the schema limit", id)
		}
		again, err := newOpaqueID(prefix)
		if err != nil {
			t.Fatal(err)
		}
		if again == id {
			t.Fatalf("two identifiers repeated: %q", id)
		}
	}
}

// TestEndpointSourceImportsNoNetworkAndReadsNoClock: the endpoint file imports no network package, runs no command and
// reads no wall clock. Timestamps come from the database.
func TestEndpointSourceImportsNoNetworkAndReadsNoClock(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "endpoints.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range file.Imports {
		switch strings.Trim(imp.Path.Value, `"`) {
		case "net", "net/http", "os/exec":
			t.Fatalf("endpoints.go imports %s", imp.Path.Value)
		}
	}
	src, err := os.ReadFile("endpoints.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "time.Now") {
		t.Fatal("endpoints.go reads the Go clock")
	}
}

// onlyLowerHex reports whether s holds only lowercase hexadecimal characters.
func onlyLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return s != ""
}
