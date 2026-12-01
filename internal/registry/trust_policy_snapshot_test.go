package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// TestSnapshotRefusesUnusableTrustSelectionBeforeAnyQuery: a profile or version that is not in canonical form is a
// configuration error. The querier is nil, so a query would panic: the refusal happens before any read.
func TestSnapshotRefusesUnusableTrustSelectionBeforeAnyQuery(t *testing.T) {
	longProfile := strings.Repeat("p", maxProfileIDChars+1)
	cases := []struct{ name, profile, version string }{
		{"leading zero", "profile", "01"},
		{"zero", "profile", "0"},
		{"plus sign", "profile", "+1"},
		{"empty version", "profile", ""},
		{"not a number", "profile", "latest"},
		{"padded", "profile", " 1"},
		{"empty profile", "", "1"},
		{"oversized profile", longProfile, "1"},
		{"NUL in profile", "pro\x00file", "1"},
	}
	for _, c := range cases {
		v, err := selectedTrustVersion(context.Background(), nil, c.profile, c.version)
		if got := codeOf(err); got != CodeConfiguration {
			t.Fatalf("%s: code %q (err %v), want %q", c.name, got, err, CodeConfiguration)
		}
		if err.Error() != "registry: configuration_error" {
			t.Fatalf("%s: error text %q carries more than the code", c.name, err.Error())
		}
		if v.Version != "" || v.Roots != nil {
			t.Fatalf("%s: a trust version was returned with the error: %+v", c.name, v)
		}
	}
}

// TestSnapshotPolicyRecordRequiresMatchingText: a stored digest is accepted only with the canonical text that hashes to
// it. A missing text and a different text are storage errors, and no record is returned.
func TestSnapshotPolicyRecordRequiresMatchingText(t *testing.T) {
	text := "rule one\nrule two\n"
	sum := sha256.Sum256([]byte(text))
	digest := hex.EncodeToString(sum[:])

	rec, err := policyRecordOf(digest, &text)
	if err != nil || rec != (PolicyRecord{Digest: digest, CanonicalText: text}) {
		t.Fatalf("matching text: record %+v, err %v", rec, err)
	}
	other := text + " "
	for name, in := range map[string]*string{"missing text": nil, "different text": &other} {
		rec, err := policyRecordOf(digest, in)
		if got := codeOf(err); got != CodeStorage {
			t.Fatalf("%s: code %q (err %v), want %q", name, got, err, CodeStorage)
		}
		if rec != (PolicyRecord{}) {
			t.Fatalf("%s: a record was returned with the error: %+v", name, rec)
		}
	}
	if err := func() error { _, err := policyRecordOf(strings.Repeat("0", 64), &text); return err }(); codeOf(err) != CodeStorage {
		t.Fatalf("a zero digest was accepted for a text that does not hash to it: %v", err)
	}
}

// TestSnapshotUnknownRegistrationIsRefusedBeforeAnyQuery: an identifier that cannot name a record is not_found. The
// registry has no connection, so a query would panic.
func TestSnapshotUnknownRegistrationIsRefusedBeforeAnyQuery(t *testing.T) {
	var r Registry
	for name, id := range map[string]string{
		"empty":     "",
		"oversized": strings.Repeat("r", maxRegistrationIDChars+1),
		"NUL":       "reg-\x00",
		"bad UTF-8": "reg-\xff",
	} {
		snap, err := r.CaptureEffectiveSnapshot(context.Background(), id)
		if got := codeOf(err); got != CodeNotFound {
			t.Fatalf("%s: code %q (err %v), want %q", name, got, err, CodeNotFound)
		}
		if snap.Endpoint.RegistrationID != "" || snap.Trust.Roots != nil || snap.Policy != (PolicyRecord{}) {
			t.Fatalf("%s: a snapshot was returned with the error: %+v", name, snap)
		}
	}
}

// TestSnapshotSourceUsesOneReadOnlyRepeatableReadAndNoNetwork: the snapshot file opens its own read-only REPEATABLE READ
// transaction instead of WithTx, imports no network or process package, reads no wall clock, and contains no SQL that
// writes or locks.
func TestSnapshotSourceUsesOneReadOnlyRepeatableReadAndNoNetwork(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "snapshot.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range file.Imports {
		switch strings.Trim(imp.Path.Value, `"`) {
		case "net", "net/http", "os/exec", "crypto/tls":
			t.Fatalf("snapshot.go imports %s", imp.Path.Value)
		}
	}
	selectors := map[string]bool{}
	var literals []string
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			// Every selector is recorded by its name alone, and one on a plain identifier also with that identifier.
			selectors["."+x.Sel.Name] = true
			if id, ok := x.X.(*ast.Ident); ok {
				selectors[id.Name+"."+x.Sel.Name] = true
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, err := strconv.Unquote(x.Value)
				if err != nil {
					t.Fatalf("string literal %s: %v", x.Value, err)
				}
				literals = append(literals, s)
			}
		}
		return true
	})
	for _, want := range []string{"pgx.RepeatableRead", "pgx.ReadOnly", ".BeginTx", ".Rollback"} {
		if !selectors[want] {
			t.Fatalf("snapshot.go does not use %s", want)
		}
	}
	for _, banned := range []string{"time.Now", ".WithTx", ".Commit", ".Exec", ".CopyFrom", ".SendBatch"} {
		if selectors[banned] {
			t.Fatalf("snapshot.go uses %s", banned)
		}
	}
	for _, lit := range literals {
		upper := strings.ToUpper(lit)
		for _, banned := range []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE", "FOR SHARE", "FOR KEY SHARE", "ADVISORY", "LOCK", "CREATE", "ALTER", "DROP", "GRANT"} {
			if strings.Contains(upper, banned) {
				t.Fatalf("snapshot.go has a string literal that contains %q: %q", banned, lit)
			}
		}
	}
}
