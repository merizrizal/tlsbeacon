//go:build linux

package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// currentCAPEM is a test-only self-signed CA certificate valid from 2026-01-01
// to 2126-01-01. Only its public certificate is embedded; its private key was
// discarded when it was generated.
const currentCAPEM = `-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIDBnkyMAoGCCqGSM49BAMCMCcxJTAjBgNVBAMTHHRsc2Jl
YWNvbiBmaXh0dXJlIGN1cnJlbnQgQ0EwIBcNMjYwMTAxMDAwMDAwWhgPMjEyNjAx
MDEwMDAwMDBaMCcxJTAjBgNVBAMTHHRsc2JlYWNvbiBmaXh0dXJlIGN1cnJlbnQg
Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARbaXa9blSoWfbnsEM/jrHchoh3
liLtQDRFVW7ezlOOk9JEoG4lAQ20CMtW9bHKJncbgNr2h9VzjT/eDlPCQu5fo0Iw
QDAOBgNVHQ8BAf8EBAMCAgQwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUcn+5
FxzxZxBfr82hzx0LmYxAf2cwCgYIKoZIzj0EAwIDSAAwRQIhAOd+TzrlMplaglxe
osCOh2lH18GOS0ixuy2028h3adihAiA2EPB2+SqFIv+eqxAZisk1TYfIf5rIO70f
sqBDtrLzKA==
-----END CERTIFICATE-----
`

var caSerial int64

// newCADER returns the DER of a fresh self-signed CA with zero validity. That
// validity lies in the past, so the certificate is expired. Import must accept
// it anyway, because the import never evaluates time.
func newCADER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test-only key: %v", err)
	}
	caSerial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(caSerial),
		Subject:               pkix.Name{CommonName: "tlsbeacon test CA " + strconv.FormatInt(caSerial, 10)},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test-only CA: %v", err)
	}
	return der
}

// newLeafDER returns a self-signed certificate that is not a CA. With basic set
// it carries an explicit CA:FALSE basic constraints extension; without it the
// certificate has no basic constraints at all.
func newLeafDER(t *testing.T, basic bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test-only key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "tlsbeacon test leaf"},
		BasicConstraintsValid: basic,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test-only leaf: %v", err)
	}
	return der
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("read test-only randomness: %v", err)
	}
	return b
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemOfBytes(blockType string, body []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: body})
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// fixtureDir returns a new, owner-only directory outside the test's own temporary
// tree. t.TempDir's per-test subdirectory inherits the session umask (002 here),
// which makes it group-writable; the reader must then refuse it by design. A
// directory from os.MkdirTemp is created 0700 regardless of umask.
func fixtureDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "trust-fixture-")
	if err != nil {
		t.Fatalf("create fixture directory: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// writeFixture writes data to a new file in a new owner-only directory and then
// sets the exact mode.
func writeFixture(t *testing.T, data []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(fixtureDir(t), "bundle.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}
	return path
}

// sortedDistinct is the independent expected-value helper for the canonical set:
// duplicates removed, remaining entries in ascending byte order.
func sortedDistinct(ders [][]byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, d := range ders {
		if !seen[string(d)] {
			seen[string(d)] = true
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i], out[j]) < 0 })
	return out
}

// expectedRootSetDigest builds the canonical encoding E explicitly and hashes
// it. It deliberately does not call the implementation's digest function.
func expectedRootSetDigest(ders [][]byte) [sha256.Size]byte {
	var enc bytes.Buffer
	for _, der := range sortedDistinct(ders) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(der)))
		enc.Write(n[:])
		enc.Write(der)
	}
	return sha256.Sum256(enc.Bytes())
}

// independentCertificates decodes a file with encoding/pem directly and returns
// every CERTIFICATE block body, duplicates included.
func independentCertificates(t *testing.T, data []byte) [][]byte {
	t.Helper()
	var out [][]byte
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return out
		}
		if block.Type == "CERTIFICATE" {
			out = append(out, block.Bytes)
		}
		rest = next
	}
}

func requireRoots(t *testing.T, snap Snapshot, want [][]byte) {
	t.Helper()
	got := snap.Roots()
	if len(got) != len(want) {
		t.Fatalf("got %d roots, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("root %d differs from the expected DER", i)
		}
	}
}

func requireReject(t *testing.T, snap Snapshot, err error, want Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("want rejection %q, got success with %d roots", want, len(snap.Roots()))
	}
	var te *Error
	if !errors.As(err, &te) {
		t.Fatalf("want *Error, got %T: %v", err, err)
	}
	if te.Reason != want {
		t.Fatalf("reason = %q, want %q (%v)", te.Reason, want, err)
	}
	if !reflect.DeepEqual(snap, Snapshot{}) {
		t.Fatalf("rejected import returned a non-zero snapshot")
	}
}

// requireNoEcho proves that an error message repeats none of the given secret
// bytes, including their base64 form.
func requireNoEcho(t *testing.T, err error, secret []byte) {
	t.Helper()
	msg := err.Error()
	enc := base64.StdEncoding.EncodeToString(secret)
	for _, fragment := range []string{enc[:16], enc[len(enc)-16:], string(secret[:16])} {
		if strings.Contains(msg, fragment) {
			t.Fatalf("error message echoes key material")
		}
	}
}

func mustDecodeOne(t *testing.T, data string) []byte {
	t.Helper()
	blocks := independentCertificates(t, []byte(data))
	if len(blocks) != 1 {
		t.Fatalf("fixture holds %d certificates, want 1", len(blocks))
	}
	return blocks[0]
}

func TestCustomImportAcceptsValidBundles(t *testing.T) {
	a, b, c := newCADER(t), newCADER(t), newCADER(t)
	current := mustDecodeOne(t, currentCAPEM)

	cases := []struct {
		name    string
		content []byte
		want    [][]byte
	}{
		{"single self-signed CA", pemCert(a), [][]byte{a}},
		{"current CA fixture not expired", []byte(currentCAPEM), [][]byte{current}},
		{"several CAs", concat(pemCert(c), pemCert(a), pemCert(b)), [][]byte{a, b, c}},
		{"duplicates collapse to one entry", concat(pemCert(a), pemCert(a), pemCert(b)), [][]byte{a, b}},
		{"reordered entries", concat(pemCert(b), pemCert(c), pemCert(a)), [][]byte{a, b, c}},
		{"whitespace around blocks", concat([]byte("\n \t\r\n"), pemCert(a), []byte("  \r\n\n")), [][]byte{a}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFixture(t, tc.content, 0o600)
			snap, err := ImportCustom("lab-ca", path)
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if snap.Mode() != ModeCustom || snap.ProfileID() != "lab-ca" {
				t.Fatalf("mode/profile = %v/%q, want custom/lab-ca", snap.Mode(), snap.ProfileID())
			}
			want := sortedDistinct(tc.want)
			requireRoots(t, snap, want)
			// The accessor set must equal the set decoded independently from the file.
			requireRoots(t, snap, sortedDistinct(independentCertificates(t, tc.content)))
			if got, exp := snap.RootSetDigest(), expectedRootSetDigest(tc.want); got != exp {
				t.Fatalf("root-set digest mismatch")
			}
			if got, exp := snap.SourceDigest(), sha256.Sum256(tc.content); got != exp {
				t.Fatalf("source digest is not SHA-256 of the exact bytes written")
			}
		})
	}
}

func TestEquivalenceAndIdentity(t *testing.T) {
	a, b := newCADER(t), newCADER(t)
	ab := writeFixture(t, concat(pemCert(a), pemCert(b)), 0o600)
	ba := writeFixture(t, concat(pemCert(b), pemCert(a)), 0o600)

	first, err := ImportCustom("lab-ca", ab)
	if err != nil {
		t.Fatalf("first import: %v", err)
	}
	reordered, err := ImportCustom("lab-ca", ba)
	if err != nil {
		t.Fatalf("reordered import: %v", err)
	}
	again, err := ImportCustom("lab-ca", ab)
	if err != nil {
		t.Fatalf("re-import of unchanged file: %v", err)
	}

	if !EquivalentRootSets(first, reordered) {
		t.Errorf("reordered entries must be equivalent to the canonical set")
	}
	if first.SourceDigest() == reordered.SourceDigest() {
		t.Errorf("different source bytes must have different source digests")
	}
	if !EquivalentRootSets(first, again) || !reflect.DeepEqual(first, again) {
		t.Errorf("re-import of an unchanged file must equal the first import")
	}
	if EquivalentRootSets(first, Snapshot{}) || EquivalentRootSets(Snapshot{}, Snapshot{}) {
		t.Errorf("a zero snapshot must never be equivalent")
	}

	otherProfile, err := ImportCustom("lab-ca-2", ab)
	if err != nil {
		t.Fatalf("other-profile import: %v", err)
	}
	if EquivalentRootSets(first, otherProfile) {
		t.Errorf("the same roots under different profile IDs must not be equivalent")
	}
	if otherProfile.RootSetDigest() != first.RootSetDigest() {
		t.Errorf("profile ID must not change the root-set digest")
	}

	system, err := ImportSystem("lab-ca", ab)
	if err != nil {
		t.Fatalf("system import of owner-only file: %v", err)
	}
	if EquivalentRootSets(first, system) {
		t.Errorf("the same bytes imported as system and custom must not be equivalent")
	}
	if system.RootSetDigest() != first.RootSetDigest() {
		t.Errorf("mode must not change the root-set digest")
	}
}

func TestSnapshotIsImmutable(t *testing.T) {
	a, b := newCADER(t), newCADER(t)
	path := writeFixture(t, pemCert(a), 0o600)
	snap, err := ImportCustom("lab-ca", path)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	wantRoots := [][]byte{a}
	wantRootDigest := snap.RootSetDigest()
	wantSourceDigest := snap.SourceDigest()

	// Mutating a returned copy must not change the snapshot.
	copied := snap.Roots()
	copied[0][0] ^= 0xff
	copied[0] = append(copied[0], 0x00)
	requireRoots(t, snap, wantRoots)

	// Overwriting the source file after import must not change the snapshot.
	if err := os.WriteFile(path, pemCert(b), 0o600); err != nil {
		t.Fatalf("overwrite source: %v", err)
	}
	requireRoots(t, snap, wantRoots)
	if snap.RootSetDigest() != wantRootDigest || snap.SourceDigest() != wantSourceDigest {
		t.Fatalf("snapshot digests changed after the source was overwritten")
	}

	replacement, err := ImportCustom("lab-ca", path)
	if err != nil {
		t.Fatalf("re-import of replaced file: %v", err)
	}
	requireRoots(t, replacement, [][]byte{b})
	if replacement.RootSetDigest() == wantRootDigest {
		t.Fatalf("replaced material must produce a different root-set digest")
	}
	if EquivalentRootSets(snap, replacement) {
		t.Fatalf("original and replacement snapshots must not be equivalent")
	}
}

func TestMalformedImportsAreRejectedWithExactReason(t *testing.T) {
	a, b := newCADER(t), newCADER(t)
	valid := pemCert(a)

	type rejectCase struct {
		name  string
		setup func(t *testing.T) string
		want  Reason
	}
	cases := []rejectCase{
		{"missing file", func(t *testing.T) string {
			return filepath.Join(fixtureDir(t), "absent.pem")
		}, ReasonMissing},
		{"relative path", func(t *testing.T) string {
			return "relative/bundle.pem"
		}, ReasonInvalidPath},
		{"dot-dot element", func(t *testing.T) string {
			p := writeFixture(t, valid, 0o600)
			return filepath.Dir(p) + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Base(p)
		}, ReasonInvalidPath},
		{"directory given as path", func(t *testing.T) string {
			return filepath.Dir(writeFixture(t, valid, 0o600))
		}, ReasonNotRegularFile},
		{"empty file", func(t *testing.T) string {
			return writeFixture(t, []byte{}, 0o600)
		}, ReasonEmpty},
		{"whitespace-only file", func(t *testing.T) string {
			return writeFixture(t, []byte("  \t\r\n\n"), 0o600)
		}, ReasonEmpty},
		{"truncated base64", func(t *testing.T) string {
			return writeFixture(t, valid[:len(valid)-30], 0o600)
		}, ReasonMalformedPEM},
		{"invalid base64 character", func(t *testing.T) string {
			data := append([]byte(nil), valid...)
			data[bytesIndexNewline(data)+3] = '!'
			return writeFixture(t, data, 0o600)
		}, ReasonMalformedPEM},
		{"DER without PEM armour", func(t *testing.T) string {
			return writeFixture(t, a, 0o600)
		}, ReasonMalformedPEM},
		{"plain text without PEM", func(t *testing.T) string {
			return writeFixture(t, []byte("hello world\n"), 0o600)
		}, ReasonMalformedPEM},
		{"text before a valid block", func(t *testing.T) string {
			return writeFixture(t, concat([]byte("notes\n"), valid), 0o600)
		}, ReasonTextOutsidePEM},
		{"text after a valid block", func(t *testing.T) string {
			return writeFixture(t, concat(valid, []byte("trailing\n")), 0o600)
		}, ReasonTextOutsidePEM},
		{"text between valid blocks", func(t *testing.T) string {
			return writeFixture(t, concat(valid, []byte("between\n"), pemCert(b)), 0o600)
		}, ReasonTextOutsidePEM},
		{"malformed DER in CERTIFICATE block", func(t *testing.T) string {
			return writeFixture(t, pemOfBytes("CERTIFICATE", []byte("not a certificate")), 0o600)
		}, ReasonMalformedCertificate},
		{"trailing bytes after DER", func(t *testing.T) string {
			return writeFixture(t, pemOfBytes("CERTIFICATE", append(append([]byte(nil), a...), 0x00)), 0o600)
		}, ReasonMalformedCertificate},
		{"CERTIFICATE block with headers", func(t *testing.T) string {
			data := pem.EncodeToMemory(&pem.Block{
				Type:    "CERTIFICATE",
				Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
				Bytes:   a,
			})
			return writeFixture(t, data, 0o600)
		}, ReasonMalformedPEM},
		{"non-CA certificate with basic constraints", func(t *testing.T) string {
			return writeFixture(t, pemCert(newLeafDER(t, true)), 0o600)
		}, ReasonNotCA},
		{"certificate without basic constraints", func(t *testing.T) string {
			return writeFixture(t, pemCert(newLeafDER(t, false)), 0o600)
		}, ReasonNotCA},
		{"unexpected block type X509 CRL", func(t *testing.T) string {
			return writeFixture(t, pemOfBytes("X509 CRL", randomBytes(t, 32)), 0o600)
		}, ReasonUnexpectedBlock},
		{"unexpected block type CERTIFICATE REQUEST", func(t *testing.T) string {
			return writeFixture(t, pemOfBytes("CERTIFICATE REQUEST", randomBytes(t, 32)), 0o600)
		}, ReasonUnexpectedBlock},
		{"one malformed entry among valid entries", func(t *testing.T) string {
			return writeFixture(t, concat(valid, pemOfBytes("CERTIFICATE", []byte("junk")), pemCert(b)), 0o600)
		}, ReasonMalformedCertificate},
		{"symbolic link at leaf", func(t *testing.T) string {
			target := writeFixture(t, valid, 0o600)
			link := filepath.Join(fixtureDir(t), "link.pem")
			if err := os.Symlink(target, link); err != nil {
				t.Fatalf("symlink: %v", err)
			}
			return link
		}, ReasonSymbolicLink},
		{"symbolic link as directory component", func(t *testing.T) string {
			real := fixtureDir(t)
			if err := os.WriteFile(filepath.Join(real, "bundle.pem"), valid, 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			linked := filepath.Join(fixtureDir(t), "linked")
			if err := os.Symlink(real, linked); err != nil {
				t.Fatalf("symlink directory: %v", err)
			}
			return filepath.Join(linked, "bundle.pem")
		}, ReasonSymbolicLink},
		{"FIFO at leaf", func(t *testing.T) string {
			fifo := filepath.Join(fixtureDir(t), "fifo.pem")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatalf("mkfifo: %v", err)
			}
			return fifo
		}, ReasonNotRegularFile},
		{"group-writable file", func(t *testing.T) string {
			return writeFixture(t, valid, 0o660)
		}, ReasonWritableByOthers},
		{"world-writable file", func(t *testing.T) string {
			return writeFixture(t, valid, 0o666)
		}, ReasonWritableByOthers},
		{"group-writable parent directory", func(t *testing.T) string {
			dir := filepath.Join(fixtureDir(t), "shared")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			path := filepath.Join(dir, "bundle.pem")
			if err := os.WriteFile(path, valid, 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := os.Chmod(dir, 0o770); err != nil {
				t.Fatalf("chmod directory: %v", err)
			}
			return path
		}, ReasonWritableByOthers},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.setup(t)
			snap, err := ImportCustom("lab-ca", path)
			requireReject(t, snap, err, tc.want)
		})
	}
}

// bytesIndexNewline returns the offset of the first newline in data.
func bytesIndexNewline(data []byte) int {
	return bytes.IndexByte(data, '\n')
}

func TestPrivateKeyBlocksAreRejectedWithoutEcho(t *testing.T) {
	a := newCADER(t)
	types := []string{"PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"}
	for _, typ := range types {
		t.Run(typ+" alone", func(t *testing.T) {
			body := randomBytes(t, 64)
			path := writeFixture(t, pemOfBytes(typ, body), 0o600)
			snap, err := ImportCustom("lab-ca", path)
			requireReject(t, snap, err, ReasonPrivateKey)
			requireNoEcho(t, err, body)
		})
		t.Run(typ+" after a valid entry", func(t *testing.T) {
			body := randomBytes(t, 64)
			path := writeFixture(t, concat(pemCert(a), pemOfBytes(typ, body)), 0o600)
			snap, err := ImportCustom("lab-ca", path)
			requireReject(t, snap, err, ReasonPrivateKey)
			requireNoEcho(t, err, body)
		})
	}
}

func TestSystemModeImportsAndSharesPolicy(t *testing.T) {
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o644)
	snap, err := ImportSystem("ubuntu-roots", path)
	if err != nil {
		t.Fatalf("system import of an owner-readable file: %v", err)
	}
	if snap.Mode() != ModeSystem {
		t.Fatalf("mode = %v, want system", snap.Mode())
	}
	requireRoots(t, snap, [][]byte{a})

	shared := writeFixture(t, pemCert(a), 0o660)
	snap, err = ImportSystem("ubuntu-roots", shared)
	requireReject(t, snap, err, ReasonWritableByOthers)
}

func TestCustomBundleReadableByOthersIsAccepted(t *testing.T) {
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o644)
	snap, err := ImportCustom("lab-ca", path)
	if err != nil {
		t.Fatalf("readable-by-others custom bundle must be accepted: %v", err)
	}
	requireRoots(t, snap, [][]byte{a})
}

func TestSpecialModeBitsAreRejected(t *testing.T) {
	a := newCADER(t)
	cases := []struct {
		name string
		mode os.FileMode
		bit  os.FileMode
	}{
		{"setuid file", 0o600 | os.ModeSetuid, os.ModeSetuid},
		{"setgid file", 0o640 | os.ModeSetgid, os.ModeSetgid},
		{"sticky file", 0o600 | os.ModeSticky, os.ModeSticky},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFixture(t, pemCert(a), tc.mode)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat: %v", err)
			}
			if info.Mode()&tc.bit == 0 {
				t.Skipf("filesystem did not retain the %s bit; the case cannot be exercised here", tc.name)
			}
			snap, err := ImportCustom("lab-ca", path)
			requireReject(t, snap, err, ReasonUnsafeMode)
		})
	}
}

func TestUnreadableFileIsRejected(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("SKIP: root reads mode-0000 files, so the unreadable case needs a non-root run")
	}
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o000)
	snap, err := ImportCustom("lab-ca", path)
	requireReject(t, snap, err, ReasonUnreadable)
}

func TestOwnerPolicyFixturesRequireRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SKIP: other-owner and root-owned fixtures need root to create; this run is not root, so no PASS is claimed")
	}
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o600)
	if err := os.Chown(path, 1, -1); err != nil {
		t.Fatalf("chown to another user: %v", err)
	}
	snap, err := ImportCustom("lab-ca", path)
	requireReject(t, snap, err, ReasonOwnership)
	snap, err = ImportSystem("lab-ca", path)
	requireReject(t, snap, err, ReasonOwnership)

	dir := filepath.Join(fixtureDir(t), "other")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	inner := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(inner, pemCert(a), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chown(dir, 1, -1); err != nil {
		t.Fatalf("chown directory: %v", err)
	}
	snap, err = ImportCustom("lab-ca", inner)
	requireReject(t, snap, err, ReasonOwnership)
}

func TestOversizeBundleUsesTheBound(t *testing.T) {
	a := newCADER(t)
	data := pemCert(a)
	previous := maxBundleBytes
	t.Cleanup(func() { maxBundleBytes = previous })

	maxBundleBytes = int64(len(data)) - 1
	path := writeFixture(t, data, 0o600)
	snap, err := ImportCustom("lab-ca", path)
	requireReject(t, snap, err, ReasonTooLarge)

	maxBundleBytes = int64(len(data))
	snap, err = ImportCustom("lab-ca", path)
	if err != nil {
		t.Fatalf("a bundle exactly at the bound must be accepted: %v", err)
	}
	requireRoots(t, snap, [][]byte{a})
}

func TestBlankProfileIDsAreRejected(t *testing.T) {
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o600)
	for _, id := range []string{"", " ", "\t\n", " ", "　"} {
		snap, err := ImportCustom(id, path)
		requireReject(t, snap, err, ReasonInvalidProfileID)
	}
}

func TestProfileIDIsStoredExactly(t *testing.T) {
	a := newCADER(t)
	path := writeFixture(t, pemCert(a), 0o600)
	const id = " lab  CA "
	snap, err := ImportCustom(id, path)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if snap.ProfileID() != id {
		t.Fatalf("profile ID = %q, want %q", snap.ProfileID(), id)
	}
}

func TestZeroSnapshotIsEmpty(t *testing.T) {
	var zero Snapshot
	if len(zero.Roots()) != 0 || zero.ProfileID() != "" || zero.Mode() != 0 || zero.valid() {
		t.Fatalf("zero snapshot must expose no roots, profile or mode")
	}
}

func TestOversizeFileDoesNotEchoContent(t *testing.T) {
	marker := "TRUST-CONTENT-SHOULD-NOT-APPEAR"
	path := writeFixture(t, []byte(marker+"\n"+strings.Repeat("x", 64)), 0o600)
	previous := maxBundleBytes
	t.Cleanup(func() { maxBundleBytes = previous })
	maxBundleBytes = 16
	snap, err := ImportCustom("lab-ca", path)
	requireReject(t, snap, err, ReasonTooLarge)
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("error message echoes bundle content")
	}
}

// TestRootSetDigestOfMatchesSnapshot checks that the exported digest helper gives the snapshot's own root-set digest
// for the same roots, independent of order and duplicates, and differs for a different set.
func TestRootSetDigestOfMatchesSnapshot(t *testing.T) {
	a, b, c := newCADER(t), newCADER(t), newCADER(t)
	path := writeFixture(t, concat(pemCert(c), pemCert(a), pemCert(b), pemCert(a)), 0o600)
	snap, err := ImportCustom("digest-helper", path)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	want := snap.RootSetDigest()
	if got := RootSetDigestOf(snap.Roots()); got != want {
		t.Fatalf("RootSetDigestOf(snapshot roots) = %x, snapshot digest %x", got, want)
	}
	if got := RootSetDigestOf([][]byte{b, c, a, b}); got != want {
		t.Fatalf("reordered and duplicated input = %x, want %x", got, want)
	}
	if got := RootSetDigestOf([][]byte{a, b}); got == want {
		t.Fatal("a proper subset has the digest of the full set")
	}
	if got, exp := RootSetDigestOf(snap.Roots()), expectedRootSetDigest(snap.Roots()); got != exp {
		t.Fatalf("helper disagrees with the independent expected digest: %x, want %x", got, exp)
	}
}

func TestPackageDiscipline(t *testing.T) {
	fset := token.NewFileSet()
	materialForbidden := map[string]bool{
		"time": true, "math/rand": true, "crypto/rand": true,
		"net": true, "net/http": true, "os/exec": true,
	}
	testForbidden := map[string]bool{
		"time": true, "math/rand": true, "net": true, "net/http": true, "os/exec": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("discover package sources: %v (%d files)", err, len(files))
	}
	for _, name := range files {
		forbidden := testForbidden
		if name == "material.go" {
			forbidden = materialForbidden
		}
		parsed, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse imports of %s: %v", name, err)
		}
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("unquote import in %s: %v", name, err)
			}
			if forbidden[path] || strings.Contains(path, "tlsbeacon/internal") {
				t.Errorf("%s imports forbidden package %q", name, path)
			}
		}
		full, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(full, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if x.Sel.Name == "SystemCertPool" {
					t.Errorf("%s references the opaque platform root pool", name)
				}
			case *ast.Ident:
				if x.Name == "SystemCertPool" {
					t.Errorf("%s references the opaque platform root pool", name)
				}
			}
			return true
		})
	}
}
