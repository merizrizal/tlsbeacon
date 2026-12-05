//go:build integration

package registry

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/trust"
	"github.com/merizrizal/tlsbeacon/tests/integration"
)

// newTestCA returns the DER of a fresh self-signed CA. Import never evaluates time, so the validity is left unset.
func newTestCA(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	must(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "registry test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	return der
}

// pemBundle returns the certificates as PEM blocks, in the order given.
func pemBundle(ders ...[]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

// bundleFile writes data to a new file in a new owner-only directory, mode 0600. The directory comes from os.MkdirTemp
// rather than t.TempDir, because t.TempDir inherits the session umask (see the trust package's fixtureDir).
func bundleFile(t *testing.T, data []byte) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "registry-trust-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "bundle.pem")
	must(t, os.WriteFile(path, data, 0o600))
	return path
}

// expectedRootSetDER is the independent expected encoding: for each root, a 4-byte big-endian length, then the DER.
func expectedRootSetDER(roots [][]byte) []byte {
	var out []byte
	for _, der := range roots {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(der)))
		out = append(out, n[:]...)
		out = append(out, der...)
	}
	return out
}

// scalarText runs a query that returns one value, as text, so a test can compare stored state exactly.
func scalarText(t *testing.T, c *pgx.Conn, sql string, args ...any) string {
	t.Helper()
	var s string
	must(t, c.QueryRow(context.Background(), sql, args...).Scan(&s))
	return s
}

// storedVersion reads one stored trust version as the superuser, so the test sees the bytes the registry wrote.
func storedVersion(t *testing.T, c *pgx.Conn, profile, version string) (string, string, []byte, []string) {
	t.Helper()
	var mode, rootHex string
	var der []byte
	var sources []string
	must(t, c.QueryRow(context.Background(),
		`SELECT source_mode, root_set_sha256, root_set_der, source_digests FROM tlsbeacon.trust_versions
		 WHERE profile_id = $1 AND version = $2`, profile, version).Scan(&mode, &rootHex, &der, &sources))
	return mode, rootHex, der, sources
}

// terminateBackendOf ends the backend of tx from an administrative connection. It returns only after the backend has
// exited, so the COMMIT that follows cannot succeed. Any failure is returned, so the commit outcome is not guessed.
func terminateBackendOf(ctx context.Context, tx pgx.Tx, admin *pgx.Conn) error {
	var pid int
	if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		return err
	}
	var terminated bool
	if err := admin.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pid).Scan(&terminated); err != nil {
		return err
	}
	for i := 0; i < 500; i++ {
		var alive int
		if err := admin.QueryRow(ctx, "SELECT count(*)::int FROM pg_stat_activity WHERE pid = $1", pid).Scan(&alive); err != nil {
			return err
		}
		if alive == 0 {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errors.New("backend did not exit after termination")
}

// testPolicy builds a valid policy with one public allow rule for port on 8.8.8.0/24. Different ports give different
// canonical texts and therefore different digests.
func testPolicy(t *testing.T, port uint16) policy.Policy {
	t.Helper()
	rule, err := policy.NewRule(policy.RuleAllow, netip.MustParsePrefix("8.8.8.0/24"),
		[]policy.PortRange{{Lo: port, Hi: port}}, 0, netip.Addr{}, "")
	must(t, err)
	p, err := policy.NewPolicy([]policy.Rule{rule}, nil)
	must(t, err)
	return p
}

// policyDigest returns the lowercase hexadecimal digest of p.
func policyDigest(p policy.Policy) string {
	d := p.Digest()
	return hex.EncodeToString(d[:])
}

// requireActivePolicy checks that the registry reports want as the active policy, with its exact digest and text.
func requireActivePolicy(t *testing.T, r *Registry, want policy.Policy) {
	t.Helper()
	rec, found, err := r.ActivePolicy(context.Background())
	must(t, err)
	if !found {
		t.Fatal("no active policy is reported")
	}
	if rec.Digest != policyDigest(want) || rec.CanonicalText != want.CanonicalText() {
		t.Fatalf("active policy %s, want %s", rec.Digest, policyDigest(want))
	}
}

// TestImportCustomStoresExactValues: an import writes one profile row and one immutable version. The stored DER,
// root-set digest, source mode and source digest equal the snapshot's own values, and reading the version back returns
// the same roots.
func TestImportCustomStoresExactValues(t *testing.T) {
	ctx := context.Background()
	a, b, c := newTestCA(t), newTestCA(t), newTestCA(t)
	snap, err := trust.ImportCustom("exact-custom", bundleFile(t, pemBundle(c, a, b, a)))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	res, err := r.ImportTrust(ctx, snap)
	must(t, err)
	if res.Unchanged || res.Version.Version != "1" {
		t.Fatalf("first import: unchanged=%v version=%q, want a new version 1", res.Unchanged, res.Version.Version)
	}

	sc := superConn(t, integration.Database)
	mode, rootHex, der, sources := storedVersion(t, sc, "exact-custom", "1")
	if mode != "custom" {
		t.Fatalf("stored mode %q, want custom", mode)
	}
	digest := snap.RootSetDigest()
	if rootHex != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored root-set digest %s, want %x", rootHex, digest)
	}
	if !bytes.Equal(der, expectedRootSetDER(snap.Roots())) {
		t.Fatalf("stored DER set differs from the snapshot's canonical roots")
	}
	source := snap.SourceDigest()
	if len(sources) != 1 || sources[0] != hex.EncodeToString(source[:]) {
		t.Fatalf("stored source digests %v, want one digest of the source bytes", sources)
	}

	list, err := r.ListTrustVersions(ctx, "exact-custom")
	must(t, err)
	if len(list) != 1 || list[0].RootSetSHA256 != rootHex || list[0].Mode != "custom" ||
		list[0].SourceSHA256 != sources[0] || !sameRootSet(list[0].Roots, snap.Roots()) {
		t.Fatalf("read-back does not match the stored version: %+v", list)
	}
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_profiles WHERE profile_id = 'exact-custom'"); n != "1" {
		t.Fatalf("profile rows = %s, want 1", n)
	}
}

// TestImportSystemStoresSystemMode: a system snapshot is stored with mode system and the same exact identity.
func TestImportSystemStoresSystemMode(t *testing.T) {
	ctx := context.Background()
	a, b := newTestCA(t), newTestCA(t)
	snap, err := trust.ImportSystem("system-mode", bundleFile(t, pemBundle(a, b)))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	res, err := r.ImportTrust(ctx, snap)
	must(t, err)
	if res.Version.Mode != "system" {
		t.Fatalf("returned mode %q, want system", res.Version.Mode)
	}
	mode, rootHex, _, _ := storedVersion(t, superConn(t, integration.Database), "system-mode", "1")
	digest := snap.RootSetDigest()
	if mode != "system" || rootHex != hex.EncodeToString(digest[:]) {
		t.Fatalf("stored mode %q and digest %s do not match the snapshot", mode, rootHex)
	}
}

// TestRefreshIdenticalCanonicalMaterialIsUnchanged: the same canonical roots, reordered and duplicated, from a new
// source file, return the existing version and write nothing. The version and profile rows keep their transaction IDs.
func TestRefreshIdenticalCanonicalMaterialIsUnchanged(t *testing.T) {
	ctx := context.Background()
	a, b := newTestCA(t), newTestCA(t)
	first, err := trust.ImportCustom("refresh-same", bundleFile(t, pemBundle(a, b)))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err = r.ImportTrust(ctx, first)
	must(t, err)

	sc := superConn(t, integration.Database)
	versionXID := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.trust_versions WHERE profile_id = 'refresh-same' AND version = '1'")
	profileXID := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.trust_profiles WHERE profile_id = 'refresh-same'")

	again, err := trust.ImportCustom("refresh-same", bundleFile(t, pemBundle(b, a, b)))
	must(t, err)
	res, err := r.ImportTrust(ctx, again)
	must(t, err)
	if !res.Unchanged || res.Version.Version != "1" {
		t.Fatalf("identical refresh: unchanged=%v version=%q, want unchanged version 1", res.Unchanged, res.Version.Version)
	}
	if after := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.trust_versions WHERE profile_id = 'refresh-same' AND version = '1'"); after != versionXID {
		t.Fatalf("version row was rewritten: xmin %s, was %s", after, versionXID)
	}
	if after := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.trust_profiles WHERE profile_id = 'refresh-same'"); after != profileXID {
		t.Fatalf("profile row was rewritten: xmin %s, was %s", after, profileXID)
	}
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = 'refresh-same'"); n != "1" {
		t.Fatalf("versions = %s, want 1", n)
	}
}

// TestRefreshChangedMaterialCreatesUnselectedVersion: a same-path overwrite with different roots creates version 2. The
// stored version 1 keeps its bytes, the overwrite alters nothing already stored, and no endpoint row changes or selects
// the new version.
func TestRefreshChangedMaterialCreatesUnselectedVersion(t *testing.T) {
	ctx := context.Background()
	a, b := newTestCA(t), newTestCA(t)
	path := bundleFile(t, pemBundle(a))
	snap1, err := trust.ImportCustom("refresh-change", path)
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err = r.ImportTrust(ctx, snap1)
	must(t, err)

	sc := superConn(t, integration.Database)
	mode1, root1, der1, src1 := storedVersion(t, sc, "refresh-change", "1")
	endpointsBefore := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations")

	// Overwrite the same source path with different material, then refresh.
	must(t, os.WriteFile(path, pemBundle(b), 0o600))
	snap2, err := trust.ImportCustom("refresh-change", path)
	must(t, err)
	res, err := r.ImportTrust(ctx, snap2)
	must(t, err)
	if res.Unchanged || res.Version.Version != "2" {
		t.Fatalf("changed refresh: unchanged=%v version=%q, want new version 2", res.Unchanged, res.Version.Version)
	}

	mode1After, root1After, der1After, src1After := storedVersion(t, sc, "refresh-change", "1")
	if mode1After != mode1 || root1After != root1 || !bytes.Equal(der1After, der1) || len(src1After) != len(src1) || src1After[0] != src1[0] {
		t.Fatal("stored version 1 changed after the source overwrite and the refresh")
	}
	if mode1 != "custom" {
		t.Fatalf("version 1 mode %q, want custom", mode1)
	}

	list, err := r.ListTrustVersions(ctx, "refresh-change")
	must(t, err)
	if len(list) != 2 || !sameRootSet(list[0].Roots, snap1.Roots()) || !sameRootSet(list[1].Roots, snap2.Roots()) {
		t.Fatalf("read-back does not hold version 1 = first roots and version 2 = second roots: %d versions", len(list))
	}
	if endpointsAfter := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations"); endpointsAfter != endpointsBefore {
		t.Fatalf("endpoint rows changed by a trust refresh: %s, was %s", endpointsAfter, endpointsBefore)
	}
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE trust_profile_id = 'refresh-change'"); n != "0" {
		t.Fatalf("endpoint rows selecting the profile = %s, want 0", n)
	}
}

// TestModeMismatchIsRefusedWithoutWrite: a profile holds one source mode. A system import into a custom profile is
// refused with a configuration error, and nothing is written.
func TestModeMismatchIsRefusedWithoutWrite(t *testing.T) {
	ctx := context.Background()
	custom, err := trust.ImportCustom("mode-guard", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err = r.ImportTrust(ctx, custom)
	must(t, err)

	system, err := trust.ImportSystem("mode-guard", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	sc := superConn(t, integration.Database)
	before := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = 'mode-guard'")
	_, err = r.ImportTrust(ctx, system)
	requireCode(t, err, CodeConfiguration)
	if after := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = 'mode-guard'"); after != before {
		t.Fatalf("refused import wrote a version: %s, was %s", after, before)
	}
}

// TestTrustFailureBeforeCommitLeavesNoVersion: a failure before COMMIT leaves no profile or version row. The next
// import without the fault is version 1, so no partial version was left behind.
func TestTrustFailureBeforeCommitLeavesNoVersion(t *testing.T) {
	ctx := context.Background()
	snap, err := trust.ImportCustom("failure-before-commit", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	r.beforeCommit = func(pgx.Tx) error { return errors.New("injected failure before commit") }
	_, err = r.ImportTrust(ctx, snap)
	requireCode(t, err, CodeStorage)

	sc := superConn(t, integration.Database)
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_profiles WHERE profile_id = 'failure-before-commit'"); n != "0" {
		t.Fatalf("profile rows after a failed import = %s, want 0", n)
	}
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = 'failure-before-commit'"); n != "0" {
		t.Fatalf("version rows after a failed import = %s, want 0", n)
	}
	r.beforeCommit = nil
	res, err := r.ImportTrust(ctx, snap)
	must(t, err)
	if res.Version.Version != "1" {
		t.Fatalf("import after a rolled-back attempt = version %q, want 1", res.Version.Version)
	}
}

// TestTrustAmbiguousCommitIsNotReportedAsSuccess: the backend is lost between the transaction body and COMMIT. The
// result is commit_outcome_unknown, and a read-back shows that nothing was stored.
func TestTrustAmbiguousCommitIsNotReportedAsSuccess(t *testing.T) {
	ctx := context.Background()
	snap, err := trust.ImportCustom("ambiguous-commit", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	sc := superConn(t, integration.Database)
	r := mustOpen(t, integration.AppRole, integration.Database)
	r.beforeCommit = func(tx pgx.Tx) error { return terminateBackendOf(ctx, tx, sc) }
	_, err = r.ImportTrust(ctx, snap)
	requireCode(t, err, CodeCommitOutcomeUnknown)
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.trust_versions WHERE profile_id = 'ambiguous-commit'"); n != "0" {
		t.Fatalf("version rows after a lost commit = %s, want 0 on read-back", n)
	}
}

// TestConcurrentTrustImportsAssignDistinctVersions: four registries import four different bundles into one profile at
// the same time. Each import succeeds, and the stored versions are 1 to 4, each exactly once.
func TestConcurrentTrustImportsAssignDistinctVersions(t *testing.T) {
	ctx := context.Background()
	const n = 4
	const profile = "concurrent-trust"
	snaps := make([]trust.Snapshot, n)
	for i := range snaps {
		snap, err := trust.ImportCustom(profile, bundleFile(t, pemBundle(newTestCA(t))))
		must(t, err)
		snaps[i] = snap
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range snaps {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, err := Open(ctx, settingsFor(integration.AppRole, integration.Database))
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = r.Close(ctx) }()
			_, errs[i] = r.ImportTrust(ctx, snaps[i])
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent import %d: %v", i, err)
		}
	}
	list, err := mustOpen(t, integration.AppRole, integration.Database).ListTrustVersions(ctx, profile)
	must(t, err)
	seen := map[string]int{}
	for _, v := range list {
		seen[v.Version]++
	}
	if len(list) != n {
		t.Fatalf("stored versions = %d, want %d", len(list), n)
	}
	for i := 1; i <= n; i++ {
		key := strconv.Itoa(i)
		if seen[key] != 1 {
			t.Fatalf("version %s stored %d times, want once; versions %v", key, seen[key], seen)
		}
	}
}

// TestStoredDigestMismatchIsRefusedOnReadAndImport: a stored version whose digest no longer matches its roots is
// refused when it is read, and a later import into that profile is refused too.
func TestStoredDigestMismatchIsRefusedOnReadAndImport(t *testing.T) {
	ctx := context.Background()
	snap, err := trust.ImportCustom("corrupt-check", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err = r.ImportTrust(ctx, snap)
	must(t, err)

	// Simulate corruption with the superuser, which bypasses the runtime grants.
	_, err = superConn(t, integration.Database).Exec(ctx,
		"UPDATE tlsbeacon.trust_versions SET root_set_sha256 = repeat('0', 64) WHERE profile_id = $1", "corrupt-check")
	must(t, err)
	_, err = r.ListTrustVersions(ctx, "corrupt-check")
	requireCode(t, err, CodeStorage)

	other, err := trust.ImportCustom("corrupt-check", bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	_, err = r.ImportTrust(ctx, other)
	requireCode(t, err, CodeStorage)
}

// TestPolicyAbsenceIsReportedAsAbsence: before any policy is stored, the registry reports no active policy. It does not
// report an allow-all or an empty valid policy. This test runs before any test that writes a policy.
func TestPolicyAbsenceIsReportedAsAbsence(t *testing.T) {
	ctx := context.Background()
	sc := superConn(t, integration.Database)
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_active"); n != "0" {
		t.Fatalf("precondition: %s policy pointer rows exist before the absence check", n)
	}
	r := mustOpen(t, integration.AppRole, integration.Database)
	rec, found, err := r.ActivePolicy(ctx)
	must(t, err)
	if found || rec != (PolicyRecord{}) {
		t.Fatalf("absent policy reported as present: found=%v record=%+v", found, rec)
	}
}

// TestPolicyReplacementStoresExactRevision: a replacement inserts one revision whose digest and canonical text are the
// policy's own values, and makes it active.
func TestPolicyReplacementStoresExactRevision(t *testing.T) {
	ctx := context.Background()
	p := testPolicy(t, 443)
	r := mustOpen(t, integration.AppRole, integration.Database)
	res, err := r.ReplacePolicy(ctx, p)
	must(t, err)
	if res.Unchanged || res.Digest != policyDigest(p) {
		t.Fatalf("first replacement: unchanged=%v digest=%s, want a new revision %s", res.Unchanged, res.Digest, policyDigest(p))
	}
	sc := superConn(t, integration.Database)
	var text, digest string
	must(t, sc.QueryRow(ctx, "SELECT digest_sha256, canonical_text FROM tlsbeacon.policy_revisions WHERE digest_sha256 = $1",
		policyDigest(p)).Scan(&digest, &text))
	if digest != policyDigest(p) || text != p.CanonicalText() {
		t.Fatal("stored revision does not match the policy's digest and canonical text")
	}
	if active := scalarText(t, sc, "SELECT digest_sha256 FROM tlsbeacon.policy_active WHERE id = 1"); active != policyDigest(p) {
		t.Fatalf("stored pointer %s, want %s", active, policyDigest(p))
	}
	requireActivePolicy(t, r, p)
}

// TestPolicySameDigestIsUnchanged: replacing with the policy that is already active inserts nothing and does not touch
// the pointer row.
func TestPolicySameDigestIsUnchanged(t *testing.T) {
	ctx := context.Background()
	p := testPolicy(t, 9443)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err := r.ReplacePolicy(ctx, p)
	must(t, err)

	sc := superConn(t, integration.Database)
	pointerXID := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.policy_active WHERE id = 1")
	revisions := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_revisions")
	res, err := r.ReplacePolicy(ctx, p)
	must(t, err)
	if !res.Unchanged || res.Digest != policyDigest(p) {
		t.Fatalf("same-digest replacement: unchanged=%v, want unchanged", res.Unchanged)
	}
	if after := scalarText(t, sc, "SELECT xmin::text FROM tlsbeacon.policy_active WHERE id = 1"); after != pointerXID {
		t.Fatalf("pointer row was rewritten: xmin %s, was %s", after, pointerXID)
	}
	if after := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_revisions"); after != revisions {
		t.Fatalf("revision rows = %s, was %s", after, revisions)
	}
}

// TestPolicyReactivationReusesRevision: switching back to an earlier policy moves the pointer and inserts no second
// revision for that digest.
func TestPolicyReactivationReusesRevision(t *testing.T) {
	ctx := context.Background()
	a, b := testPolicy(t, 10443), testPolicy(t, 10444)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err := r.ReplacePolicy(ctx, a)
	must(t, err)
	_, err = r.ReplacePolicy(ctx, b)
	must(t, err)

	sc := superConn(t, integration.Database)
	count := func(p policy.Policy) string {
		return scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_revisions WHERE digest_sha256 = $1", policyDigest(p))
	}
	res, err := r.ReplacePolicy(ctx, a)
	must(t, err)
	if res.Unchanged || res.Digest != policyDigest(a) {
		t.Fatalf("reactivation: unchanged=%v digest=%s, want a moved pointer to %s", res.Unchanged, res.Digest, policyDigest(a))
	}
	if n := count(a); n != "1" {
		t.Fatalf("revisions for the reactivated digest = %s, want 1", n)
	}
	requireActivePolicy(t, r, a)
}

// TestPolicyFailureKeepsLastValidPolicy: a failure before COMMIT, and a lost commit, both leave the last valid policy
// active and insert no revision for the attempted policy.
func TestPolicyFailureKeepsLastValidPolicy(t *testing.T) {
	ctx := context.Background()
	kept, next := testPolicy(t, 11443), testPolicy(t, 11444)
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err := r.ReplacePolicy(ctx, kept)
	must(t, err)
	sc := superConn(t, integration.Database)
	noRevision := func() {
		t.Helper()
		if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_revisions WHERE digest_sha256 = $1", policyDigest(next)); n != "0" {
			t.Fatalf("revision of the failed policy exists: %s rows", n)
		}
	}

	r.beforeCommit = func(pgx.Tx) error { return errors.New("injected failure before commit") }
	_, err = r.ReplacePolicy(ctx, next)
	requireCode(t, err, CodeStorage)
	requireActivePolicy(t, r, kept)
	noRevision()

	lost := mustOpen(t, integration.AppRole, integration.Database)
	lost.beforeCommit = func(tx pgx.Tx) error { return terminateBackendOf(ctx, tx, sc) }
	_, err = lost.ReplacePolicy(ctx, next)
	requireCode(t, err, CodeCommitOutcomeUnknown)
	requireActivePolicy(t, mustOpen(t, integration.AppRole, integration.Database), kept)
	noRevision()
}

// TestConcurrentPolicyReplacementSerializes: six registries replace the policy at the same time. Each replacement
// succeeds. Afterwards there is exactly one pointer row, it names one of the six policies, and each revision is stored
// exactly once.
func TestConcurrentPolicyReplacementSerializes(t *testing.T) {
	ctx := context.Background()
	const n = 6
	policies := make([]policy.Policy, n)
	for i := range policies {
		policies[i] = testPolicy(t, uint16(12000+i))
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range policies {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, err := Open(ctx, settingsFor(integration.AppRole, integration.Database))
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = r.Close(ctx) }()
			_, errs[i] = r.ReplacePolicy(ctx, policies[i])
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent replacement %d: %v", i, err)
		}
	}

	sc := superConn(t, integration.Database)
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_active"); n != "1" {
		t.Fatalf("pointer rows = %s, want 1", n)
	}
	active := scalarText(t, sc, "SELECT digest_sha256 FROM tlsbeacon.policy_active WHERE id = 1")
	named := false
	for _, p := range policies {
		if policyDigest(p) == active {
			named = true
		}
		if c := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.policy_revisions WHERE digest_sha256 = $1", policyDigest(p)); c != "1" {
			t.Fatalf("revision %s stored %s times, want once", policyDigest(p), c)
		}
	}
	if !named {
		t.Fatalf("active pointer %s names none of the replacements", active)
	}
}

// TestRuntimeRoleCannotWritePolicyPointerBeyondDigest: the runtime role may update only the digest column of the pointer.
// Other columns, deletion and truncation fail with permission denied, and the grant state is the state recorded at Init.
func TestRuntimeRoleCannotWritePolicyPointerBeyondDigest(t *testing.T) {
	ctx := context.Background()
	r := mustOpen(t, integration.AppRole, integration.Database)
	denied := []string{
		"UPDATE tlsbeacon.policy_active SET id = 2",
		"DELETE FROM tlsbeacon.policy_active",
		"TRUNCATE tlsbeacon.policy_active",
	}
	for _, stmt := range denied {
		if _, err := r.conn.Exec(ctx, stmt); pgCode(err) != "42501" {
			t.Errorf("%q: want permission denied (42501), got %v", stmt, err)
		}
	}
	if now := grantState(t, superConn(t, integration.Database)); now != grantAtInit {
		t.Fatalf("grant state changed after Init:\nat Init %s\nnow     %s", grantAtInit, now)
	}
}
