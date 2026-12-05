//go:build integration

package registry

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/trust"
	"github.com/merizrizal/tlsbeacon/tests/integration"
)

// This file writes an active policy, so its name must sort after trust_policy_integration_test.go: the policy absence
// test in that file runs first only because Go runs the test files of a package in alphabetical order.

// captureWait bounds every wait on a paused capture or on a writer.
const captureWait = 30 * time.Second

// captured is the outcome of one capture that ran in its own goroutine.
type captured struct {
	snap EffectiveSnapshot
	err  error
}

// captureEnv is one registered endpoint with its own trust profile, and the policy that is active for the test.
type captureEnv struct {
	r       *Registry
	sc      *pgx.Conn
	profile string
	version string
	id      string
	policy  policy.Policy
}

// newCaptureEnv stores a fresh custom root set under its own profile, registers an endpoint that selects it, and makes a
// policy for port the active one. Each test uses a profile, a label and a policy port of its own.
func newCaptureEnv(t *testing.T, tag string, port uint16) captureEnv {
	t.Helper()
	ctx := context.Background()
	r := mustOpen(t, integration.AppRole, integration.Database)
	sc := superConn(t, integration.Database)
	profile := "cap-" + tag
	snap, err := trust.ImportCustom(profile, bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	res, err := r.ImportTrust(ctx, snap)
	must(t, err)
	m := mustCreate(t, r, createInput("cap-"+tag, profile, res.Version.Version))
	p := testPolicy(t, port)
	_, err = r.ReplacePolicy(ctx, p)
	must(t, err)
	return captureEnv{r: r, sc: sc, profile: profile, version: res.Version.Version, id: m.Record.RegistrationID, policy: p}
}

func mustCapture(t *testing.T, r *Registry, id string) EffectiveSnapshot {
	t.Helper()
	snap, err := r.CaptureEffectiveSnapshot(context.Background(), id)
	must(t, err)
	return snap
}

// requireNoSnapshot checks that an error came with no value at all.
func requireNoSnapshot(t *testing.T, label string, snap EffectiveSnapshot) {
	t.Helper()
	if snap.Endpoint.RegistrationID != "" || snap.Endpoint.MonitoringID != "" || snap.Endpoint.Revision != 0 ||
		snap.Trust.ProfileID != "" || snap.Trust.Roots != nil || snap.Policy != (PolicyRecord{}) {
		t.Fatalf("%s: a snapshot came back with the error: %+v", label, snap)
	}
}

// requireErrorIsCodeOnly checks the code and that the error text carries the code and nothing else.
func requireErrorIsCodeOnly(t *testing.T, label string, err error, want Code) {
	t.Helper()
	if got := codeOf(err); got != want {
		t.Fatalf("%s: code %q (err %v), want %q", label, got, err, want)
	}
	if err.Error() != "registry: "+string(want) {
		t.Fatalf("%s: error text %q carries more than the code", label, err.Error())
	}
}

// requireSameSnapshot compares two snapshots field by field, including every root byte.
func requireSameSnapshot(t *testing.T, label string, got, want EffectiveSnapshot) {
	t.Helper()
	g, w := got.Endpoint, want.Endpoint
	if g.RegistrationID != w.RegistrationID || g.MonitoringID != w.MonitoringID || g.Revision != w.Revision ||
		g.Endpoint != w.Endpoint || !g.RecordedAt.Equal(w.RecordedAt) {
		t.Fatalf("%s: endpoint %+v, want %+v", label, g, w)
	}
	gt, wt := got.Trust, want.Trust
	if gt.ProfileID != wt.ProfileID || gt.Version != wt.Version || gt.Mode != wt.Mode ||
		gt.RootSetSHA256 != wt.RootSetSHA256 || gt.SourceSHA256 != wt.SourceSHA256 || !sameRootSet(gt.Roots, wt.Roots) {
		t.Fatalf("%s: trust %+v, want %+v", label, gt, wt)
	}
	if got.Policy != want.Policy {
		t.Fatalf("%s: policy %s, want %s", label, got.Policy.Digest, want.Policy.Digest)
	}
}

// cloneSnapshot returns a deep copy, so a test can keep the value that it expects.
func cloneSnapshot(s EffectiveSnapshot) EffectiveSnapshot {
	c := s
	c.Trust.Roots = make([][]byte, len(s.Trust.Roots))
	for i, der := range s.Trust.Roots {
		c.Trust.Roots[i] = append([]byte(nil), der...)
	}
	return c
}

// holdCapture starts a capture of id in its own goroutine and returns once that capture is paused at stage, with its
// read transaction open. The test must not use r until the capture is released. Release is also registered as a cleanup,
// so a failed test does not leave the capture blocked.
func holdCapture(t *testing.T, r *Registry, id, stage string) (release func(), done <-chan captured) {
	t.Helper()
	reached := make(chan struct{})
	gate := make(chan struct{})
	var reachOnce, gateOnce sync.Once
	release = func() { gateOnce.Do(func() { close(gate) }) }
	t.Cleanup(release)
	out := make(chan captured, 1)
	go func() {
		snap, err := r.captureEffectiveSnapshot(context.Background(), id, func(s string) {
			if s != stage {
				return
			}
			reachOnce.Do(func() { close(reached) })
			<-gate
		})
		out <- captured{snap, err}
	}()
	select {
	case <-reached:
	case c := <-out:
		t.Fatalf("the capture ended before the %s stage: %v", stage, c.err)
	case <-time.After(captureWait):
		t.Fatalf("the capture did not reach the %s stage", stage)
	}
	return release, out
}

// awaitCapture waits for a released capture to finish.
func awaitCapture(t *testing.T, done <-chan captured) captured {
	t.Helper()
	select {
	case c := <-done:
		return c
	case <-time.After(captureWait):
		t.Fatal("the capture did not finish after it was released")
		return captured{}
	}
}

// writerCompletes runs one write on its own connection while a capture is paused. The write must finish within the wait.
// The write function reports its error and must not call the test, because it runs in another goroutine.
func writerCompletes(t *testing.T, what string, write func() error) {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- write() }()
	select {
	case err := <-res:
		must(t, err)
	case <-time.After(captureWait):
		t.Fatalf("writer blocked by the paused capture: %s", what)
	}
}

// backendState reads the state of one backend through the administrative connection.
func backendState(t *testing.T, sc *pgx.Conn, pid uint32) (string, bool) {
	t.Helper()
	var state string
	var inTransaction bool
	must(t, sc.QueryRow(context.Background(),
		"SELECT state, xact_start IS NOT NULL FROM pg_stat_activity WHERE pid = $1", int(pid)).Scan(&state, &inTransaction))
	return state, inTransaction
}

// requireBackendIdle checks that the connection of r holds no open transaction.
func requireBackendIdle(t *testing.T, sc *pgx.Conn, r *Registry) {
	t.Helper()
	state, inTransaction := backendState(t, sc, r.conn.PgConn().PID())
	if state != "idle" || inTransaction {
		t.Fatalf("the capture connection is %q with an open transaction = %v, want idle with none", state, inTransaction)
	}
}

// withoutForeignKeys runs one statement as the superuser in a transaction in which foreign-key triggers do not fire, so
// that a test can store a selection that the constraint would refuse.
func withoutForeignKeys(sc *pgx.Conn, sql string, args ...any) error {
	ctx := context.Background()
	tx, err := sc.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// restoreOrReport runs a restoring statement as a cleanup and reports a failure, because a row left altered would
// affect later tests.
func restoreOrReport(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("restoring %s failed, so later tests may see an altered row: %v", what, err)
	}
}

// TestCaptureReturnsExactEndpointTrustAndPolicy: a capture returns the current endpoint revision, equal to what show
// returns, the selected trust version with the exact stored roots and digests, and the active policy with its own digest
// and canonical text. A disabled endpoint is captured too.
func TestCaptureReturnsExactEndpointTrustAndPolicy(t *testing.T) {
	ctx := context.Background()
	const profile = "cap-exact"
	r := mustOpen(t, integration.AppRole, integration.Database)
	sc := superConn(t, integration.Database)

	ca := newTestCA(t)
	imported, err := trust.ImportCustom(profile, bundleFile(t, pemBundle(ca)))
	must(t, err)
	res, err := r.ImportTrust(ctx, imported)
	must(t, err)
	version := res.Version.Version
	m := mustCreate(t, r, createInput("cap-exact", profile, version))
	p := testPolicy(t, 20001)
	_, err = r.ReplacePolicy(ctx, p)
	must(t, err)

	snap := mustCapture(t, r, m.Record.RegistrationID)

	shown, err := r.ShowEndpoint(ctx, m.Record.RegistrationID)
	must(t, err)
	if snap.Endpoint.RegistrationID != shown.RegistrationID || snap.Endpoint.MonitoringID != shown.MonitoringID ||
		snap.Endpoint.Revision != shown.Revision || snap.Endpoint.Endpoint != shown.Endpoint || !snap.Endpoint.RecordedAt.Equal(shown.RecordedAt) {
		t.Fatalf("endpoint %+v, want %+v", snap.Endpoint, shown)
	}
	if snap.Endpoint.Revision != 1 || snap.Endpoint.MonitoringID != m.Record.MonitoringID {
		t.Fatalf("endpoint identity %s revision %d, want %s revision 1", snap.Endpoint.MonitoringID, snap.Endpoint.Revision, m.Record.MonitoringID)
	}

	rootDigest, sourceDigest := imported.RootSetDigest(), imported.SourceDigest()
	tv := snap.Trust
	if tv.ProfileID != profile || tv.Version != version || tv.Mode != "custom" ||
		tv.RootSetSHA256 != fmt.Sprintf("%x", rootDigest[:]) || tv.SourceSHA256 != fmt.Sprintf("%x", sourceDigest[:]) {
		t.Fatalf("trust identity %+v", tv)
	}
	if len(tv.Roots) != 1 || !bytes.Equal(tv.Roots[0], ca) {
		t.Fatalf("roots are not the imported root")
	}
	_, _, storedDER, _ := storedVersion(t, sc, profile, version)
	if !bytes.Equal(storedDER, expectedRootSetDER(tv.Roots)) {
		t.Fatal("the captured roots do not encode to the stored root set")
	}

	if snap.Policy.Digest != policyDigest(p) || snap.Policy.CanonicalText != p.CanonicalText() {
		t.Fatalf("policy %s, want %s", snap.Policy.Digest, policyDigest(p))
	}
	requireActivePolicy(t, r, p)

	disabledInput := createInput("cap-exact-disabled", profile, version)
	disabledInput.Enabled = boolPtr(false)
	d := mustCreate(t, r, disabledInput)
	ds := mustCapture(t, r, d.Record.RegistrationID)
	if ds.Endpoint.Endpoint.Enabled() || ds.Endpoint.RegistrationID != d.Record.RegistrationID {
		t.Fatalf("a disabled endpoint was captured as %+v", ds.Endpoint)
	}
}

// TestCaptureReturnsSelectedTrustVersionNotLatest: a newer version of the profile that the endpoint does not select is
// not captured. The captured roots are those of the selected version.
func TestCaptureReturnsSelectedTrustVersionNotLatest(t *testing.T) {
	env := newCaptureEnv(t, "selected", 20002)
	before := mustCapture(t, env.r, env.id)
	newer := importTrustVersion(t, env.r, env.profile)
	if newer == env.version {
		t.Fatalf("the second import reused version %s", newer)
	}
	after := mustCapture(t, env.r, env.id)
	if after.Trust.Version != env.version {
		t.Fatalf("captured version %s, want the selected %s and not %s", after.Trust.Version, env.version, newer)
	}
	requireSameSnapshot(t, "after an unselected import", after, before)
	versions, err := env.r.ListTrustVersions(context.Background(), env.profile)
	must(t, err)
	if len(versions) != 2 || sameRootSet(versions[1].Roots, after.Trust.Roots) {
		t.Fatal("the unselected version is missing or holds the captured roots")
	}
}

// TestCaptureResultsAreIndependentCopies: changing a returned snapshot changes nothing that a later capture returns, and
// two snapshots share no backing bytes.
func TestCaptureResultsAreIndependentCopies(t *testing.T) {
	env := newCaptureEnv(t, "copies", 20003)
	first := mustCapture(t, env.r, env.id)
	want := cloneSnapshot(first)
	other := mustCapture(t, env.r, env.id)
	if &first.Trust.Roots[0][0] == &other.Trust.Roots[0][0] {
		t.Fatal("two snapshots share the bytes of a root")
	}

	for _, der := range first.Trust.Roots {
		for i := range der {
			der[i] ^= 0xff
		}
	}
	first.Trust.Roots = append(first.Trust.Roots, []byte("extra"))
	first.Trust.Version, first.Trust.RootSetSHA256 = "999", "x"
	first.Policy.CanonicalText, first.Policy.Digest = "changed", "changed"
	first.Endpoint.RegistrationID, first.Endpoint.MonitoringID, first.Endpoint.Revision = "changed", "changed", 99

	requireSameSnapshot(t, "second snapshot after the first was changed", other, want)
	requireSameSnapshot(t, "fresh capture after the first was changed", mustCapture(t, env.r, env.id), want)
}

// TestCaptureUnknownRegistrationIsNotFound: an unknown, empty, oversized or NUL-bearing identifier is not_found, with no
// snapshot and no row created. The connection is left usable and idle.
func TestCaptureUnknownRegistrationIsNotFound(t *testing.T) {
	env := newCaptureEnv(t, "unknown", 20004)
	const missing = "reg-cap-never-created"
	for name, id := range map[string]string{
		"unknown":   missing,
		"empty":     "",
		"oversized": strings.Repeat("r", maxRegistrationIDChars+1),
		"NUL":       "reg-cap\x00",
	} {
		snap, err := env.r.CaptureEffectiveSnapshot(context.Background(), id)
		requireErrorIsCodeOnly(t, name, err, CodeNotFound)
		requireNoSnapshot(t, name, snap)
	}
	if n := countEndpoint(t, env.sc, missing); n != 0 {
		t.Fatalf("rows created for an unknown registration: %d", n)
	}
	requireBackendIdle(t, env.sc, env.r)
	mustCapture(t, env.r, env.id)
}

// TestCaptureRefusesUnusableTrustSelection: a selected version or profile that is absent, a version that is not in
// canonical form, and a corrupt sibling version of the selected profile are each a configuration error with no snapshot.
// The non-canonical case never reaches the trust read. No other version or root set is used in place of the selection.
func TestCaptureRefusesUnusableTrustSelection(t *testing.T) {
	ctx := context.Background()
	env := newCaptureEnv(t, "trust", 20005)
	good := mustCapture(t, env.r, env.id)

	setSelection := func(profile, version string) error {
		return withoutForeignKeys(env.sc,
			"UPDATE tlsbeacon.endpoint_configurations SET trust_profile_id = $2, trust_version = $3 WHERE registration_id = $1",
			env.id, profile, version)
	}
	t.Cleanup(func() { restoreOrReport(t, "the endpoint trust selection", setSelection(env.profile, env.version)) })

	for _, c := range []struct{ name, profile, version string }{
		{"selected version absent", env.profile, "999"},
		{"selected profile absent", "cap-trust-absent", env.version},
		{"non-canonical selected version", env.profile, "01"},
	} {
		must(t, setSelection(c.profile, c.version))
		var stages []string
		snap, err := env.r.captureEffectiveSnapshot(ctx, env.id, func(s string) { stages = append(stages, s) })
		requireErrorIsCodeOnly(t, c.name, err, CodeConfiguration)
		requireNoSnapshot(t, c.name, snap)
		if fmt.Sprint(stages) != "["+stageAfterEndpoint+"]" {
			t.Fatalf("%s: stages reached %v, want only %s", c.name, stages, stageAfterEndpoint)
		}
		requireBackendIdle(t, env.sc, env.r)
	}
	must(t, setSelection(env.profile, env.version))
	requireSameSnapshot(t, "after the selection was restored", mustCapture(t, env.r, env.id), good)

	sibling := importTrustVersion(t, env.r, env.profile)
	original := scalarText(t, env.sc,
		"SELECT root_set_sha256 FROM tlsbeacon.trust_versions WHERE profile_id = $1 AND version = $2", env.profile, sibling)
	setDigest := func(digest string) error {
		_, err := env.sc.Exec(ctx, "UPDATE tlsbeacon.trust_versions SET root_set_sha256 = $3 WHERE profile_id = $1 AND version = $2",
			env.profile, sibling, digest)
		return err
	}
	t.Cleanup(func() { restoreOrReport(t, "the sibling root-set digest", setDigest(original)) })
	must(t, setDigest(strings.Repeat("0", 64)))
	snap, err := env.r.CaptureEffectiveSnapshot(ctx, env.id)
	requireErrorIsCodeOnly(t, "corrupt sibling version", err, CodeConfiguration)
	requireNoSnapshot(t, "corrupt sibling version", snap)
	requireBackendIdle(t, env.sc, env.r)
	must(t, setDigest(original))
	requireSameSnapshot(t, "after the sibling was restored", mustCapture(t, env.r, env.id), good)
}

// TestCaptureRefusesAbsentOrCorruptPolicyAndEndpoint: an absent active policy is a configuration error and is never read
// as allow-all or as an empty policy. A policy text that no longer hashes to its digest, and an endpoint row that fails
// verification, are storage errors. None returns a snapshot, and each altered row is restored.
func TestCaptureRefusesAbsentOrCorruptPolicyAndEndpoint(t *testing.T) {
	ctx := context.Background()
	env := newCaptureEnv(t, "refusals", 20006)
	good := mustCapture(t, env.r, env.id)
	digest := policyDigest(env.policy)

	restorePointer := func() error {
		_, err := env.sc.Exec(ctx, "INSERT INTO tlsbeacon.policy_active (id, digest_sha256) VALUES (1, $1) ON CONFLICT (id) DO NOTHING", digest)
		return err
	}
	t.Cleanup(func() { restoreOrReport(t, "the active policy pointer", restorePointer()) })
	_, err := env.sc.Exec(ctx, "DELETE FROM tlsbeacon.policy_active WHERE id = 1")
	must(t, err)
	snap, err := env.r.CaptureEffectiveSnapshot(ctx, env.id)
	requireErrorIsCodeOnly(t, "absent policy", err, CodeConfiguration)
	requireNoSnapshot(t, "absent policy", snap)
	requireBackendIdle(t, env.sc, env.r)
	must(t, restorePointer())
	requireSameSnapshot(t, "after the pointer was restored", mustCapture(t, env.r, env.id), good)

	setText := func(text string) error {
		_, err := env.sc.Exec(ctx, "UPDATE tlsbeacon.policy_revisions SET canonical_text = $2 WHERE digest_sha256 = $1", digest, text)
		return err
	}
	t.Cleanup(func() { restoreOrReport(t, "the policy canonical text", setText(env.policy.CanonicalText())) })
	must(t, setText(env.policy.CanonicalText()+" "))
	snap, err = env.r.CaptureEffectiveSnapshot(ctx, env.id)
	requireErrorIsCodeOnly(t, "policy text that does not hash to its digest", err, CodeStorage)
	requireNoSnapshot(t, "policy text", snap)
	requireBackendIdle(t, env.sc, env.r)
	must(t, setText(env.policy.CanonicalText()))
	requireSameSnapshot(t, "after the policy text was restored", mustCapture(t, env.r, env.id), good)

	original := scalarText(t, env.sc, "SELECT host_canonical FROM tlsbeacon.endpoint_configurations WHERE registration_id = $1", env.id)
	setHost := func(host string) error {
		_, err := env.sc.Exec(ctx, "UPDATE tlsbeacon.endpoint_configurations SET host_canonical = $2 WHERE registration_id = $1", env.id, host)
		return err
	}
	t.Cleanup(func() { restoreOrReport(t, "the endpoint canonical host", setHost(original)) })
	must(t, setHost("other.test"))
	snap, err = env.r.CaptureEffectiveSnapshot(ctx, env.id)
	requireErrorIsCodeOnly(t, "corrupt endpoint row", err, CodeStorage)
	requireNoSnapshot(t, "corrupt endpoint row", snap)
	requireBackendIdle(t, env.sc, env.r)
	must(t, setHost(original))
	requireSameSnapshot(t, "after the endpoint row was restored", mustCapture(t, env.r, env.id), good)
}

// TestCaptureIgnoresEndpointEditDuringCapture: an edit that commits while the capture is paused is complete before the
// capture is released, so the capture does not hold the writer. The capture still returns the old revision, and a fresh
// capture returns the new one.
func TestCaptureIgnoresEndpointEditDuringCapture(t *testing.T) {
	ctx := context.Background()
	env := newCaptureEnv(t, "edit", 20007)
	before := mustCapture(t, env.r, env.id)
	if before.Endpoint.Revision != 1 || before.Endpoint.Endpoint.Port() != 443 {
		t.Fatalf("starting state %+v", before.Endpoint)
	}

	release, done := holdCapture(t, env.r, env.id, stageAfterEndpoint)
	writer := mustOpen(t, integration.AppRole, integration.Database)
	writerCompletes(t, "endpoint edit", func() error {
		_, err := writer.PatchEndpoint(ctx, env.id, endpoint.PatchInput{Port: strPtr("8443")})
		return err
	})
	if revs := storedRevisions(t, env.sc, env.id); len(revs) != 2 || revs[1].port != 8443 {
		t.Fatalf("the edit was not committed while the capture was paused: %+v", revs)
	}
	release()
	got := awaitCapture(t, done)
	must(t, got.err)
	requireSameSnapshot(t, "paused capture", got.snap, before)

	fresh := mustCapture(t, env.r, env.id)
	if fresh.Endpoint.Revision != 2 || fresh.Endpoint.Endpoint.Port() != 8443 || fresh.Endpoint.MonitoringID == before.Endpoint.MonitoringID {
		t.Fatalf("fresh capture %+v does not show the committed edit", fresh.Endpoint)
	}
	if fresh.Trust.Version != before.Trust.Version || fresh.Policy != before.Policy {
		t.Fatal("an endpoint edit changed the trust or policy of a fresh capture")
	}
}

// TestCaptureIgnoresTrustImportAndSelectionDuringCapture: a writer imports a new trust version and moves the endpoint to
// it while the capture is paused. The paused capture holds the old endpoint revision with the old version and its roots.
// A fresh capture holds the new revision with the new version and its roots. Neither is a mixture.
func TestCaptureIgnoresTrustImportAndSelectionDuringCapture(t *testing.T) {
	ctx := context.Background()
	env := newCaptureEnv(t, "trust-change", 20008)
	before := mustCapture(t, env.r, env.id)
	newSnap, err := trust.ImportCustom(env.profile, bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)

	release, done := holdCapture(t, env.r, env.id, stageAfterEndpoint)
	writer := mustOpen(t, integration.AppRole, integration.Database)
	var imported ImportResult
	writerCompletes(t, "trust import and selection", func() error {
		res, err := writer.ImportTrust(ctx, newSnap)
		if err != nil {
			return err
		}
		imported = res
		_, err = writer.PatchEndpoint(ctx, env.id, endpoint.PatchInput{TrustVersion: strPtr(res.Version.Version)})
		return err
	})
	if imported.Unchanged || imported.Version.Version == env.version {
		t.Fatalf("the writer did not store a new version: %+v", imported)
	}
	release()
	got := awaitCapture(t, done)
	must(t, got.err)
	requireSameSnapshot(t, "paused capture", got.snap, before)

	fresh := mustCapture(t, env.r, env.id)
	if fresh.Endpoint.Revision != 2 || fresh.Endpoint.Endpoint.TrustVersion() != imported.Version.Version ||
		fresh.Trust.Version != imported.Version.Version || !sameRootSet(fresh.Trust.Roots, imported.Version.Roots) ||
		sameRootSet(fresh.Trust.Roots, before.Trust.Roots) {
		t.Fatalf("fresh capture %+v with trust %s does not show the new coherent state", fresh.Endpoint, fresh.Trust.Version)
	}
	if fresh.Policy != before.Policy {
		t.Fatal("a trust change altered the policy of a fresh capture")
	}
}

// capturePolicyReplacement pauses a capture at stage, replaces the active policy from another connection, and checks
// that the paused capture still holds the whole old state while a fresh capture holds the new policy with the same
// endpoint and trust.
func capturePolicyReplacement(t *testing.T, tag string, port, newPort uint16, stage string) {
	t.Helper()
	ctx := context.Background()
	env := newCaptureEnv(t, tag, port)
	before := mustCapture(t, env.r, env.id)
	replacement := testPolicy(t, newPort)
	if policyDigest(replacement) == before.Policy.Digest {
		t.Fatal("the replacement policy has the same digest")
	}

	release, done := holdCapture(t, env.r, env.id, stage)
	writer := mustOpen(t, integration.AppRole, integration.Database)
	writerCompletes(t, "policy replacement", func() error {
		_, err := writer.ReplacePolicy(ctx, replacement)
		return err
	})
	if active := scalarText(t, env.sc, "SELECT digest_sha256 FROM tlsbeacon.policy_active WHERE id = 1"); active != policyDigest(replacement) {
		t.Fatalf("the replacement was not committed while the capture was paused: active %s", active)
	}
	release()
	got := awaitCapture(t, done)
	must(t, got.err)
	requireSameSnapshot(t, "paused capture", got.snap, before)

	fresh := mustCapture(t, env.r, env.id)
	if fresh.Policy.Digest != policyDigest(replacement) || fresh.Policy.CanonicalText != replacement.CanonicalText() {
		t.Fatalf("fresh capture has policy %s, want %s", fresh.Policy.Digest, policyDigest(replacement))
	}
	fresh.Policy = before.Policy
	requireSameSnapshot(t, "endpoint and trust of the fresh capture", fresh, before)
}

// TestCaptureIgnoresPolicyReplacementDuringCapture: a replacement that commits after the trust read leaves the paused
// capture with the old policy, and the old endpoint and trust with it.
func TestCaptureIgnoresPolicyReplacementDuringCapture(t *testing.T) {
	capturePolicyReplacement(t, "policy-late", 20009, 20109, stageAfterTrust)
}

// TestCaptureIgnoresPolicyReplacementAfterEndpointRead: a replacement that commits before the trust and policy reads
// still leaves the paused capture with the old policy, because every read belongs to one database snapshot.
func TestCaptureIgnoresPolicyReplacementAfterEndpointRead(t *testing.T) {
	capturePolicyReplacement(t, "policy-early", 20010, 20110, stageAfterEndpoint)
}

// TestCaptureReleasesItsTransaction: while the capture is paused its connection is idle in a transaction and holds
// nothing stronger than read locks, and after the capture returns, on success and on an error, the connection holds no
// transaction.
func TestCaptureReleasesItsTransaction(t *testing.T) {
	ctx := context.Background()
	env := newCaptureEnv(t, "release", 20011)
	pid := env.r.conn.PgConn().PID()

	release, done := holdCapture(t, env.r, env.id, stageAfterTrust)
	state, inTransaction := backendState(t, env.sc, pid)
	t.Logf("backend %d while the capture is paused: state %q, transaction open = %v", pid, state, inTransaction)
	if state != "idle in transaction" || !inTransaction {
		t.Fatalf("while paused the backend is %q with a transaction open = %v, want idle in transaction", state, inTransaction)
	}
	rows, err := env.sc.Query(ctx, "SELECT locktype, mode FROM pg_locks WHERE pid = $1 AND granted ORDER BY 1, 2", int(pid))
	must(t, err)
	var held []string
	for rows.Next() {
		var locktype, mode string
		must(t, rows.Scan(&locktype, &mode))
		held = append(held, locktype+"/"+mode)
		if !(locktype == "relation" && mode == "AccessShareLock") && !(locktype == "virtualxid" && mode == "ExclusiveLock") {
			t.Errorf("the paused capture holds %s/%s", locktype, mode)
		}
	}
	must(t, rows.Err())
	rows.Close()
	t.Logf("locks held by the paused capture (%d): %v", len(held), held)
	release()
	must(t, awaitCapture(t, done).err)

	state, inTransaction = backendState(t, env.sc, pid)
	t.Logf("backend %d after the capture returned: state %q, transaction open = %v", pid, state, inTransaction)
	requireBackendIdle(t, env.sc, env.r)

	if _, err := env.r.CaptureEffectiveSnapshot(ctx, "reg-cap-release-missing"); codeOf(err) != CodeNotFound {
		t.Fatalf("missing registration: %v", err)
	}
	requireBackendIdle(t, env.sc, env.r)
}

// TestCaptureNeedsOnlyTheRuntimeGrants: a capture runs as the runtime role, which is not a superuser. It changes no
// grant and writes no row.
func TestCaptureNeedsOnlyTheRuntimeGrants(t *testing.T) {
	env := newCaptureEnv(t, "grants", 20012)
	var user string
	var super bool
	must(t, env.r.conn.QueryRow(context.Background(), "SELECT current_user").Scan(&user))
	must(t, env.r.conn.QueryRow(context.Background(), "SELECT rolsuper FROM pg_roles WHERE rolname = current_user").Scan(&super))
	if user != integration.AppRole || super {
		t.Fatalf("the capture connection runs as %q (superuser %v), want the runtime role", user, super)
	}

	counts := func() string {
		return scalarText(t, env.sc, `SELECT (SELECT count(*) FROM tlsbeacon.endpoint_configurations)::text || '/' ||
			(SELECT count(*) FROM tlsbeacon.trust_profiles)::text || '/' || (SELECT count(*) FROM tlsbeacon.trust_versions)::text || '/' ||
			(SELECT count(*) FROM tlsbeacon.policy_revisions)::text || '/' || (SELECT count(*) FROM tlsbeacon.policy_active)::text`)
	}
	grantsBefore, countsBefore := grantState(t, env.sc), counts()
	if grantsBefore != grantAtInit {
		t.Fatal("the grant state differs from the state that Init produced")
	}
	mustCapture(t, env.r, env.id)
	if grantState(t, env.sc) != grantsBefore {
		t.Fatal("a capture changed the grant state")
	}
	if counts() != countsBefore {
		t.Fatal("a capture changed the number of stored rows")
	}
}
