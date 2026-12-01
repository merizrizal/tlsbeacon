//go:build integration

package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/trust"
	"github.com/merizrizal/tlsbeacon/tests/integration"
)

func strPtr(s string) *string { return &s }

func boolPtr(b bool) *bool { return &b }

// importTrustVersion stores a fresh custom root set under profile and returns the version identifier that was assigned.
func importTrustVersion(t *testing.T, r *Registry, profile string) string {
	t.Helper()
	snap, err := trust.ImportCustom(profile, bundleFile(t, pemBundle(newTestCA(t))))
	must(t, err)
	res, err := r.ImportTrust(context.Background(), snap)
	must(t, err)
	return res.Version.Version
}

// endpointTrust opens a runtime registry and stores one custom root set under profile.
func endpointTrust(t *testing.T, profile string) (*Registry, string) {
	t.Helper()
	r := mustOpen(t, integration.AppRole, integration.Database)
	return r, importTrustVersion(t, r, profile)
}

// createInput returns a valid creation request for a DNS target that selects the given trust version.
func createInput(label, profile, version string) endpoint.CreateInput {
	return endpoint.CreateInput{
		Label:            label,
		ConnectionHost:   "example.test",
		Port:             "443",
		ExpectedIdentity: "example.test",
		TrustProfile:     profile,
		TrustVersion:     version,
	}
}

func mustCreate(t *testing.T, r *Registry, in endpoint.CreateInput) EndpointMutation {
	t.Helper()
	m, err := r.CreateEndpoint(context.Background(), in)
	must(t, err)
	return m
}

func mustPatch(t *testing.T, r *Registry, registrationID string, in endpoint.PatchInput) EndpointMutation {
	t.Helper()
	m, err := r.PatchEndpoint(context.Background(), registrationID, in)
	must(t, err)
	return m
}

// storedRevision is one stored revision, read as the superuser so that the test sees the bytes that were written.
type storedRevision struct {
	revision     int
	monitoringID string
	label        string
	port         int
	recordedAt   time.Time
}

// storedRevisions returns the revisions of one registration in revision order.
func storedRevisions(t *testing.T, c *pgx.Conn, registrationID string) []storedRevision {
	t.Helper()
	rows, err := c.Query(context.Background(),
		"SELECT configuration_revision, monitoring_id, label, port, recorded_at FROM tlsbeacon.endpoint_configurations"+
			" WHERE registration_id = $1 ORDER BY configuration_revision", registrationID)
	must(t, err)
	defer rows.Close()
	var out []storedRevision
	for rows.Next() {
		var s storedRevision
		must(t, rows.Scan(&s.revision, &s.monitoringID, &s.label, &s.port, &s.recordedAt))
		out = append(out, s)
	}
	must(t, rows.Err())
	return out
}

// requireRecordedInOrder checks that recorded times never decrease along the revision chain.
func requireRecordedInOrder(t *testing.T, revs []storedRevision) {
	t.Helper()
	for i := 1; i < len(revs); i++ {
		if revs[i].recordedAt.Before(revs[i-1].recordedAt) {
			t.Fatalf("revision %d recorded before revision %d", revs[i].revision, revs[i-1].revision)
		}
	}
}

// sameFieldList reports whether two field lists are equal in content and order.
func sameFieldList(a, b []endpoint.Field) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// expectUpdate applies one edit, then checks its result, its changed fields, its monitoring identity and the revision
// number that it wrote. It returns the new current record.
func expectUpdate(t *testing.T, r *Registry, prev EndpointRecord, name string, in endpoint.PatchInput,
	fields []endpoint.Field, identityChanged bool) EndpointRecord {
	t.Helper()
	m := mustPatch(t, r, prev.RegistrationID, in)
	if m.Result != resultUpdated {
		t.Fatalf("%s: result %q, want updated", name, m.Result)
	}
	if !sameFieldList(m.ChangedFields, fields) {
		t.Fatalf("%s: changed fields %v, want %v", name, m.ChangedFields, fields)
	}
	if m.MonitoringIdentityChanged != identityChanged {
		t.Fatalf("%s: monitoring identity changed = %v, want %v", name, m.MonitoringIdentityChanged, identityChanged)
	}
	if m.Record.Revision != prev.Revision+1 {
		t.Fatalf("%s: revision %d, want %d", name, m.Record.Revision, prev.Revision+1)
	}
	if identityChanged == (m.Record.MonitoringID == prev.MonitoringID) {
		t.Fatalf("%s: monitoring ID %s after %s, identity changed = %v", name, m.Record.MonitoringID, prev.MonitoringID, identityChanged)
	}
	return m.Record
}

// insertEarlierRegistryRow stores one row with the registry test helper's values, so that restore can be checked on a
// row that the earlier registry tests wrote. The trust row it relies on is the deliberately invalid one that those
// tests create. Nothing here lists trust versions.
func insertEarlierRegistryRow(t *testing.T, registrationID string) {
	t.Helper()
	ctx := context.Background()
	sc := superConn(t, integration.Database)
	_, err := sc.Exec(ctx, "INSERT INTO tlsbeacon.trust_profiles (profile_id) VALUES ('test-profile') ON CONFLICT DO NOTHING")
	must(t, err)
	_, err = sc.Exec(ctx, `INSERT INTO tlsbeacon.trust_versions (profile_id, version, source_mode, root_set_sha256, root_set_der)
		VALUES ('test-profile', '1', 'custom', repeat('0', 64), decode('00', 'hex')) ON CONFLICT DO NOTHING`)
	must(t, err)
	_, err = sc.Exec(ctx, insertEndpoint, registrationID)
	must(t, err)
}

// waitForAdvisoryWait polls until the backend with the given process ID waits on an advisory lock.
func waitForAdvisoryWait(t *testing.T, admin *pgx.Conn, pid uint32) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		var waiting bool
		must(t, admin.QueryRow(ctx,
			"SELECT COALESCE(wait_event_type = 'Lock' AND wait_event = 'advisory', false) FROM pg_stat_activity WHERE pid = $1",
			int(pid)).Scan(&waiting))
		if waiting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("backend %d did not wait on an advisory lock", pid)
}

// concurrentPatches runs two edits of one registration. The first edit holds the registration lock inside its
// transaction, after its write and before COMMIT. The second edit starts only after it is seen waiting on that lock.
// The first edit is then released, so the second runs against the state that the first one committed.
func concurrentPatches(t *testing.T, registrationID string, first, second endpoint.PatchInput) (EndpointMutation, EndpointMutation) {
	t.Helper()
	ctx := context.Background()
	admin := superConn(t, integration.Database)
	a := mustOpen(t, integration.AppRole, integration.Database)
	b := mustOpen(t, integration.AppRole, integration.Database)

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHold := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHold)
	a.beforeCommit = func(pgx.Tx) error {
		close(entered)
		<-release
		return nil
	}

	type outcome struct {
		m   EndpointMutation
		err error
	}
	firstDone := make(chan outcome, 1)
	go func() {
		m, err := a.PatchEndpoint(ctx, registrationID, first)
		firstDone <- outcome{m, err}
	}()
	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the first edit did not reach its commit point")
	}

	secondDone := make(chan outcome, 1)
	go func() {
		m, err := b.PatchEndpoint(ctx, registrationID, second)
		secondDone <- outcome{m, err}
	}()
	waitForAdvisoryWait(t, admin, b.conn.PgConn().PID())
	releaseHold()

	f := <-firstDone
	s := <-secondDone
	must(t, f.err)
	must(t, s.err)
	return f.m, s.m
}

// TestEndpointCreateAppliesDefaultsAndExplicitTrust: creation fills the documented defaults, records the explicit trust
// selection, allocates opaque identifiers, and writes revision 1 with a database timestamp.
func TestEndpointCreateAppliesDefaultsAndExplicitTrust(t *testing.T) {
	const profile = "ep-defaults"
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("defaults", profile, version))
	if m.Result != resultCreated || m.Record.Revision != 1 || m.MonitoringIdentityChanged || m.ChangedFields != nil {
		t.Fatalf("result %+v", m)
	}
	if !strings.HasPrefix(m.Record.RegistrationID, registrationPrefix) || !strings.HasPrefix(m.Record.MonitoringID, monitoringPrefix) {
		t.Fatalf("identifiers %q and %q have the wrong prefixes", m.Record.RegistrationID, m.Record.MonitoringID)
	}
	if m.Record.RecordedAt.IsZero() {
		t.Fatal("revision 1 has no recorded time")
	}
	ep := m.Record.Endpoint
	if ep.Interval() != 3600000000000 || ep.Warning() != 2592000000000000 || ep.Critical() != 604800000000000 || !ep.Enabled() {
		t.Fatalf("defaults: interval %d warning %d critical %d enabled %v", ep.Interval(), ep.Warning(), ep.Critical(), ep.Enabled())
	}
	if ep.TrustProfile() != profile || ep.TrustVersion() != version {
		t.Fatalf("trust selection %q/%q, want %q/%q", ep.TrustProfile(), ep.TrustVersion(), profile, version)
	}
	revs := storedRevisions(t, superConn(t, integration.Database), m.Record.RegistrationID)
	if len(revs) != 1 || revs[0].monitoringID != m.Record.MonitoringID || !revs[0].recordedAt.Equal(m.Record.RecordedAt) {
		t.Fatalf("stored revisions %+v do not match the returned record", revs)
	}
}

// TestEndpointCreateDuplicatesGetDistinctIDs: duplicate labels and targets are allowed and each gets its own identifiers.
func TestEndpointCreateDuplicatesGetDistinctIDs(t *testing.T) {
	const profile = "ep-duplicates"
	r, version := endpointTrust(t, profile)
	a := mustCreate(t, r, createInput("same", profile, version))
	b := mustCreate(t, r, createInput("same", profile, version))
	if a.Record.RegistrationID == b.Record.RegistrationID || a.Record.MonitoringID == b.Record.MonitoringID {
		t.Fatalf("duplicate records share identifiers: %+v and %+v", a.Record, b.Record)
	}
}

// TestEndpointCreateRefusesUnusableTrustWithoutWriting: an absent profile, an absent version or a non-canonical version
// is a configuration error, and no row is written.
func TestEndpointCreateRefusesUnusableTrustWithoutWriting(t *testing.T) {
	const profile = "ep-trust-refusal"
	r, version := endpointTrust(t, profile)
	sc := superConn(t, integration.Database)
	cases := map[string]endpoint.CreateInput{
		"trust-missing-version": createInput("trust-missing-version", profile, "99"),
		"trust-absent-profile":  createInput("trust-absent-profile", "ep-trust-absent", version),
		"trust-noncanonical":    createInput("trust-noncanonical", profile, "01"),
	}
	for label, in := range cases {
		_, err := r.CreateEndpoint(context.Background(), in)
		requireCode(t, err, CodeConfiguration)
		if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE label = $1", label); n != "0" {
			t.Fatalf("%s: %s rows written after a refused trust reference", label, n)
		}
	}
}

// TestEndpointCreateRejectsInvalidInputWithoutWriting: validation errors are invalid_input, keep the validation error
// reachable, and write nothing. A label that storage cannot hold is refused the same way.
func TestEndpointCreateRejectsInvalidInputWithoutWriting(t *testing.T) {
	const profile = "ep-invalid"
	r, version := endpointTrust(t, profile)
	sc := superConn(t, integration.Database)

	in := createInput("invalid-port", profile, version)
	in.Port = "0"
	_, err := r.CreateEndpoint(context.Background(), in)
	requireCode(t, err, CodeInvalidInput)
	var ve *endpoint.Error
	if !errors.As(err, &ve) {
		t.Fatalf("the endpoint validation error is not reachable through the registry error: %v", err)
	}
	if err.Error() != "registry: invalid_input" {
		t.Fatalf("error text %q carries more than the code", err.Error())
	}

	nul := createInput("bad\x00label", profile, version)
	_, err = r.CreateEndpoint(context.Background(), nul)
	requireCode(t, err, CodeInvalidInput)

	// The NUL-bearing label is never sent to the database, so the check uses a prefix that names no other row.
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE label = 'invalid-port' OR label LIKE 'bad%'"); n != "0" {
		t.Fatalf("%s rows written after invalid input", n)
	}
}

// TestEndpointRestoreRoundTripsEveryStoredSpelling: every stored spelling restores to the endpoint that was created,
// through show and list, and a row written by the earlier registry helper restores as well.
func TestEndpointRestoreRoundTripsEveryStoredSpelling(t *testing.T) {
	const profile = "ep-restore"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	created := map[string]EndpointRecord{}
	for _, in := range endpointSpellingCases() {
		in.TrustProfile, in.TrustVersion = profile, version
		m := mustCreate(t, r, in)
		shown, err := r.ShowEndpoint(ctx, m.Record.RegistrationID)
		must(t, err)
		if shown.Endpoint != m.Record.Endpoint {
			t.Fatalf("%s: show returned %+v, want %+v", in.Label, shown.Endpoint, m.Record.Endpoint)
		}
		created[m.Record.RegistrationID] = m.Record
	}
	insertEarlierRegistryRow(t, "reg-ep-helper")
	helper, err := r.ShowEndpoint(ctx, "reg-ep-helper")
	must(t, err)
	if helper.Endpoint.Label() != "label" || helper.Endpoint.ConnectionHost().Canonical() != "127.0.0.1" ||
		helper.Endpoint.ConnectionHost().Kind() != endpoint.KindIPv4 || helper.Endpoint.Port() != 443 ||
		helper.Endpoint.ExpectedIdentity().Canonical() != "example.test" || helper.Endpoint.Interval() != 3600000000000 {
		t.Fatalf("earlier registry row restored as %+v", helper.Endpoint)
	}

	listed, err := r.ListEndpoints(ctx)
	must(t, err)
	found := map[string]bool{}
	for _, rec := range listed {
		if want, ok := created[rec.RegistrationID]; ok {
			if rec.Endpoint != want.Endpoint {
				t.Fatalf("list returned %+v for %s, want %+v", rec.Endpoint, rec.RegistrationID, want.Endpoint)
			}
			found[rec.RegistrationID] = true
		}
	}
	if len(found) != len(created) {
		t.Fatalf("list returned %d of %d created records", len(found), len(created))
	}
}

// TestEndpointCorruptRowIsStorageErrorAndIsNotRepaired: a stored row whose canonical value no longer matches its
// spelling fails show and list as storage errors, and the row is left as it is.
func TestEndpointCorruptRowIsStorageErrorAndIsNotRepaired(t *testing.T) {
	const profile = "ep-corrupt"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("corrupt", profile, version))
	id := m.Record.RegistrationID
	sc := superConn(t, integration.Database)
	t.Cleanup(func() {
		_, _ = sc.Exec(ctx, "DELETE FROM tlsbeacon.endpoint_configurations WHERE registration_id = $1", id)
	})
	_, err := sc.Exec(ctx, "UPDATE tlsbeacon.endpoint_configurations SET host_canonical = 'other.test' WHERE registration_id = $1", id)
	must(t, err)

	_, err = r.ShowEndpoint(ctx, id)
	requireCode(t, err, CodeStorage)
	_, err = r.ListEndpoints(ctx)
	requireCode(t, err, CodeStorage)
	if got := scalarText(t, sc, "SELECT host_canonical FROM tlsbeacon.endpoint_configurations WHERE registration_id = $1", id); got != "other.test" {
		t.Fatalf("the corrupt row was changed to %q", got)
	}
}

// TestEndpointPatchEachFieldAloneFollowsIdentityRules: each field changes alone and writes one revision. Changes to the
// target, the port, the expected identity or the trust selection allocate a new monitoring ID, including a return to an
// earlier value. Other changes keep the monitoring ID.
func TestEndpointPatchEachFieldAloneFollowsIdentityRules(t *testing.T) {
	const profile = "ep-patch-fields"
	const other = "ep-patch-fields-other"
	r, v1 := endpointTrust(t, profile)
	v2 := importTrustVersion(t, r, profile)
	otherVersion := importTrustVersion(t, r, other)
	base := mustCreate(t, r, createInput("base", profile, v1))
	id := base.Record.RegistrationID
	seen := map[string]bool{base.Record.MonitoringID: true}
	prev := base.Record
	step := func(name string, in endpoint.PatchInput, fields []endpoint.Field, identityChanged bool) {
		t.Helper()
		prev = expectUpdate(t, r, prev, name, in, fields, identityChanged)
		if identityChanged {
			if seen[prev.MonitoringID] {
				t.Fatalf("%s: monitoring ID %s was reused", name, prev.MonitoringID)
			}
			seen[prev.MonitoringID] = true
		}
	}
	step("label", endpoint.PatchInput{Label: strPtr("renamed")}, []endpoint.Field{endpoint.FieldLabel}, false)
	step("interval", endpoint.PatchInput{Interval: strPtr("90m")}, []endpoint.Field{endpoint.FieldInterval}, false)
	step("warning", endpoint.PatchInput{Warning: strPtr("60d")}, []endpoint.Field{endpoint.FieldWarning}, false)
	step("critical", endpoint.PatchInput{Critical: strPtr("30d")}, []endpoint.Field{endpoint.FieldCritical}, false)
	step("disable", endpoint.PatchInput{Enabled: boolPtr(false)}, []endpoint.Field{endpoint.FieldEnabled}, false)
	step("port", endpoint.PatchInput{Port: strPtr("8443")}, []endpoint.Field{endpoint.FieldPort}, true)
	step("port revert", endpoint.PatchInput{Port: strPtr("443")}, []endpoint.Field{endpoint.FieldPort}, true)
	step("identity", endpoint.PatchInput{ExpectedIdentity: strPtr("other.test")}, []endpoint.Field{endpoint.FieldExpectedIdentity}, true)
	step("host", endpoint.PatchInput{ConnectionHost: strPtr("127.0.0.2")}, []endpoint.Field{endpoint.FieldConnectionHost}, true)
	step("trust version", endpoint.PatchInput{TrustVersion: strPtr(v2)}, []endpoint.Field{endpoint.FieldTrustVersion}, true)
	step("trust profile", endpoint.PatchInput{TrustProfile: strPtr(other), TrustVersion: strPtr(otherVersion)},
		[]endpoint.Field{endpoint.FieldTrustProfile, endpoint.FieldTrustVersion}, true)

	revs := storedRevisions(t, superConn(t, integration.Database), id)
	if len(revs) != 12 {
		t.Fatalf("revisions = %d, want 12", len(revs))
	}
	for i, rv := range revs {
		if rv.revision != i+1 {
			t.Fatalf("revision chain has %d at position %d", rv.revision, i+1)
		}
	}
	requireRecordedInOrder(t, revs)
	final, err := r.ShowEndpoint(context.Background(), id)
	must(t, err)
	ep := final.Endpoint
	if ep.Label() != "renamed" || ep.Port() != 443 || ep.Enabled() || ep.Interval() != 5400000000000 ||
		ep.TrustProfile() != other || ep.ExpectedIdentity().Canonical() != "other.test" || ep.ConnectionHost().Canonical() != "127.0.0.2" {
		t.Fatalf("final state %+v", ep)
	}
}

// TestEndpointPatchOmissionsKeepStoredValues: an omitted field keeps its stored value, not its creation default. An
// empty edit is unchanged.
func TestEndpointPatchOmissionsKeepStoredValues(t *testing.T) {
	const profile = "ep-omissions"
	r, version := endpointTrust(t, profile)
	in := createInput("omissions", profile, version)
	in.Interval = strPtr("90m")
	in.Warning = strPtr("60d")
	in.Critical = strPtr("30d")
	in.Enabled = boolPtr(false)
	m := mustCreate(t, r, in)
	edited := mustPatch(t, r, m.Record.RegistrationID, endpoint.PatchInput{Label: strPtr("renamed")})
	ep := edited.Record.Endpoint
	if ep.Interval() != 5400000000000 || ep.Warning() != 5184000000000000 || ep.Critical() != 2592000000000000 || ep.Enabled() {
		t.Fatalf("omitted fields changed: interval %d warning %d critical %d enabled %v",
			ep.Interval(), ep.Warning(), ep.Critical(), ep.Enabled())
	}
	empty := mustPatch(t, r, m.Record.RegistrationID, endpoint.PatchInput{})
	if empty.Result != resultUnchanged || empty.Record.Revision != 2 {
		t.Fatalf("empty edit: result %q revision %d, want unchanged at 2", empty.Result, empty.Record.Revision)
	}
}

// TestEndpointCanonicalNoOpKeepsRevisionAndDisplay: an equivalent spelling is unchanged. It writes nothing, does not
// advance the recorded time, and keeps the stored display spelling.
func TestEndpointCanonicalNoOpKeepsRevisionAndDisplay(t *testing.T) {
	const profile = "ep-noop"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	in := createInput("noop", profile, version)
	in.ConnectionHost = "Example.TEST."
	in.ExpectedIdentity = "EXAMPLE.test"
	m := mustCreate(t, r, in)
	id := m.Record.RegistrationID
	for _, p := range []endpoint.PatchInput{
		{ConnectionHost: strPtr("example.test")},
		{ConnectionHost: strPtr("  EXAMPLE.TEST  ")},
		{ExpectedIdentity: strPtr("example.test.")},
		{Label: strPtr("noop")},
		{Enabled: boolPtr(true), Port: strPtr("443")},
	} {
		got := mustPatch(t, r, id, p)
		if got.Result != resultUnchanged || got.Record.Revision != 1 || !got.Record.RecordedAt.Equal(m.Record.RecordedAt) {
			t.Fatalf("equivalent edit %+v: result %q revision %d", p, got.Result, got.Record.Revision)
		}
	}
	shown, err := r.ShowEndpoint(ctx, id)
	must(t, err)
	if shown.Endpoint.ConnectionHost().Display() != "Example.TEST." || shown.Endpoint.ExpectedIdentity().Display() != "EXAMPLE.test" {
		t.Fatalf("display spelling was replaced: %q and %q", shown.Endpoint.ConnectionHost().Display(), shown.Endpoint.ExpectedIdentity().Display())
	}
	if n := len(storedRevisions(t, superConn(t, integration.Database), id)); n != 1 {
		t.Fatalf("no-op edits wrote %d revisions in total", n)
	}
}

// TestEndpointEnableAndDisableAreNoOpsWhenStateMatches: a real change writes one revision and keeps the monitoring ID.
// Repeating the current state writes nothing and does not advance the recorded time.
func TestEndpointEnableAndDisableAreNoOpsWhenStateMatches(t *testing.T) {
	const profile = "ep-enable"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("toggle", profile, version))
	id := m.Record.RegistrationID

	d, err := r.DisableEndpoint(ctx, id)
	must(t, err)
	if d.Result != resultUpdated || d.Record.Revision != 2 || d.Record.Endpoint.Enabled() || d.Record.MonitoringID != m.Record.MonitoringID {
		t.Fatalf("disable: %+v", d)
	}
	d2, err := r.DisableEndpoint(ctx, id)
	must(t, err)
	if d2.Result != resultUnchanged || d2.Record.Revision != 2 || !d2.Record.RecordedAt.Equal(d.Record.RecordedAt) {
		t.Fatalf("repeated disable: %+v", d2)
	}
	e, err := r.EnableEndpoint(ctx, id)
	must(t, err)
	if e.Result != resultUpdated || e.Record.Revision != 3 || !e.Record.Endpoint.Enabled() || e.Record.MonitoringID != m.Record.MonitoringID {
		t.Fatalf("enable: %+v", e)
	}
	e2, err := r.EnableEndpoint(ctx, id)
	must(t, err)
	if e2.Result != resultUnchanged || e2.Record.Revision != 3 || !e2.Record.RecordedAt.Equal(e.Record.RecordedAt) {
		t.Fatalf("repeated enable: %+v", e2)
	}
	if n := len(storedRevisions(t, superConn(t, integration.Database), id)); n != 3 {
		t.Fatalf("revisions = %d, want 3", n)
	}
}

// TestEndpointUnknownRegistrationIsNotFoundAndCreatesNothing: show, patch, enable and disable each report not_found for
// an unknown identifier, and none of them creates a row.
func TestEndpointUnknownRegistrationIsNotFoundAndCreatesNothing(t *testing.T) {
	ctx := context.Background()
	const missing = "reg-ep-never-created"
	r := mustOpen(t, integration.AppRole, integration.Database)
	_, err := r.ShowEndpoint(ctx, missing)
	requireCode(t, err, CodeNotFound)
	_, err = r.PatchEndpoint(ctx, missing, endpoint.PatchInput{Label: strPtr("x")})
	requireCode(t, err, CodeNotFound)
	_, err = r.EnableEndpoint(ctx, missing)
	requireCode(t, err, CodeNotFound)
	_, err = r.DisableEndpoint(ctx, missing)
	requireCode(t, err, CodeNotFound)
	_, err = r.ShowEndpoint(ctx, "")
	requireCode(t, err, CodeNotFound)
	if n := countEndpoint(t, superConn(t, integration.Database), missing); n != 0 {
		t.Fatalf("rows created for an unknown registration: %d", n)
	}
}

// TestEndpointValidationFailureWritesNothing: an invalid edit is refused, including one whose merged thresholds are
// invalid and one whose label storage cannot hold. The previous revision stays current.
func TestEndpointValidationFailureWritesNothing(t *testing.T) {
	const profile = "ep-validation"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("validation", profile, version))
	id := m.Record.RegistrationID
	for _, p := range []endpoint.PatchInput{
		{Port: strPtr("0")},
		{Label: strPtr("bad\x00label")},
		{Warning: strPtr("1d")},
	} {
		_, err := r.PatchEndpoint(ctx, id, p)
		requireCode(t, err, CodeInvalidInput)
	}
	if n := len(storedRevisions(t, superConn(t, integration.Database), id)); n != 1 {
		t.Fatalf("refused edits wrote revisions: %d total", n)
	}
	shown, err := r.ShowEndpoint(ctx, id)
	must(t, err)
	if shown.Endpoint.Port() != 443 || shown.Endpoint.Label() != "validation" {
		t.Fatalf("the previous revision changed: %+v", shown.Endpoint)
	}
}

// TestEndpointFailureBeforeCommitLeavesPreviousRevision: a failure before COMMIT leaves the previous revision current,
// and a failed creation leaves no row.
func TestEndpointFailureBeforeCommitLeavesPreviousRevision(t *testing.T) {
	const profile = "ep-failure"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("before-commit-base", profile, version))
	id := m.Record.RegistrationID
	sc := superConn(t, integration.Database)

	r.beforeCommit = func(pgx.Tx) error { return errors.New("injected failure before commit") }
	_, err := r.PatchEndpoint(ctx, id, endpoint.PatchInput{Label: strPtr("should-not-persist")})
	requireCode(t, err, CodeStorage)
	_, err = r.CreateEndpoint(ctx, createInput("create-before-commit", profile, version))
	requireCode(t, err, CodeStorage)
	r.beforeCommit = nil

	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE label = 'create-before-commit'"); n != "0" {
		t.Fatalf("a failed creation left %s rows", n)
	}
	shown, err := r.ShowEndpoint(ctx, id)
	must(t, err)
	if shown.Endpoint.Label() != "before-commit-base" || len(storedRevisions(t, sc, id)) != 1 {
		t.Fatalf("the previous revision was replaced: %+v", shown.Endpoint)
	}
}

// TestEndpointLostCommitReadsBackActualState: a lost COMMIT is commit_outcome_unknown. A read-back shows the state
// that was actually stored, which here is the previous state, because the server ended the transaction before COMMIT.
func TestEndpointLostCommitReadsBackActualState(t *testing.T) {
	const profile = "ep-lost-commit"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	m := mustCreate(t, r, createInput("lost-commit-base", profile, version))
	id := m.Record.RegistrationID
	sc := superConn(t, integration.Database)

	r.beforeCommit = func(tx pgx.Tx) error { return terminateBackendOf(ctx, tx, sc) }
	_, err := r.PatchEndpoint(ctx, id, endpoint.PatchInput{Label: strPtr("lost-commit")})
	requireCode(t, err, CodeCommitOutcomeUnknown)
	revs := storedRevisions(t, sc, id)
	if len(revs) != 1 || revs[0].label != "lost-commit-base" {
		t.Fatalf("read-back after a lost edit: %+v", revs)
	}

	rc := mustOpen(t, integration.AppRole, integration.Database)
	rc.beforeCommit = func(tx pgx.Tx) error { return terminateBackendOf(ctx, tx, sc) }
	_, err = rc.CreateEndpoint(ctx, createInput("lost-create", profile, version))
	requireCode(t, err, CodeCommitOutcomeUnknown)
	if n := scalarText(t, sc, "SELECT count(*)::text FROM tlsbeacon.endpoint_configurations WHERE label = 'lost-create'"); n != "0" {
		t.Fatalf("read-back after a lost creation found %s rows", n)
	}
}

// TestEndpointNoOpAgainstEditIsSerialized: an edit holds the lock. A request for the same value starts afterwards. It
// is then a no-op against the committed edit, not against the state that was read before the lock was granted.
func TestEndpointNoOpAgainstEditIsSerialized(t *testing.T) {
	const profile = "ep-serial-noop"
	r, version := endpointTrust(t, profile)
	base := mustCreate(t, r, createInput("serial-noop", profile, version))
	edit, noop := concurrentPatches(t, base.Record.RegistrationID,
		endpoint.PatchInput{Port: strPtr("8443")}, endpoint.PatchInput{Port: strPtr("8443")})
	if edit.Result != resultUpdated || !edit.MonitoringIdentityChanged {
		t.Fatalf("edit: %+v", edit)
	}
	if noop.Result != resultUnchanged || noop.Record.Revision != 2 || noop.Record.MonitoringID != edit.Record.MonitoringID {
		t.Fatalf("no-op after the committed edit: %+v", noop)
	}
	if n := len(storedRevisions(t, superConn(t, integration.Database), base.Record.RegistrationID)); n != 2 {
		t.Fatalf("revisions = %d, want 2", n)
	}
}

// TestEndpointDisjointEditsBothSurvive: a label edit and a port edit, run one after the other under the lock, both
// survive. The chain has three revisions, and each one derives from its predecessor.
func TestEndpointDisjointEditsBothSurvive(t *testing.T) {
	const profile = "ep-disjoint"
	r, version := endpointTrust(t, profile)
	base := mustCreate(t, r, createInput("disjoint-base", profile, version))
	id := base.Record.RegistrationID
	label, port := concurrentPatches(t, id, endpoint.PatchInput{Label: strPtr("relabelled")}, endpoint.PatchInput{Port: strPtr("8443")})
	if label.Result != resultUpdated || !sameFieldList(label.ChangedFields, []endpoint.Field{endpoint.FieldLabel}) || label.MonitoringIdentityChanged {
		t.Fatalf("label edit: %+v", label)
	}
	if port.Result != resultUpdated || !sameFieldList(port.ChangedFields, []endpoint.Field{endpoint.FieldPort}) || !port.MonitoringIdentityChanged {
		t.Fatalf("port edit: %+v", port)
	}
	revs := storedRevisions(t, superConn(t, integration.Database), id)
	if len(revs) != 3 {
		t.Fatalf("revisions = %d, want 3", len(revs))
	}
	if revs[0].label != "disjoint-base" || revs[0].port != 443 || revs[0].monitoringID != base.Record.MonitoringID {
		t.Fatalf("revision 1: %+v", revs[0])
	}
	if revs[1].label != "relabelled" || revs[1].port != 443 || revs[1].monitoringID != base.Record.MonitoringID {
		t.Fatalf("revision 2 does not derive from revision 1: %+v", revs[1])
	}
	if revs[2].label != "relabelled" || revs[2].port != 8443 || revs[2].monitoringID != port.Record.MonitoringID || revs[2].monitoringID == base.Record.MonitoringID {
		t.Fatalf("revision 3 lost an earlier change or has the wrong identity: %+v", revs[2])
	}
	requireRecordedInOrder(t, revs)
}

// TestEndpointConflictingEditsSerializeWithoutLostUpdate: two edits to the same field serialize. The second one is
// evaluated against the first one's committed value, so the chain is consistent and no write is lost.
func TestEndpointConflictingEditsSerializeWithoutLostUpdate(t *testing.T) {
	const profile = "ep-conflict"
	r, version := endpointTrust(t, profile)
	base := mustCreate(t, r, createInput("conflict-base", profile, version))
	id := base.Record.RegistrationID
	first, second := concurrentPatches(t, id, endpoint.PatchInput{Port: strPtr("8443")}, endpoint.PatchInput{Port: strPtr("9443")})
	if first.Result != resultUpdated || second.Result != resultUpdated || !second.MonitoringIdentityChanged {
		t.Fatalf("results: first %+v second %+v", first, second)
	}
	revs := storedRevisions(t, superConn(t, integration.Database), id)
	if len(revs) != 3 {
		t.Fatalf("revisions = %d, want 3", len(revs))
	}
	if revs[1].port != 8443 || revs[2].port != 9443 {
		t.Fatalf("ports along the chain: %d then %d", revs[1].port, revs[2].port)
	}
	for i, rv := range revs {
		if rv.label != "conflict-base" {
			t.Fatalf("revision %d lost the label: %q", i+1, rv.label)
		}
	}
	if revs[1].monitoringID == base.Record.MonitoringID || revs[2].monitoringID == revs[1].monitoringID || revs[2].monitoringID == base.Record.MonitoringID {
		t.Fatalf("monitoring IDs along the chain are not distinct: %s, %s, %s",
			base.Record.MonitoringID, revs[1].monitoringID, revs[2].monitoringID)
	}
	requireRecordedInOrder(t, revs)
	shown, err := r.ShowEndpoint(context.Background(), id)
	must(t, err)
	if shown.Endpoint.Port() != 9443 {
		t.Fatalf("final port %d, want 9443", shown.Endpoint.Port())
	}
}

// TestEndpointListIsOrderedAndIncludesDisabled: the list holds current revisions, includes disabled records, and orders
// them by the time of each registration's first revision.
func TestEndpointListIsOrderedAndIncludesDisabled(t *testing.T) {
	const profile = "ep-list"
	ctx := context.Background()
	r, version := endpointTrust(t, profile)
	disabledInput := createInput("list-disabled", profile, version)
	disabledInput.Enabled = boolPtr(false)
	first := mustCreate(t, r, disabledInput)
	second := mustCreate(t, r, createInput("list-second", profile, version))
	third := mustCreate(t, r, createInput("list-third", profile, version))
	mustPatch(t, r, third.Record.RegistrationID, endpoint.PatchInput{Label: strPtr("list-third-renamed")})

	listed, err := r.ListEndpoints(ctx)
	must(t, err)
	want := []string{first.Record.RegistrationID, second.Record.RegistrationID, third.Record.RegistrationID}
	var got []string
	for _, rec := range listed {
		for _, id := range want {
			if rec.RegistrationID == id {
				got = append(got, id)
				switch id {
				case first.Record.RegistrationID:
					if rec.Endpoint.Enabled() {
						t.Fatal("a disabled record is listed as enabled")
					}
				case third.Record.RegistrationID:
					if rec.Revision != 2 || rec.Endpoint.Label() != "list-third-renamed" {
						t.Fatalf("list returned a superseded revision: %+v", rec)
					}
				}
			}
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("list order %v, want %v", got, want)
	}
}
