//go:build integration

package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/merizrizal/tlsbeacon/tests/integration"
)

// The fixture is started once for this package. If it cannot start, the run fails. Nothing here skips.
var (
	fixture        *integration.Fixture
	witnessAtStart string
	grantAtInit    string
)

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	f, err := integration.Start(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: PostgreSQL fixture did not start: %v\n", err)
		os.Exit(1)
	}
	fixture = f
	code := m.Run()
	if err := f.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: fixture teardown: %v\n", err)
		code = 1
	}
	os.Exit(code)
}

func settingsFor(role, database string) Settings {
	return Settings{
		Host:     fixture.Host(),
		Port:     fixture.Port(),
		Database: database,
		User:     role,
		Password: fixture.Password(role),
		SSLMode:  "disable",
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireCode(t *testing.T, err error, want Code) {
	t.Helper()
	if got := codeOf(err); got != want {
		t.Fatalf("code %q (err %v), want %q", got, err, want)
	}
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func mustOpen(t *testing.T, role, database string) *Registry {
	t.Helper()
	ctx := context.Background()
	r, err := Open(ctx, settingsFor(role, database))
	must(t, err)
	t.Cleanup(func() { _ = r.Close(ctx) })
	return r
}

func superConn(t *testing.T, database string) *pgx.Conn {
	t.Helper()
	c, err := fixture.Dial(context.Background(), integration.SuperUser, database)
	must(t, err)
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// tableState summarizes the registry objects, so a test can prove that nothing was created, replaced or dropped.
func tableState(t *testing.T, c *pgx.Conn) string {
	t.Helper()
	var s string
	err := c.QueryRow(context.Background(), `
		SELECT COALESCE(string_agg(c.oid::text || ':' || c.relname || ':' || c.relfilenode::text, ',' ORDER BY c.relname), '')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'tlsbeacon'`).Scan(&s)
	must(t, err)
	return s
}

// grantState summarizes the access-control lists of the registry objects.
func grantState(t *testing.T, c *pgx.Conn) string {
	t.Helper()
	var s string
	err := c.QueryRow(context.Background(), `
		SELECT COALESCE(string_agg(c.relname || ':' || COALESCE(c.relacl::text, ''), ',' ORDER BY c.relname), '')
		       || '|schema:' || COALESCE((SELECT nspacl::text FROM pg_namespace WHERE nspname = 'tlsbeacon'), '')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'tlsbeacon'`).Scan(&s)
	must(t, err)
	return s
}

const insertEndpoint = `
	INSERT INTO tlsbeacon.endpoint_configurations (
		registration_id, configuration_revision, monitoring_id, label,
		host_display, host_canonical, host_kind, host_zone, port,
		identity_display, identity_canonical, identity_kind,
		trust_profile_id, trust_version, interval_ns, warning_ns, critical_ns, enabled)
	VALUES ($1, 1, 'mon-test', 'label', '127.0.0.1', '127.0.0.1', 'ip', '', 443,
		'example.test', 'example.test', 'dns', 'test-profile', '1',
		3600000000000, 2592000000000000, 604800000000000, true)`

func countEndpoint(t *testing.T, c *pgx.Conn, registration string) int {
	t.Helper()
	var n int
	must(t, c.QueryRow(context.Background(),
		"SELECT count(*) FROM tlsbeacon.endpoint_configurations WHERE registration_id = $1", registration).Scan(&n))
	return n
}

// TestFreshInitThenReopen: a fresh Init under the setup role, then Open under the application role, which
// verifies the marker. It also records the witness and the grant state that later tests compare against.
func TestFreshInitThenReopen(t *testing.T) {
	ctx := context.Background()
	w, err := fixture.WitnessToken(ctx)
	must(t, err)
	witnessAtStart = w

	must(t, Init(ctx, settingsFor(integration.SetupRole, integration.Database), integration.SetupRole, integration.AppRole))
	for i := 0; i < 2; i++ {
		r, err := Open(ctx, settingsFor(integration.AppRole, integration.Database))
		must(t, err)
		must(t, r.Close(ctx))
	}
	grantAtInit = grantState(t, superConn(t, integration.Database))
}

// TestMissingMarkerIsConfigurationErrorNotEmptyRegistry: a database with no registry is refused, and no registry
// value is returned.
func TestMissingMarkerIsConfigurationErrorNotEmptyRegistry(t *testing.T) {
	r, err := Open(context.Background(), settingsFor(integration.AppRole, integration.NegDatabase))
	requireCode(t, err, CodeConfiguration)
	if r != nil {
		t.Fatal("a registry was returned for a missing marker")
	}
}

// TestApplicationRoleCannotWriteOrAdminister: the runtime role has no DDL, no update or delete of registry rows, no
// truncation and no Init, and none of the catalog attributes that would give it more. Inserts into the trust, policy
// and endpoint stores are granted and are tested in their own test files.
func TestApplicationRoleCannotWriteOrAdminister(t *testing.T) {
	ctx := context.Background()
	r := mustOpen(t, integration.AppRole, integration.Database)
	denied := []string{
		"CREATE TABLE tlsbeacon.intruder (x integer)",
		"ALTER TABLE tlsbeacon.registry_format ADD COLUMN extra integer",
		"DROP TABLE tlsbeacon.registry_format",
		"UPDATE tlsbeacon.registry_format SET format_version = 2",
		"UPDATE tlsbeacon.trust_versions SET source_mode = 'custom'",
		"DELETE FROM tlsbeacon.policy_revisions",
		"UPDATE tlsbeacon.trust_profiles SET profile_id = 'intruder'",
		"DELETE FROM tlsbeacon.trust_profiles",
		"DELETE FROM tlsbeacon.trust_versions",
		"TRUNCATE tlsbeacon.trust_versions",
		"TRUNCATE tlsbeacon.policy_revisions",
		"UPDATE tlsbeacon.policy_revisions SET canonical_text = 'intruder'",
		"UPDATE tlsbeacon.policy_active SET id = 2",
		"DELETE FROM tlsbeacon.policy_active",
		"TRUNCATE tlsbeacon.policy_active",
		"UPDATE tlsbeacon.endpoint_configurations SET label = 'intruder'",
		"DELETE FROM tlsbeacon.endpoint_configurations",
		"TRUNCATE tlsbeacon.endpoint_configurations",
	}
	for _, stmt := range denied {
		if _, err := r.conn.Exec(ctx, stmt); pgCode(err) != "42501" {
			t.Errorf("%q: want permission denied (42501), got %v", stmt, err)
		}
	}

	// Init by the runtime role is refused before it touches the database.
	requireCode(t, Init(ctx, settingsFor(integration.AppRole, integration.NegDatabase), integration.SetupRole, integration.AppRole), CodeConfiguration)
	// The same DDL that Init would run is denied to the runtime role on the fresh database.
	raw, err := fixture.Dial(ctx, integration.AppRole, integration.NegDatabase)
	must(t, err)
	defer func() { _ = raw.Close(ctx) }()
	if _, err := raw.Exec(ctx, "CREATE SCHEMA tlsbeacon"); pgCode(err) != "42501" {
		t.Fatalf("runtime CREATE SCHEMA: want 42501, got %v", err)
	}

	var super, createdb, createrole, bypass bool
	must(t, superConn(t, integration.Database).QueryRow(ctx,
		"SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = $1", integration.AppRole).
		Scan(&super, &createdb, &createrole, &bypass))
	if super || createdb || createrole || bypass {
		t.Fatalf("runtime role attributes: super=%v createdb=%v createrole=%v bypassrls=%v", super, createdb, createrole, bypass)
	}
	var memberships, schemaCreate int
	must(t, superConn(t, integration.Database).QueryRow(ctx, `
		SELECT (SELECT count(*) FROM pg_auth_members WHERE member = (SELECT oid FROM pg_roles WHERE rolname = $1)),
		       CASE WHEN has_schema_privilege($1, 'tlsbeacon', 'CREATE') THEN 1 ELSE 0 END`,
		integration.AppRole).Scan(&memberships, &schemaCreate))
	if memberships != 0 || schemaCreate != 0 {
		t.Fatalf("runtime role memberships=%d schema CREATE=%d, want 0 and 0", memberships, schemaCreate)
	}
}

// TestUnsupportedMarkerIsConfigurationError: an unsupported marker is refused, and the registry is not treated as empty.
func TestUnsupportedMarkerIsConfigurationError(t *testing.T) {
	ctx := context.Background()
	must(t, Init(ctx, settingsFor(integration.SetupRole, integration.NegDatabase), integration.SetupRole, integration.AppRole))
	sc := superConn(t, integration.NegDatabase)
	// Formats 1 and 2 are older and format 4 is unknown. All of them are refused, and none is upgraded.
	for _, v := range []int{1, 2, 4} {
		_, err := sc.Exec(ctx, "UPDATE tlsbeacon.registry_format SET format_version = $1", v)
		must(t, err)
		r, err := Open(ctx, settingsFor(integration.AppRole, integration.NegDatabase))
		requireCode(t, err, CodeConfiguration)
		if r != nil {
			t.Fatalf("a registry was returned for unsupported format %d", v)
		}
	}
	_, err := sc.Exec(ctx, "UPDATE tlsbeacon.registry_format SET format_version = $1", FormatVersion)
	must(t, err)
	r, err := Open(ctx, settingsFor(integration.AppRole, integration.NegDatabase))
	must(t, err)
	must(t, r.Close(ctx))
}

// TestInitRefusesExistingObjectsWithoutMarker: existing registry objects without a compatible marker are refused,
// and Init changes nothing.
func TestInitRefusesExistingObjectsWithoutMarker(t *testing.T) {
	ctx := context.Background()
	sc := superConn(t, integration.NegDatabase)
	before := tableState(t, sc)
	_, err := sc.Exec(ctx, "DELETE FROM tlsbeacon.registry_format")
	must(t, err)
	requireCode(t, Init(ctx, settingsFor(integration.SetupRole, integration.NegDatabase), integration.SetupRole, integration.AppRole), CodeConfiguration)
	if after := tableState(t, sc); after != before {
		t.Fatalf("Init changed objects while refusing:\nbefore %s\nafter  %s", before, after)
	}
	_, err = sc.Exec(ctx, "INSERT INTO tlsbeacon.registry_format (id, format_version) VALUES (1, $1)", FormatVersion)
	must(t, err)
}

// TestCompatibleRepeatInitIsNoWrite: a repeat Init against the compatible registry succeeds and writes nothing.
func TestCompatibleRepeatInitIsNoWrite(t *testing.T) {
	sc := superConn(t, integration.Database)
	before := tableState(t, sc)
	must(t, Init(context.Background(), settingsFor(integration.SetupRole, integration.Database), integration.SetupRole, integration.AppRole))
	if after := tableState(t, sc); after != before {
		t.Fatalf("repeat Init changed objects:\nbefore %s\nafter  %s", before, after)
	}
}

// TestUnreachableDatabaseIsStorageError: a closed loopback port is storage_error, not an empty registry.
func TestUnreachableDatabaseIsStorageError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	must(t, l.Close())
	s := Settings{Host: "127.0.0.1", Port: uint16(port), Database: integration.Database,
		User: integration.AppRole, Password: fixture.Password(integration.AppRole), SSLMode: "disable"}
	r, err := Open(context.Background(), s)
	requireCode(t, err, CodeStorage)
	if r != nil {
		t.Fatal("a registry was returned for an unreachable database")
	}
}

// TestTransactionFailureLeavesPriorState: a failure before COMMIT rolls back, and a successful transaction is
// reported only after COMMIT.
func TestTransactionFailureLeavesPriorState(t *testing.T) {
	ctx := context.Background()
	sc := superConn(t, integration.Database)
	_, err := sc.Exec(ctx, "INSERT INTO tlsbeacon.trust_profiles (profile_id) VALUES ('test-profile') ON CONFLICT DO NOTHING")
	must(t, err)
	_, err = sc.Exec(ctx, `INSERT INTO tlsbeacon.trust_versions (profile_id, version, source_mode, root_set_sha256, root_set_der)
		VALUES ('test-profile', '1', 'custom', repeat('0', 64), decode('00', 'hex')) ON CONFLICT DO NOTHING`)
	must(t, err)

	r := mustOpen(t, integration.SetupRole, integration.Database)
	err = r.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, insertEndpoint, "reg-failed"); err != nil {
			return err
		}
		return errors.New("deliberate failure before commit")
	})
	requireCode(t, err, CodeStorage)
	if n := countEndpoint(t, sc, "reg-failed"); n != 0 {
		t.Fatalf("rolled-back row is visible: %d", n)
	}

	must(t, r.WithTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, insertEndpoint, "reg-committed")
		return err
	}))
	if n := countEndpoint(t, sc, "reg-committed"); n != 1 {
		t.Fatalf("committed row count = %d, want 1", n)
	}
}

// TestCommitFailureIsNotReportedAsSuccess: the connection is lost between the transaction body and COMMIT. The
// result must be commit_outcome_unknown, never nil, and the row must not appear.
func TestCommitFailureIsNotReportedAsSuccess(t *testing.T) {
	ctx := context.Background()
	sc := superConn(t, integration.Database)
	r := mustOpen(t, integration.SetupRole, integration.Database)
	r.beforeCommit = func(tx pgx.Tx) error {
		var pid int
		if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			return err
		}
		var terminated bool
		return sc.QueryRow(ctx, "SELECT pg_terminate_backend($1)", pid).Scan(&terminated)
	}
	err := r.WithTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, insertEndpoint, "reg-ambiguous")
		return err
	})
	if err == nil {
		t.Fatal("a failed COMMIT was reported as success")
	}
	requireCode(t, err, CodeCommitOutcomeUnknown)
	if n := countEndpoint(t, sc, "reg-ambiguous"); n != 0 {
		t.Fatalf("row visible after a failed COMMIT: %d (observed; the caller must still read back)", n)
	}
}

// TestProofPrincipalsDeniedByFixtureHBA: both proof principals are rejected by pg_hba.conf before authentication,
// on the designated database and on the negative-test database.
func TestProofPrincipalsDeniedByFixtureHBA(t *testing.T) {
	ctx := context.Background()
	for _, role := range []string{integration.ProofRoleA, integration.ProofRoleB} {
		for _, db := range []string{integration.Database, integration.NegDatabase} {
			c, err := fixture.Dial(ctx, role, db)
			if err == nil {
				_ = c.Close(ctx)
				t.Fatalf("%s@%s connected; the fixture HBA must reject it", role, db)
			}
			if pgCode(err) != "28000" || !strings.Contains(err.Error(), "pg_hba.conf rejects") {
				t.Fatalf("%s@%s: want HBA rejection (28000), got %v", role, db, err)
			}
		}
	}
}

// TestWitnessAndIdentityAfterTests runs last. It reads the witness back and compares it with the value written at
// start, checks that the runtime role cannot read the witness, compares the grant state with the state after Init,
// and records the observed server identity.
func TestWitnessAndIdentityAfterTests(t *testing.T) {
	ctx := context.Background()
	witness, err := fixture.WitnessToken(ctx)
	must(t, err)
	if want := "witness-" + fixture.RunID; witness != want || witnessAtStart != want {
		t.Fatalf("witness read-back %q, start %q, want %q", witness, witnessAtStart, want)
	}

	raw, err := fixture.Dial(ctx, integration.AppRole, integration.Database)
	must(t, err)
	defer func() { _ = raw.Close(ctx) }()
	var tok string
	if err := raw.QueryRow(ctx, "SELECT token FROM tlsbeacon_witness.attestation").Scan(&tok); pgCode(err) != "42501" {
		t.Fatalf("runtime read of the witness: want 42501, got %v", err)
	}

	sc := superConn(t, integration.Database)
	if now := grantState(t, sc); now != grantAtInit {
		t.Fatalf("grant state changed after Init:\nat Init %s\nnow     %s", grantAtInit, now)
	}

	var serverVersion, versionString, database string
	must(t, sc.QueryRow(ctx, "SELECT current_setting('server_version'), version(), current_database()").
		Scan(&serverVersion, &versionString, &database))
	if !strings.HasPrefix(serverVersion, "18.7") {
		t.Errorf("observed server_version %q; the plan requires 18.7 or a verified newer version", serverVersion)
	}

	if dir := os.Getenv("TLSBEACON_C7_EVIDENCE_DIR"); dir != "" {
		evidence := map[string]string{
			"run_id":         fixture.RunID,
			"project":        fixture.Project,
			"image_id":       fixture.ImageID(),
			"container_id":   fixture.ContainerID(),
			"host_port":      fmt.Sprint(fixture.Port()),
			"server_version": serverVersion,
			"version":        versionString,
			"database":       database,
			"grant_state":    grantAtInit,
			"witness":        witness,
			"hba_sha256":     fixture.HBASHA256(),
		}
		data, err := json.MarshalIndent(evidence, "", "  ")
		must(t, err)
		must(t, os.WriteFile(filepath.Join(dir, "fixture-identity.json"), data, 0o600))
	}
}
