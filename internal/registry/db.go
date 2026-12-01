// Package registry is the PostgreSQL configuration-storage boundary for TLSBeacon D1.
//
// It verifies the registry format marker on Open, initializes the registry under the setup role, and runs
// transactions that report success only after COMMIT returns nil. Trust and policy persistence is in trust_policy.go,
// endpoint configuration is in endpoints.go, and probe and CLI operations are outside this package.
package registry

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// schemaSQL defines the registry objects. Init runs it once, under the setup role.
//
//go:embed schema.sql
var schemaSQL string

// FormatVersion is the only registry format this package accepts. Version 3 adds the endpoint revision timestamp and the
// endpoint kind checks. Versions 2 and older are refused, and nothing is upgraded.
const FormatVersion = 3

// registrySchema is the schema that holds the registry objects.
const registrySchema = "tlsbeacon"

// Code is a stable registry failure class. The set used here is a subset of the S10 §7.3 codes.
type Code string

const (
	// CodeStorage covers unreachable databases, failed statements and any failure that is not a configuration problem.
	CodeStorage Code = "storage_error"
	// CodeConfiguration covers missing, unsupported or unusable registry format and invalid settings.
	CodeConfiguration Code = "configuration_error"
	// CodeCommitOutcomeUnknown covers a COMMIT whose result is not known, for example after a lost connection.
	CodeCommitOutcomeUnknown Code = "commit_outcome_unknown"
	// CodeInvalidInput covers endpoint input that fails validation. Nothing is written.
	CodeInvalidInput Code = "invalid_input"
	// CodeNotFound covers an endpoint registration that does not exist. Nothing is written and no record is created.
	CodeNotFound Code = "not_found"
)

// Error is a registry failure. Its text is the code only. The cause is available through Unwrap and is never
// formatted into Error(), so a connection string or password cannot leak through it.
type Error struct {
	Code  Code
	cause error
}

func (e *Error) Error() string { return "registry: " + string(e.Code) }

// Unwrap returns the underlying driver error, for diagnosis.
func (e *Error) Unwrap() error { return e.cause }

// Settings are the explicit runtime connection settings supplied by the caller. Open and Init never read a DSN
// or a libpq environment default, and they refuse to run while any PG* environment variable is set.
type Settings struct {
	Host     string
	Port     uint16
	Database string
	User     string
	Password string
	// SSLMode must be "disable": only the disposable fixture transport is covered here.
	// TLS for the product path is not implemented here.
	SSLMode string
}

// String redacts the password.
func (s Settings) String() string {
	return fmt.Sprintf("registry.Settings{Host:%s Port:%d Database:%s User:%s Password:[redacted] SSLMode:%s}",
		s.Host, s.Port, s.Database, s.User, s.SSLMode)
}

// Registry is an open registry connection for one role.
type Registry struct {
	conn *pgx.Conn
	// beforeCommit is a test seam that runs after the transaction body and before COMMIT. Production code leaves it nil.
	beforeCommit func(pgx.Tx) error
}

// Close releases the connection.
func (r *Registry) Close(ctx context.Context) error { return r.conn.Close(ctx) }

// Open connects as the role in s and verifies the format marker. It never creates or upgrades anything. A missing,
// unsupported or unreadable marker is an error, never an empty registry.
func Open(ctx context.Context, s Settings) (*Registry, error) {
	conn, err := connect(ctx, s)
	if err != nil {
		return nil, err
	}
	if err := checkMarker(ctx, conn); err != nil {
		_ = conn.Close(ctx)
		return nil, err
	}
	return &Registry{conn: conn}, nil
}

// Init creates the registry objects in one transaction, grants the runtime role only the access listed below,
// and sets the format marker. It runs only under the setup role: s.User must equal setupRole. Open never calls it.
// A compatible existing registry is a no-write success. An existing schema without a compatible marker is refused
// with no changes.
func Init(ctx context.Context, s Settings, setupRole, runtimeRole string) error {
	if setupRole == "" || runtimeRole == "" || s.User != setupRole {
		return &Error{Code: CodeConfiguration}
	}
	conn, err := connect(ctx, s)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		return &Error{Code: CodeStorage, cause: err}
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)", registrySchema).Scan(&exists); err != nil {
		return &Error{Code: CodeStorage, cause: err}
	}
	if exists {
		// Existing registry: read-only check. Compatible means a no-write success; anything else is refused.
		return checkMarker(ctx, tx)
	}

	if _, err := tx.Exec(ctx, schemaSQL); err != nil {
		return &Error{Code: CodeStorage, cause: err}
	}
	runtime := pgx.Identifier{runtimeRole}.Sanitize()
	schema := pgx.Identifier{registrySchema}.Sanitize()
	grants := []string{
		"REVOKE ALL ON SCHEMA " + schema + " FROM PUBLIC",
		"REVOKE ALL ON ALL TABLES IN SCHEMA " + schema + " FROM PUBLIC",
		"GRANT USAGE ON SCHEMA " + schema + " TO " + runtime,
		"GRANT SELECT ON ALL TABLES IN SCHEMA " + schema + " TO " + runtime,
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA " + schema + " FROM " + runtime,
		// Trust versions and policy revisions are insert-only. The current-policy pointer takes an insert and may
		// update its digest column only. Endpoint configuration revisions are insert-only as well.
		"GRANT INSERT ON " + table("trust_profiles") + ", " + table("trust_versions") + ", " +
			table("policy_revisions") + ", " + table("policy_active") + " TO " + runtime,
		"GRANT UPDATE (digest_sha256) ON " + table("policy_active") + " TO " + runtime,
		"GRANT INSERT ON " + table("endpoint_configurations") + " TO " + runtime,
	}
	for _, stmt := range grants {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return &Error{Code: CodeStorage, cause: err}
		}
	}
	if _, err := tx.Exec(ctx, "INSERT INTO "+schema+".registry_format (id, format_version) VALUES (1, $1)", FormatVersion); err != nil {
		return &Error{Code: CodeStorage, cause: err}
	}
	return commit(ctx, tx, nil)
}

// WithTx runs fn in one transaction. It returns nil only after COMMIT returns nil. A failure in fn rolls back and
// reports no success.
func (r *Registry) WithTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := r.conn.Begin(ctx)
	if err != nil {
		return &Error{Code: CodeStorage, cause: err}
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback(ctx)
		return &Error{Code: CodeStorage, cause: err}
	}
	return commit(ctx, tx, r.beforeCommit)
}

// validate rejects incomplete settings and any transport other than the fixture transport.
func (s Settings) validate() error {
	if s.Host == "" || s.Port == 0 || s.Database == "" || s.User == "" || s.Password == "" {
		return &Error{Code: CodeConfiguration}
	}
	if s.SSLMode != "disable" {
		return &Error{Code: CodeConfiguration}
	}
	return nil
}

// refuseLibpqDefaults fails closed when any PG* environment variable could supply a connection default.
func refuseLibpqDefaults() error {
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PG") {
			return &Error{Code: CodeConfiguration}
		}
	}
	return nil
}

// quoteValue quotes one connection-string value, escaping backslash and single quote.
func quoteValue(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// connString builds the explicit connection string. Every setting that matters is named, so no default applies.
func (s Settings) connString() string {
	return fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=disable connect_timeout=10 application_name=tlsbeacon-registry target_session_attrs=read-write",
		quoteValue(s.Host), s.Port, quoteValue(s.Database), quoteValue(s.User), quoteValue(s.Password))
}

// connect opens one connection. Parse errors are not wrapped, because they can echo the connection string.
func connect(ctx context.Context, s Settings) (*pgx.Conn, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := refuseLibpqDefaults(); err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(s.connString())
	if err != nil {
		return nil, &Error{Code: CodeConfiguration}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, &Error{Code: CodeStorage, cause: err}
	}
	return conn, nil
}

// querier is satisfied by *pgx.Conn and pgx.Tx.
type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// checkMarker reads the format marker and accepts only the supported version.
func checkMarker(ctx context.Context, q querier) error {
	var version int
	err := q.QueryRow(ctx, "SELECT format_version FROM "+pgx.Identifier{registrySchema}.Sanitize()+".registry_format WHERE id = 1").Scan(&version)
	if err != nil {
		return markerError(err)
	}
	return checkFormatVersion(version)
}

// markerError classifies a failed marker read. A missing schema, relation or row is a configuration problem.
// Any other failure is a storage problem.
func markerError(err error) error {
	var pgErr *pgconn.PgError
	if errors.Is(err, pgx.ErrNoRows) {
		return &Error{Code: CodeConfiguration, cause: err}
	}
	if errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "3F000") {
		return &Error{Code: CodeConfiguration, cause: err}
	}
	return &Error{Code: CodeStorage, cause: err}
}

// checkFormatVersion accepts only FormatVersion. Anything else is refused, and nothing is upgraded.
func checkFormatVersion(version int) error {
	if version != FormatVersion {
		return &Error{Code: CodeConfiguration}
	}
	return nil
}

// commit runs the optional test hook, then COMMIT. It returns nil only when COMMIT returns nil.
func commit(ctx context.Context, tx pgx.Tx, hook func(pgx.Tx) error) error {
	if hook != nil {
		if err := hook(tx); err != nil {
			_ = tx.Rollback(ctx)
			return &Error{Code: CodeStorage, cause: err}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return classifyCommit(err)
	}
	return nil
}

// classifyCommit maps a COMMIT failure. A server rejection by a data or constraint check (SQLSTATE class 22 or 23)
// means the transaction was not committed. Any other COMMIT failure, including a lost connection or a server
// shutdown, leaves the outcome unknown.
func classifyCommit(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23")) {
		return &Error{Code: CodeStorage, cause: err}
	}
	return &Error{Code: CodeCommitOutcomeUnknown, cause: err}
}
