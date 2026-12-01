package registry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/endpoint"
)

// Endpoint configuration is stored as immutable revisions. A mutation of an existing registration takes a
// transaction-scoped advisory lock on that registration as its first statement. It then reads the current revision,
// decides the canonical change against that revision, and inserts the next revision only for an actual change. A
// creation takes no lock, because its registration ID is new. Timestamps are evaluated by the database inside the
// writing transaction, so their order follows the lock order. The runtime role can insert revisions but cannot update,
// delete or truncate them.

const (
	// endpointLockPrefix namespaces the advisory lock of one registration.
	endpointLockPrefix = "tlsbeacon.endpoint:"
	// registrationPrefix and monitoringPrefix start the opaque identifiers.
	registrationPrefix = "reg-"
	monitoringPrefix   = "mon-"
	// idRandomBytes is the number of random bytes in an identifier, shown as 32 lowercase hexadecimal characters.
	idRandomBytes = 16
	// idAttempts bounds the number of candidate identifiers tried before a mutation fails.
	idAttempts = 3
	// maxRegistrationIDChars matches the schema limit for registration and monitoring identifiers.
	maxRegistrationIDChars = 128
	// endpointColumns lists the stored columns in the order that scanEndpointRow reads them.
	endpointColumns = "registration_id, configuration_revision, monitoring_id, label, host_display, host_canonical, " +
		"host_kind, host_zone, port, identity_display, identity_canonical, identity_kind, trust_profile_id, " +
		"trust_version, interval_ns, warning_ns, critical_ns, enabled, recorded_at"
)

// Results reported by a mutation.
const (
	resultCreated   = "created"
	resultUpdated   = "updated"
	resultUnchanged = "unchanged"
)

var (
	errTrustReference = errors.New("selected trust version is absent or does not verify")
	errIDsExhausted   = errors.New("no unused identifier was found")
	errNULInLabel     = errors.New("label contains a NUL byte, which storage cannot hold")
)

// EndpointRecord is the current effective configuration of one registration: its revision, its identifiers and the
// validated endpoint. RecordedAt is the database time of this revision.
type EndpointRecord struct {
	RegistrationID string
	MonitoringID   string
	Revision       int
	Endpoint       endpoint.Endpoint
	RecordedAt     time.Time
}

// EndpointMutation reports one create, patch, enable or disable. Result is "created", "updated" or "unchanged". An
// unchanged result writes nothing, and Record is then the current revision.
type EndpointMutation struct {
	Record                    EndpointRecord
	Result                    string
	ChangedFields             []endpoint.Field
	MonitoringIdentityChanged bool
}

// endpointRow is one stored revision as it is read from the database.
type endpointRow struct {
	registrationID    string
	revision          int
	monitoringID      string
	label             string
	hostDisplay       string
	hostCanonical     string
	hostKind          string
	hostZone          string
	port              int
	identityDisplay   string
	identityCanonical string
	identityKind      string
	trustProfile      string
	trustVersion      string
	intervalNs        int64
	warningNs         int64
	criticalNs        int64
	enabled           bool
	recordedAt        time.Time
}

// CreateEndpoint validates a new endpoint, verifies its trust reference, allocates a registration ID and a monitoring
// ID that are not in use, and writes revision 1. Nothing is written when validation or the trust check fails.
// Duplicate labels and targets are allowed. No name is resolved and no target is contacted.
func (r *Registry) CreateEndpoint(ctx context.Context, in endpoint.CreateInput) (EndpointMutation, error) {
	ep, err := endpoint.Create(in)
	if err != nil {
		return EndpointMutation{}, &Error{Code: CodeInvalidInput, cause: err}
	}
	if strings.ContainsRune(ep.Label(), 0) {
		return EndpointMutation{}, &Error{Code: CodeInvalidInput, cause: errNULInLabel}
	}
	var result EndpointMutation
	var refusal *Error
	err = r.WithTx(ctx, func(tx pgx.Tx) error {
		if err := verifyTrustReference(ctx, tx, ep.TrustProfile(), ep.TrustVersion()); err != nil {
			if errors.Is(err, errTrustReference) {
				refusal = &Error{Code: CodeConfiguration}
				return errRefused
			}
			return err
		}
		registrationID, err := allocateID(ctx, tx, registrationPrefix, "registration_id")
		if err != nil {
			return err
		}
		monitoringID, err := allocateID(ctx, tx, monitoringPrefix, "monitoring_id")
		if err != nil {
			return err
		}
		row := rowFromEndpoint(ep, registrationID, monitoringID, 1)
		if row.recordedAt, err = insertRevision(ctx, tx, row); err != nil {
			return err
		}
		result = EndpointMutation{Record: row.record(ep), Result: resultCreated}
		return nil
	})
	if refusal != nil {
		return EndpointMutation{}, refusal
	}
	if err != nil {
		return EndpointMutation{}, err
	}
	return result, nil
}

// PatchEndpoint applies a partial edit to one registration. It is the only write path for changes, enabling and
// disabling. Omitted fields keep their stored values. A canonically unchanged edit writes nothing and returns the
// current revision. A real change writes the next revision. A change to the connection host, port, expected identity or
// trust selection allocates a new monitoring ID, including a return to an earlier value. An unknown registration is
// not_found, and no record is created.
func (r *Registry) PatchEndpoint(ctx context.Context, registrationID string, in endpoint.PatchInput) (EndpointMutation, error) {
	if !validRegistrationID(registrationID) {
		return EndpointMutation{}, &Error{Code: CodeNotFound}
	}
	var result EndpointMutation
	var refusal *Error
	err := r.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", endpointLockPrefix+registrationID); err != nil {
			return err
		}
		current, found, err := loadCurrentRow(ctx, tx, registrationID)
		if err != nil {
			return err
		}
		if !found {
			refusal = &Error{Code: CodeNotFound}
			return errRefused
		}
		stored, err := restoreEndpoint(current)
		if err != nil {
			return err
		}
		next, decision, err := endpoint.Patch(stored, in)
		if err != nil {
			refusal = &Error{Code: CodeInvalidInput, cause: err}
			return errRefused
		}
		if decision.Outcome == endpoint.OutcomeUnchanged {
			result = EndpointMutation{Record: current.record(stored), Result: resultUnchanged}
			return nil
		}
		if strings.ContainsRune(next.Label(), 0) {
			refusal = &Error{Code: CodeInvalidInput, cause: errNULInLabel}
			return errRefused
		}
		if changesTrustReference(decision.ChangedFields) {
			if err := verifyTrustReference(ctx, tx, next.TrustProfile(), next.TrustVersion()); err != nil {
				if errors.Is(err, errTrustReference) {
					refusal = &Error{Code: CodeConfiguration}
					return errRefused
				}
				return err
			}
		}
		monitoringID := current.monitoringID
		if decision.MonitoringIdentityChanged {
			if monitoringID, err = allocateID(ctx, tx, monitoringPrefix, "monitoring_id"); err != nil {
				return err
			}
		}
		row := rowFromEndpoint(next, registrationID, monitoringID, current.revision+1)
		if row.recordedAt, err = insertRevision(ctx, tx, row); err != nil {
			return err
		}
		result = EndpointMutation{
			Record:                    row.record(next),
			Result:                    resultUpdated,
			ChangedFields:             decision.ChangedFields,
			MonitoringIdentityChanged: decision.MonitoringIdentityChanged,
		}
		return nil
	})
	if refusal != nil {
		return EndpointMutation{}, refusal
	}
	if err != nil {
		return EndpointMutation{}, err
	}
	return result, nil
}

// EnableEndpoint sets the enabled state to true. It is a thin wrapper over PatchEndpoint, so a registration that is
// already enabled is unchanged and writes nothing.
func (r *Registry) EnableEndpoint(ctx context.Context, registrationID string) (EndpointMutation, error) {
	return r.setEnabled(ctx, registrationID, true)
}

// DisableEndpoint sets the enabled state to false. It is a thin wrapper over PatchEndpoint, so a registration that is
// already disabled is unchanged and writes nothing. Disabling erases no history.
func (r *Registry) DisableEndpoint(ctx context.Context, registrationID string) (EndpointMutation, error) {
	return r.setEnabled(ctx, registrationID, false)
}

func (r *Registry) setEnabled(ctx context.Context, registrationID string, enabled bool) (EndpointMutation, error) {
	return r.PatchEndpoint(ctx, registrationID, endpoint.PatchInput{Enabled: &enabled})
}

// ShowEndpoint returns the current revision of one registration, including a disabled one. An unknown registration is
// not_found.
func (r *Registry) ShowEndpoint(ctx context.Context, registrationID string) (EndpointRecord, error) {
	if !validRegistrationID(registrationID) {
		return EndpointRecord{}, &Error{Code: CodeNotFound}
	}
	row, found, err := loadCurrentRow(ctx, r.conn, registrationID)
	if err != nil {
		return EndpointRecord{}, err
	}
	if !found {
		return EndpointRecord{}, &Error{Code: CodeNotFound}
	}
	ep, err := restoreEndpoint(row)
	if err != nil {
		return EndpointRecord{}, &Error{Code: CodeStorage, cause: err}
	}
	return row.record(ep), nil
}

// ListEndpoints returns the current revision of every registration, including disabled ones. The order is the time
// of each registration's first revision, then its registration ID. A stored revision that fails verification fails
// the whole list, so no partial list is returned.
func (r *Registry) ListEndpoints(ctx context.Context) ([]EndpointRecord, error) {
	rows, err := r.conn.Query(ctx, listEndpointsQuery())
	if err != nil {
		return nil, &Error{Code: CodeStorage, cause: err}
	}
	defer rows.Close()
	out := []EndpointRecord{}
	for rows.Next() {
		var row endpointRow
		if err := scanEndpointRow(rows, &row); err != nil {
			return nil, &Error{Code: CodeStorage, cause: err}
		}
		ep, err := restoreEndpoint(row)
		if err != nil {
			return nil, &Error{Code: CodeStorage, cause: err}
		}
		out = append(out, row.record(ep))
	}
	if err := rows.Err(); err != nil {
		return nil, &Error{Code: CodeStorage, cause: err}
	}
	return out, nil
}

// validRegistrationID accepts 1 to 128 characters of valid UTF-8 with no NUL byte. Any other value names no record.
func validRegistrationID(id string) bool {
	n := utf8.RuneCountInString(id)
	return n >= 1 && n <= maxRegistrationIDChars && utf8.ValidString(id) && !strings.ContainsRune(id, 0)
}

// loadCurrentRow reads the highest revision of one registration. The boolean is false when no revision exists.
func loadCurrentRow(ctx context.Context, q dataQuerier, registrationID string) (endpointRow, bool, error) {
	var row endpointRow
	err := scanEndpointRow(q.QueryRow(ctx,
		"SELECT "+endpointColumns+" FROM "+table("endpoint_configurations")+
			" WHERE registration_id = $1 ORDER BY configuration_revision DESC LIMIT 1", registrationID), &row)
	if errors.Is(err, pgx.ErrNoRows) {
		return endpointRow{}, false, nil
	}
	if err != nil {
		return endpointRow{}, false, &Error{Code: CodeStorage, cause: err}
	}
	return row, true, nil
}

// listEndpointsQuery returns the current revision of each registration, ordered by the first revision's recorded_at
// and then by registration_id.
func listEndpointsQuery() string {
	return "SELECT " + endpointColumns + " FROM (SELECT DISTINCT ON (registration_id) * FROM " +
		table("endpoint_configurations") + " ORDER BY registration_id, configuration_revision DESC) AS cur" +
		" JOIN (SELECT registration_id, min(recorded_at) AS first_recorded_at FROM " + table("endpoint_configurations") +
		" GROUP BY registration_id) AS seen USING (registration_id)" +
		" ORDER BY seen.first_recorded_at, cur.registration_id"
}

// scanEndpointRow reads one row in endpointColumns order.
func scanEndpointRow(s interface{ Scan(dest ...any) error }, row *endpointRow) error {
	return s.Scan(&row.registrationID, &row.revision, &row.monitoringID, &row.label, &row.hostDisplay,
		&row.hostCanonical, &row.hostKind, &row.hostZone, &row.port, &row.identityDisplay, &row.identityCanonical,
		&row.identityKind, &row.trustProfile, &row.trustVersion, &row.intervalNs, &row.warningNs, &row.criticalNs,
		&row.enabled, &row.recordedAt)
}

// restoreEndpoint rebuilds an endpoint from its stored spellings through endpoint.Create, then checks that the display
// and canonical spellings, kinds and zone equal the stored columns. Any difference is a verification failure. Nothing
// is repaired silently.
func restoreEndpoint(row endpointRow) (endpoint.Endpoint, error) {
	interval := durationText(row.intervalNs)
	warning := durationText(row.warningNs)
	critical := durationText(row.criticalNs)
	enabled := row.enabled
	ep, err := endpoint.Create(endpoint.CreateInput{
		Label:            row.label,
		ConnectionHost:   row.hostDisplay,
		Port:             strconv.Itoa(row.port),
		ExpectedIdentity: row.identityDisplay,
		TrustProfile:     row.trustProfile,
		TrustVersion:     row.trustVersion,
		Interval:         &interval,
		Enabled:          &enabled,
		Warning:          &warning,
		Critical:         &critical,
	})
	if err != nil {
		return endpoint.Endpoint{}, errCorrupt
	}
	host, identity := ep.ConnectionHost(), ep.ExpectedIdentity()
	if ep.Label() != row.label ||
		host.Display() != row.hostDisplay || host.Canonical() != row.hostCanonical ||
		kindName(host.Kind()) != row.hostKind || host.Zone() != row.hostZone ||
		identity.Display() != row.identityDisplay || identity.Canonical() != row.identityCanonical ||
		kindName(identity.Kind()) != row.identityKind {
		return endpoint.Endpoint{}, errCorrupt
	}
	return ep, nil
}

// rowFromEndpoint returns the stored form of a validated endpoint. RecordedAt is set later, from the database.
func rowFromEndpoint(ep endpoint.Endpoint, registrationID, monitoringID string, revision int) endpointRow {
	host, identity := ep.ConnectionHost(), ep.ExpectedIdentity()
	return endpointRow{
		registrationID:    registrationID,
		revision:          revision,
		monitoringID:      monitoringID,
		label:             ep.Label(),
		hostDisplay:       host.Display(),
		hostCanonical:     host.Canonical(),
		hostKind:          kindName(host.Kind()),
		hostZone:          host.Zone(),
		port:              int(ep.Port()),
		identityDisplay:   identity.Display(),
		identityCanonical: identity.Canonical(),
		identityKind:      kindName(identity.Kind()),
		trustProfile:      ep.TrustProfile(),
		trustVersion:      ep.TrustVersion(),
		intervalNs:        int64(ep.Interval()),
		warningNs:         int64(ep.Warning()),
		criticalNs:        int64(ep.Critical()),
		enabled:           ep.Enabled(),
	}
}

// insertRevision writes one revision and returns the database time that recorded it. The insert is the only write.
func insertRevision(ctx context.Context, q dataQuerier, row endpointRow) (time.Time, error) {
	var recorded time.Time
	err := q.QueryRow(ctx,
		"INSERT INTO "+table("endpoint_configurations")+
			" (registration_id, configuration_revision, monitoring_id, label, host_display, host_canonical, host_kind,"+
			" host_zone, port, identity_display, identity_canonical, identity_kind, trust_profile_id, trust_version,"+
			" interval_ns, warning_ns, critical_ns, enabled)"+
			" VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)"+
			" RETURNING recorded_at",
		row.registrationID, row.revision, row.monitoringID, row.label, row.hostDisplay, row.hostCanonical,
		row.hostKind, row.hostZone, row.port, row.identityDisplay, row.identityCanonical, row.identityKind,
		row.trustProfile, row.trustVersion, row.intervalNs, row.warningNs, row.criticalNs, row.enabled,
	).Scan(&recorded)
	if err != nil {
		return time.Time{}, err
	}
	return recorded, nil
}

// allocateID returns an identifier of the given prefix that no row of the given column holds. column is one of the
// constant names passed by this file. The check and the later insert run in the same transaction.
func allocateID(ctx context.Context, q dataQuerier, prefix, column string) (string, error) {
	for i := 0; i < idAttempts; i++ {
		id, err := newOpaqueID(prefix)
		if err != nil {
			return "", err
		}
		var used bool
		if err := q.QueryRow(ctx,
			"SELECT EXISTS (SELECT 1 FROM "+table("endpoint_configurations")+" WHERE "+column+" = $1)", id,
		).Scan(&used); err != nil {
			return "", err
		}
		if !used {
			return id, nil
		}
	}
	return "", errIDsExhausted
}

// newOpaqueID returns the prefix followed by 32 lowercase hexadecimal characters drawn from the system random source.
func newOpaqueID(prefix string) (string, error) {
	var b [idRandomBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// verifyTrustReference requires the selected profile and version to exist and to verify. A stored version that fails
// verification makes the reference unusable, so it is refused as a configuration error and is never selected. The
// result is errTrustReference for an unusable reference, and a storage error for a failed read.
func verifyTrustReference(ctx context.Context, q dataQuerier, profile, version string) error {
	if validateProfileID(profile) != nil {
		return errTrustReference
	}
	if _, ok := versionNumber(version); !ok {
		return errTrustReference
	}
	versions, err := loadVersions(ctx, q, profile)
	if errors.Is(err, errCorrupt) {
		return errTrustReference
	}
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.Version == version {
			return nil
		}
	}
	return errTrustReference
}

// changesTrustReference reports whether a patch changes the selected trust profile or version.
func changesTrustReference(fields []endpoint.Field) bool {
	for _, f := range fields {
		if f == endpoint.FieldTrustProfile || f == endpoint.FieldTrustVersion {
			return true
		}
	}
	return false
}

// rowRecord builds the public record of a revision. It is a method so that every caller uses the same field mapping.
func (row endpointRow) record(ep endpoint.Endpoint) EndpointRecord {
	return EndpointRecord{
		RegistrationID: row.registrationID,
		MonitoringID:   row.monitoringID,
		Revision:       row.revision,
		Endpoint:       ep,
		RecordedAt:     row.recordedAt,
	}
}

// kindName maps an endpoint kind to its stored text. IPv4 and IPv6 are both stored as "ip". The family is derived from the
// canonical text when a row is restored.
func kindName(k endpoint.Kind) string {
	if k == endpoint.KindDNSName {
		return "dns"
	}
	return "ip"
}

// durationText returns an exact nanosecond count in the form that endpoint.Create accepts.
func durationText(n int64) string {
	return strconv.FormatInt(n, 10) + "ns"
}
