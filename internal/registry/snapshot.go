package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/jackc/pgx/v5"
)

// An effective snapshot is the endpoint, trust and policy context that one future attempt will use. It is read in one
// short read-only transaction at REPEATABLE READ, so every value comes from the same database snapshot: a concurrent
// endpoint edit, trust import or policy replacement is either fully visible or fully invisible to it. The transaction
// takes no advisory lock and no row lock, and it writes nothing, so a writer is never held by it. It is rolled back
// before the snapshot is returned, so the caller holds no database resource and may run network work afterwards.
// WithTx is not used: it runs at the default isolation level, where each statement sees its own snapshot.

// Stages named to the test seam of captureEffectiveSnapshot.
const (
	stageAfterEndpoint = "after-endpoint"
	stageAfterTrust    = "after-trust"
)

var errNoActivePolicy = errors.New("no active policy is stored")

// EffectiveSnapshot is the immutable context of one attempt: the current endpoint revision, the exact trust version that
// revision selects, and the active policy identity. The policy is captured as its digest and canonical text. Nothing here
// refers to a database resource, and every byte slice is a copy.
type EffectiveSnapshot struct {
	Endpoint EndpointRecord
	Trust    TrustVersion
	Policy   PolicyRecord
}

// CaptureEffectiveSnapshot reads the current endpoint revision of one registration, the trust version that it selects
// and the active policy, all from one consistent database snapshot, and releases the transaction before it returns.
// An unknown registration is not_found. A selected trust version that is absent, not in canonical form or unverifiable,
// and a missing active policy, are configuration_error. A stored value that fails verification and any failed read are
// storage_error. No partial snapshot is returned with an error, and nothing is selected in place of an unusable trust
// version or an absent policy.
func (r *Registry) CaptureEffectiveSnapshot(ctx context.Context, registrationID string) (EffectiveSnapshot, error) {
	return r.captureEffectiveSnapshot(ctx, registrationID, nil)
}

// captureEffectiveSnapshot is CaptureEffectiveSnapshot with a test seam. A non-nil pause is called with the name of a
// stage while the read transaction is open: after the endpoint is read, and after the trust version is read. Production
// code passes nil.
func (r *Registry) captureEffectiveSnapshot(ctx context.Context, registrationID string, pause func(stage string)) (EffectiveSnapshot, error) {
	if !validRegistrationID(registrationID) {
		return EffectiveSnapshot{}, &Error{Code: CodeNotFound}
	}
	tx, err := r.conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return EffectiveSnapshot{}, &Error{Code: CodeStorage, cause: err}
	}
	// Covers every early return. After the explicit rollback below it finds the transaction closed and does nothing.
	defer func() { _ = tx.Rollback(ctx) }()

	row, found, err := loadCurrentRow(ctx, tx, registrationID)
	if err != nil {
		return EffectiveSnapshot{}, err
	}
	if !found {
		return EffectiveSnapshot{}, &Error{Code: CodeNotFound}
	}
	ep, err := restoreEndpoint(row)
	if err != nil {
		return EffectiveSnapshot{}, &Error{Code: CodeStorage, cause: err}
	}
	record := row.record(ep)
	if pause != nil {
		pause(stageAfterEndpoint)
	}

	version, err := selectedTrustVersion(ctx, tx, ep.TrustProfile(), ep.TrustVersion())
	if err != nil {
		return EffectiveSnapshot{}, err
	}
	if pause != nil {
		pause(stageAfterTrust)
	}

	active, err := activePolicyIn(ctx, tx)
	if err != nil {
		return EffectiveSnapshot{}, err
	}

	// A rollback that cannot be confirmed leaves the release of the transaction unverified, so no snapshot is handed out.
	if err := tx.Rollback(ctx); err != nil {
		return EffectiveSnapshot{}, &Error{Code: CodeStorage, cause: err}
	}
	return EffectiveSnapshot{Endpoint: record, Trust: version, Policy: active}, nil
}

// selectedTrustVersion returns the stored, verified trust version that an endpoint selects. The profile and version are
// checked for canonical form before any query. Every version of the profile is then loaded and verified, so a corrupt
// sibling makes the selection unusable, as it does when an endpoint is created. An absent version is never replaced by
// another version or by any other root set.
func selectedTrustVersion(ctx context.Context, q dataQuerier, profile, version string) (TrustVersion, error) {
	if validateProfileID(profile) != nil {
		return TrustVersion{}, &Error{Code: CodeConfiguration, cause: errTrustReference}
	}
	if _, ok := versionNumber(version); !ok {
		return TrustVersion{}, &Error{Code: CodeConfiguration, cause: errTrustReference}
	}
	versions, err := loadVersions(ctx, q, profile)
	if errors.Is(err, errCorrupt) {
		return TrustVersion{}, &Error{Code: CodeConfiguration, cause: err}
	}
	if err != nil {
		return TrustVersion{}, err
	}
	for _, v := range versions {
		if v.Version == version {
			return v, nil
		}
	}
	return TrustVersion{}, &Error{Code: CodeConfiguration, cause: errTrustReference}
}

// activePolicyIn reads the active policy through q, with the same join and checks as ActivePolicy, so that it runs inside
// the snapshot transaction. A missing pointer row is configuration_error: it is never read as allow-all or as an empty
// valid policy.
func activePolicyIn(ctx context.Context, q dataQuerier) (PolicyRecord, error) {
	var digest string
	var text *string
	err := q.QueryRow(ctx,
		"SELECT a.digest_sha256, rv.canonical_text FROM "+table("policy_active")+" AS a LEFT JOIN "+
			table("policy_revisions")+" AS rv ON rv.digest_sha256 = a.digest_sha256 WHERE a.id = 1").Scan(&digest, &text)
	if errors.Is(err, pgx.ErrNoRows) {
		return PolicyRecord{}, &Error{Code: CodeConfiguration, cause: errNoActivePolicy}
	}
	if err != nil {
		return PolicyRecord{}, &Error{Code: CodeStorage, cause: err}
	}
	return policyRecordOf(digest, text)
}

// policyRecordOf builds the policy record from the stored digest and the joined canonical text. A missing text, or a text
// that does not hash to the digest, is a storage error.
func policyRecordOf(digest string, text *string) (PolicyRecord, error) {
	if text == nil {
		return PolicyRecord{}, &Error{Code: CodeStorage, cause: errCorrupt}
	}
	sum := sha256.Sum256([]byte(*text))
	if hex.EncodeToString(sum[:]) != digest {
		return PolicyRecord{}, &Error{Code: CodeStorage, cause: errCorrupt}
	}
	return PolicyRecord{Digest: digest, CanonicalText: *text}, nil
}
