package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/trust"
)

// Trust versions and policy revisions are immutable, so this file only inserts them. Each write runs in one
// transaction that first takes a transaction-scoped advisory lock: one lock per trust profile, and one lock for the
// current-policy pointer. Concurrent writes to the same profile or to the pointer therefore serialize, and every
// decision is made after the lock is held. The lock is taken first in each transaction, so each later read sees the
// commits that finished before the lock was granted. Reads verify stored digests before they return a value. Commit
// outcomes are classified by WithTx.

const (
	maxProfileIDChars = 128
	// rootLengthBytes is the width of the big-endian length that precedes each root in root_set_der.
	rootLengthBytes = 4
	// trustLockPrefix namespaces the advisory lock of one trust profile.
	trustLockPrefix = "tlsbeacon.trust_profile:"
	// policyLockName is the advisory lock that serializes replacements of the current-policy pointer.
	policyLockName = "tlsbeacon.policy_active"
)

var (
	errCorrupt       = errors.New("stored registry record failed verification")
	errRefused       = errors.New("write refused before any change")
	errInvalidPolicy = errors.New("policy was not validly constructed")
)

// TrustVersion is one stored, immutable trust version. Roots is the canonical root DER set, in the order that
// trust.Snapshot.Roots reports. Mode is "system" or "custom". The digests are lowercase hexadecimal.
type TrustVersion struct {
	ProfileID     string
	Version       string
	Mode          string
	RootSetSHA256 string
	SourceSHA256  string
	Roots         [][]byte
}

// ImportResult reports one import or refresh. Unchanged is true when an existing version of the profile already holds
// the same canonical roots in the same mode. That version is returned, and nothing is written.
type ImportResult struct {
	Version   TrustVersion
	Unchanged bool
}

// PolicyRecord is the active policy: the lowercase hexadecimal digest, and the canonical text that the digest hashes.
type PolicyRecord struct {
	Digest        string
	CanonicalText string
}

// PolicyResult reports one replacement. Unchanged is true when the active policy already had this digest. In that case
// no revision is inserted and the pointer is not updated.
type PolicyResult struct {
	Digest    string
	Unchanged bool
}

// dataQuerier is satisfied by *pgx.Conn and by pgx.Tx.
type dataQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// table returns the schema-qualified, quoted name of a registry table.
func table(name string) string { return pgx.Identifier{registrySchema, name}.Sanitize() }

// ImportTrust stores a validated snapshot as a new immutable version of its profile. When the profile already holds a
// version with identical canonical roots in the same mode, that version is returned and nothing is written. A profile
// holds one source mode, so an import in a different mode is refused and nothing is written. The snapshot's source
// file is never read again: the stored bytes are the authority. Nothing is selected for any endpoint.
func (r *Registry) ImportTrust(ctx context.Context, snap trust.Snapshot) (ImportResult, error) {
	profileID := snap.ProfileID()
	if err := validateProfileID(profileID); err != nil {
		return ImportResult{}, err
	}
	mode, err := storedMode(snap.Mode())
	if err != nil {
		return ImportResult{}, err
	}
	roots := snap.Roots()
	der, err := encodeRootSetDER(roots)
	if err != nil {
		return ImportResult{}, err
	}
	rootDigest := snap.RootSetDigest()
	rootHex := hex.EncodeToString(rootDigest[:])
	sourceDigest := snap.SourceDigest()
	sourceHex := hex.EncodeToString(sourceDigest[:])

	var result ImportResult
	var refusal *Error
	err = r.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", trustLockPrefix+profileID); err != nil {
			return err
		}
		existing, err := loadVersions(ctx, tx, profileID)
		if err != nil {
			return err
		}
		for _, v := range existing {
			if v.Mode != mode {
				refusal = &Error{Code: CodeConfiguration}
				return errRefused
			}
		}
		for _, v := range existing {
			if v.RootSetSHA256 == rootHex {
				result = ImportResult{Version: v, Unchanged: true}
				return nil
			}
		}
		version, err := nextVersion(existing)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			if _, err := tx.Exec(ctx, "INSERT INTO "+table("trust_profiles")+" (profile_id) VALUES ($1) ON CONFLICT (profile_id) DO NOTHING", profileID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx,
			"INSERT INTO "+table("trust_versions")+" (profile_id, version, source_mode, root_set_sha256, root_set_der, source_digests) VALUES ($1, $2, $3, $4, $5, $6)",
			profileID, version, mode, rootHex, der, []string{sourceHex}); err != nil {
			return err
		}
		result = ImportResult{Version: TrustVersion{
			ProfileID:     profileID,
			Version:       version,
			Mode:          mode,
			RootSetSHA256: rootHex,
			SourceSHA256:  sourceHex,
			Roots:         roots,
		}}
		return nil
	})
	if refusal != nil {
		return ImportResult{}, refusal
	}
	if err != nil {
		return ImportResult{}, err
	}
	return result, nil
}

// ListTrustVersions returns the stored versions of a profile in numeric order. Each record is verified before it is
// returned. A profile with no versions returns an empty list.
func (r *Registry) ListTrustVersions(ctx context.Context, profileID string) ([]TrustVersion, error) {
	if err := validateProfileID(profileID); err != nil {
		return nil, err
	}
	return loadVersions(ctx, r.conn, profileID)
}

// ReplacePolicy makes a validated policy the active one, atomically. The revision is inserted at most once per digest.
// The pointer is updated in the same transaction. A failure before COMMIT leaves the previous active policy in place.
// Replacing with the policy that is already active changes nothing.
func (r *Registry) ReplacePolicy(ctx context.Context, p policy.Policy) (PolicyResult, error) {
	text, digest, err := policyIdentity(p)
	if err != nil {
		return PolicyResult{}, err
	}
	var result PolicyResult
	err = r.WithTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", policyLockName); err != nil {
			return err
		}
		active, found, err := activeDigest(ctx, tx)
		if err != nil {
			return err
		}
		if found && active == digest {
			result = PolicyResult{Digest: digest, Unchanged: true}
			return nil
		}
		stored, present, err := storedRevisionText(ctx, tx, digest)
		if err != nil {
			return err
		}
		if present {
			if stored != text {
				return errCorrupt
			}
		} else if _, err := tx.Exec(ctx,
			"INSERT INTO "+table("policy_revisions")+" (digest_sha256, canonical_text) VALUES ($1, $2)", digest, text); err != nil {
			return err
		}
		if found {
			_, err = tx.Exec(ctx, "UPDATE "+table("policy_active")+" SET digest_sha256 = $1 WHERE id = 1", digest)
		} else {
			_, err = tx.Exec(ctx, "INSERT INTO "+table("policy_active")+" (id, digest_sha256) VALUES (1, $1)", digest)
		}
		if err != nil {
			return err
		}
		result = PolicyResult{Digest: digest}
		return nil
	})
	if err != nil {
		return PolicyResult{}, err
	}
	return result, nil
}

// ActivePolicy returns the active policy. The boolean is false when no policy is active. Absence is reported as
// absence: it is never read as allow-all or as an empty valid policy. A stored revision is verified against its digest
// before it is returned.
func (r *Registry) ActivePolicy(ctx context.Context) (PolicyRecord, bool, error) {
	var digest string
	var text *string
	err := r.conn.QueryRow(ctx,
		"SELECT a.digest_sha256, rv.canonical_text FROM "+table("policy_active")+" AS a LEFT JOIN "+
			table("policy_revisions")+" AS rv ON rv.digest_sha256 = a.digest_sha256 WHERE a.id = 1").Scan(&digest, &text)
	if errors.Is(err, pgx.ErrNoRows) {
		return PolicyRecord{}, false, nil
	}
	if err != nil {
		return PolicyRecord{}, false, &Error{Code: CodeStorage, cause: err}
	}
	if text == nil {
		return PolicyRecord{}, false, &Error{Code: CodeStorage, cause: errCorrupt}
	}
	sum := sha256.Sum256([]byte(*text))
	if hex.EncodeToString(sum[:]) != digest {
		return PolicyRecord{}, false, &Error{Code: CodeStorage, cause: errCorrupt}
	}
	return PolicyRecord{Digest: digest, CanonicalText: *text}, true, nil
}

// storedMode maps a snapshot's source mode to the stored name. Any other value is a configuration error.
func storedMode(m trust.Mode) (string, error) {
	switch m {
	case trust.ModeSystem:
		return "system", nil
	case trust.ModeCustom:
		return "custom", nil
	}
	return "", &Error{Code: CodeConfiguration}
}

// validateProfileID accepts a profile ID of 1 to 128 characters that is valid UTF-8 and has no NUL byte. These are the
// limits that the schema and the text type impose.
func validateProfileID(id string) error {
	n := utf8.RuneCountInString(id)
	if n < 1 || n > maxProfileIDChars || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		return &Error{Code: CodeConfiguration}
	}
	return nil
}

// encodeRootSetDER encodes roots in order: a 4-byte big-endian length, then the DER bytes, for each root.
func encodeRootSetDER(roots [][]byte) ([]byte, error) {
	var out []byte
	for _, der := range roots {
		if len(der) == 0 || uint64(len(der)) > math.MaxUint32 {
			return nil, &Error{Code: CodeConfiguration}
		}
		var n [rootLengthBytes]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(der)))
		out = append(out, n[:]...)
		out = append(out, der...)
	}
	if len(out) == 0 {
		return nil, &Error{Code: CodeConfiguration}
	}
	return out, nil
}

// decodeRootSetDER reverses encodeRootSetDER. It refuses trailing bytes, a length that overruns the input, a
// zero-length root and an empty set.
func decodeRootSetDER(data []byte) ([][]byte, error) {
	var roots [][]byte
	for len(data) > 0 {
		if len(data) < rootLengthBytes {
			return nil, errCorrupt
		}
		n := binary.BigEndian.Uint32(data[:rootLengthBytes])
		data = data[rootLengthBytes:]
		if n == 0 || uint64(n) > uint64(len(data)) {
			return nil, errCorrupt
		}
		roots = append(roots, append([]byte(nil), data[:n]...))
		data = data[n:]
	}
	if len(roots) == 0 {
		return nil, errCorrupt
	}
	return roots, nil
}

// isCanonicalOrder reports whether roots are non-empty and strictly ascending in byte order. Strictly ascending means
// sorted and free of duplicates, which is the canonical form that trust.Snapshot stores.
func isCanonicalOrder(roots [][]byte) bool {
	if len(roots) == 0 {
		return false
	}
	for i := 1; i < len(roots); i++ {
		if bytes.Compare(roots[i-1], roots[i]) >= 0 {
			return false
		}
	}
	return true
}

// versionNumber reads a version identifier. It accepts only canonical positive decimal text, so "01", "+1" and "0" are
// rejected.
func versionNumber(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != s {
		return 0, false
	}
	return n, true
}

// nextVersion assigns one more than the highest stored identifier. Identifiers are never reused, because versions are
// never deleted. The first version of a profile is "1".
func nextVersion(existing []TrustVersion) (string, error) {
	var highest int64
	for _, v := range existing {
		n, ok := versionNumber(v.Version)
		if !ok {
			return "", &Error{Code: CodeStorage, cause: errCorrupt}
		}
		if n > highest {
			highest = n
		}
	}
	if highest == math.MaxInt64 {
		return "", &Error{Code: CodeStorage, cause: errCorrupt}
	}
	return strconv.FormatInt(highest+1, 10), nil
}

// loadVersions reads every stored version of a profile, verifies each one, and returns them in numeric order. A record
// that fails verification makes the whole read fail, so no partial history is returned.
func loadVersions(ctx context.Context, q dataQuerier, profileID string) ([]TrustVersion, error) {
	rows, err := q.Query(ctx,
		"SELECT version, source_mode, root_set_sha256, root_set_der, source_digests FROM "+table("trust_versions")+
			" WHERE profile_id = $1", profileID)
	if err != nil {
		return nil, &Error{Code: CodeStorage, cause: err}
	}
	defer rows.Close()
	var out []TrustVersion
	for rows.Next() {
		var version, mode, rootHex string
		var der []byte
		var sources []string
		if err := rows.Scan(&version, &mode, &rootHex, &der, &sources); err != nil {
			return nil, &Error{Code: CodeStorage, cause: err}
		}
		v, err := verifyVersion(profileID, version, mode, rootHex, der, sources)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, &Error{Code: CodeStorage, cause: err}
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := versionNumber(out[i].Version)
		b, _ := versionNumber(out[j].Version)
		return a < b
	})
	return out, nil
}

// verifyVersion checks one stored record. The stored root-set digest must equal the digest recomputed from the decoded
// roots, the roots must be canonical, and the source digest must be a single lowercase digest.
func verifyVersion(profileID, version, mode, rootHex string, der []byte, sources []string) (TrustVersion, error) {
	corrupt := &Error{Code: CodeStorage, cause: errCorrupt}
	if _, ok := versionNumber(version); !ok {
		return TrustVersion{}, corrupt
	}
	if mode != "system" && mode != "custom" {
		return TrustVersion{}, corrupt
	}
	roots, err := decodeRootSetDER(der)
	if err != nil || !isCanonicalOrder(roots) {
		return TrustVersion{}, corrupt
	}
	digest := trust.RootSetDigestOf(roots)
	if hex.EncodeToString(digest[:]) != rootHex {
		return TrustVersion{}, corrupt
	}
	if len(sources) != 1 || !isLowerHexDigest(sources[0]) {
		return TrustVersion{}, corrupt
	}
	return TrustVersion{
		ProfileID:     profileID,
		Version:       version,
		Mode:          mode,
		RootSetSHA256: rootHex,
		SourceSHA256:  sources[0],
		Roots:         roots,
	}, nil
}

// isLowerHexDigest reports whether s is a 64-character lowercase hexadecimal SHA-256 digest.
func isLowerHexDigest(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// policyIdentity returns the canonical text and the lowercase hexadecimal digest of a valid policy. The zero policy and
// any policy whose text does not hash to its digest are refused.
func policyIdentity(p policy.Policy) (string, string, error) {
	text := p.CanonicalText()
	if text == "" {
		return "", "", &Error{Code: CodeConfiguration, cause: errInvalidPolicy}
	}
	digest := p.Digest()
	if sha256.Sum256([]byte(text)) != digest {
		return "", "", &Error{Code: CodeConfiguration, cause: errInvalidPolicy}
	}
	return text, hex.EncodeToString(digest[:]), nil
}

// activeDigest reads the current-policy pointer. The boolean is false when no pointer row exists.
func activeDigest(ctx context.Context, q dataQuerier) (string, bool, error) {
	var digest string
	err := q.QueryRow(ctx, "SELECT digest_sha256 FROM "+table("policy_active")+" WHERE id = 1").Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, &Error{Code: CodeStorage, cause: err}
	}
	return digest, true, nil
}

// storedRevisionText reads the canonical text of a policy revision. The boolean is false when no revision exists.
func storedRevisionText(ctx context.Context, q dataQuerier, digest string) (string, bool, error) {
	var text string
	err := q.QueryRow(ctx, "SELECT canonical_text FROM "+table("policy_revisions")+" WHERE digest_sha256 = $1", digest).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, &Error{Code: CodeStorage, cause: err}
	}
	return text, true, nil
}
