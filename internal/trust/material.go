//go:build linux

// Package trust imports immutable CA root snapshots for direct TLS inspection.
//
// Every operation here is local. It performs no network access, name lookup,
// clock read, environment read or background work, and it never searches a
// default location. A Snapshot owns private copies of its canonical root DER
// set. Its digest identifies that set, not a file name, label or modification
// time. Import is atomic: any failure returns the zero Snapshot and no roots.
//
// Source files are read through a descriptor-relative verifier in the same
// style as the protected configuration reader. Each directory on the path is
// opened without following symbolic links and checked, and the leaf is opened
// without following links and checked through its own descriptor. A custom
// bundle must be owned by the effective user. A system bundle may also be owned
// by root. Neither may be writable by group or others. Custom bundles may be
// readable by others, a deliberate choice because CA certificates are public.
package trust

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// DefaultLinuxSystemRootsPath documents the conventional Ubuntu system bundle.
// Nothing in this package uses it implicitly; a caller must pass a path to
// ImportSystem explicitly.
const DefaultLinuxSystemRootsPath = "/etc/ssl/certs/ca-certificates.crt"

// defaultMaxBundleBytes bounds how much of one source file is read: 16 MiB.
const defaultMaxBundleBytes = 16 << 20

// maxBundleBytes is the active size bound. Tests lower it through this variable.
var maxBundleBytes int64 = defaultMaxBundleBytes

// maxEchoBytes bounds how much of a requested path an error repeats.
const maxEchoBytes = 200

// pemBeginPrefix starts every PEM BEGIN line.
const pemBeginPrefix = "-----BEGIN "

// Mode records how a root set was sourced. The zero value is not valid.
type Mode int

const (
	// ModeSystem marks roots imported from an explicitly named system bundle.
	ModeSystem Mode = iota + 1
	// ModeCustom marks roots imported from an explicitly selected custom bundle.
	ModeCustom
)

func (m Mode) valid() bool { return m == ModeSystem || m == ModeCustom }

// String returns a stable lower-case name for the mode.
func (m Mode) String() string {
	switch m {
	case ModeSystem:
		return "system"
	case ModeCustom:
		return "custom"
	default:
		return "invalid"
	}
}

// Reason is a stable, typed cause for a rejected import.
type Reason string

// Stable import rejection reasons.
const (
	ReasonInvalidProfileID     Reason = "invalid_profile_id"
	ReasonInvalidPath          Reason = "invalid_path"
	ReasonMissing              Reason = "missing"
	ReasonSymbolicLink         Reason = "symbolic_link"
	ReasonNotRegularFile       Reason = "not_regular_file"
	ReasonOwnership            Reason = "ownership"
	ReasonWritableByOthers     Reason = "writable_by_others"
	ReasonUnsafeMode           Reason = "unsafe_mode"
	ReasonUnreadable           Reason = "unreadable"
	ReasonTooLarge             Reason = "too_large"
	ReasonIO                   Reason = "io_error"
	ReasonEmpty                Reason = "empty"
	ReasonMalformedPEM         Reason = "malformed_pem"
	ReasonTextOutsidePEM       Reason = "text_outside_pem"
	ReasonUnexpectedBlock      Reason = "unexpected_block"
	ReasonPrivateKey           Reason = "private_key"
	ReasonMalformedCertificate Reason = "malformed_certificate"
	ReasonNotCA                Reason = "not_ca"
	ReasonNoCertificate        Reason = "no_certificate"
)

var reasonText = map[Reason]string{
	ReasonInvalidProfileID:     "the profile ID must not be blank",
	ReasonInvalidPath:          "the path must be absolute and clean, with no traversal elements",
	ReasonMissing:              "the file or a directory on its path does not exist",
	ReasonSymbolicLink:         "a symbolic link is not allowed on the path",
	ReasonNotRegularFile:       "it is not a regular file",
	ReasonOwnership:            "it or a directory on its path is not owned by an allowed user",
	ReasonWritableByOthers:     "it or a directory on its path is writable by group or others",
	ReasonUnsafeMode:           "it has setuid, setgid or sticky bits",
	ReasonUnreadable:           "it cannot be opened for reading by this user",
	ReasonTooLarge:             "it is larger than the maximum bundle size",
	ReasonIO:                   "it could not be inspected or read",
	ReasonEmpty:                "it contains no data",
	ReasonMalformedPEM:         "it is not well-formed PEM",
	ReasonTextOutsidePEM:       "it contains text outside PEM blocks",
	ReasonUnexpectedBlock:      "it contains a PEM block type that is not accepted",
	ReasonPrivateKey:           "it contains a private key, which is never accepted",
	ReasonMalformedCertificate: "it contains a CERTIFICATE block that is not a valid certificate",
	ReasonNotCA:                "it contains a certificate that is not marked as a CA",
	ReasonNoCertificate:        "it contains no certificate",
}

// Error is the single typed failure for trust import. Its text names the reason
// and a bounded, escaped echo of the requested path. It never contains bundle
// content.
type Error struct {
	Reason Reason
	path   string
}

func (e *Error) Error() string {
	return "trust material " + quote(e.path) + " rejected: " + reasonText[e.Reason]
}

func newError(reason Reason, path string) *Error {
	return &Error{Reason: reason, path: path}
}

// Snapshot is an immutable, enumerable root set. The zero value is not valid.
type Snapshot struct {
	profileID     string
	mode          Mode
	roots         [][]byte
	rootSetDigest [sha256.Size]byte
	sourceDigest  [sha256.Size]byte
}

// ProfileID returns the opaque profile identifier exactly as it was imported.
func (s Snapshot) ProfileID() string { return s.profileID }

// Mode returns the source mode of the snapshot.
func (s Snapshot) Mode() Mode { return s.mode }

// Roots returns copies of the canonical root DER set. Each slice is sorted in
// ascending byte order and contains no duplicates. Mutating the result cannot
// change the snapshot.
func (s Snapshot) Roots() [][]byte {
	out := make([][]byte, len(s.roots))
	for i, der := range s.roots {
		out[i] = append([]byte(nil), der...)
	}
	return out
}

// RootSetDigest returns SHA-256 over the length-delimited canonical root set.
func (s Snapshot) RootSetDigest() [sha256.Size]byte { return s.rootSetDigest }

// SourceDigest returns SHA-256 over the exact raw bytes read from the source file.
func (s Snapshot) SourceDigest() [sha256.Size]byte { return s.sourceDigest }

func (s Snapshot) valid() bool {
	return s.mode.valid() && s.profileID != "" && len(s.roots) > 0
}

// EquivalentRootSets reports whether two snapshots select the same canonical
// roots under the same profile and mode. It compares no source digest and it
// activates nothing. A zero Snapshot is never equivalent to anything.
func EquivalentRootSets(a, b Snapshot) bool {
	if !a.valid() || !b.valid() {
		return false
	}
	return a.profileID == b.profileID && a.mode == b.mode && a.rootSetDigest == b.rootSetDigest
}

// ImportCustom imports an explicitly selected custom CA bundle. It never reads
// the system bundle or any other source.
func ImportCustom(profileID, path string) (Snapshot, error) {
	return importBundle(ModeCustom, profileID, path)
}

// ImportSystem imports an explicitly named system bundle as an enumerable
// snapshot. It never searches for a bundle on its own.
func ImportSystem(profileID, path string) (Snapshot, error) {
	return importBundle(ModeSystem, profileID, path)
}

func importBundle(mode Mode, profileID, path string) (Snapshot, error) {
	if strings.TrimFunc(profileID, unicode.IsSpace) == "" {
		return Snapshot{}, newError(ReasonInvalidProfileID, path)
	}
	raw, e := readBundle(path, mode)
	if e != nil {
		return Snapshot{}, e
	}
	snap, e := parseBundle(profileID, mode, raw, path)
	if e != nil {
		return Snapshot{}, e
	}
	return snap, nil
}

// readBundle reads one source file through a verified descriptor chain.
func readBundle(path string, mode Mode) ([]byte, *Error) {
	if !validPath(path) {
		return nil, newError(ReasonInvalidPath, path)
	}
	euid := uint32(os.Geteuid())
	dirFD, e := openVerifiedDir(path, euid)
	if e != nil {
		return nil, e
	}
	defer syscall.Close(dirFD)

	fd, err := syscall.Openat(dirFD, filepath.Base(path),
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, openError(err, path)
	}
	// os.NewFile owns the descriptor. A non-blocking open lets the type check
	// below reject a FIFO without waiting for a writer.
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, newError(ReasonIO, path)
	}
	if e := vetBundle(path, mode, &st, euid); e != nil {
		return nil, e
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return nil, newError(ReasonIO, path)
	}
	if int64(len(data)) > maxBundleBytes {
		return nil, newError(ReasonTooLarge, path)
	}
	return data, nil
}

func validPath(path string) bool {
	return path != "" && path != "/" && filepath.IsAbs(path) &&
		filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

// openVerifiedDir opens each directory on the path relative to the previous,
// already verified, descriptor. It refuses symbolic links at every step and
// returns the descriptor of the leaf's parent directory.
func openVerifiedDir(path string, euid uint32) (int, *Error) {
	cur, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, newError(ReasonIO, path)
	}
	if e := vetDir(cur, path, euid); e != nil {
		syscall.Close(cur)
		return -1, e
	}
	for _, name := range strings.Split(filepath.Dir(path), "/") {
		if name == "" {
			continue
		}
		next, err := syscall.Openat(cur, name,
			syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		syscall.Close(cur)
		if err != nil {
			return -1, openError(err, path)
		}
		cur = next
		if e := vetDir(cur, path, euid); e != nil {
			syscall.Close(cur)
			return -1, e
		}
	}
	return cur, nil
}

// vetDir accepts a directory owned by the effective user or by root and not
// writable by group or others. A root-owned sticky directory is accepted,
// because only the owners of its entries can change them.
func vetDir(fd int, path string, euid uint32) *Error {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return newError(ReasonIO, path)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return newError(ReasonInvalidPath, path)
	}
	if st.Uid != euid && st.Uid != 0 {
		return newError(ReasonOwnership, path)
	}
	sticky := st.Mode&0o1000 != 0 && st.Uid == 0
	if st.Mode&0o022 != 0 && !sticky {
		return newError(ReasonWritableByOthers, path)
	}
	return nil
}

// vetBundle accepts a regular file whose owner is allowed for the mode, whose
// mode grants no write access to group or others, and which carries no setuid,
// setgid or sticky bit.
func vetBundle(path string, mode Mode, st *syscall.Stat_t, euid uint32) *Error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return newError(ReasonNotRegularFile, path)
	}
	ownerOK := st.Uid == euid
	if mode == ModeSystem && st.Uid == 0 {
		ownerOK = true
	}
	if !ownerOK {
		return newError(ReasonOwnership, path)
	}
	if st.Mode&0o022 != 0 {
		return newError(ReasonWritableByOthers, path)
	}
	if st.Mode&0o7000 != 0 {
		return newError(ReasonUnsafeMode, path)
	}
	return nil
}

func openError(err error, path string) *Error {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return newError(ReasonSymbolicLink, path)
	case errors.Is(err, syscall.ENOENT):
		return newError(ReasonMissing, path)
	case errors.Is(err, syscall.ENOTDIR):
		return newError(ReasonInvalidPath, path)
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return newError(ReasonUnreadable, path)
	default:
		return newError(ReasonIO, path)
	}
}

// parseBundle turns raw source bytes into a canonical snapshot. It fails as a
// whole: a single malformed entry rejects the entire bundle.
func parseBundle(profileID string, mode Mode, raw []byte, path string) (Snapshot, *Error) {
	if allASCIISpace(raw) {
		return Snapshot{}, newError(ReasonEmpty, path)
	}
	blocks, reason := decodeBlocks(raw)
	if reason != "" {
		return Snapshot{}, newError(reason, path)
	}
	ders, reason := certificateDERs(blocks)
	if reason != "" {
		return Snapshot{}, newError(reason, path)
	}
	roots := canonicalRoots(ders)
	return Snapshot{
		profileID:     profileID,
		mode:          mode,
		roots:         roots,
		rootSetDigest: rootSetDigest(roots),
		sourceDigest:  sha256.Sum256(raw),
	}, nil
}

// decodeBlocks decodes every PEM block and proves that all other bytes are
// ASCII white space. encoding/pem silently skips text before a BEGIN line, so
// that residue is checked explicitly.
func decodeBlocks(raw []byte) ([]*pem.Block, Reason) {
	var blocks []*pem.Block
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			if allASCIISpace(rest) {
				return blocks, ""
			}
			if len(blocks) == 0 || bytes.Contains(rest, []byte(pemBeginPrefix)) {
				return nil, ReasonMalformedPEM
			}
			return nil, ReasonTextOutsidePEM
		}
		start := lastBeginLine(rest[:len(rest)-len(next)])
		if start < 0 {
			return nil, ReasonMalformedPEM
		}
		if residue := rest[:start]; !allASCIISpace(residue) {
			if bytes.Contains(residue, []byte(pemBeginPrefix)) {
				return nil, ReasonMalformedPEM
			}
			return nil, ReasonTextOutsidePEM
		}
		blocks = append(blocks, block)
		rest = next
	}
}

// lastBeginLine returns the offset of the last BEGIN line that starts at the
// beginning of the input or after a newline, or -1 when there is none.
func lastBeginLine(b []byte) int {
	marker := []byte(pemBeginPrefix)
	last := -1
	for off := 0; ; {
		i := bytes.Index(b[off:], marker)
		if i < 0 {
			return last
		}
		pos := off + i
		if pos == 0 || b[pos-1] == '\n' {
			last = pos
		}
		off = pos + 1
	}
}

// certificateDERs validates every block. A private key is rejected by type
// before anything else is parsed, and no error repeats block content.
func certificateDERs(blocks []*pem.Block) ([][]byte, Reason) {
	var ders [][]byte
	for _, block := range blocks {
		switch {
		case strings.Contains(block.Type, "PRIVATE KEY"):
			return nil, ReasonPrivateKey
		case block.Type != "CERTIFICATE":
			return nil, ReasonUnexpectedBlock
		case len(block.Headers) > 0:
			return nil, ReasonMalformedPEM
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ReasonMalformedCertificate
		}
		// Expiry is deliberately not evaluated. Only the CA marking is required.
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, ReasonNotCA
		}
		ders = append(ders, append([]byte(nil), block.Bytes...))
	}
	if len(ders) == 0 {
		return nil, ReasonNoCertificate
	}
	return ders, ""
}

// canonicalRoots returns the distinct DER values sorted in ascending byte order.
func canonicalRoots(ders [][]byte) [][]byte {
	seen := make(map[string]struct{}, len(ders))
	var roots [][]byte
	for _, der := range ders {
		if _, ok := seen[string(der)]; ok {
			continue
		}
		seen[string(der)] = struct{}{}
		roots = append(roots, der)
	}
	sort.Slice(roots, func(i, j int) bool { return bytes.Compare(roots[i], roots[j]) < 0 })
	return roots
}

// rootSetDigest is SHA-256 over, for each canonical root in order, an 8-byte
// big-endian length followed by the DER bytes.
func rootSetDigest(roots [][]byte) [sha256.Size]byte {
	h := sha256.New()
	var length [8]byte
	for _, der := range roots {
		binary.BigEndian.PutUint64(length[:], uint64(len(der)))
		h.Write(length[:])
		h.Write(der)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RootSetDigestOf returns the root-set digest of roots under the same canonical
// composition that Snapshot.RootSetDigest uses. For the same set of roots it
// returns the value that a snapshot holding those roots reports. Order and
// duplicates in the input do not change the result.
func RootSetDigestOf(ders [][]byte) [sha256.Size]byte {
	return rootSetDigest(canonicalRoots(ders))
}

func allASCIISpace(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\n', '\r', '\v', '\f':
		default:
			return false
		}
	}
	return true
}

// quote escapes and bounds operator-supplied text before it is shown.
func quote(s string) string {
	if len(s) > maxEchoBytes {
		cut := maxEchoBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strconv.Quote(s)
}
