// Package probe is the numeric, policy-checked connection stage of a TLS inspection.
//
// The probe decodes the policy captured in an effective snapshot, resolves the endpoint
// host at most once under one monotonic budget, authorizes every numeric candidate, dials
// only the exact authorized address, port and scope, verifies the peer, and hands the first
// verified connection to the TLS observation stage (tls.go). That stage records evidence and
// reports whether the candidate loop must stop. A probe never completes an inspection: every
// result is CompletionUnavailable, because assessment does not exist yet.
package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/registry"
)

// DefaultBudget is the production budget for one probe. It covers resolution, every
// candidate, every dial and the continuation. It is one deadline, not a timer per address.
const DefaultBudget = 10 * time.Second

// Resolver resolves a host name to numeric addresses. The probe calls it at most once per
// probe. A value that ignores its context may keep running after the probe has returned,
// and its answer is then discarded.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Input is one probe request: the snapshot captured by the caller and the resolver to use.
// A nil Resolver selects the production resolver.
type Input struct {
	Snapshot registry.EffectiveSnapshot
	Resolver Resolver
}

// Completion is the completion of a probe. Only CompletionUnavailable exists until the
// assessment stages do. A probe never reports success, health or inspection completion.
type Completion string

// CompletionUnavailable means that the probe did not complete an inspection. A TLS observation
// is evidence, not an assessment, so it does not complete one.
const CompletionUnavailable Completion = "unavailable"

// Source records how a candidate was obtained.
type Source string

const (
	// SourceLiteral is the IP literal of the endpoint connection host.
	SourceLiteral Source = "literal"
	// SourceResolved is an address returned by the resolver.
	SourceResolved Source = "resolved"
)

// Outcome is the result of one candidate attempt, or of the resolution step.
type Outcome string

const (
	// OutcomeInvalidCandidate means that Authorize rejected the candidate as invalid, for
	// example for a scope longer than 15 bytes, port 0 or a zone on an IPv4 address.
	OutcomeInvalidCandidate Outcome = "invalid_candidate"
	// OutcomePolicyDenied means that the candidate was not authorized. It is never dialled.
	OutcomePolicyDenied Outcome = "policy_denied"
	// OutcomeUnscopedLinkLocal means that the policy allowed an unscoped IPv6 link-local
	// candidate. The probe never dials it (S15 D1-Z02, owner ruling D-2(a)).
	OutcomeUnscopedLinkLocal Outcome = "unscoped_link_local_not_contacted"
	// OutcomeDialFailed means that a dial to an authorized triple failed before hand-over.
	OutcomeDialFailed Outcome = "dial_failed"
	// OutcomePeerMismatch means that the connected peer differs from the authorized triple.
	// The connection is closed and not handed over.
	OutcomePeerMismatch Outcome = "peer_mismatch"
	// OutcomeHandedOver means that a verified connection was handed to the continuation.
	OutcomeHandedOver Outcome = "handed_over"
	// OutcomeResolutionFailed means that the resolver failed or returned no usable address.
	OutcomeResolutionFailed Outcome = "resolution_failed"
	// OutcomeBudgetExhausted means that the probe deadline ended the work.
	OutcomeBudgetExhausted Outcome = "budget_exhausted"
	// OutcomeCancelled means that the caller cancelled the probe.
	OutcomeCancelled Outcome = "cancelled"
)

// Cause classifies a failed dial structurally. A refused connection is a distinct connection
// diagnostic, never a timeout (S10 §7.2).
type Cause string

// CauseRefused means that the peer actively refused the connection.
const CauseRefused Cause = "refused"

// Attempt records one candidate attempt, or the resolution step, in the order it happened.
// TLS is set when the candidate reached the TLS observation stage.
type Attempt struct {
	Address netip.Addr
	Zone    string
	Port    uint16
	Source  Source
	Outcome Outcome
	Reason  string
	Cause   Cause
	TLS     *TLSStage
}

// Result is the outcome of one probe. Attempts keeps every diagnostic in order.
type Result struct {
	Completion Completion
	Attempts   []Attempt
}

// ConfigError reports a snapshot whose policy cannot be captured or used. It is never an
// empty or allow-all policy, and it causes no contact.
type ConfigError struct {
	Reason string
	Err    error
}

// Error describes the configuration failure.
func (e *ConfigError) Error() string { return "probe configuration error: " + e.Reason }

// Unwrap returns the underlying error, if any.
func (e *ConfigError) Unwrap() error { return e.Err }

// candidate is one numeric destination. addr is unmapped and has no zone. zone is the
// interface scope, or "" when there is none.
type candidate struct {
	addr   netip.Addr
	zone   string
	source Source
}

// dialFunc matches net.Dialer.DialContext. Tests replace it with a spy.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// handoverFunc receives a connection whose peer was verified against the authorized triple.
// sni is the server name the TLS stage sends, or "" for none. The function owns the
// connection and must close it. Its result gives the attempt outcome and whether the
// candidate loop must end.
type handoverFunc func(ctx context.Context, conn net.Conn, sni string) handoverResult

// handoverResult is the outcome of the stage that received a verified connection.
type handoverResult struct {
	Outcome Outcome
	Reason  string
	TLS     *TLSStage
	// Stop ends the candidate loop. It is set only after certificate evidence exists, so that
	// a failure before evidence is the only thing that allows the next candidate.
	Stop bool
}

// settings are the seams of one probe. Production uses the defaults in Probe.
type settings struct {
	budget   time.Duration
	resolver Resolver
	dial     dialFunc
	handover handoverFunc
}

// Probe runs the numeric connection stage and the TLS observation stage for one captured
// snapshot. It never completes an inspection, and it returns CompletionUnavailable with its
// attempts.
func Probe(ctx context.Context, in Input) (Result, error) {
	r := in.Resolver
	if r == nil {
		r = productionResolver()
	}
	return probeWith(ctx, settings{
		budget:   DefaultBudget,
		resolver: r,
		dial:     (&net.Dialer{}).DialContext,
		handover: observeTLS(time.Now),
	}, in.Snapshot)
}

// productionResolver returns the resolver used by Probe. PreferGo keeps lookups on Go's
// own resolver, so they can be cancelled. Go's source (net/conf.go, mustUseGoResolver)
// does not select the cgo resolver for a PreferGo resolver.
func productionResolver() Resolver {
	return &net.Resolver{PreferGo: true}
}

// closeAndStop is the Chunk 12 continuation, kept as a test seam. It closes the verified
// connection without observing it, and it stops the candidate loop.
func closeAndStop(_ context.Context, conn net.Conn, _ string) handoverResult {
	_ = conn.Close()
	return handoverResult{Outcome: OutcomeHandedOver, Reason: "peer verified; handed to the continuation", Stop: true}
}

// probeWith runs one probe: one budget, one policy capture, at most one resolution, then
// the candidate loop. The budget deadline is created before any resolution.
func probeWith(parent context.Context, s settings, snap registry.EffectiveSnapshot) (Result, error) {
	ctx, cancel := context.WithTimeout(parent, s.budget)
	defer cancel()

	p, err := capturePolicy(snap.Policy)
	if err != nil {
		return unavailable(nil), err
	}

	ep := snap.Endpoint.Endpoint
	host := ep.ConnectionHost()
	var cands []candidate
	switch host.Kind() {
	case endpoint.KindIPv4, endpoint.KindIPv6:
		c, err := literalCandidate(host)
		if err != nil {
			return unavailable(nil), err
		}
		cands = []candidate{c}
	case endpoint.KindDNSName:
		answers, failed := resolveOnce(ctx, s.resolver, host.Canonical())
		if failed != nil {
			return unavailable([]Attempt{*failed}), nil
		}
		cands = resolvedCandidates(answers)
		if len(cands) == 0 {
			return unavailable([]Attempt{{
				Source:  SourceResolved,
				Outcome: OutcomeResolutionFailed,
				Reason:  "resolver returned no usable address",
			}}), nil
		}
	default:
		return unavailable(nil), &ConfigError{Reason: "endpoint connection host is not valid"}
	}

	tgt := target{port: ep.Port(), sni: sniFor(ep.ExpectedIdentity())}
	attempts, err := tryCandidates(ctx, s, p, tgt, cands, nil)
	return unavailable(attempts), err
}

// unavailable is the only completion the probe produces.
func unavailable(attempts []Attempt) Result {
	return Result{Completion: CompletionUnavailable, Attempts: attempts}
}

// target is what each candidate attempt needs from the endpoint: the port to dial and the
// server name the TLS stage sends.
type target struct {
	port uint16
	sni  string
}

// sniFor returns the SNI for an expected identity. A DNS identity is the canonical SNI, even
// over an IP connection. An IP identity sends none, even over a DNS connection (S10 §6.3).
func sniFor(id endpoint.ExpectedIdentity) string {
	if id.Kind() == endpoint.KindDNSName {
		return id.Canonical()
	}
	return ""
}

// capturePolicy decodes the stored policy once. A digest that is not 32 bytes of hex, or a
// text that the decoder rejects, is a configuration error. It is never an empty or
// allow-all policy.
func capturePolicy(rec registry.PolicyRecord) (policy.Policy, error) {
	raw, err := hex.DecodeString(rec.Digest)
	if err != nil {
		return policy.Policy{}, &ConfigError{Reason: "stored policy digest is not hexadecimal", Err: err}
	}
	if len(raw) != sha256.Size {
		return policy.Policy{}, &ConfigError{Reason: "stored policy digest is not 32 bytes"}
	}
	var digest [sha256.Size]byte
	copy(digest[:], raw)
	p, err := policy.DecodePolicy(rec.CanonicalText, digest)
	if err != nil {
		return policy.Policy{}, &ConfigError{Reason: "stored policy cannot be decoded", Err: err}
	}
	return p, nil
}

// literalCandidate returns the endpoint's IP literal. No name is resolved for it.
func literalCandidate(h endpoint.ConnectionHost) (candidate, error) {
	addr, err := netip.ParseAddr(h.Canonical())
	if err != nil {
		return candidate{}, &ConfigError{Reason: "endpoint connection host is not a valid address", Err: err}
	}
	return candidate{addr: addr.Unmap(), zone: h.Zone(), source: SourceLiteral}, nil
}

// resolveOnce asks the resolver for host once, under the probe context.
//
// The lookup runs in its own goroutine, so that the probe can stop waiting when the budget
// ends. That goroutine performs no dial. Its answer goes into a buffered channel, so it never
// blocks, and the answer is read only while the context is still live. A resolver that ignores
// its context keeps this goroutine until it returns. The probe does not wait for it.
func resolveOnce(ctx context.Context, r Resolver, host string) ([]netip.Addr, *Attempt) {
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	answered := make(chan answer, 1)
	go func() {
		addrs, err := r.LookupNetIP(ctx, "ip", host)
		answered <- answer{addrs: addrs, err: err}
	}()
	select {
	case a := <-answered:
		if ctx.Err() != nil {
			return nil, contextAttempt(ctx)
		}
		if a.err != nil {
			return nil, &Attempt{
				Source:  SourceResolved,
				Outcome: OutcomeResolutionFailed,
				Reason:  "lookup failed: " + a.err.Error(),
			}
		}
		return a.addrs, nil
	case <-ctx.Done():
		return nil, contextAttempt(ctx)
	}
}

// contextAttempt records the resolution step ending because the probe context ended.
func contextAttempt(ctx context.Context) *Attempt {
	o, reason := contextOutcome(ctx)
	return &Attempt{Source: SourceResolved, Outcome: o, Reason: reason}
}

// contextOutcome names why the probe context ended: the budget, or a cancellation by the caller.
func contextOutcome(ctx context.Context) (Outcome, string) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return OutcomeBudgetExhausted, "probe budget exhausted"
	}
	return OutcomeCancelled, "probe cancelled by the caller"
}

// resolvedCandidates turns the resolver answers into candidates. An IPv6 scope that the
// resolver reported is kept as the scope of that answer, and it is never supplied by the probe.
//
// Order is fixed before the first dial: ascending by netip.Addr.Compare (IPv4 before IPv6, then
// numerically), then by zone text. Identical triples collapse into one candidate. The order does
// not depend on the resolver's answer order or on map iteration.
func resolvedCandidates(answers []netip.Addr) []candidate {
	out := make([]candidate, 0, len(answers))
	for _, a := range answers {
		out = append(out, candidate{addr: a.WithZone("").Unmap(), zone: a.Zone(), source: SourceResolved})
	}
	slices.SortFunc(out, func(x, y candidate) int {
		if c := x.addr.Compare(y.addr); c != 0 {
			return c
		}
		return strings.Compare(x.zone, y.zone)
	})
	return slices.CompactFunc(out, func(x, y candidate) bool {
		return x.addr == y.addr && x.zone == y.zone
	})
}

// tryCandidates authorizes and, where allowed, dials each candidate in order. It stops after
// a connection is handed over and the continuation asks to stop. A failure before hand-over
// moves on to the next candidate inside the same budget. A configuration error stops the loop
// at once and is returned with the attempts made so far.
func tryCandidates(ctx context.Context, s settings, p policy.Policy, t target, cands []candidate, attempts []Attempt) ([]Attempt, error) {
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			o, reason := contextOutcome(ctx)
			return append(attempts, Attempt{
				Address: c.addr, Zone: c.zone, Port: t.port, Source: c.source,
				Outcome: o, Reason: reason,
			}), nil
		}
		a, stop, err := attemptCandidate(ctx, s, p, t, c)
		if err != nil {
			// A configuration error is not a candidate attempt, so nothing is recorded for it.
			return attempts, err
		}
		attempts = append(attempts, a)
		if stop {
			break
		}
	}
	return attempts, nil
}

// attemptCandidate decides one candidate and contacts it only when every check passes. The stop
// result is true only when a connection was handed over and the continuation asked to stop.
func attemptCandidate(ctx context.Context, s settings, p policy.Policy, t target, c candidate) (Attempt, bool, error) {
	a := Attempt{Address: c.addr, Zone: c.zone, Port: t.port, Source: c.source}
	d, err := policy.Authorize(p, c.addr, c.zone, t.port)
	switch {
	case errors.Is(err, policy.ErrInvalidCandidate):
		a.Outcome, a.Reason = OutcomeInvalidCandidate, err.Error()
		return a, false, nil
	case err != nil:
		return a, false, &ConfigError{Reason: "policy authorization failed", Err: err}
	case !d.Allowed:
		a.Outcome, a.Reason = OutcomePolicyDenied, string(d.Reason)
		return a, false, nil
	case c.addr.Is6() && c.addr.IsLinkLocalUnicast() && c.zone == "":
		// The policy allowed it, but an unscoped link-local address has no scope the dialer can bind to.
		a.Outcome, a.Reason = OutcomeUnscopedLinkLocal, "unscoped IPv6 link-local candidate is never contacted"
		return a, false, nil
	}
	a, stop := dialCandidate(ctx, s, c, t)
	return a, stop, nil
}

// dialCandidate dials one authorized triple and verifies the peer. The dial string is built only
// from the authorized address, scope and port. It is never built from a host name. A verified
// connection is passed to the TLS observation stage, which reports the attempt outcome.
func dialCandidate(ctx context.Context, s settings, c candidate, t target) (Attempt, bool) {
	a := Attempt{Address: c.addr, Zone: c.zone, Port: t.port, Source: c.source}
	dialTo := netip.AddrPortFrom(c.addr.WithZone(c.zone), t.port).String()
	conn, err := s.dial(ctx, "tcp", dialTo)
	if err == nil && conn == nil {
		err = errors.New("dialer returned no connection")
	}
	if err != nil {
		if conn != nil {
			// A dialer must not return both a connection and an error. If one does, the probe still owns it.
			_ = conn.Close()
		}
		if ctx.Err() != nil {
			a.Outcome, a.Reason = contextOutcome(ctx)
			return a, false
		}
		a.Outcome, a.Reason = OutcomeDialFailed, err.Error()
		if errors.Is(err, syscall.ECONNREFUSED) {
			a.Cause = CauseRefused
		}
		return a, false
	}
	if ctx.Err() != nil {
		// A connection that arrives after the budget ends is closed and never handed over.
		_ = conn.Close()
		a.Outcome, a.Reason = contextOutcome(ctx)
		return a, false
	}
	if err := verifyPeer(conn.RemoteAddr(), c, t.port); err != nil {
		_ = conn.Close()
		a.Outcome, a.Reason = OutcomePeerMismatch, err.Error()
		return a, false
	}
	res := s.handover(ctx, conn, t.sni)
	a.Outcome, a.Reason, a.TLS = res.Outcome, res.Reason, res.TLS
	return a, res.Stop
}

// verifyPeer checks that the connected peer is the authorized address, port and scope. Go
// reports the interface name for a scoped peer. A mismatch fails closed.
func verifyPeer(remote net.Addr, c candidate, port uint16) error {
	ta, ok := remote.(*net.TCPAddr)
	if !ok {
		return errors.New("peer address is not a TCP address")
	}
	got, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return errors.New("peer address has no IP")
	}
	if got.Unmap() != c.addr || ta.Port != int(port) || ta.Zone != c.zone {
		return errors.New("peer does not match the authorized address, port and scope")
	}
	return nil
}
