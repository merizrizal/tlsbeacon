package probe

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/registry"
)

// tolerance is the measured allowance for timer and scheduling jitter in the deadline
// tests. It is measurement uncertainty, not extra work the probe may perform.
const tolerance = 250 * time.Millisecond

// identity is the expected identity of every test endpoint. Identity is not checked here.
const identity = "probe.lab.example"

var errSpyRefused = errors.New("spy: this dial is refused")

// dialSpy records every address the probe asks to dial. Only loopback addresses reach the
// real dialer. Every other address is refused by the spy, so no test sends a non-loopback
// packet.
type dialSpy struct {
	mu    sync.Mutex
	calls []string
}

func (s *dialSpy) dial(ctx context.Context, network, address string) (net.Conn, error) {
	s.mu.Lock()
	s.calls = append(s.calls, address)
	s.mu.Unlock()
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errSpyRefused
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func (s *dialSpy) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// resolverFunc adapts a function to Resolver.
type resolverFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

// scripted answers successive calls with the given answers, and the last answer repeats.
// The returned counter counts the calls.
func scripted(answers ...[]netip.Addr) (resolverFunc, *atomic.Int32) {
	var calls atomic.Int32
	return func(context.Context, string, string) ([]netip.Addr, error) {
		i := int(calls.Add(1)) - 1
		if i >= len(answers) {
			i = len(answers) - 1
		}
		return answers[i], nil
	}, &calls
}

func ips(texts ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(texts))
	for _, s := range texts {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// listen starts a listener on addr and returns it with its port. It closes at test end.
func listen(t *testing.T, addr string) (net.Listener, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, uint16(ln.Addr().(*net.TCPAddr).Port)
}

// closedPort returns a loopback TCP port with no listener, so a dial to it is refused.
func closedPort(t *testing.T) uint16 {
	t.Helper()
	ln, port := listen(t, "127.0.0.1:0")
	_ = ln.Close()
	return port
}

// countAccepts accepts and closes every connection on ln, and counts them.
func countAccepts(ln net.Listener) *atomic.Int32 {
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return &n
}

// waitFor polls cond for up to two seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// settle gives a late action time to happen before a negative assertion is made.
func settle() {
	time.Sleep(150 * time.Millisecond)
}

func endpointFor(t *testing.T, host string, port uint16) endpoint.Endpoint {
	t.Helper()
	ep, err := endpoint.Create(endpoint.CreateInput{
		Label:            "probe",
		ConnectionHost:   host,
		Port:             strconv.Itoa(int(port)),
		ExpectedIdentity: identity,
		TrustProfile:     "lab",
		TrustVersion:     "v1",
	})
	if err != nil {
		t.Fatalf("endpoint.Create(%q, %d): %v", host, port, err)
	}
	return ep
}

func rule(t *testing.T, kind policy.RuleKind, prefix string, port uint16, acks policy.ClassSet, zone string) policy.Rule {
	t.Helper()
	r, err := policy.NewRule(kind, netip.MustParsePrefix(prefix), []policy.PortRange{{Lo: port, Hi: port}}, acks, netip.Addr{}, zone)
	if err != nil {
		t.Fatalf("NewRule(%s, %s): %v", kind, prefix, err)
	}
	return r
}

func mustPolicy(t *testing.T, rules ...policy.Rule) policy.Policy {
	t.Helper()
	p, err := policy.NewPolicy(rules, nil)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	return p
}

func policyRecord(t *testing.T, rules ...policy.Rule) registry.PolicyRecord {
	t.Helper()
	p := mustPolicy(t, rules...)
	d := p.Digest()
	return registry.PolicyRecord{Digest: hex.EncodeToString(d[:]), CanonicalText: p.CanonicalText()}
}

func snapshot(ep endpoint.Endpoint, rec registry.PolicyRecord) registry.EffectiveSnapshot {
	return registry.EffectiveSnapshot{
		Endpoint: registry.EndpointRecord{RegistrationID: "reg-1", Endpoint: ep},
		Policy:   rec,
	}
}

func testSettings(r Resolver, spy *dialSpy) settings {
	return settings{budget: DefaultBudget, resolver: r, dial: spy.dial, handover: closeAndStop}
}

func mustProbe(t *testing.T, s settings, snap registry.EffectiveSnapshot) Result {
	t.Helper()
	res, err := probeWith(context.Background(), s, snap)
	if err != nil {
		t.Fatalf("probeWith: %v", err)
	}
	if res.Completion != CompletionUnavailable {
		t.Fatalf("completion = %q, want %q", res.Completion, CompletionUnavailable)
	}
	return res
}

func requireOutcomes(t *testing.T, res Result, want ...Outcome) {
	t.Helper()
	got := make([]Outcome, 0, len(res.Attempts))
	for _, a := range res.Attempts {
		got = append(got, a.Outcome)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("outcomes = %v, want %v (attempts %+v)", got, want, res.Attempts)
	}
}

func requireDialled(t *testing.T, spy *dialSpy, want ...string) {
	t.Helper()
	if got := spy.got(); !slices.Equal(got, want) {
		t.Fatalf("dial calls = %v, want %v", got, want)
	}
}

func requireConfigError(t *testing.T, err error) {
	t.Helper()
	var cfg *ConfigError
	if !errors.As(err, &cfg) {
		t.Fatalf("err = %v, want a *ConfigError", err)
	}
}

func addrPortText(addr string, port uint16) string {
	return netip.AddrPortFrom(netip.MustParseAddr(addr), port).String()
}

// addrPortOf converts a TCP address. It does not call testing functions, so it can run in a goroutine.
func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap().WithZone(ta.Zone), uint16(ta.Port)), true
}

// ---------------------------------------------------------------------------------------
// Mixed answers, resolution and ordering (§3.3 items 1, 2, 7, 16).
// ---------------------------------------------------------------------------------------

func TestMixedAnswersDialOnlyThePermittedAddress(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
	resolve, calls := scripted(ips("10.0.0.5", "127.0.0.1"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomePolicyDenied, OutcomeHandedOver)
	if calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls.Load())
	}
	requireDialled(t, spy, addrPortText("127.0.0.1", port))
	waitFor(t, "one accepted loopback connection", func() bool { return accepts.Load() == 1 })
}

func TestResolutionRunsOnceAndLaterAnswersAreNeverDialled(t *testing.T) {
	refused := closedPort(t)
	snap := snapshot(endpointFor(t, "probe.lab.example", refused), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.0/8", refused, policy.ClassLoopback, "")))
	resolve, calls := scripted(ips("127.0.0.1"), ips("127.0.0.2"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeDialFailed)
	if calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls.Load())
	}
	requireDialled(t, spy, addrPortText("127.0.0.1", refused))
}

func TestAllowedFailureIsFollowedByDeniedCandidateWithoutContact(t *testing.T) {
	refused := closedPort(t)
	snap := snapshot(endpointFor(t, "probe.lab.example", refused), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", refused, policy.ClassLoopback, "")))
	resolve, _ := scripted(ips("127.0.0.1", "198.51.100.7"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeDialFailed, OutcomePolicyDenied)
	requireDialled(t, spy, addrPortText("127.0.0.1", refused))
}

func TestCandidateOrderIsStableAndDeduplicated(t *testing.T) {
	port := closedPort(t)
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.0/8", port, policy.ClassLoopback, ""),
		rule(t, policy.RuleAllow, "::1/128", port, policy.ClassLoopback, "")))
	resolve, _ := scripted(ips("::1", "127.0.0.9", "127.0.0.3", "127.0.0.3"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeDialFailed, OutcomeDialFailed, OutcomeDialFailed)
	for i, want := range ips("127.0.0.3", "127.0.0.9", "::1") {
		if res.Attempts[i].Address != want {
			t.Fatalf("attempt %d address = %v, want %v", i, res.Attempts[i].Address, want)
		}
	}
	requireDialled(t, spy,
		addrPortText("127.0.0.3", port), addrPortText("127.0.0.9", port), addrPortText("::1", port))
}

// ---------------------------------------------------------------------------------------
// Mapped, scope, metadata, port and deny cases (§3.3 item 3).
// ---------------------------------------------------------------------------------------

func TestMappedScopeMetadataPortAndDenyCases(t *testing.T) {
	t.Run("IPv4-mapped answer is dialled as its IPv4 form", func(t *testing.T) {
		ln, port := listen(t, "127.0.0.1:0")
		accepts := countAccepts(ln)
		snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
			rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
		resolve, _ := scripted(ips("::ffff:127.0.0.1"))
		spy := &dialSpy{}

		res := mustProbe(t, testSettings(resolve, spy), snap)

		requireOutcomes(t, res, OutcomeHandedOver)
		requireDialled(t, spy, addrPortText("127.0.0.1", port))
		waitFor(t, "one accepted loopback connection", func() bool { return accepts.Load() == 1 })
	})

	t.Run("scope on an IPv4 address is rejected", func(t *testing.T) {
		const port = 443
		p := mustPolicy(t, rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, ""))
		spy := &dialSpy{}
		cands := []candidate{{addr: netip.MustParseAddr("127.0.0.1"), zone: "eth0", source: SourceLiteral}}

		attempts, err := tryCandidates(context.Background(), testSettings(nil, spy), p, target{port: port}, cands, nil)
		if err != nil {
			t.Fatalf("tryCandidates: %v", err)
		}

		if len(attempts) != 1 || attempts[0].Outcome != OutcomeInvalidCandidate {
			t.Fatalf("attempts = %+v, want one invalid_candidate", attempts)
		}
		requireDialled(t, spy)
	})

	t.Run("metadata address without metadata acknowledgment is denied", func(t *testing.T) {
		const port = 80
		snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
			rule(t, policy.RuleAllow, "169.254.0.0/16", port, policy.ClassLinkLocal, "")))
		resolve, _ := scripted(ips("169.254.169.254"))
		spy := &dialSpy{}

		res := mustProbe(t, testSettings(resolve, spy), snap)

		requireOutcomes(t, res, OutcomePolicyDenied)
		requireDialled(t, spy)
	})

	t.Run("port zero is rejected", func(t *testing.T) {
		p := mustPolicy(t, rule(t, policy.RuleAllow, "127.0.0.1/32", 443, policy.ClassLoopback, ""))
		spy := &dialSpy{}
		cands := []candidate{{addr: netip.MustParseAddr("127.0.0.1"), source: SourceLiteral}}

		attempts, err := tryCandidates(context.Background(), testSettings(nil, spy), p, target{port: 0}, cands, nil)
		if err != nil {
			t.Fatalf("tryCandidates: %v", err)
		}

		if len(attempts) != 1 || attempts[0].Outcome != OutcomeInvalidCandidate {
			t.Fatalf("attempts = %+v, want one invalid_candidate", attempts)
		}
		requireDialled(t, spy)
	})

	t.Run("a zoned deny does not affect another scope", func(t *testing.T) {
		const port = 9443
		p := mustPolicy(t,
			rule(t, policy.RuleDeny, "fe80::1/128", port, 0, "eth0"),
			rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "wlan0"))
		cands := []candidate{
			{addr: netip.MustParseAddr("fe80::1"), zone: "eth0", source: SourceLiteral},
			{addr: netip.MustParseAddr("fe80::1"), zone: "wlan0", source: SourceLiteral},
		}
		spy := &dialSpy{}

		attempts, err := tryCandidates(context.Background(), testSettings(nil, spy), p, target{port: port}, cands, nil)
		if err != nil {
			t.Fatalf("tryCandidates: %v", err)
		}

		want := []Outcome{OutcomePolicyDenied, OutcomeDialFailed}
		if got := outcomesOf(attempts); !slices.Equal(got, want) {
			t.Fatalf("outcomes = %v, want %v", got, want)
		}
		requireDialled(t, spy, "[fe80::1%wlan0]:9443")
	})
}

func outcomesOf(attempts []Attempt) []Outcome {
	out := make([]Outcome, 0, len(attempts))
	for _, a := range attempts {
		out = append(out, a.Outcome)
	}
	return out
}

// ---------------------------------------------------------------------------------------
// Scope mismatch, missing grant, peer scope and unscoped link-local (§3.3 items 4–6).
// ---------------------------------------------------------------------------------------

func TestScopeMismatchAndMissingGrantCauseNoContact(t *testing.T) {
	t.Run("scope mismatch", func(t *testing.T) {
		const port = 9443
		snap := snapshot(endpointFor(t, "fe80::1%wlan0", port), policyRecord(t,
			rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "eth0")))
		spy := &dialSpy{}

		res := mustProbe(t, testSettings(nil, spy), snap)

		requireOutcomes(t, res, OutcomePolicyDenied)
		requireDialled(t, spy)
	})

	t.Run("missing grant", func(t *testing.T) {
		ln, port := listen(t, "127.0.0.1:0")
		accepts := countAccepts(ln)
		snap := snapshot(endpointFor(t, "127.0.0.1", port), policyRecord(t))
		spy := &dialSpy{}

		res := mustProbe(t, testSettings(nil, spy), snap)

		requireOutcomes(t, res, OutcomePolicyDenied)
		requireDialled(t, spy)
		settle()
		if accepts.Load() != 0 {
			t.Fatalf("listener accepted %d connections, want 0", accepts.Load())
		}
	})
}

func TestContactedPeerIncludesTheScope(t *testing.T) {
	const port = 9443
	snap := snapshot(endpointFor(t, "fe80::1%eth0", port), policyRecord(t,
		rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "eth0")))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(nil, spy), snap)

	// The spy refuses every non-loopback address. The dial string is what is under test.
	requireOutcomes(t, res, OutcomeDialFailed)
	requireDialled(t, spy, "[fe80::1%eth0]:9443")
}

func TestUnscopedIPv6LinkLocalIsNeverContacted(t *testing.T) {
	const port = 9443
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "")))
	resolve, calls := scripted(ips("fe80::1"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeUnscopedLinkLocal)
	if calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", calls.Load())
	}
	requireDialled(t, spy)
}

// ---------------------------------------------------------------------------------------
// Authorized loopback, cancellation and budget (§3.3 items 8, 9, 10, 13, 14).
// ---------------------------------------------------------------------------------------

func TestNoLateDialAfterCancellation(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
	release := make(chan struct{})
	returned := make(chan struct{})
	resolve := resolverFunc(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		<-ctx.Done() // honours cancellation
		<-release    // answers only after the probe has returned
		defer close(returned)
		return ips("127.0.0.1"), nil
	})
	spy := &dialSpy{}
	s := testSettings(resolve, spy)
	s.budget = 300 * time.Millisecond

	start := time.Now()
	res := mustProbe(t, s, snap)
	elapsed := time.Since(start)

	if elapsed < s.budget || elapsed > s.budget+tolerance {
		t.Fatalf("probe took %v, want within [%v, %v]", elapsed, s.budget, s.budget+tolerance)
	}
	requireOutcomes(t, res, OutcomeBudgetExhausted)
	close(release)
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("resolver did not return")
	}
	settle()
	requireDialled(t, spy)
	if accepts.Load() != 0 {
		t.Fatalf("listener accepted %d late connections, want 0", accepts.Load())
	}
}

func TestSlowResolverIsBoundedByOneBudget(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
	returned := make(chan struct{})
	resolve := resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		defer close(returned)
		time.Sleep(1500 * time.Millisecond) // ignores its context on purpose
		return ips("127.0.0.1"), nil
	})
	spy := &dialSpy{}
	s := testSettings(resolve, spy)
	s.budget = 300 * time.Millisecond

	start := time.Now()
	res := mustProbe(t, s, snap)
	elapsed := time.Since(start)

	if elapsed < s.budget || elapsed > s.budget+tolerance {
		t.Fatalf("probe took %v, want within [%v, %v]", elapsed, s.budget, s.budget+tolerance)
	}
	requireOutcomes(t, res, OutcomeBudgetExhausted)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("slow resolver did not return")
	}
	settle()
	requireDialled(t, spy)
	if accepts.Load() != 0 {
		t.Fatalf("listener accepted %d late connections, want 0", accepts.Load())
	}
}

func TestActualAllowedLoopbackListener(t *testing.T) {
	cases := []struct {
		name   string
		listen string
		host   string
		prefix string
	}{
		{name: "IPv4", listen: "127.0.0.1:0", host: "127.0.0.1", prefix: "127.0.0.1/32"},
		{name: "IPv6", listen: "[::1]:0", host: "::1", prefix: "::1/128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", tc.listen)
			if err != nil {
				t.Skipf("NOT_RUN: %s loopback listener is unavailable: %v", tc.name, err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			port := uint16(ln.Addr().(*net.TCPAddr).Port)

			type seen struct {
				local, remote netip.AddrPort
				ok            bool
				bytes         int64
			}
			got := make(chan seen, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, _ := io.Copy(io.Discard, c) // ends when the probe closes the connection
				local, okL := addrPortOf(c.LocalAddr())
				remote, okR := addrPortOf(c.RemoteAddr())
				got <- seen{local: local, remote: remote, ok: okL && okR, bytes: n}
			}()

			snap := snapshot(endpointFor(t, tc.host, port), policyRecord(t,
				rule(t, policy.RuleAllow, tc.prefix, port, policy.ClassLoopback, "")))
			spy := &dialSpy{}

			res := mustProbe(t, testSettings(nil, spy), snap)

			requireOutcomes(t, res, OutcomeHandedOver)
			requireDialled(t, spy, netip.AddrPortFrom(netip.MustParseAddr(tc.host), port).String())
			select {
			case s := <-got:
				if !s.ok {
					t.Fatal("could not read the listener addresses")
				}
				if want := netip.AddrPortFrom(netip.MustParseAddr(tc.host), port); s.local != want {
					t.Fatalf("listener local = %v, want %v", s.local, want)
				}
				if s.remote.Addr() != netip.MustParseAddr(tc.host) {
					t.Fatalf("peer address = %v, want %v", s.remote.Addr(), tc.host)
				}
				if s.bytes != 0 {
					t.Fatalf("received %d bytes, want 0 (no payload)", s.bytes)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the listener did not accept the probe connection")
			}
		})
	}
}

func TestProxyEnvironmentIsIgnored(t *testing.T) {
	canary, canaryPort := listen(t, "127.0.0.1:0")
	canaryAccepts := countAccepts(canary)
	proxy := "http://" + netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), canaryPort).String()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, proxy)
	}
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	snap := snapshot(endpointFor(t, "127.0.0.1", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(nil, spy), snap)

	requireOutcomes(t, res, OutcomeHandedOver)
	requireDialled(t, spy, addrPortText("127.0.0.1", port))
	waitFor(t, "one accepted connection on the target", func() bool { return accepts.Load() == 1 })
	settle()
	if canaryAccepts.Load() != 0 {
		t.Fatalf("proxy canary received %d connections, want 0", canaryAccepts.Load())
	}
}

func TestBudgetPropagationUsesTheSameDeadline(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	countAccepts(ln)
	snap := snapshot(endpointFor(t, "127.0.0.1", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))
	const budget = 2 * time.Second
	var deadline time.Time
	var hasDeadline bool
	s := testSettings(nil, &dialSpy{})
	s.budget = budget
	s.handover = func(ctx context.Context, conn net.Conn, _ string) handoverResult {
		deadline, hasDeadline = ctx.Deadline()
		_ = conn.Close()
		return handoverResult{Outcome: OutcomeHandedOver, Stop: true}
	}

	t0 := time.Now()
	res := mustProbe(t, s, snap)
	t1 := time.Now()

	requireOutcomes(t, res, OutcomeHandedOver)
	if !hasDeadline {
		t.Fatal("continuation context has no deadline")
	}
	// A new per-stage timer would place the deadline after t1+budget.
	if deadline.Before(t0.Add(budget)) || deadline.After(t1.Add(budget)) {
		t.Fatalf("continuation deadline %v is outside [%v, %v]", deadline, t0.Add(budget), t1.Add(budget))
	}
}

func TestSuccessfulDialStillReturnsUnavailableCompletion(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	countAccepts(ln)
	snap := snapshot(endpointFor(t, "127.0.0.1", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, "")))

	res := mustProbe(t, testSettings(nil, &dialSpy{}), snap)

	if res.Completion != CompletionUnavailable || string(res.Completion) != "unavailable" {
		t.Fatalf("completion = %q, want unavailable", res.Completion)
	}
	requireOutcomes(t, res, OutcomeHandedOver)
}

// ---------------------------------------------------------------------------------------
// Snapshot decode failures and zero values (§3.3 item 12).
// ---------------------------------------------------------------------------------------

func TestSnapshotDecodeFailuresCauseNoContact(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	good := policyRecord(t, rule(t, policy.RuleAllow, "127.0.0.1/32", port, policy.ClassLoopback, ""))
	other := policyRecord(t)
	cases := []struct {
		name string
		rec  registry.PolicyRecord
	}{
		{name: "corrupted canonical text", rec: registry.PolicyRecord{
			Digest: good.Digest, CanonicalText: strings.Replace(good.CanonicalText, "\n", " \n", 1)}},
		{name: "wrong digest", rec: registry.PolicyRecord{Digest: other.Digest, CanonicalText: good.CanonicalText}},
		{name: "non-hex digest", rec: registry.PolicyRecord{Digest: strings.Repeat("z", 64), CanonicalText: good.CanonicalText}},
		{name: "short digest", rec: registry.PolicyRecord{Digest: good.Digest[:62], CanonicalText: good.CanonicalText}},
		{name: "empty policy", rec: registry.PolicyRecord{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy := &dialSpy{}
			res, err := probeWith(context.Background(), testSettings(nil, spy),
				snapshot(endpointFor(t, "127.0.0.1", port), tc.rec))

			requireConfigError(t, err)
			if len(res.Attempts) != 0 {
				t.Fatalf("attempts = %+v, want none", res.Attempts)
			}
			requireDialled(t, spy)
		})
	}
	settle()
	if accepts.Load() != 0 {
		t.Fatalf("listener accepted %d connections, want 0", accepts.Load())
	}
}

func TestZeroPolicyValueCausesNoContact(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	accepts := countAccepts(ln)
	spy := &dialSpy{}
	cands := []candidate{{addr: netip.MustParseAddr("127.0.0.1"), source: SourceLiteral}}

	attempts, err := tryCandidates(context.Background(), testSettings(nil, spy), policy.Policy{}, target{port: port}, cands, nil)

	requireConfigError(t, err)
	if len(attempts) != 0 {
		t.Fatalf("attempts = %+v, want none", attempts)
	}
	requireDialled(t, spy)
	settle()
	if accepts.Load() != 0 {
		t.Fatalf("listener accepted %d connections, want 0", accepts.Load())
	}
}

func TestZeroEndpointIsConfigurationErrorWithoutContact(t *testing.T) {
	spy := &dialSpy{}
	res, err := probeWith(context.Background(), testSettings(nil, spy),
		registry.EffectiveSnapshot{Policy: policyRecord(t)})

	requireConfigError(t, err)
	if len(res.Attempts) != 0 {
		t.Fatalf("attempts = %+v, want none", res.Attempts)
	}
	requireDialled(t, spy)
}

// ---------------------------------------------------------------------------------------
// Fail-closed scope length and resolver choice (§3.3 item 15, §3.2).
// ---------------------------------------------------------------------------------------

func TestScopeLongerThan15BytesFailsClosed(t *testing.T) {
	const port = 9443
	// A zoneless allow covers the link-local range. Authorize still rejects the 16-byte scope
	// before it matches any rule.
	snap := snapshot(endpointFor(t, "fe80::1%abcdefghijklmnop", port), policyRecord(t,
		rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "")))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(nil, spy), snap)

	requireOutcomes(t, res, OutcomeInvalidCandidate)
	requireDialled(t, spy)
}

func TestProductionResolverPrefersGo(t *testing.T) {
	if DefaultBudget != 10*time.Second {
		t.Fatalf("DefaultBudget = %v, want 10s", DefaultBudget)
	}
	r, ok := productionResolver().(*net.Resolver)
	if !ok || !r.PreferGo {
		t.Fatal("the production resolver must set PreferGo so that lookups can be cancelled")
	}
}

// ---------------------------------------------------------------------------------------
// Resolved scope and peer verification (§3.2 item g, S15 D1-Z02).
// ---------------------------------------------------------------------------------------

func TestResolvedScopedAnswerIsDialledWithItsScope(t *testing.T) {
	const port = 9443
	snap := snapshot(endpointFor(t, "probe.lab.example", port), policyRecord(t,
		rule(t, policy.RuleAllow, "fe80::/10", port, policy.ClassLinkLocal, "eth0")))
	resolve, _ := scripted(ips("fe80::1%eth0"))
	spy := &dialSpy{}

	res := mustProbe(t, testSettings(resolve, spy), snap)

	// The scope comes from the resolver answer. The spy refuses the non-loopback dial.
	requireOutcomes(t, res, OutcomeDialFailed)
	requireDialled(t, spy, "[fe80::1%eth0]:9443")
}

func TestPeerMismatchIsClosedAndNeverHandedOver(t *testing.T) {
	// The authorized candidate is 127.0.0.1:port. The dialer connects to a different loopback
	// listener, 127.0.0.2:port, so the verified peer does not match. Nothing is handed over.
	ln, port := listen(t, "127.0.0.2:0")
	accepts := countAccepts(ln)
	snap := snapshot(endpointFor(t, "127.0.0.1", port), policyRecord(t,
		rule(t, policy.RuleAllow, "127.0.0.0/8", port, policy.ClassLoopback, "")))
	var dialled []string
	s := testSettings(nil, &dialSpy{})
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialled = append(dialled, address)
		return (&net.Dialer{}).DialContext(ctx, network, addrPortText("127.0.0.2", port))
	}
	handed := false
	s.handover = func(ctx context.Context, conn net.Conn, _ string) handoverResult {
		handed = true
		_ = conn.Close()
		return handoverResult{Outcome: OutcomeHandedOver, Stop: true}
	}

	res := mustProbe(t, s, snap)

	requireOutcomes(t, res, OutcomePeerMismatch)
	if handed {
		t.Fatal("a connection whose peer does not match was handed over")
	}
	if want := []string{addrPortText("127.0.0.1", port)}; !slices.Equal(dialled, want) {
		t.Fatalf("dial calls = %v, want %v", dialled, want)
	}
	waitFor(t, "the mismatched connection to reach the listener", func() bool { return accepts.Load() == 1 })
}
