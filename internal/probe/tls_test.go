package probe

import (
	"bytes"
	"crypto/tls"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/endpoint"
	"github.com/merizrizal/tlsbeacon/internal/policy"
	"github.com/merizrizal/tlsbeacon/internal/registry"
	"github.com/merizrizal/tlsbeacon/internal/testfixture"
)

// tlsSettings is the test settings with the real TLS observation stage as the continuation.
func tlsSettings(r Resolver, spy *dialSpy) settings {
	s := testSettings(r, spy)
	s.handover = observeTLS(time.Now)
	return s
}

// loopbackPolicy allows each address on port, with the loopback acknowledgment.
func loopbackPolicy(t *testing.T, port uint16, addrs ...string) registry.PolicyRecord {
	t.Helper()
	rules := make([]policy.Rule, 0, len(addrs))
	for _, a := range addrs {
		rules = append(rules, rule(t, policy.RuleAllow, a+"/32", port, policy.ClassLoopback, ""))
	}
	return policyRecord(t, rules...)
}

// endpointWith creates an endpoint with an explicit expected identity. Creation performs no lookup.
func endpointWith(t *testing.T, host, expected string, port uint16) endpoint.Endpoint {
	t.Helper()
	ep, err := endpoint.Create(endpoint.CreateInput{
		Label:            "probe",
		ConnectionHost:   host,
		Port:             strconv.Itoa(int(port)),
		ExpectedIdentity: expected,
		TrustProfile:     "lab",
		TrustVersion:     "v1",
	})
	if err != nil {
		t.Fatalf("endpoint.Create(%q, %q, %d): %v", host, expected, port, err)
	}
	return ep
}

// defaultLeaf issues a leaf from a fresh test authority. Its names match the test identity.
func defaultLeaf(t *testing.T) tls.Certificate {
	t.Helper()
	return mustLeaf(t, testfixture.LeafOptions{
		DNSNames: []string{identity},
		IPs:      []net.IP{net.ParseIP("127.0.0.1")},
	})
}

func mustLeaf(t *testing.T, opts testfixture.LeafOptions) tls.Certificate {
	t.Helper()
	ca, err := testfixture.NewCA("probe test authority")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	leaf, err := ca.Leaf(opts)
	if err != nil {
		t.Fatalf("Leaf: %v", err)
	}
	return leaf
}

// requireStage returns the TLS stage of the single attempt, failing when it is absent.
func requireStage(t *testing.T, res Result) *TLSStage {
	t.Helper()
	if len(res.Attempts) == 0 || res.Attempts[0].TLS == nil {
		t.Fatalf("attempt has no TLS stage: %+v", res.Attempts)
	}
	return res.Attempts[0].TLS
}

// waitEnded waits until the listener has seen the probe close n connections.
func waitEnded(t *testing.T, rec *testfixture.Recording, n int) {
	t.Helper()
	waitFor(t, "the probe to close its connection", func() bool { return rec.Snapshot().Ended >= n })
}

// ---------------------------------------------------------------------------------------
// Evidence, versions and the no-payload rule (V-05, V-08, F1, F3, F5).
// ---------------------------------------------------------------------------------------

func TestTLSHandshakeCapturesEvidenceAndSendsNoApplicationData(t *testing.T) {
	cases := []struct {
		name    string
		max     uint16
		version string
	}{
		{name: "TLS 1.2", max: tls.VersionTLS12, version: "TLS 1.2"},
		{name: "TLS 1.3", max: tls.VersionTLS13, version: "TLS 1.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf := defaultLeaf(t)
			ln, port := listen(t, "127.0.0.1:0")
			rec := testfixture.ServeTLS(ln, leaf, testfixture.TLSOptions{MaxVersion: tc.max})
			spy := &dialSpy{}
			snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

			before := time.Now()
			res := mustProbe(t, tlsSettings(nil, spy), snap)
			after := time.Now()

			requireOutcomes(t, res, OutcomeTLSObserved)
			requireDialled(t, spy, addrPortText("127.0.0.1", port))
			st := requireStage(t, res)
			if st.Version != tc.version {
				t.Errorf("negotiated version = %q, want %q", st.Version, tc.version)
			}
			if st.SNI != identity {
				t.Errorf("SNI = %q, want the DNS identity %q", st.SNI, identity)
			}
			if st.Observation != ObservationCertificate || st.Certificate == nil {
				t.Fatalf("observation = %q, certificate = %v; want a captured certificate", st.Observation, st.Certificate)
			}
			if !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
				t.Errorf("captured DER differs from the presented leaf")
			}
			if st.Certificate.ObservedAt.Before(before) || st.Certificate.ObservedAt.After(after) {
				t.Errorf("observed_at %v is outside the probe window [%v, %v]", st.Certificate.ObservedAt, before, after)
			}
			if st.Certificate.ObservedAt.Location() != time.UTC {
				t.Errorf("observed_at location = %v, want UTC", st.Certificate.ObservedAt.Location())
			}
			if st.Failure != "" {
				t.Errorf("failure = %q, want none for a completed handshake", st.Failure)
			}

			waitEnded(t, rec, 1)
			seen := rec.Snapshot()
			if seen.Handshakes != 1 {
				t.Errorf("listener handshakes = %d, want 1", seen.Handshakes)
			}
			if seen.AppBytes != 0 {
				t.Errorf("application bytes after the handshake = %d, want 0", seen.AppBytes)
			}
			if seen.ClientCerts != 0 {
				t.Errorf("client certificates presented = %d, want 0", seen.ClientCerts)
			}
			if seen.ALPNOffers != 0 {
				t.Errorf("ALPN offers = %d, want 0", seen.ALPNOffers)
			}
			if !slices.Equal(seen.ServerNames, []string{identity}) {
				t.Errorf("server names = %q, want [%q]", seen.ServerNames, identity)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------
// Invalid evidence stays observable (AC-016, V-05). Verification is not performed here.
// ---------------------------------------------------------------------------------------

func TestInvalidCertificateIsStillObserved(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		opts testfixture.LeafOptions
	}{
		{name: "expired", opts: testfixture.LeafOptions{
			DNSNames:  []string{identity},
			NotBefore: now.Add(-2 * time.Hour),
			NotAfter:  now.Add(-time.Hour),
		}},
		{name: "wrong name", opts: testfixture.LeafOptions{DNSNames: []string{"other.example"}}},
		{name: "issuer not trusted by the probe", opts: testfixture.LeafOptions{DNSNames: []string{identity}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf := mustLeaf(t, tc.opts)
			ln, port := listen(t, "127.0.0.1:0")
			testfixture.ServeTLS(ln, leaf, testfixture.TLSOptions{})
			spy := &dialSpy{}
			snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

			res := mustProbe(t, tlsSettings(nil, spy), snap)

			requireOutcomes(t, res, OutcomeTLSObserved)
			st := requireStage(t, res)
			if st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
				t.Fatalf("the invalid leaf was not captured as presented: %+v", st)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------
// Failures before evidence: the diagnostic is explicit and no certificate defect is invented.
// ---------------------------------------------------------------------------------------

func TestUnsupportedPeerVersionIsNegotiationDiagnosticWithoutCertificate(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	rec := testfixture.ServeRaw(ln, testfixture.UnsupportedVersion)
	spy := &dialSpy{}
	snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

	res := mustProbe(t, tlsSettings(nil, spy), snap)

	requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
	st := requireStage(t, res)
	if st.Certificate != nil || st.Observation != ObservationUnavailable || st.Reason == "" {
		t.Errorf("stage = %+v, want unavailable evidence with a reason and no certificate", st)
	}
	if st.Failure == "" {
		t.Errorf("failure is empty, want the negotiation error")
	}
	waitEnded(t, rec, 1)
}

func TestNonTLSReplyIsNegotiationFailureWithoutCertificate(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	rec := testfixture.ServeRaw(ln, testfixture.NonTLSReply)
	spy := &dialSpy{}
	snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

	res := mustProbe(t, tlsSettings(nil, spy), snap)

	requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
	st := requireStage(t, res)
	if st.Certificate != nil || st.Observation != ObservationUnavailable {
		t.Errorf("stage = %+v, want no certificate and unavailable observation", st)
	}
	if st.Failure == "" {
		t.Errorf("failure is empty, want the protocol error")
	}
	waitEnded(t, rec, 1)
}

// ---------------------------------------------------------------------------------------
// Client authentication: the probe presents no credential (F5, V-08).
// ---------------------------------------------------------------------------------------

func TestClientCertificateRequestPresentsNoCredentials(t *testing.T) {
	t.Run("optional request completes without a certificate", func(t *testing.T) {
		leaf := defaultLeaf(t)
		ln, port := listen(t, "127.0.0.1:0")
		rec := testfixture.ServeTLS(ln, leaf, testfixture.TLSOptions{ClientAuth: tls.RequestClientCert})
		snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

		res := mustProbe(t, tlsSettings(nil, &dialSpy{}), snap)

		requireOutcomes(t, res, OutcomeTLSObserved)
		st := requireStage(t, res)
		if !st.ClientCertificateRequested {
			t.Errorf("the request for a client certificate was not recorded")
		}
		if st.Certificate == nil {
			t.Fatalf("certificate was not captured: %+v", st)
		}
		waitEnded(t, rec, 1)
		if got := rec.Snapshot().ClientCerts; got != 0 {
			t.Errorf("client certificates presented = %d, want 0", got)
		}
	})
	t.Run("required request fails and keeps the server certificate", func(t *testing.T) {
		// TLS 1.2 keeps the server's verdict before the client finishes, so the outcome is deterministic.
		leaf := defaultLeaf(t)
		ln, port := listen(t, "127.0.0.1:0")
		rec := testfixture.ServeTLS(ln, leaf, testfixture.TLSOptions{
			MaxVersion: tls.VersionTLS12,
			ClientAuth: tls.RequireAnyClientCert,
		})
		snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

		res := mustProbe(t, tlsSettings(nil, &dialSpy{}), snap)

		requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
		st := requireStage(t, res)
		if !st.ClientCertificateRequested {
			t.Errorf("the request for a client certificate was not recorded")
		}
		if st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
			t.Fatalf("the server certificate was not kept with the failure: %+v", st)
		}
		waitEnded(t, rec, 1)
		if got := rec.Snapshot().ClientCerts; got != 0 {
			t.Errorf("client certificates presented = %d, want 0", got)
		}
	})
}

// ---------------------------------------------------------------------------------------
// Partial evidence: the certificate and the transport failure are kept together (V-06, V-08).
// ---------------------------------------------------------------------------------------

func TestPartialCertificateKeepsEvidenceWithTheTransportFailure(t *testing.T) {
	t.Run("then a fatal alert", func(t *testing.T) {
		leaf := defaultLeaf(t)
		ln, port := listen(t, "127.0.0.1:0")
		rec := testfixture.ServeRaw(ln, testfixture.PartialCertificateThenAlert(leaf))
		snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))

		res := mustProbe(t, tlsSettings(nil, &dialSpy{}), snap)

		requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
		st := requireStage(t, res)
		if st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
			t.Fatalf("the partial certificate was not kept: %+v", st)
		}
		if st.Version != "TLS 1.2" {
			t.Errorf("version = %q, want TLS 1.2 for the partial handshake", st.Version)
		}
		if !strings.Contains(st.Failure, "handshake failure") {
			t.Errorf("failure = %q, want the peer's handshake_failure alert", st.Failure)
		}
		waitEnded(t, rec, 1)
	})
	t.Run("then a stall ends at the budget", func(t *testing.T) {
		leaf := defaultLeaf(t)
		ln, port := listen(t, "127.0.0.1:0")
		rec := testfixture.ServeRaw(ln, testfixture.PartialCertificate(leaf))
		spy := &dialSpy{}
		snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))
		s := tlsSettings(nil, spy)
		s.budget = 300 * time.Millisecond

		start := time.Now()
		res := mustProbe(t, s, snap)
		elapsed := time.Since(start)

		requireOutcomes(t, res, OutcomeBudgetExhausted)
		st := requireStage(t, res)
		if st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
			t.Fatalf("the partial certificate was not kept through the stall: %+v", st)
		}
		if elapsed > s.budget+tolerance {
			t.Errorf("stalled handshake lasted %v, want at most %v", elapsed, s.budget+tolerance)
		}
		waitEnded(t, rec, 1)
		settle()
		if got := rec.Snapshot().Accepted; got != 1 {
			t.Errorf("accepted connections = %d, want 1 (no late connection)", got)
		}
		requireDialled(t, spy, addrPortText("127.0.0.1", port))
	})
}

// A silent peer that sends no certificate must end at the budget, with explicit absence.
func TestSilentPeerEndsAtTheSharedBudgetWithoutEvidence(t *testing.T) {
	ln, port := listen(t, "127.0.0.1:0")
	rec := testfixture.ServeRaw(ln, testfixture.Stall)
	snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))
	s := tlsSettings(nil, &dialSpy{})
	s.budget = 300 * time.Millisecond

	start := time.Now()
	res := mustProbe(t, s, snap)
	elapsed := time.Since(start)

	requireOutcomes(t, res, OutcomeBudgetExhausted)
	st := requireStage(t, res)
	if st.Certificate != nil || st.Observation != ObservationUnavailable || st.Reason == "" {
		t.Errorf("stage = %+v, want unavailable evidence with a reason", st)
	}
	if elapsed > s.budget+tolerance {
		t.Errorf("silent handshake lasted %v, want at most %v", elapsed, s.budget+tolerance)
	}
	waitEnded(t, rec, 1)
}

// ---------------------------------------------------------------------------------------
// SNI follows the expected identity, not the connection host (S10 §6.3, AC-003).
// ---------------------------------------------------------------------------------------

func TestSNIFollowsTheExpectedIdentity(t *testing.T) {
	cases := []struct {
		name     string
		host     string
		expected string
		resolve  bool
		want     string
	}{
		{name: "DNS identity over an IP connection", host: "127.0.0.1", expected: "lab.example", want: "lab.example"},
		{name: "IP identity over an IP connection", host: "127.0.0.1", expected: "127.0.0.1", want: ""},
		{name: "IP identity over a DNS connection", host: "connect.lab.example", expected: "127.0.0.1", resolve: true, want: ""},
		{name: "DNS identity over a DNS connection", host: "connect.lab.example", expected: "lab.example", resolve: true, want: "lab.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf := defaultLeaf(t)
			ln, port := listen(t, "127.0.0.1:0")
			rec := testfixture.ServeTLS(ln, leaf, testfixture.TLSOptions{})
			var r Resolver
			if tc.resolve {
				rf, _ := scripted(ips("127.0.0.1"))
				r = rf
			}
			spy := &dialSpy{}
			snap := snapshot(endpointWith(t, tc.host, tc.expected, port), loopbackPolicy(t, port, "127.0.0.1"))

			res := mustProbe(t, tlsSettings(r, spy), snap)

			requireOutcomes(t, res, OutcomeTLSObserved)
			requireDialled(t, spy, addrPortText("127.0.0.1", port))
			if st := requireStage(t, res); st.SNI != tc.want {
				t.Errorf("SNI in the evidence = %q, want %q", st.SNI, tc.want)
			}
			waitEnded(t, rec, 1)
			if got := rec.Snapshot().ServerNames; !slices.Equal(got, []string{tc.want}) {
				t.Errorf("server received server_name %q, want %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------
// Retry rules: stop after evidence, retry only before evidence (V-06, V-08, AC-005).
// ---------------------------------------------------------------------------------------

func TestStopAfterEvidenceNeverTriesTheNextCandidate(t *testing.T) {
	leaf := defaultLeaf(t)
	first, port := listen(t, "127.0.0.1:0")
	firstRec := testfixture.ServeRaw(first, testfixture.PartialCertificateThenAlert(leaf))
	second, _ := listen(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
	secondRec := testfixture.ServeTLS(second, leaf, testfixture.TLSOptions{})
	resolve, _ := scripted(ips("127.0.0.1", "127.0.0.2"))
	spy := &dialSpy{}
	snap := snapshot(endpointFor(t, "stop.lab.example", port), loopbackPolicy(t, port, "127.0.0.1", "127.0.0.2"))

	res := mustProbe(t, tlsSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
	if st := requireStage(t, res); st.Certificate == nil {
		t.Fatalf("evidence was not kept before the transport failure: %+v", st)
	}
	requireDialled(t, spy, addrPortText("127.0.0.1", port))
	waitEnded(t, firstRec, 1)
	settle()
	if got := secondRec.Snapshot().Accepted; got != 0 {
		t.Errorf("second candidate accepted %d connections, want 0 after evidence", got)
	}
}

// TestStopAfterFullFlightEvidenceNeverTriesTheNextCandidate is the stop rule on complete server
// flights. The first candidate sends its certificate and its whole flight, then fails at the
// transport level because it demands a client certificate that the probe never presents. The
// second candidate must not be contacted.
func TestStopAfterFullFlightEvidenceNeverTriesTheNextCandidate(t *testing.T) {
	leaf := defaultLeaf(t)
	first, port := listen(t, "127.0.0.1:0")
	testfixture.ServeTLS(first, leaf, testfixture.TLSOptions{
		MaxVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAnyClientCert,
	})
	second, _ := listen(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
	secondRec := testfixture.ServeTLS(second, leaf, testfixture.TLSOptions{})
	resolve, _ := scripted(ips("127.0.0.1", "127.0.0.2"))
	spy := &dialSpy{}
	snap := snapshot(endpointFor(t, "flight.lab.example", port), loopbackPolicy(t, port, "127.0.0.1", "127.0.0.2"))

	res := mustProbe(t, tlsSettings(resolve, spy), snap)

	requireOutcomes(t, res, OutcomeTLSNegotiationFailure)
	st := requireStage(t, res)
	if st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
		t.Fatalf("the full-flight certificate was not kept with the failure: %+v", st)
	}
	requireDialled(t, spy, addrPortText("127.0.0.1", port))
	settle()
	if got := secondRec.Snapshot().Accepted; got != 0 {
		t.Errorf("second candidate accepted %d connections, want 0 after evidence", got)
	}
}

func TestPreEvidenceFailureIsRetriedOnTheNextCandidate(t *testing.T) {
	leaf := defaultLeaf(t)
	t.Run("non-TLS reply then a TLS candidate", func(t *testing.T) {
		first, port := listen(t, "127.0.0.1:0")
		testfixture.ServeRaw(first, testfixture.NonTLSReply)
		second, _ := listen(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
		secondRec := testfixture.ServeTLS(second, leaf, testfixture.TLSOptions{})
		resolve, _ := scripted(ips("127.0.0.1", "127.0.0.2"))
		spy := &dialSpy{}
		snap := snapshot(endpointFor(t, "retry.lab.example", port), loopbackPolicy(t, port, "127.0.0.1", "127.0.0.2"))

		res := mustProbe(t, tlsSettings(resolve, spy), snap)

		requireOutcomes(t, res, OutcomeTLSNegotiationFailure, OutcomeTLSObserved)
		if res.Attempts[0].TLS.Certificate != nil {
			t.Errorf("first candidate reported a certificate, want none before evidence")
		}
		requireDialled(t, spy, addrPortText("127.0.0.1", port), addrPortText("127.0.0.2", port))
		waitFor(t, "the second candidate to complete its handshake", func() bool {
			return secondRec.Snapshot().Handshakes == 1
		})
	})
	t.Run("refused dial then a TLS candidate", func(t *testing.T) {
		port := closedPort(t)
		second, _ := listen(t, net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
		secondRec := testfixture.ServeTLS(second, leaf, testfixture.TLSOptions{})
		resolve, _ := scripted(ips("127.0.0.1", "127.0.0.2"))
		spy := &dialSpy{}
		snap := snapshot(endpointFor(t, "refuse.lab.example", port), loopbackPolicy(t, port, "127.0.0.1", "127.0.0.2"))

		res := mustProbe(t, tlsSettings(resolve, spy), snap)

		requireOutcomes(t, res, OutcomeDialFailed, OutcomeTLSObserved)
		if res.Attempts[0].Cause != CauseRefused {
			t.Errorf("refused dial cause = %q, want %q; a refusal is not a timeout", res.Attempts[0].Cause, CauseRefused)
		}
		waitFor(t, "the second candidate to complete its handshake", func() bool {
			return secondRec.Snapshot().Handshakes == 1
		})
	})
}

// ---------------------------------------------------------------------------------------
// Structural isolation of the probe-only verifier relaxation (DB transport isolation).
// ---------------------------------------------------------------------------------------

// TestTLSConfigurationStaysInsideTheStage checks the package source. The only tls.Config
// literal and the only InsecureSkipVerify setting are inside probeTLSConfig, and no exported
// declaration refers to the tls package, so the probe's configuration cannot be exported.
func TestTLSConfigurationStaysInsideTheStage(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	pkg, ok := pkgs["probe"]
	if !ok {
		t.Fatalf("package probe not found")
	}
	literals := 0
	for fileName, file := range pkg.Files {
		base := filepath.Base(fileName)
		for _, decl := range file.Decls {
			fn, isFunc := decl.(*ast.FuncDecl)
			inStage := isFunc && base == "tls.go" && fn.Name.Name == "probeTLSConfig"
			if isFunc {
				ast.Inspect(fn, func(n ast.Node) bool {
					if isTLSConfigLiteral(n) {
						literals++
						if !inStage {
							t.Errorf("%s: tls.Config is built outside probeTLSConfig", fileName)
						}
					}
					if id, ok := n.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" && !inStage {
						t.Errorf("%s: InsecureSkipVerify is set outside probeTLSConfig", fileName)
					}
					return true
				})
			}
			if exported := exportedDecl(decl); exported != nil && mentionsTLSPackage(exported) {
				t.Errorf("%s: an exported declaration refers to the tls package", fileName)
			}
		}
	}
	if literals != 1 {
		t.Errorf("tls.Config literals = %d, want exactly 1, inside probeTLSConfig", literals)
	}
}

// isTLSConfigLiteral reports whether n is a composite literal of type tls.Config.
func isTLSConfigLiteral(n ast.Node) bool {
	cl, ok := n.(*ast.CompositeLit)
	if !ok {
		return false
	}
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == "tls" && sel.Sel.Name == "Config"
}

// exportedDecl returns the signature or type of an exported declaration, or nil when it is unexported.
func exportedDecl(decl ast.Decl) ast.Node {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Name.IsExported() {
			return d.Type
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
				return ts.Type
			}
		}
	}
	return nil
}

// mentionsTLSPackage reports whether a node refers to the tls package by selector.
func mentionsTLSPackage(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(c ast.Node) bool {
		if sel, ok := c.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "tls" {
				found = true
			}
		}
		return !found
	})
	return found
}
