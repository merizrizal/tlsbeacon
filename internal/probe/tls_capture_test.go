package probe

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/merizrizal/tlsbeacon/internal/testfixture"
)

// ---------------------------------------------------------------------------------------
// TLS 1.3 partial evidence: the flight stops after the Certificate record.
// ---------------------------------------------------------------------------------------

// TestTLS13PartialCertificateKeepsEvidenceWithTheStall is the TLS 1.3 case of the partial-evidence
// requirement. The server sends EncryptedExtensions and Certificate, and then withholds the rest of
// its flight. crypto/tls verifies a TLS 1.3 leaf as soon as the Certificate is read, so the
// verification callback captures it, and the stall ends at the budget.
func TestTLS13PartialCertificateKeepsEvidenceWithTheStall(t *testing.T) {
	leaf := defaultLeaf(t)
	ln, port := listen(t, "127.0.0.1:0")
	rec := testfixture.ServeTLS13Partial(ln, leaf)
	spy := &dialSpy{}
	snap := snapshot(endpointFor(t, "127.0.0.1", port), loopbackPolicy(t, port, "127.0.0.1"))
	s := tlsSettings(nil, spy)
	s.budget = 300 * time.Millisecond

	start := time.Now()
	res := mustProbe(t, s, snap)
	elapsed := time.Since(start)

	requireOutcomes(t, res, OutcomeBudgetExhausted)
	st := requireStage(t, res)
	if st.Version != "TLS 1.3" {
		t.Errorf("version = %q, want TLS 1.3", st.Version)
	}
	if st.Observation != ObservationCertificate || st.Certificate == nil || !bytes.Equal(st.Certificate.DER, leaf.Certificate[0]) {
		t.Fatalf("the TLS 1.3 certificate was not kept through the stall: %+v", st)
	}
	if elapsed > s.budget+tolerance {
		t.Errorf("stalled TLS 1.3 handshake lasted %v, want at most %v", elapsed, s.budget+tolerance)
	}
	requireDialled(t, spy, addrPortText("127.0.0.1", port))
	waitEnded(t, rec, 1)
	settle()
	seen := rec.Snapshot()
	if seen.Accepted != 1 {
		t.Errorf("accepted connections = %d, want 1 (no late connection)", seen.Accepted)
	}
	if seen.Handshakes != 0 {
		t.Errorf("server completed %d handshakes, want 0: the flight was cut", seen.Handshakes)
	}
}

// ---------------------------------------------------------------------------------------
// Certificate tap branches.
// ---------------------------------------------------------------------------------------

// tapRecord encodes a plaintext TLS record. The tap reads record headers and handshake lengths only.
func tapRecord(typ byte, body []byte) []byte {
	r := []byte{typ, 0x03, 0x03, byte(len(body) >> 8), byte(len(body))}
	return append(r, body...)
}

// tapMessage encodes a handshake message: its type, a 24-bit length, and its body.
func tapMessage(typ byte, body []byte) []byte {
	m := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(m, body...)
}

// uint24Bytes encodes a 24-bit length.
func uint24Bytes(n int) []byte {
	return []byte{byte(n >> 16), byte(n >> 8), byte(n)}
}

// tapCertificateBody encodes a TLS 1.2 Certificate body that carries one DER certificate.
func tapCertificateBody(der []byte) []byte {
	list := append(uint24Bytes(len(der)), der...)
	return append(uint24Bytes(len(list)), list...)
}

// TestCertificateTapCapturesTheLeafAcrossSplitReads feeds a TLS 1.2 flight to the tap one byte at a
// time through a real connection, so that every record and message arrives in pieces.
func TestCertificateTapCapturesTheLeafAcrossSplitReads(t *testing.T) {
	leaf := defaultLeaf(t)
	at := time.Date(2026, time.December, 3, 1, 2, 3, 0, time.UTC)
	stream := append(
		tapRecord(recordHandshake, tapMessage(2, make([]byte, 40))),
		tapRecord(recordHandshake, tapMessage(handshakeCertificate, tapCertificateBody(leaf.Certificate[0])))...)

	clientSide, serverSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()
	go func() {
		for _, b := range stream {
			if _, err := serverSide.Write([]byte{b}); err != nil {
				return
			}
		}
		_ = serverSide.Close()
	}()

	tap := &certificateTap{Conn: clientSide, clock: func() time.Time { return at }}
	buf := make([]byte, 3)
	for {
		if _, err := tap.Read(buf); err != nil {
			break
		}
	}
	if !bytes.Equal(tap.leaf, leaf.Certificate[0]) {
		t.Fatalf("tap leaf does not match the presented leaf: %d bytes captured", len(tap.leaf))
	}
	if !tap.observed.Equal(at) || tap.observed.Location() != time.UTC {
		t.Errorf("observed = %v, want the clock instant %v in UTC", tap.observed, at)
	}
}

// TestCertificateTapStopsAtChangeCipherSpec checks that no plaintext Certificate is read after the
// first ChangeCipherSpec. Handshake records after it are encrypted, so the tap must not look at them.
func TestCertificateTapStopsAtChangeCipherSpec(t *testing.T) {
	leaf := defaultLeaf(t)
	tap := &certificateTap{clock: time.Now}
	tap.feed(tapRecord(recordHandshake, tapMessage(2, make([]byte, 40))))
	tap.feed(tapRecord(recordChangeCipherSpec, []byte{1}))
	tap.feed(tapRecord(recordHandshake, tapMessage(handshakeCertificate, tapCertificateBody(leaf.Certificate[0]))))
	if tap.leaf != nil || !tap.done {
		t.Errorf("after ChangeCipherSpec: leaf captured = %v, done = %v; want no leaf and parsing stopped", tap.leaf != nil, tap.done)
	}
}

// TestCertificateTapStopsAtItsBufferLimit checks that a hostile peer cannot make the tap hold more
// than its limit. The Certificate message declares 2 MiB, and its body arrives in records of 16000 bytes.
func TestCertificateTapStopsAtItsBufferLimit(t *testing.T) {
	tap := &certificateTap{clock: time.Now}
	tap.feed(tapRecord(recordHandshake, []byte{handshakeCertificate, 0x20, 0x00, 0x00}))
	chunk := make([]byte, 16000)
	for i := 0; i < 100 && !tap.done; i++ {
		tap.feed(tapRecord(recordHandshake, chunk))
	}
	if !tap.done || tap.leaf != nil {
		t.Fatalf("done = %v, leaf captured = %v; want parsing stopped with no leaf", tap.done, tap.leaf != nil)
	}
	if len(tap.hs) > maxTapBuffer+len(chunk) {
		t.Errorf("tap holds %d bytes, want at most %d", len(tap.hs), maxTapBuffer+len(chunk))
	}
}

// TestLeafFromCertificateMessageRejectsMalformedBodies checks that only a well-formed certificate
// that parses yields evidence. Every other body yields none.
func TestLeafFromCertificateMessageRejectsMalformedBodies(t *testing.T) {
	der := defaultLeaf(t).Certificate[0]
	good := tapCertificateBody(der)
	list := good[3:]
	// A list whose declared certificate length is longer than the certificate that follows it.
	longList := append(uint24Bytes(len(der)+10), der...)
	longBody := append(uint24Bytes(len(longList)), longList...)
	cases := []struct {
		name string
		body []byte
		want []byte
	}{
		{name: "well formed", body: good, want: der},
		{name: "empty body", body: nil},
		{name: "list length disagrees with the body", body: append(uint24Bytes(len(list)+1), list...)},
		{name: "truncated body", body: good[:len(good)-1]},
		{name: "zero-length certificate", body: tapCertificateBody(nil)},
		{name: "certificate longer than the list", body: longBody},
		{name: "certificate that does not parse", body: tapCertificateBody([]byte("not a certificate"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := leafFromCertificateMessage(tc.body)
			if tc.want == nil {
				if got != nil {
					t.Errorf("leaf = %d bytes, want none", len(got))
				}
				return
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("leaf = %d bytes, want the %d-byte certificate", len(got), len(tc.want))
			}
		})
	}
}

// TestSelectEvidenceNeverPrefersOneCopyOverADisagreement checks the evidence choice on its own.
func TestSelectEvidenceNeverPrefersOneCopyOverADisagreement(t *testing.T) {
	der := defaultLeaf(t).Certificate[0]
	other := defaultLeaf(t).Certificate[0]
	wireAt := time.Date(2026, time.December, 3, 1, 0, 1, 0, time.UTC)
	verifiedAt := time.Date(2026, time.December, 3, 1, 0, 2, 0, time.UTC)
	cases := []struct {
		name     string
		wire     []byte
		verified []byte
		wantDER  []byte
		wantAt   time.Time
	}{
		{name: "neither copy"},
		{name: "wire copy only", wire: der, wantDER: der, wantAt: wireAt},
		{name: "verified copy only", verified: der, wantDER: der, wantAt: verifiedAt},
		{name: "both copies agree, wire instant kept", wire: der, verified: der, wantDER: der, wantAt: wireAt},
		{name: "copies differ", wire: der, verified: other},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert, obs, reason := selectEvidence(tc.wire, tc.verified, wireAt, verifiedAt)
			if tc.wantDER == nil {
				if cert != nil || obs != ObservationUnavailable || reason == "" {
					t.Errorf("cert = %v, observation = %q, reason = %q; want unavailable with a reason", cert, obs, reason)
				}
				return
			}
			if cert == nil || obs != ObservationCertificate || reason != "" {
				t.Fatalf("cert = %v, observation = %q, reason = %q; want a certificate", cert, obs, reason)
			}
			if !bytes.Equal(cert.DER, tc.wantDER) || !cert.ObservedAt.Equal(tc.wantAt) {
				t.Errorf("certificate = %d bytes at %v; want the chosen copy at %v", len(cert.DER), cert.ObservedAt, tc.wantAt)
			}
		})
	}
}
