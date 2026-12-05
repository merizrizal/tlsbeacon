package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// Outcomes of the TLS observation stage. They use the S10 §7.2 attempt-outcome names.
const (
	// OutcomeTLSObserved means that the TLS handshake completed. It shows that transport and
	// evidence were obtained. It does not show that the certificate is valid.
	OutcomeTLSObserved Outcome = "tls_observed"
	// OutcomeTLSNegotiationFailure means that the handshake failed before it completed.
	OutcomeTLSNegotiationFailure Outcome = "tls_negotiation_failure"
)

// Observation states whether peer certificate evidence was captured (S10 §7.2).
type Observation string

const (
	// ObservationCertificate means that a parseable peer leaf was captured.
	ObservationCertificate Observation = "certificate_observed"
	// ObservationUnavailable means that no certificate evidence was captured. Reason says why.
	ObservationUnavailable Observation = "unavailable"
)

// Certificate is the peer leaf captured during the handshake.
type Certificate struct {
	// DER is the leaf certificate exactly as the peer presented it.
	DER []byte
	// ObservedAt is one UTC instant, taken when DER was captured.
	ObservedAt time.Time
}

// TLSStage is the TLS evidence for one candidate that reached the stage.
type TLSStage struct {
	// SNI is the server name sent. It is "" when no SNI was sent.
	SNI string
	// Version names the version the peer selected, for example "TLS 1.2", or "" when the peer
	// selected none. A version outside the approved range is named as the peer selected it.
	Version string
	// Observation is ObservationCertificate when Certificate is set, otherwise ObservationUnavailable.
	Observation Observation
	// Certificate is the captured leaf, or nil when Observation is unavailable.
	Certificate *Certificate
	// Reason explains an unavailable observation.
	Reason string
	// ClientCertificateRequested reports that the peer asked for a client certificate. The probe
	// presented none.
	ClientCertificateRequested bool
	// Failure is the handshake error text, or "" when the handshake completed.
	Failure string
}

// Plaintext TLS record and handshake types that the certificate tap reads (RFC 5246 §6.2.1, §7.4).
const (
	recordChangeCipherSpec = 0x14
	recordHandshake        = 0x16
	handshakeCertificate   = 11
	// maxTapBuffer bounds the bytes that the tap holds for one incomplete handshake message. A
	// larger message stops the tap, so that a hostile peer cannot grow memory without limit.
	maxTapBuffer = 1 << 20
)

// certificateTap reads the plaintext handshake of a TLS 1.2 connection as the bytes arrive. It
// captures the peer's first Certificate message at once, so the evidence survives a stall or an
// alert that follows it.
//
// The verification callback alone does not give that guarantee for TLS 1.2. crypto/tls reads the
// message that follows Certificate before it verifies the leaf (handshake_client.go, doFullHandshake).
// The tap reads the same bytes that the library reads, and it changes nothing that the library does.
// It stops at the Certificate, at the first ChangeCipherSpec (after which handshake records are
// encrypted), or at its buffer limit. TLS 1.3 handshake records after ServerHello are encrypted, so
// the tap finds nothing there and the verification callback provides the evidence.
type certificateTap struct {
	net.Conn
	clock    func() time.Time
	stream   []byte // received bytes that do not yet form a complete record
	hs       []byte // plaintext handshake bytes that do not yet form a complete message
	done     bool   // parsing has stopped
	leaf     []byte // the leaf DER, when the tap captured one
	observed time.Time
}

// Read reads from the connection and feeds the bytes to the parser. It returns what the library read.
func (t *certificateTap) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 && !t.done {
		t.feed(p[:n])
	}
	return n, err
}

// feed adds received bytes to the record stream and processes every complete record.
func (t *certificateTap) feed(b []byte) {
	t.stream = append(t.stream, b...)
	for !t.done {
		if len(t.stream) < 5 {
			return
		}
		rlen := int(binary.BigEndian.Uint16(t.stream[3:5]))
		if len(t.stream) < 5+rlen {
			return
		}
		typ := t.stream[0]
		frag := t.stream[5 : 5+rlen]
		t.stream = t.stream[5+rlen:]
		switch typ {
		case recordHandshake:
			t.hs = append(t.hs, frag...)
			t.parseMessages()
		case recordChangeCipherSpec:
			t.done = true
		}
		if len(t.hs) > maxTapBuffer {
			t.done = true
		}
	}
}

// parseMessages splits complete handshake messages off the buffer. The first Certificate message
// ends parsing, whether or not its leaf parses.
func (t *certificateTap) parseMessages() {
	for len(t.hs) >= 4 {
		n := int(t.hs[1])<<16 | int(t.hs[2])<<8 | int(t.hs[3])
		if len(t.hs) < 4+n {
			return
		}
		typ, body := t.hs[0], t.hs[4:4+n]
		t.hs = t.hs[4+n:]
		if typ != handshakeCertificate {
			continue
		}
		t.done = true
		if der := leafFromCertificateMessage(body); der != nil {
			t.leaf = der
			t.observed = t.clock().UTC()
		}
		return
	}
}

// leafFromCertificateMessage returns a copy of the DER of the first certificate in a TLS 1.2
// Certificate message body. It returns nil when the body is malformed or the certificate does not parse.
func leafFromCertificateMessage(body []byte) []byte {
	if len(body) < 3 {
		return nil
	}
	listLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
	list := body[3:]
	if listLen != len(list) || listLen < 3 {
		return nil
	}
	certLen := int(list[0])<<16 | int(list[1])<<8 | int(list[2])
	if certLen == 0 || 3+certLen > len(list) {
		return nil
	}
	der := list[3 : 3+certLen]
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil
	}
	return append([]byte(nil), der...)
}

// observeTLS returns the TLS observation stage. It performs one direct TLS handshake over a
// verified connection, under the probe's context and deadline, with no timer of its own. It sends
// no application data, no ALPN protocol and no credential. It owns conn and closes it on every
// path. clock supplies the instant of capture; production passes time.Now.
//
// Evidence. The certificate tap captures a TLS 1.2 leaf from the wire when the Certificate message
// arrives. The verification callback captures the leaf that crypto/tls verifies, which for TLS 1.3
// is the only source. When both exist they must agree. A disagreement is reported as unavailable.
//
// Stop is true only after evidence exists. A failure before evidence therefore lets the candidate
// loop try the next authorized candidate, inside the same budget.
func observeTLS(clock func() time.Time) handoverFunc {
	return func(ctx context.Context, conn net.Conn, sni string) handoverResult {
		defer func() { _ = conn.Close() }()

		st := &TLSStage{SNI: sni}
		var verified []byte
		var verifiedAt time.Time
		capture := func(raw [][]byte) {
			// The first certificate that the library verifies is the leaf. Later evidence never replaces it.
			if verified == nil && len(raw) > 0 {
				verified = append([]byte(nil), raw[0]...)
				verifiedAt = clock().UTC()
			}
		}
		tap := &certificateTap{Conn: conn, clock: clock}

		tc := tls.Client(tap, probeTLSConfig(sni, capture, &st.ClientCertificateRequested))
		err := tc.HandshakeContext(ctx)
		if v := tc.ConnectionState().Version; v != 0 {
			st.Version = tlsVersionName(v)
		}

		st.Certificate, st.Observation, st.Reason = selectEvidence(tap.leaf, verified, tap.observed, verifiedAt)

		res := handoverResult{TLS: st, Stop: tap.leaf != nil || verified != nil}
		switch {
		case err == nil:
			res.Outcome, res.Reason = OutcomeTLSObserved, "handshake completed; no application data sent"
		case ctx.Err() != nil:
			res.Outcome, res.Reason = contextOutcome(ctx)
		default:
			res.Outcome, res.Reason = OutcomeTLSNegotiationFailure, err.Error()
		}
		if err != nil {
			st.Failure = err.Error()
		}
		return res
	}
}

// selectEvidence chooses the leaf that an observation reports. The wire copy and the verified copy
// describe the same certificate, so when both exist they must agree. A disagreement is reported as
// unavailable, and neither copy is preferred over the other.
func selectEvidence(wire, verified []byte, wireAt, verifiedAt time.Time) (*Certificate, Observation, string) {
	switch {
	case wire != nil && verified != nil && !bytes.Equal(wire, verified):
		return nil, ObservationUnavailable, "the certificate on the wire and the one verified by the TLS library differ"
	case wire != nil:
		return &Certificate{DER: wire, ObservedAt: wireAt}, ObservationCertificate, ""
	case verified != nil:
		return &Certificate{DER: verified, ObservedAt: verifiedAt}, ObservationCertificate, ""
	default:
		return nil, ObservationUnavailable, "no parseable peer certificate was captured before the handshake ended"
	}
}

// probeTLSConfig is the only TLS configuration in this package. It is built for one attempt and
// is never stored, returned or exported. Automatic certificate verification is disabled so that
// invalid evidence is captured rather than hidden by the library. Identity and path are assessed
// separately by later stages, and this configuration never reaches a database or any other
// transport. The client offers no ALPN protocol and presents no certificate.
func probeTLSConfig(sni string, capture func([][]byte), requested *bool) *tls.Config {
	return &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			capture(raw)
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			// The peer asked for a credential. The probe answers with an empty chain, never a key.
			*requested = true
			return &tls.Certificate{}, nil
		},
	}
}

// tlsVersionName names a protocol version as the peer selected it.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("unknown (0x%04x)", v)
	}
}
