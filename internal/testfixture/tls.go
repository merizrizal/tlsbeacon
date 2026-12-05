// Package testfixture provides test-only TLS fixtures for the probe tests: certificate
// authorities and leaves generated in memory, and listeners that record what a probe sent.
//
// The package is imported only by tests. Its keys are never written to disk and are never
// product credentials. Callers bind every listener to a loopback address.
package testfixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

// connLifetime bounds the server side of one connection, so that a fixture goroutine cannot
// outlive a test that is still running.
const connLifetime = 10 * time.Second

// CA is a test-only certificate authority. Its key exists only in memory.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewCA generates a self-signed test certificate authority with the given common name.
func NewCA(name string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key}, nil
}

// LeafOptions describes a server leaf certificate. A zero time selects a validity window of
// one hour before to one year after the current time.
type LeafOptions struct {
	DNSNames  []string
	IPs       []net.IP
	NotBefore time.Time
	NotAfter  time.Time
}

// Leaf issues a server leaf signed by ca. The returned certificate holds its key in memory.
func (ca *CA) Leaf(opts LeafOptions) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	notBefore, notAfter := opts.NotBefore, opts.NotAfter
	if notBefore.IsZero() {
		notBefore = now.Add(-time.Hour)
	}
	if notAfter.IsZero() {
		notAfter = now.Add(365 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "leaf.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     opts.DNSNames,
		IPAddresses:  opts.IPs,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Seen is what a listener observed. Counts are per connection.
type Seen struct {
	Accepted    int      // connections accepted
	Handshakes  int      // TLS handshakes that the listener completed
	AppBytes    int64    // application bytes received after a completed TLS handshake
	RawBytes    int64    // bytes received by a raw listener, including any handshake bytes
	ClientCerts int      // non-empty client certificate chains presented
	ALPNOffers  int      // ClientHellos that offered ALPN protocols
	Ended       int      // connections whose serve function returned, normally because the probe closed them
	ServerNames []string // server_name of each ClientHello, "" when the probe sent none
}

// Recording is a live record of one listener. Snapshot is safe for concurrent use.
type Recording struct {
	mu   sync.Mutex
	seen Seen
}

// Snapshot returns a copy of what the listener has observed so far.
func (r *Recording) Snapshot() Seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.seen
	s.ServerNames = append([]string(nil), r.seen.ServerNames...)
	return s
}

func (r *Recording) update(f func(*Seen)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.seen)
}

// TLSOptions selects how a TLS listener behaves.
type TLSOptions struct {
	// MaxVersion is the highest version the listener offers. Zero means TLS 1.3.
	MaxVersion uint16
	// ClientAuth is the listener's client certificate request. The zero value requests none.
	ClientAuth tls.ClientAuthType
}

// ServeTLS serves TLS with cert on ln. After a completed handshake it reads until the peer
// closes the connection, so every application byte that the probe sends is counted.
func ServeTLS(ln net.Listener, cert tls.Certificate, opts TLSOptions) *Recording {
	rec := &Recording{}
	maxVersion := opts.MaxVersion
	if maxVersion == 0 {
		maxVersion = tls.VersionTLS13
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   maxVersion,
		ClientAuth:   opts.ClientAuth,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			rec.update(func(s *Seen) {
				s.ServerNames = append(s.ServerNames, hello.ServerName)
				if len(hello.SupportedProtos) > 0 {
					s.ALPNOffers++
				}
			})
			return nil, nil
		},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				rec.update(func(s *Seen) { s.ClientCerts++ })
			}
			return nil
		},
	}
	go acceptLoop(ln, rec, func(conn net.Conn) {
		tc := tls.Server(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		rec.update(func(s *Seen) { s.Handshakes++ })
		n, _ := io.Copy(io.Discard, tc)
		rec.update(func(s *Seen) { s.AppBytes += n })
	})
	return rec
}

// ServeRaw runs script on each accepted connection. When script returns, the connection is
// read until the peer closes it, and each byte received is counted.
func ServeRaw(ln net.Listener, script func(conn net.Conn) error) *Recording {
	rec := &Recording{}
	go acceptLoop(ln, rec, func(conn net.Conn) {
		if err := script(conn); err != nil {
			return
		}
		n, _ := io.Copy(io.Discard, conn)
		rec.update(func(s *Seen) { s.RawBytes += n })
	})
	return rec
}

func acceptLoop(ln net.Listener, rec *Recording, serve func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		rec.update(func(s *Seen) { s.Accepted++ })
		go func() {
			// Ended counts every connection whose serve function returned, whatever the cause. In these
			// tests a return comes from the probe closing the connection, long before connLifetime.
			defer func() {
				_ = conn.Close()
				rec.update(func(s *Seen) { s.Ended++ })
			}()
			_ = conn.SetDeadline(time.Now().Add(connLifetime))
			serve(conn)
		}()
	}
}

// NonTLSReply writes an HTTP-style reply. The bytes are not a TLS record.
func NonTLSReply(conn net.Conn) error {
	_, err := io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	return err
}

// PartialCertificate writes a TLS 1.2 ServerHello and then the Certificate message for the
// leaf, and nothing after it. A crypto/tls TLS 1.2 client reads the message that follows the
// Certificate before it verifies the leaf, so this script alone does not make that client call
// VerifyPeerCertificate. The probe's capture point for TLS 1.2 is discussed in tls.go.
func PartialCertificate(leaf tls.Certificate) func(conn net.Conn) error {
	return func(conn net.Conn) error {
		_, err := conn.Write(append(serverHelloRecord(tls.VersionTLS12), certificateRecord(leaf.Certificate[0])...))
		return err
	}
}

// PartialCertificateThenAlert writes PartialCertificate and then a fatal handshake_failure alert.
func PartialCertificateThenAlert(leaf tls.Certificate) func(conn net.Conn) error {
	partial := PartialCertificate(leaf)
	return func(conn net.Conn) error {
		if err := partial(conn); err != nil {
			return err
		}
		_, err := conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
		return err
	}
}

// UnsupportedVersion writes a ServerHello that selects TLS 1.1, which the probe does not accept.
func UnsupportedVersion(conn net.Conn) error {
	_, err := conn.Write(serverHelloRecord(tls.VersionTLS11))
	return err
}

// Stall writes nothing. The probe must end the attempt by its own deadline.
func Stall(net.Conn) error { return nil }

// serverHelloRecord encodes a ServerHello record. It selects TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
// a suite the probe offers, and it carries the two extensions that a real server sends with it:
// renegotiation_info (RFC 5746) and extended_master_secret (RFC 7627).
func serverHelloRecord(version uint16) []byte {
	body := binary.BigEndian.AppendUint16(nil, version)
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)
	body = append(body, 0)                             // empty session identifier
	body = binary.BigEndian.AppendUint16(body, 0xC02B) // cipher suite
	body = append(body, 0)                             // null compression
	extensions := []byte{
		0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info, empty
		0x00, 0x17, 0x00, 0x00, // extended_master_secret
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)
	return handshakeRecord(2, body)
}

// certificateRecord encodes a TLS 1.2 Certificate record that carries one DER certificate.
func certificateRecord(der []byte) []byte {
	list := append(uint24(len(der)), der...)
	body := append(uint24(len(list)), list...)
	return handshakeRecord(11, body)
}

func handshakeRecord(msgType byte, body []byte) []byte {
	msg := append([]byte{msgType}, uint24(len(body))...)
	msg = append(msg, body...)
	rec := []byte{0x16, 0x03, 0x03}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(msg)))
	return append(rec, msg...)
}

func uint24(n int) []byte {
	return []byte{byte(n >> 16), byte(n >> 8), byte(n)}
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
