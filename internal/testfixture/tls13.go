package testfixture

import (
	"crypto/tls"
	"encoding/binary"
	"net"
)

// TLS 1.3 record content types (RFC 8446 §5.1) that the flight cut reads.
const (
	tls13RecordChangeCipherSpec = 0x14
	tls13RecordApplicationData  = 0x17 // carries every encrypted handshake message after ServerHello
)

// encryptedRecordsBeforeCut is the number of encrypted records that the cut forwards. In the flight
// that Go's TLS 1.3 server writes, the ServerHello is plaintext and is followed by a compatibility
// ChangeCipherSpec. The first encrypted record then carries EncryptedExtensions, and the second
// carries Certificate. CertificateVerify and Finished come after it and are withheld.
const encryptedRecordsBeforeCut = 2

// flightCutter is the server side of a TLS 1.3 flight that stops at its Certificate record. It
// forwards complete records up to and including that record. It withholds the rest without an
// error, so the server keeps waiting for a Finished that never arrives.
type flightCutter struct {
	net.Conn
	encrypted int    // encrypted records forwarded so far
	cut       bool   // the flight has been cut; later bytes are withheld
	pending   []byte // bytes that do not yet form a complete record
}

// Write forwards whole records of the flight and reports every byte as written, so that the
// server never sees a failure that the cut itself caused.
func (c *flightCutter) Write(p []byte) (int, error) {
	if c.cut {
		return len(p), nil
	}
	c.pending = append(c.pending, p...)
	for !c.cut && len(c.pending) >= 5 {
		n := 5 + int(binary.BigEndian.Uint16(c.pending[3:5]))
		if len(c.pending) < n {
			break
		}
		if _, err := c.Conn.Write(c.pending[:n]); err != nil {
			return 0, err
		}
		if c.pending[0] == tls13RecordApplicationData {
			c.encrypted++
			if c.encrypted == encryptedRecordsBeforeCut {
				c.cut = true
			}
		}
		c.pending = c.pending[n:]
	}
	if c.cut {
		c.pending = nil
	}
	return len(p), nil
}

// ServeTLS13Partial serves TLS 1.3 with cert on ln. Its flight stops after the Certificate record,
// so the handshake never completes on the server, and the probe must end the attempt by its own
// deadline or by closing the connection.
func ServeTLS13Partial(ln net.Listener, cert tls.Certificate) *Recording {
	rec := &Recording{}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	go acceptLoop(ln, rec, func(conn net.Conn) {
		tc := tls.Server(&flightCutter{Conn: conn}, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		rec.update(func(s *Seen) { s.Handshakes++ })
	})
	return rec
}
