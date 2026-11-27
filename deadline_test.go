package emsi

import (
	"io"
	"net"
	"testing"
	"time"
)

// recordingConn is a minimal net.Conn that records the read and write
// deadlines last set on it and fails reads immediately, so Handshake() runs
// its setup, fails fast (no peer), and returns — exercising the deadline
// cleanup on the exit path.
type recordingConn struct {
	readDeadline  time.Time
	writeDeadline time.Time
}

func (c *recordingConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *recordingConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *recordingConn) Close() error                { return nil }
func (c *recordingConn) LocalAddr() net.Addr         { return fakeAddr{} }
func (c *recordingConn) RemoteAddr() net.Addr        { return fakeAddr{} }

func (c *recordingConn) SetDeadline(t time.Time) error {
	c.readDeadline = t
	c.writeDeadline = t
	return nil
}
func (c *recordingConn) SetReadDeadline(t time.Time) error  { c.readDeadline = t; return nil }
func (c *recordingConn) SetWriteDeadline(t time.Time) error { c.writeDeadline = t; return nil }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "fake" }
func (fakeAddr) String() string  { return "fake" }

// TestHandshakeClearsConnDeadline pins the rule that when EMSI hands the connection to
// the file-transfer phase, it must not leave a stale read or write deadline
// behind. A leftover read deadline made every ZMODEM data-phase read fail
// "i/o timeout" the instant it elapsed; a leftover write deadline is the
// matching hazard on the TCP path. The handshake clears both (read AND write)
// on exit.
func TestHandshakeClearsConnDeadline(t *testing.T) {
	c := &recordingConn{
		// Pre-seed non-zero deadlines, standing in for what EMSI's own
		// per-char getchar / framed sends leave behind mid-handshake.
		readDeadline:  time.Now().Add(5 * time.Second),
		writeDeadline: time.Now().Add(5 * time.Second),
	}

	cfg := DefaultConfig()
	cfg.MasterTimeout = 200 * time.Millisecond
	cfg.CharacterTimeout = 50 * time.Millisecond
	cfg.RetryDelay = 0
	cfg.Protocols = []string{}

	sess := NewSessionWithInfoAndConfig(c, "999:2/0", "Test", "Tester", "Test", cfg)

	// Expected to fail (the conn yields no peer); we only care that the exit
	// path cleared the deadlines.
	_ = sess.Handshake()

	if !c.readDeadline.IsZero() {
		t.Errorf("read deadline not cleared after Handshake: %v", c.readDeadline)
	}
	if !c.writeDeadline.IsZero() {
		t.Errorf("write deadline not cleared after Handshake: %v", c.writeDeadline)
	}
}
