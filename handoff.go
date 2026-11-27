package emsi

// Post-handshake connection handoff: exposes the bytes the EMSI reader
// buffered past the end of the handshake (BufferedInput) and wraps the
// connection so a separate file-transfer phase replays them ahead of the
// live socket (HandoffConn / prefixConn) instead of silently dropping a
// pipelined data-phase preamble.

import (
	"net"
)

// BufferedInput returns a COPY of the bytes the session's private
// bufio.Reader has pulled off the connection but not yet consumed at
// the moment of the call. It is meant to be read once, immediately
// after Handshake() returns, by a transport that is about to hand the
// connection to a separate file-transfer phase.
//
// Why it exists: the per-character EMSI reader fills its 4 KB buffer
// with a single socket Read whenever it runs dry, so it routinely
// reads AHEAD of the last byte the handshake actually needs. When the
// peer pipelines the first bytes of the post-EMSI data phase right
// behind its final EMSI byte — for native ifcico that is the 0xAA 0x55
// sync pair that opens its batch — those bytes land in this buffer
// instead of staying on the socket. A transport that then hands the
// RAW net.Conn to the data phase silently drops them: the data-phase
// reader works off the socket and never sees the sync the peer already
// sent, so it blocks until its own timeout fires. Exposing
// the buffered remainder lets the transport replay it ahead of the
// live socket and keep the stream intact across the handoff.
//
// The result is freshly allocated. bufio.Reader.Peek returns a slice
// that aliases the reader's internal buffer and is invalidated by the
// next read on that reader, so the bytes are copied before returning.
// Returns nil when nothing was buffered (the common case — the peer
// had not yet sent anything past EMSI).
func (s *Session) BufferedInput() []byte {
	if s.reader == nil {
		return nil
	}
	n := s.reader.Buffered()
	if n == 0 {
		return nil
	}
	peeked, err := s.reader.Peek(n)
	if err != nil {
		// Peek(Buffered()) can never short-read — the bytes are
		// already in the buffer — but stay defensive rather than
		// hand back a partial/aliased slice on an unexpected error.
		return nil
	}
	out := make([]byte, len(peeked))
	copy(out, peeked)
	return out
}

// HandoffConn returns the net.Conn the post-EMSI file-transfer phase
// should read from. If the handshake left bytes buffered in the
// session's bufio.Reader — the peer pipelined the start of its data
// phase (a native-ifcico 0xAA 0x55 sync, or a ZMODEM ZRQINIT/ZRINIT
// header) right behind its final EMSI byte — the returned conn replays
// those bytes ahead of the live socket; otherwise the underlying conn
// is returned unchanged.
//
// Every transport that runs an EMSI handshake and then hands the
// connection to a separate data-phase driver must hand off THIS conn,
// not the bare one it built the session on, or the buffered preamble
// is silently dropped and the data phase blocks waiting for bytes the
// peer already sent.
//
// The wrapper embeds net.Conn and overrides only Read, so
// SetDeadline / SetReadDeadline / SetWriteDeadline / Close / LocalAddr /
// RemoteAddr all promote through to the real connection — load-bearing,
// because a data-phase driver that sets read deadlines needs a net.Conn,
// and a bare io.MultiReader would not be one.
func (s *Session) HandoffConn() net.Conn {
	if s.conn == nil {
		return nil
	}
	if prefix := s.BufferedInput(); len(prefix) > 0 {
		return &prefixConn{Conn: s.conn, prefix: prefix}
	}
	return s.conn
}

// prefixConn replays a buffered byte prefix ahead of the live
// connection, then delegates entirely to it. See HandoffConn.
type prefixConn struct {
	net.Conn
	prefix []byte
}

// Read drains the buffered prefix first, one Read at a time, before
// falling through to the embedded conn. Prefix bytes are already in
// memory, so a Read that returns part of them never touches the socket
// or its deadline.
func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
