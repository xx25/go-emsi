package emsi

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestAnswererDetectsForeignOpener pins the answerer's reaction to a
// caller that opens with YOOHOO or TSYNC instead of EMSI: the
// handshake stops at once with *ForeignHandshakeError carrying the
// byte, and HandoffConn replays everything the caller pipelined behind
// it, so a YooHoo or FTS-0001 answerer can take over the line.
func TestAnswererDetectsForeignOpener(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opener byte
		yoohoo bool
		lead   []byte
	}{
		{"yoohoo", 0xF1, true, nil},
		{"tsync", 0xAE, false, nil},
		// BinkleyTerm's caller: XON XON, CR/space nudges, then ^K ("stop
		// output on an Opus") once it has read our banner, then TSYNC.
		{"tsync after BinkleyTerm's nudges", 0xAE, false, []byte{0x11, 0x11, '\r', ' ', '\r', 0x0B}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ours, theirs := net.Pipe()
			defer ours.Close()
			defer theirs.Close()

			cfg := DefaultConfig()
			cfg.InitialStrategy = "wait"
			cfg.FirstStepTimeout = 3 * time.Second
			cfg.StepTimeout = 3 * time.Second
			s := NewSessionWithInfoAndConfig(ours, "999:2/4", "Sys", "Op", "Loc", cfg)

			go func() {
				// A banner-ish CR first (the FTS-0001 WhackCRs shape), then the opener
				// and a pipelined byte behind it.
				_, _ = theirs.Write(append(append([]byte{'\r', ' '}, tc.lead...), tc.opener, 0x05))
			}()

			err := s.HandshakeAnswerer()
			var fe *ForeignHandshakeError
			require.True(t, errors.As(err, &fe), "got %v", err)
			assert.Equal(t, tc.opener, fe.Byte)
			assert.Equal(t, tc.yoohoo, fe.IsYooHoo())
			assert.Equal(t, !tc.yoohoo, fe.IsTSync())

			// The byte after the opener is still available through the handoff.
			hc := s.HandoffConn()
			_ = hc.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			_, rerr := io.ReadFull(hc, one[:])
			require.NoError(t, rerr)
			assert.Equal(t, byte(0x05), one[0])
		})
	}
}

// TestCallerIgnoresForeignBytes: the sniff is the answerer's. A caller
// that reads 0xF1/0xAE (an answerer whose banner has high-bit bytes, or
// a WaZOO answerer's own YOOHOO crossing our INQ) keeps looking for
// EMSI and fails on its ordinary timeout, never with the foreign error;
// PeerSpokeEMSI is then false, which is what lets the transport try the
// next handshake.
func TestCallerIgnoresForeignBytes(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq"
	cfg.FirstStepTimeout = 300 * time.Millisecond
	cfg.StepTimeout = 300 * time.Millisecond
	cfg.MasterTimeout = 2 * time.Second
	s := NewSessionWithInfoAndConfig(ours, "999:2/4.1", "Sys", "Op", "Loc", cfg)

	go func() {
		buf := make([]byte, 256)
		_, _ = theirs.Read(buf) // our INQ
		_, _ = theirs.Write([]byte{0xF1, 0xAE})
		_, _ = io.Copy(io.Discard, theirs)
	}()

	err := s.HandshakeCaller()
	require.Error(t, err)
	var fe *ForeignHandshakeError
	assert.False(t, errors.As(err, &fe), "caller must not raise the foreign error: %v", err)
	assert.False(t, s.PeerSpokeEMSI(), "nothing EMSI came from the peer")
}

// TestPeerSpokeEMSILatches: a peer that sent any EMSI sequence — even
// one that leads nowhere — is an EMSI peer; the latch is set and the
// transport must not escalate to another handshake.
func TestPeerSpokeEMSILatches(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq"
	cfg.FirstStepTimeout = 300 * time.Millisecond
	cfg.StepTimeout = 300 * time.Millisecond
	cfg.MasterTimeout = 2 * time.Second
	s := NewSessionWithInfoAndConfig(ours, "999:2/4.1", "Sys", "Op", "Loc", cfg)

	// net.Pipe is synchronous: drain our side continuously so the
	// caller's INQ writes never block, and send the HBT beside it.
	go func() { _, _ = io.Copy(io.Discard, theirs) }()
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = theirs.Write([]byte("**EMSI_HBTEAEE\r"))
	}()

	err := s.HandshakeCaller()
	require.Error(t, err)
	assert.True(t, s.PeerSpokeEMSI())
}

// TestForeignOpenerOnlyBeforeText: a 0xF1/0xAE after any EMSI token or
// any non-blank byte is noise (a parity-flagged 'q' or '.', a banner
// echo), never a handshake switch.
func TestForeignOpenerOnlyBeforeText(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes []byte
	}{
		{"after text", []byte("Hello\r\n\xF1")},
		{"after an EMSI token", []byte("**EMSI_HBTEAEE\r\xAE")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ours, theirs := net.Pipe()
			defer ours.Close()
			defer theirs.Close()
			cfg := DefaultConfig()
			cfg.InitialStrategy = "wait"
			cfg.FirstStepTimeout = 400 * time.Millisecond
			cfg.StepTimeout = 400 * time.Millisecond
			cfg.MasterTimeout = 3 * time.Second
			s := NewSessionWithInfoAndConfig(ours, "999:2/4", "Sys", "Op", "Loc", cfg)
			go func() { _, _ = theirs.Write(tc.bytes); _, _ = io.Copy(io.Discard, theirs) }()
			err := s.HandshakeAnswerer()
			require.Error(t, err)
			var fe *ForeignHandshakeError
			assert.False(t, errors.As(err, &fe), "no handshake switch after text/EMSI: %v", err)
		})
	}
}

// TestEchoedINQIsNotThePeerSpeaking: a far end that returns every byte
// it is sent (Fido 12's BBS name prompt) hands the caller its own
// EMSI_INQ back. That is not an EMSI peer, and the transport must be
// free to try another handshake.
func TestEchoedINQIsNotThePeerSpeaking(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq"
	cfg.FirstStepTimeout = 300 * time.Millisecond
	cfg.StepTimeout = 300 * time.Millisecond
	cfg.MasterTimeout = 2 * time.Second
	s := NewSessionWithInfoAndConfig(ours, "999:2/4.1", "Sys", "Op", "Loc", cfg)

	go func() { _, _ = io.Copy(io.Discard, theirs) }()
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = theirs.Write([]byte("Your FIRST name: **EMSI_INQC816\r\n"))
	}()

	err := s.HandshakeCaller()
	require.Error(t, err)
	assert.False(t, s.PeerSpokeEMSI(), "an echoed INQ is not the peer speaking EMSI")
}

// TestALineThatEchoesEverythingIsNotAnEMSIPeer: the echo does not stop
// after the first INQ. The caller must not answer its own INQ with a
// REQ — the echo of that REQ read as an answerer soliciting it.
func TestALineThatEchoesEverythingIsNotAnEMSIPeer(t *testing.T) {
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq"
	cfg.FirstStepTimeout = 300 * time.Millisecond
	cfg.StepTimeout = 300 * time.Millisecond
	cfg.MasterTimeout = 3 * time.Second
	s := NewSessionWithInfoAndConfig(ours, "999:2/4.1", "Sys", "Op", "Loc", cfg)

	go func() { _, _ = io.Copy(theirs, theirs) }()

	err := s.HandshakeCaller()
	require.Error(t, err)
	assert.False(t, s.PeerSpokeEMSI(), "our own bytes read back are not the peer speaking EMSI")
}
