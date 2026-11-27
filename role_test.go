package emsi

// Handshake-role tests: the FSC-0056 caller/answerer split introduced by
// Config.Role + HandshakeCaller/HandshakeAnswerer.
//
// The load-bearing scenario is the strict answerer (The Brake! 718.a15):
// it solicits with EMSI_REQ, DISCARDS any EMSI_DAT
// that arrives before it has seen the caller's EMSI_INQ, and re-REQs until
// it gives up. Every fake answerer below that "requires INQ" models that
// mailer: it deliberately does not honour our DAT until the INQ shows up,
// so a caller that never answers REQ with INQ fails the whole handshake
// (timeout), not just an ordering assertion.

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// transcriptRecorder continuously drains one side of a net.Pipe (writes
// block until read) while keeping everything received for later ordering
// and counting assertions — unlike drainReader/waitForData, whose
// accumulated view is lost when the wait returns.
type transcriptRecorder struct {
	mu  sync.Mutex
	buf strings.Builder
}

func newTranscriptRecorder(conn net.Conn) *transcriptRecorder {
	r := &transcriptRecorder{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				r.mu.Lock()
				r.buf.Write(buf[:n])
				r.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	return r
}

func (r *transcriptRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// waitFor polls until sub appears at-or-after byte offset, or times out.
func (r *transcriptRecorder) waitFor(sub string, offset int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s := r.String()
		if len(s) > offset && strings.Contains(s[offset:], sub) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// setupRoleHandshakeTest mirrors setupHandshakeTest but takes a config
// mutator and defaults to a real protocol list so the tests can also pin
// that a caller advertises its full preference list (no NCP narrowing).
func setupRoleHandshakeTest(t *testing.T, mutate func(*Config)) (sess *Session, remote net.Conn, cleanup func()) {
	t.Helper()
	local, remote := net.Pipe()

	cfg := DefaultConfig()
	cfg.MasterTimeout = 5 * time.Second
	cfg.StepTimeout = 2 * time.Second
	cfg.FirstStepTimeout = 1 * time.Second
	cfg.CharacterTimeout = 500 * time.Millisecond
	cfg.RetryDelay = 0       // No delay in tests
	cfg.SendINQTwice = false // Single sends for test simplicity
	cfg.SendREQTwice = false
	cfg.Protocols = []string{"ZMO", "ZAP"}
	if mutate != nil {
		mutate(cfg)
	}

	sess = NewSessionWithInfoAndConfig(local, "999:2/0", "TestLocal", "Tester", "Test", cfg)

	cleanup = func() {
		local.Close()
		remote.Close()
	}

	return sess, remote, cleanup
}

func TestRoleResolution(t *testing.T) {
	cases := []struct {
		role, strategy string
		wantCaller     bool
	}{
		// Explicit role always wins over the strategy.
		{RoleCaller, "wait", true},
		{RoleCaller, "send_inq", true},
		{RoleAnswerer, "wait", false},
		{RoleAnswerer, "send_inq", false},
		// Legacy derivation: "wait" is answerer-shaped, every
		// announcing strategy (and the zero value) is caller-shaped.
		{"", "wait", false},
		{"", "send_inq", true},
		{"", "send_cr", true},
		{"", "", true},
	}
	for _, c := range cases {
		s := &Session{config: &Config{Role: c.role, InitialStrategy: c.strategy}}
		if got := s.isCaller(); got != c.wantCaller {
			t.Errorf("isCaller(role=%q, strategy=%q) = %v, want %v",
				c.role, c.strategy, got, c.wantCaller)
		}
	}
}

// TestHandshakeCaller_StrictAnswerer is the Brake!-shape regression test:
// banner + EMSI_REQ, and the DAT is only honoured once our EMSI_INQ has
// been seen. Uses the "wait" preamble deliberately — the REQ→INQ response
// alone (no preamble announce) must complete the handshake.
func TestHandshakeCaller_StrictAnswerer(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// Greet first, then solicit — The Brake! way.
		_, _ = remote.Write([]byte("\r\nStrict Mailer. Mail only. Please hangup.\r\n" + EMSI_REQ + "\r"))

		// Strict: nothing we received counts until the caller's INQ.
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return // no INQ → hang up; Handshake() must then fail
		}
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}

		// Double ACK + our DAT, as observed on the wire.
		_, _ = remote.Write([]byte(EMSI_ACK + "\r" + EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Strict System", "999:3/2")))

		// Wait for the session's ACK of our DAT so the pipe drains.
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed against strict answerer: %v", err)
	}

	tr := rec.String()
	inqIdx := strings.Index(tr, EMSI_INQ)
	datIdx := strings.Index(tr, "**EMSI_DAT")
	if inqIdx == -1 {
		t.Fatal("caller never sent EMSI_INQ")
	}
	if datIdx == -1 {
		t.Fatal("caller never sent EMSI_DAT")
	}
	if inqIdx > datIdx {
		t.Errorf("EMSI_INQ (idx %d) must precede EMSI_DAT (idx %d)", inqIdx, datIdx)
	}

	// Caller must advertise its FULL preference list — the answerer
	// narrowing (which would emit NCP here, remoteInfo being nil when
	// the caller composes) must not fire for a RoleCaller session on
	// the "wait" strategy.
	if !strings.Contains(tr, "ZMO") {
		t.Error("caller DAT does not advertise ZMO — protocols were narrowed")
	}
	if strings.Contains(tr, "NCP") {
		t.Error("caller DAT advertises NCP — answerer narrowing fired for a caller")
	}

	info := sess.GetRemoteInfo()
	if info == nil {
		t.Fatal("remote info is nil")
	}
	if info.SystemName != "Strict System" {
		t.Errorf("SystemName = %q, want %q", info.SystemName, "Strict System")
	}
	if got := sess.GetSelectedProtocol(); got != "ZMO" {
		t.Errorf("selected protocol = %q, want ZMO", got)
	}
}

// TestHandshakeCaller_LostPreambleINQ: the "send_inq" preamble announce
// can be eaten by a noisy line. The Brake!-style answerer here pretends
// it never saw anything before its REQ went out: it discards un-INQ'd
// DATs and re-solicits on a timer, exactly the wedge described above. The caller's bounded TX-phase escalation (one INQ
// on the SECOND solicitation while awaiting ACK) must recover the
// handshake — and must not have fired a redundant INQ on the FIRST REQ,
// which on an intact line would just cross the preamble.
func TestHandshakeCaller_LostPreambleINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.InitialStrategy = "send_inq"
	})
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// Let the preamble INQ land first so the post-mark view is
		// unambiguously "after the loss".
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		mark := len(rec.String())

		_, _ = remote.Write([]byte("\r\nStrict Mailer.\r\n" + EMSI_REQ + "\r"))

		// Re-solicit until an INQ we "can see" (post-mark) arrives,
		// discarding every DAT before that — The Brake!'s ~1.1s REQ
		// timer, sped up for the test.
		deadline := time.Now().Add(4 * time.Second)
		for !rec.waitFor(EMSI_INQ, mark, 200*time.Millisecond) {
			if time.Now().After(deadline) {
				return // never INQ'd → hang up; HandshakeCaller must fail
			}
			_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		}
		inqIdx := mark + strings.Index(rec.String()[mark:], EMSI_INQ)

		// INQ seen: honour the DAT that follows it.
		if !rec.waitFor("**EMSI_DAT", inqIdx, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Recovered System", "999:1/1042")))
		rec.waitFor(EMSI_ACK, inqIdx, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed to recover from lost preamble INQ: %v", err)
	}
	if info := sess.GetRemoteInfo(); info == nil || info.SystemName != "Recovered System" {
		t.Errorf("remote info = %+v, want Recovered System", info)
	}
	// Exactly two INQs total: the (lost) preamble and the one recovery
	// escalation — no per-REQ INQ storm.
	if n := strings.Count(rec.String(), EMSI_INQ); n != 2 {
		t.Errorf("caller sent %d EMSI_INQ, want 2 (preamble + one recovery)", n)
	}
}

// TestHandshakeCaller_DuplicateREQSingleINQ pins the storm latch: a peer
// that double-sends REQ (SendREQTwice is common in the wild) provokes
// exactly ONE response INQ — the initial phase exits on the first REQ,
// and the TX phase answers a repeated REQ with a DAT resend, not more
// INQs.
func TestHandshakeCaller_DuplicateREQSingleINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		_, _ = remote.Write([]byte(EMSI_REQ + "\r" + EMSI_REQ + "\r"))

		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Doubling System", "999:2/400")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed against REQ-doubling peer: %v", err)
	}

	if n := strings.Count(rec.String(), EMSI_INQ); n != 1 {
		t.Errorf("caller sent %d EMSI_INQ, want exactly 1 (storm latch)", n)
	}
}

// TestHandshakeCaller_SilentPeerAnnouncesINQ pins the escalation fix: a
// caller facing a silent peer announces with EMSI_INQ. It must NEVER
// solicit with EMSI_REQ — that claims the answerer role on the wire, and
// two answerers deadlock (the pre-Role "wait"-strategy caller did
// exactly that).
func TestHandshakeCaller_SilentPeerAnnouncesINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil) // "wait": no preamble
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// Stay silent until the caller's timeout escalation speaks.
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))

		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Late System", "999:2/500")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed against silent peer: %v", err)
	}

	if strings.Contains(rec.String(), EMSI_REQ) {
		t.Error("caller sent EMSI_REQ — a caller must never solicit like an answerer")
	}
}

// TestHandshakeCaller_HBTThenSilenceAnnouncesINQ: protocol noise (a
// spec-legal EMSI_HBT keepalive) routes the first read into the retry
// path. A caller that then hears silence must still escalate with the
// INQ announce there — the retry path's timeout used to hard-fail with
// no INQ ever sent.
func TestHandshakeCaller_HBTThenSilenceAnnouncesINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil) // "wait": no preamble
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// One keepalive, then silence until the caller announces.
		_, _ = remote.Write([]byte(EMSI_HBT + "\r"))
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))

		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Keepalive System", "999:2/700")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed after HBT-then-silence: %v", err)
	}
	if strings.Contains(rec.String(), EMSI_REQ) {
		t.Error("caller sent EMSI_REQ — must escalate with INQ, not solicit")
	}
}

// TestHandshakeCaller_REQChurnAfterINQBounded pins the DOCUMENTED
// imprecision of the TX-phase recovery heuristic: a peer that answers a
// successfully delivered INQ with more REQ traffic is wire-
// indistinguishable from one that never saw it, so the escalation fires
// one redundant INQ. The pin is the bound — exactly two INQs total, no
// storm, and the handshake still completes.
func TestHandshakeCaller_REQChurnAfterINQBounded(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))

		// See the response INQ, then churn: two more REQs anyway.
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		inqIdx := strings.Index(rec.String(), EMSI_INQ)
		_, _ = remote.Write([]byte(EMSI_REQ + "\r" + EMSI_REQ + "\r"))

		// The churn provokes the bounded recovery INQ; then settle.
		if !rec.waitFor(EMSI_INQ, inqIdx+1, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Churning System", "999:2/800")))
		rec.waitFor(EMSI_ACK, inqIdx, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller failed against REQ-churning peer: %v", err)
	}
	if n := strings.Count(rec.String(), EMSI_INQ); n != 2 {
		t.Errorf("caller sent %d EMSI_INQ, want exactly 2 (response + one bounded recovery)", n)
	}
}

// TestHandshakeAnswerer_SendINQPreambleSuppressed pins the contract that
// an explicit RoleAnswerer never emits EMSI_INQ, even when a
// contradictory Config pairs it with the "send_inq" preamble strategy.
func TestHandshakeAnswerer_SendINQPreambleSuppressed(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.InitialStrategy = "send_inq" // contradictory on purpose
	})
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// Act as the caller: announce, expect REQ, send DAT.
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Dialing System", "999:2/900")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer failed: %v", err)
	}
	if strings.Contains(rec.String(), EMSI_INQ) {
		t.Error("answerer sent EMSI_INQ — the send_inq preamble must be suppressed for RoleAnswerer")
	}
}

// TestHandshake_LegacySendCR_TimeoutAnnouncesINQ pins the deliberate
// behaviour change on the legacy "send_cr" strategy (YAML-reachable via
// NodeOverride): it derives the CALLER role, so a first-phase timeout
// now escalates with the INQ announce instead of hard-failing.
func TestHandshake_LegacySendCR_TimeoutAnnouncesINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.InitialStrategy = "send_cr"
		cfg.InitialCRTimeout = 300 * time.Millisecond
		cfg.InitialCRInterval = 50 * time.Millisecond
	})
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		// Sit through the CR preamble in silence; answer the INQ
		// escalation like a normal answerer.
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))

		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("CR System", "999:2/1000")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.Handshake(); err != nil {
		t.Fatalf("legacy send_cr Handshake failed: %v", err)
	}
	if !strings.Contains(rec.String(), EMSI_INQ) {
		t.Error("send_cr caller never announced with EMSI_INQ on timeout")
	}
}

// TestHandshake_LegacyWaitDerivation_NoINQOnREQ pins backward
// compatibility: the legacy Handshake() entry on the default "wait"
// strategy derives the ANSWERER role, whose REQ handling is the
// historical DAT-first behaviour with no INQ anywhere. (Only the caller
// role answers REQ with INQ — see the TestHandshakeCaller_* suite.)
func TestHandshake_LegacyWaitDerivation_NoINQOnREQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.Protocols = []string{} // NCP mode, as the original REQFlow test
	})
	defer cleanup()

	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()

		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Legacy System", "999:2/600")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.Handshake(); err != nil {
		t.Fatalf("legacy Handshake failed: %v", err)
	}

	if strings.Contains(rec.String(), EMSI_INQ) {
		t.Error("legacy wait-derived session sent EMSI_INQ — back-compat behaviour changed")
	}
	if sess.GetCompletionReason() != ReasonNCP {
		t.Errorf("completion reason = %s, want NCP", sess.GetCompletionReason())
	}
}
