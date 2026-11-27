package emsi

// Answerers that REQ in bursts, and an answerer that must not mistake a
// caller's duplicates for failures. Each shape below is a capture from
// an interop test zone.

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// TestHandshakeCaller_StaleREQBurstOneDAT is Argus 3.210 (also Radius,
// Taurus) at connect: REQ, REQ, banner, REQ in one burst, then — once our
// DAT arrives — a doubled ACK with no CR between the two and its own DAT.
// The REQs were queued before our DAT went out; answering each with a
// resend put two more DATs and an INQ in front of Argus, which logged
// "Unexpected EMSI sequence". One DAT, one INQ.
func TestHandshakeCaller_StaleREQBurstOneDAT(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.InitialStrategy = "send_inq"
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		if !rec.waitFor(EMSI_INQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_REQ + "\r" + EMSI_REQ + "\rArgus Test Node" + EMSI_REQ + "\r"))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Argus Test Node", "999:1/13")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller: %v", err)
	}
	tr := rec.String()
	if n := strings.Count(tr, "**EMSI_DAT"); n != 1 {
		t.Errorf("caller sent %d EMSI_DAT, want 1", n)
	}
	// The preamble INQ and the one answering the first REQ (FSC-0056
	// step 2; FrontDoor honours only an INQ sent after its REQ).
	if n := strings.Count(tr, EMSI_INQ); n != 2 {
		t.Errorf("caller sent %d EMSI_INQ, want 2 (preamble + answer to REQ)", n)
	}
	if info := sess.GetRemoteInfo(); info == nil || info.SystemName != "Argus Test Node" {
		t.Errorf("remote info = %+v", info)
	}
}

// TestHandshakeCaller_REQPerByteBurstOneDAT is Portal of Power 0.63: it
// sends a REQ for every byte it reads of our DAT's header, ~16 of them,
// and then ACKs. Each used to cost a retry and a resend; six retries were
// gone before the ACK. One DAT.
func TestHandshakeCaller_REQPerByteBurstOneDAT(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		for range 16 {
			_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
			time.Sleep(10 * time.Millisecond)
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Portal System", "999:2/9")))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeCaller(); err != nil {
		t.Fatalf("HandshakeCaller: %v", err)
	}
	if n := strings.Count(rec.String(), "**EMSI_DAT"); n != 1 {
		t.Errorf("caller sent %d EMSI_DAT, want 1", n)
	}
}

// TestHandshakeAnswerer_DuplicateINQNoNAK is FrontDoor calling: INQ twice,
// then its DAT. The second INQ used to cost a retry, and the retry sent
// EMSI_NAK for a DAT that was neither bad nor late.
func TestHandshakeAnswerer_DuplicateINQNoNAK(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("FrontDoor", "999:1/2")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if strings.Contains(rec.String(), EMSI_NAK) {
		t.Error("answerer sent EMSI_NAK for a duplicate INQ")
	}
}

// TestHandshakeAnswerer_RepeatedDATIsNotAnACK: the caller re-sends its DAT
// after we sent ours (it was NAKed, or it is impatient). That DAT is a
// retransmission: ACK it again, but the handshake is not complete until
// the caller ACKs OUR DAT — FrontDoor discarded ours while it was
// transmitting, and we were waiting for ZFILE while it waited for our DAT.
func TestHandshakeAnswerer_RepeatedDATIsNotAnACK(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.StepTimeout = 500 * time.Millisecond
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)
	dat := buildRemoteDATPacket("FrontDoor", "999:1/2")

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(dat))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		first := strings.Index(rec.String(), "**EMSI_DAT")
		_, _ = remote.Write([]byte(dat)) // our DAT is "lost"; the caller's comes again
		// We must resend ours on the step timeout, not stop at the repeat.
		if !rec.waitFor("**EMSI_DAT", first+1, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if n := strings.Count(rec.String(), "**EMSI_DAT"); n != 2 {
		t.Errorf("answerer sent %d EMSI_DAT, want 2 (the lost one and its resend)", n)
	}
}

// TestReadTokenSurvivesATimeoutMidToken: a hold ends on a timeout, and the
// ACK it waited for may be half-way through the line. The partial token is
// kept for the next read.
func TestReadTokenSurvivesATimeoutMidToken(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	s := NewSessionWithInfoAndConfig(local, "999:2/0", "T", "T", "T", DefaultConfig())
	cr := newCharReader(s)

	go func() { _, _ = remote.Write([]byte("**EMSI_AC")) }()
	if tok := cr.readToken(100*time.Millisecond, 50*time.Millisecond, time.Time{}); tok != tokenTimeout {
		t.Fatalf("first read = %s, want timeout", tok)
	}
	go func() { _, _ = remote.Write([]byte("KA490\r")) }()
	if tok := cr.readToken(time.Second, 500*time.Millisecond, time.Time{}); tok != tokenACK {
		t.Fatalf("second read = %s, want ACK", tok)
	}
}

// TestHandshakeAnswerer_CRNudgeSolicitsAtOnce: a caller that nudges with
// bare CRs and then stays silent (qico, bforce) is solicited about a
// second after its CR, not at the end of the 10 s first step.
func TestHandshakeAnswerer_CRNudgeSolicitsAtOnce(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 15 * time.Second
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	var solicited time.Duration
	go func() {
		defer remote.Close()
		start := time.Now()
		_, _ = remote.Write([]byte("\r"))
		if !rec.waitFor(EMSI_REQ, 0, 12*time.Second) {
			return
		}
		solicited = time.Since(start)
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		_, _ = remote.Write([]byte(buildRemoteDATPacket("qico", "999:1/4")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if solicited > 3*time.Second {
		t.Errorf("REQ came %v after the caller's CR; want within ~2 s", solicited)
	}
}

// TestHandshakeAnswerer_NoREQBeforeACRINQ is FrontDoor and InterMail
// calling: "\r \r", then INQ a moment later. A REQ that reached them
// before their INQ made FrontDoor send its DAT twice and InterMail repeat
// INQ forever; the REQ must come after the INQ.
func TestHandshakeAnswerer_NoREQBeforeACRINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 15 * time.Second
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	early := make(chan bool, 1)
	go func() {
		defer remote.Close()
		// The CR lands late in the answerer's one-second read slice, as
		// InterMail's did: a solicit on "slice ended, CR seen" went out
		// 0.1 s after it, ahead of the INQ.
		time.Sleep(900 * time.Millisecond)
		_, _ = remote.Write([]byte("\r \r"))
		time.Sleep(700 * time.Millisecond)
		early <- strings.Contains(rec.String(), EMSI_REQ)
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(buildRemoteDATPacket("InterMail", "999:1/20")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if <-early {
		t.Error("answerer sent EMSI_REQ before the caller's INQ")
	}
}

// TestHandshakeAnswerer_INQFirstCallerOneREQ: a caller that speaks first
// still gets exactly one REQ; the CR after its INQ is not a nudge.
func TestHandshakeAnswerer_INQFirstCallerOneREQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Caller", "999:1/5")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if n := strings.Count(rec.String(), EMSI_REQ); n != 1 {
		t.Errorf("answerer sent %d EMSI_REQ, want 1", n)
	}
}

// TestHandshakeAnswerer_NoREQIntoAFragmentedINQ: a slice that times out
// part-way through the caller's INQ is not a quiet slice. The CR lands
// late in slice 1, the first half of the INQ late in slice 2, the rest
// just after; soliciting at the end of slice 2 put a REQ ahead of the INQ
// (the FrontDoor/InterMail failure).
func TestHandshakeAnswerer_NoREQIntoAFragmentedINQ(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 15 * time.Second
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	early := make(chan bool, 1)
	go func() {
		defer remote.Close()
		time.Sleep(900 * time.Millisecond)
		_, _ = remote.Write([]byte("\r"))
		time.Sleep(1000 * time.Millisecond)
		_, _ = remote.Write([]byte(EMSI_INQ[:9]))
		time.Sleep(200 * time.Millisecond)
		early <- strings.Contains(rec.String(), EMSI_REQ)
		_, _ = remote.Write([]byte(EMSI_INQ[9:] + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(buildRemoteDATPacket("InterMail", "999:1/20")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	if <-early {
		t.Error("answerer sent EMSI_REQ into the caller's half-sent INQ")
	}
}

// TestHandshakeAnswerer_SliceLoopHonoursMasterDeadline: the answerer's
// first-step wait ends at the master deadline, not at the end of the step
// (it used to spin on instant timeouts until then).
func TestHandshakeAnswerer_SliceLoopHonoursMasterDeadline(t *testing.T) {
	sess, _, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 1500 * time.Millisecond
	})
	defer cleanup()

	start := time.Now()
	if err := sess.HandshakeAnswerer(); err == nil {
		t.Fatal("handshake with a silent caller succeeded")
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("handshake gave up after %v; want about the 1.5 s master timeout", d)
	}
}

// TestHandshakeAnswerer_SignsOnForCRWhacker is D'Bridge 4 calling in
// FTS-0001 mode: a CR (or a space) a second, no EMSI, until the called
// system's sign-on; then TSYNC. Without the sign-on it whacked for 30 s
// and hung up.
func TestHandshakeAnswerer_SignsOnForCRWhacker(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 15 * time.Second
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	signedOn := make(chan bool, 1)
	go func() {
		for i := 0; i < 12; i++ {
			whack := "\r"
			if i%4 == 3 {
				whack = " "
			}
			_, _ = remote.Write([]byte(whack))
			if rec.waitFor("\r\r\r\r", 0, 300*time.Millisecond) {
				signedOn <- true
				_, _ = remote.Write([]byte{0xAE})
				return
			}
		}
		signedOn <- false
	}()

	err := sess.HandshakeAnswerer()
	require.True(t, <-signedOn, "no sign-on for a caller whacking CRs")
	var fe *ForeignHandshakeError
	require.True(t, errors.As(err, &fe), "got %v", err)
	assert.True(t, fe.IsTSync())
}

// TestHandshakeAnswerer_SignOnHoldsTheSolicit is Portal of Power: it
// whacks " \r" once a second, goes quiet after our sign-on and sends its
// INQ ~2 s later. A REQ in that gap crossed the INQ, the INQ drew a
// second REQ pair, and Portal never ACKed our DAT. The INQ must arrive
// before any REQ.
func TestHandshakeAnswerer_SignOnHoldsTheSolicit(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.FirstStepTimeout = 10 * time.Second
		cfg.MasterTimeout = 15 * time.Second
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	early := make(chan bool, 1)
	go func() {
		defer remote.Close()
		for i := 0; i < 8; i++ {
			_, _ = remote.Write([]byte(" \r"))
			if rec.waitFor("\r\r\r\r", 0, time.Second) {
				break
			}
		}
		// One more whack, then the pause Portal makes before its INQ: it
		// always holds a whole quiet read slice (any one solicited).
		_, _ = remote.Write([]byte(" \r"))
		time.Sleep(3500 * time.Millisecond)
		early <- strings.Contains(rec.String(), EMSI_REQ)
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		if !rec.waitFor(EMSI_REQ, 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(buildRemoteDATPacket("Portal of Power", "999:1/25")))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		rec.waitFor(EMSI_ACK, 0, 4*time.Second)
	}()

	if err := sess.HandshakeAnswerer(); err != nil {
		t.Fatalf("HandshakeAnswerer: %v", err)
	}
	assert.False(t, <-early, "EMSI_REQ went out before the caller answered our sign-on")
	assert.Equal(t, 1, strings.Count(rec.String(), EMSI_REQ), "one REQ, answering the INQ")
}
