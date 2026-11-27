package emsi

// An answerer refuses a wrong session password by
// hanging up after our DAT. FrontDoor 24.01 logs `Password error:
// Expected "fmpass", received "wrongpw"`, ACKs our DAT first and drops
// the line; we used to report "RX phase: carrier lost in RX phase".

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHandshakeCaller_HangupAfterACKedDATNamesThePassword(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.SessionPassword = "wrongpw"
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r" + EMSI_ACK + "\r"))
		time.Sleep(50 * time.Millisecond)
	}()

	err := sess.HandshakeCaller()
	if !errors.Is(err, ErrHangupAfterDAT) {
		t.Fatalf("err = %v, want ErrHangupAfterDAT", err)
	}
	for _, want := range []string{"ACKed our EMSI_DAT", "wrong session password?"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to say %q", err, want)
		}
	}
}

func TestHandshakeCaller_HangupBeforeACKNamesThePassword(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.SessionPassword = "wrongpw"
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		rec.waitFor("**EMSI_DAT", 0, 4*time.Second)
	}()

	err := sess.HandshakeCaller()
	if !errors.Is(err, ErrHangupAfterDAT) {
		t.Fatalf("err = %v, want ErrHangupAfterDAT", err)
	}
	if s := err.Error(); !strings.Contains(s, "without ACKing it") || !strings.Contains(s, "wrong session password?") {
		t.Errorf("err = %q", s)
	}
}

func TestHandshakeCaller_HangupWithoutPasswordAsksAboutOne(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, nil)
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		defer remote.Close()
		_, _ = remote.Write([]byte(EMSI_REQ + "\r"))
		if !rec.waitFor("**EMSI_DAT", 0, 4*time.Second) {
			return
		}
		_, _ = remote.Write([]byte(EMSI_ACK + "\r"))
		time.Sleep(50 * time.Millisecond)
	}()

	err := sess.HandshakeCaller()
	if !errors.Is(err, ErrHangupAfterDAT) {
		t.Fatalf("err = %v, want ErrHangupAfterDAT", err)
	}
	if s := err.Error(); !strings.Contains(s, "does it require a session password?") {
		t.Errorf("err = %q, want the no-password hint", s)
	}
}

// A peer that drops the line before any DAT of ours went out refused
// nothing we sent: no password hint.
func TestHandshakeCaller_HangupBeforeOurDATIsPlainCarrierLoss(t *testing.T) {
	sess, remote, cleanup := setupRoleHandshakeTest(t, func(cfg *Config) {
		cfg.SessionPassword = "wrongpw"
	})
	defer cleanup()
	rec := newTranscriptRecorder(remote)

	go func() {
		rec.waitFor(EMSI_INQ, 0, 4*time.Second)
		remote.Close()
	}()

	err := sess.HandshakeCaller()
	if err == nil {
		t.Fatal("handshake succeeded against a peer that hung up")
	}
	if errors.Is(err, ErrHangupAfterDAT) || strings.Contains(err.Error(), "password") {
		t.Errorf("err = %q, want plain carrier loss", err)
	}
}
