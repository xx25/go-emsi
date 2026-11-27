package emsi

import (
	"bytes"
	"net"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// A peer may send heartbeats for as long as the master deadline allows.
// Each must cost a read, never a stack frame: with a recursion per
// token, a flood overflowed the stack — a fatal error no caller can
// recover from. The stack ceiling is lowered so that a regression fails
// here in a second instead of after a gigabyte.
func TestHeartbeatFloodDoesNotGrowTheStack(t *testing.T) {
	defer debug.SetMaxStack(debug.SetMaxStack(1 << 20))

	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	cfg := DefaultConfig()
	cfg.MasterTimeout = 1500 * time.Millisecond
	cfg.StepTimeout = time.Second
	cfg.FirstStepTimeout = 500 * time.Millisecond
	cfg.CharacterTimeout = 200 * time.Millisecond
	sess := NewSessionWithInfoAndConfig(local, "999:2/0", "TestLocal", "Tester", "Test", cfg)

	go func() {
		flood := bytes.Repeat([]byte(EMSI_HBT+"\r"), 4096)
		for {
			if _, err := remote.Write(flood); err != nil {
				return
			}
		}
	}()
	go func() { // swallow whatever the session sends
		buf := make([]byte, 4096)
		for {
			if _, err := remote.Read(buf); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	err := sess.HandshakeAnswerer()
	if err == nil {
		t.Fatal("a peer that only sends heartbeats must not complete a handshake")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("the flood held the handshake for %v, past the master deadline", elapsed)
	}
}

// The banner text is bounded however much the peer prints.
func TestBannerTextIsBounded(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	go func() {
		line := []byte(strings.Repeat("x", 1023) + "\n")
		for i := 0; i < 256; i++ { // 256 KiB of banner
			if _, err := remote.Write(line); err != nil {
				return
			}
		}
		remote.Close()
	}()

	cr := newCharReader(NewSessionWithInfoAndConfig(local, "999:2/0", "TestLocal", "Tester", "Test", nil))
	for {
		if _, err := cr.getchar(time.Second); err != nil {
			break
		}
	}
	if got := len(cr.getBannerText()); got > maxBanner {
		t.Fatalf("banner grew to %d bytes, over the %d limit", got, maxBanner)
	} else if got < maxBanner/2 {
		t.Fatalf("banner kept only %d bytes; the test did not fill it", got)
	}
}

// The password is hidden in debug output in the form the packet
// carries it, which is escaped.
func TestRedactPasswordHidesTheEscapedForm(t *testing.T) {
	for _, password := range []string{"plain", "ab}cd\\ef", "br[ack]et", "ctl\x01x"} {
		packet := CreateEMSI_DATWithConfig(&EMSIData{
			SystemName: "System", Sysop: "Sysop", Location: "Place",
			Addresses: []string{"999:1/2@testnet"}, Protocols: []string{"ZAP"},
			Password: password,
		}, DefaultConfig())
		redacted := redactPassword(packet, password)
		if strings.Contains(redacted, password) || strings.Contains(redacted, escapeEMSIField(password)) {
			t.Errorf("password %q survives redaction: %q", password, redacted)
		}
		if !strings.Contains(redacted, "***REDACTED***") {
			t.Errorf("password %q: nothing was redacted in %q", password, redacted)
		}
	}
}

// ParseEMSI_DAT is exported: short or headerless input is an error or an
// empty result, never a panic.
func TestParseEMSIDATShortInput(t *testing.T) {
	for _, in := range []string{"", "**EMSI_DAT", "**EMSI_DAT0", "EMSI_DAT", "xx**EMSI_DAT12", "EMSI_DAT000"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("ParseEMSI_DAT(%q) panicked: %v", in, r)
				}
			}()
			_, _ = ParseEMSI_DAT(in)
		}()
	}
	if _, err := ParseEMSI_DAT("**EMSI_DAT00"); err == nil {
		t.Error("a truncated header must be an error")
	}
}

// A NAK draws a resend of our DAT, but only MaxRetries of them: a peer
// flooding NAKs must not make us send a packet for each.
func TestNAKFloodDoesNotAmplify(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()

	cfg := DefaultConfig()
	cfg.MasterTimeout = 1500 * time.Millisecond
	cfg.StepTimeout = time.Second
	cfg.FirstStepTimeout = 500 * time.Millisecond
	cfg.CharacterTimeout = 200 * time.Millisecond
	cfg.RetryDelay = 0
	cfg.MaxRetries = 3
	sess := NewSessionWithInfoAndConfig(local, "999:2/0", "TestLocal", "Tester", "Test", cfg)

	dats := make(chan int, 1)
	go func() { // count the DAT packets the session writes
		var seen []byte
		buf := make([]byte, 65536)
		for {
			n, err := remote.Read(buf)
			seen = append(seen, buf[:n]...)
			if err != nil {
				dats <- bytes.Count(seen, []byte(EMSI_DAT))
				return
			}
		}
	}()
	go func() {
		_, _ = remote.Write([]byte(EMSI_INQ + "\r"))
		flood := bytes.Repeat([]byte(EMSI_NAK+"\r"), 1024)
		for {
			if _, err := remote.Write(flood); err != nil {
				return
			}
		}
	}()

	_ = sess.HandshakeAnswerer()
	local.Close()
	// Our own TX attempts (MaxRetries) plus the capped NAK resends
	// (MaxRetries), with a little slack; uncapped it is tens of thousands.
	if got := <-dats; got > 4*cfg.MaxRetries {
		t.Fatalf("%d DAT packets sent under a NAK flood, want at most %d", got, 4*cfg.MaxRetries)
	}
}
