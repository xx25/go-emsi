package emsi

import (
	"errors"
	"io"
	"net"
)

// ErrHangupAfterDAT matches (errors.Is) a handshake the peer ended by
// dropping the line after our EMSI_DAT went out and before its own
// arrived. The wire says nothing more, so the error never claims a
// cause; it names the likely one.
//
// That is how an EMSI answerer refuses a session password: it reads our
// DAT, ACKs it (FrontDoor does) or not, logs `Password error` and hangs
// up — FSC-0056 has no refusal packet. Reported as the bare transport
// symptom, "RX phase: carrier lost in RX phase" or "TX phase: failed to
// send EMSI_DAT: … broken pipe", it told the operator nothing about the
// password. Other refusals look the same on the
// wire (an unlisted address, a busy or exhausted answerer), hence the
// question mark.
var ErrHangupAfterDAT = errors.New("emsi: peer hung up after our EMSI_DAT")

// HangupAfterDATError is the concrete ErrHangupAfterDAT. Acked: the peer
// ACKed our DAT before it hung up (RX phase); otherwise it never did (TX
// phase). Caller/Password shape the hint: only an answerer judges our
// password, and only a DAT that carried one can have had a wrong one.
type HangupAfterDATError struct {
	Acked    bool
	Caller   bool
	Password bool
	Err      error // the transport error, when a write saw the hangup; may be nil
}

// Error describes the hang-up: before or after the peer ACKed our
// EMSI_DAT.
func (e *HangupAfterDATError) Error() string {
	msg := "carrier lost: the peer hung up after our EMSI_DAT without ACKing it"
	if e.Acked {
		msg = "carrier lost: the peer ACKed our EMSI_DAT, then hung up without sending its own"
	}
	if e.Err != nil {
		msg += " (" + e.Err.Error() + ")"
	}
	switch {
	case !e.Caller:
	case e.Password:
		msg += " — wrong session password?"
	default:
		msg += " — does it require a session password?"
	}
	return msg
}

// Is reports that the error matches ErrHangupAfterDAT, so errors.Is
// works on it.
func (e *HangupAfterDATError) Is(target error) bool { return target == ErrHangupAfterDAT }

// Unwrap returns the transport error that saw the hang-up, or nil.
func (e *HangupAfterDATError) Unwrap() error { return e.Err }

// hangupAfterDAT builds the error for this session's state.
func (s *Session) hangupAfterDAT(acked bool, err error) error {
	return &HangupAfterDATError{Acked: acked, Caller: s.isCaller(), Password: s.datPassword, Err: err}
}

// isHangupWriteErr reports whether a write failed because the peer is
// gone — the same classes getchar reads as carrier loss (EOF, a closed
// or reset connection), and not a write timeout, which is a stall.
func isHangupWriteErr(err error) bool {
	if err == nil || isTimeoutError(err) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}
