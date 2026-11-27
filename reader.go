package emsi

// EMSI byte-level receive layer: the token vocabulary the handshake FSM
// consumes (emsiToken + the sentinel errors), the charReader single-byte
// I/O layer with line-based carrier detection and banner accumulation, the
// sliding-window EMSI sequence detector (readToken/matchToken), and the
// length-driven EMSI_DAT payload reader. The FSM drivers that consume these
// tokens (Handshake/runTXPhase/runRXPhase) live in session.go.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Token types for the FSM
// ---------------------------------------------------------------------------

// emsiToken represents the type of EMSI sequence detected by readToken.
type emsiToken int

const (
	tokenNone    emsiToken = iota
	tokenINQ               // **EMSI_INQC816
	tokenREQ               // **EMSI_REQA77E
	tokenACK               // **EMSI_ACKA490
	tokenNAK               // **EMSI_NAKEEC3
	tokenCLI               // **EMSI_CLIFA8C
	tokenHBT               // **EMSI_HBTEAEE
	tokenDAT               // **EMSI_DAT (header only; caller must read payload via readEMSI_DAT)
	tokenTimeout           // Step or master timeout expired
	tokenCarrier           // Carrier lost (NO CARRIER / BUSY / etc.)
	tokenError             // I/O or other unrecoverable error
	tokenForeign           // a YOOHOO (0xF1) or TSYNC (0xAE) byte: another handshake's opener
)

func (t emsiToken) String() string {
	switch t {
	case tokenNone:
		return "NONE"
	case tokenINQ:
		return "INQ"
	case tokenREQ:
		return "REQ"
	case tokenACK:
		return "ACK"
	case tokenNAK:
		return "NAK"
	case tokenCLI:
		return "CLI"
	case tokenHBT:
		return "HBT"
	case tokenDAT:
		return "DAT"
	case tokenTimeout:
		return "TIMEOUT"
	case tokenCarrier:
		return "CARRIER"
	case tokenError:
		return "ERROR"
	case tokenForeign:
		return "FOREIGN"
	default:
		return fmt.Sprintf("TOKEN(%d)", int(t))
	}
}

// The openers of the two pre-EMSI handshakes (see charReader.sniffForeign).
const (
	foreignYooHoo byte = 0xF1 // FTS-0006 YOOHOO
	foreignTSync  byte = 0xAE // FTS-0001 TSYNC
)

// Sentinel errors returned by charReader.getchar.
var (
	errCharTimeout = errors.New("character timeout")
	errCarrierLost = errors.New("carrier lost")
)

// ---------------------------------------------------------------------------
// charReader — single-byte I/O layer
// ---------------------------------------------------------------------------

// charReader provides character-at-a-time reading with line-based carrier
// detection and banner text accumulation.
type charReader struct {
	conn    net.Conn
	reader  *bufio.Reader
	banner  strings.Builder // accumulated non-EMSI text
	debug   bool
	dbgFunc func(string, ...any)

	// Line-based carrier detection
	lineBuf     [64]byte
	linePos     int
	carrierLost bool

	// readToken's sliding window. It outlives a single call so a token
	// split across a timeout (a short hold ending mid-"**EMSI_ACKA490")
	// is still matched by the next call; it is cleared on every match.
	window [14]byte
	wpos   int

	// sawCR latches a CR from the peer: a silent caller's wake-up nudge,
	// which the answerer takes as its cue to solicit (runInitialPhase).
	sawCR bool
	// crs counts the peer's CRs: an FTS-0001 caller "whacks" CRs until
	// it sees the called system's sign-on (runInitialPhase).
	crs int
	// nread counts every byte read, so a caller can tell a quiet read
	// from one that timed out part-way through a token.
	nread int64

	// sniffForeign makes readToken stop on the opener of another
	// handshake — FTS-0006's YOOHOO (0xF1) or FTS-0001's TSYNC (0xAE)
	// — and return tokenForeign with the byte in foreignByte. The
	// answerer arms it for the initial phase only: a caller that opens
	// with one of these is not an EMSI caller, and the bytes are not
	// banner text to wait out. Neither byte can appear in a 7-bit EMSI
	// sequence, and a human caller cannot type them.
	sniffForeign bool
	foreignByte  byte
	// sawText latches "a printable or 8-bit byte has arrived" (space, DEL
	// and every C0 control byte — CR, LF, XON, ^K... — do not count). A YooHoo
	// caller's first byte is YOOHOO and an FTS-0001 caller's first after
	// its CR-space nudges is TSYNC (FTS-0006 RS1); a 0xF1 or 0xAE that
	// arrives after other text — a banner echo, a parity-flagged 'q' or
	// '.' — is not an opener and must not switch the handshake.
	sawText bool
	// sawEMSI latches "at least one EMSI sequence was matched". It is
	// how a transport tells a peer that never spoke EMSI (a YooHoo- or
	// FTS-0001-only answerer, a BBS) from one that spoke it and then
	// failed — only the former is worth another handshake.
	sawEMSI bool
	// sawAnswer latches "a sequence other than EMSI_INQ was matched". INQ
	// is the CALLING system's verb: a caller that reads one back is being
	// echoed — Fido 12's BBS prompt returns every byte it is sent
	// ("Your FIRST name: **EMSI_INQC816", measured 2026-11-21) — and an
	// echo proves nothing about the peer.
	sawAnswer bool
	// ignoreINQ drops a matched EMSI_INQ instead of returning it: set
	// for the caller, to whom an INQ can only be its own, echoed.
	ignoreINQ bool
}

// newCharReader creates a charReader for the given session.
func newCharReader(s *Session) *charReader {
	return &charReader{
		conn:    s.conn,
		reader:  s.reader,
		debug:   s.debug,
		dbgFunc: s.dbg,
	}
}

// getchar reads a single byte with the given per-character timeout.
// Returns errCharTimeout on deadline expiry and errCarrierLost if a modem
// disconnect signal was detected on a line boundary.
func (cr *charReader) getchar(timeout time.Duration) (byte, error) {
	if cr.carrierLost {
		return 0, errCarrierLost
	}

	_ = cr.conn.SetReadDeadline(time.Now().Add(timeout))
	b, err := cr.reader.ReadByte()
	if err != nil {
		if isTimeoutError(err) {
			return 0, errCharTimeout
		}
		// EOF / connection reset → treat as carrier lost
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			cr.carrierLost = true
			return 0, errCarrierLost
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			cr.carrierLost = true
			return 0, errCarrierLost
		}
		return 0, err
	}

	cr.nread++
	if b == '\r' {
		cr.sawCR = true
		cr.crs++
	}

	// Feed to carrier detector
	cr.feedCarrierDetect(b)
	if cr.carrierLost {
		return 0, errCarrierLost
	}

	// Accumulate into banner (printable + whitespace only), up to
	// maxBanner: a peer must not be able to grow it for as long as the
	// handshake lasts.
	if (b >= 0x20 || b == '\r' || b == '\n' || b == '\t') && cr.banner.Len() < maxBanner {
		cr.banner.WriteByte(b)
	}

	return b, nil
}

// getcharFiltered reads a single byte, skipping XON (0x11), XOFF (0x13), and
// NUL (0x00) bytes per FSC-0056. These flow-control bytes can appear anywhere
// in the stream and must be transparently stripped before processing.
// Uses a deadline derived from timeout to prevent a stream of only filtered
// bytes from extending past the intended timeout.
func (cr *charReader) getcharFiltered(timeout time.Duration) (byte, error) {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, errCharTimeout
		}
		b, err := cr.getchar(remaining)
		if err != nil {
			return 0, err
		}
		if b == 0x00 || b == 0x11 || b == 0x13 {
			continue
		}
		return b, nil
	}
}

// feedCarrierDetect accumulates bytes into a line buffer and checks complete
// lines for modem disconnect signals. Only matches at line boundaries to avoid
// false positives from banner/EMSI data containing these words mid-line.
func (cr *charReader) feedCarrierDetect(b byte) {
	// Skip flow-control bytes that would corrupt line matching
	if b == 0x00 || b == 0x11 || b == 0x13 {
		return
	}
	if b == '\r' || b == '\n' {
		if cr.linePos > 0 {
			line := strings.TrimSpace(string(cr.lineBuf[:cr.linePos]))
			switch line {
			case "NO CARRIER", "BUSY", "NO DIALTONE", "NO DIAL TONE", "NO ANSWER":
				cr.carrierLost = true
			}
			cr.linePos = 0
		}
		return
	}
	if cr.linePos < len(cr.lineBuf) {
		cr.lineBuf[cr.linePos] = b
		cr.linePos++
	}
}

// maxBanner bounds the banner text kept for one handshake. A real
// banner is a screenful; this is generous.
const maxBanner = 64 << 10

// getBannerText returns the accumulated banner text.
func (cr *charReader) getBannerText() string {
	return cr.banner.String()
}

// isTimeoutError checks whether err is a net timeout.
func isTimeoutError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// readToken — sliding-window EMSI sequence detector
// ---------------------------------------------------------------------------

// emsiTokenDef maps a suffix (after "EMSI_") to a token type plus expected CRC.
type emsiTokenDef struct {
	suffix  string // e.g. "INQ"
	token   emsiToken
	fullCRC string // full 14-char constant including ** prefix, e.g. "**EMSI_INQC816"
}

var fixedTokenDefs = []emsiTokenDef{
	{"INQ", tokenINQ, EMSI_INQ},
	{"REQ", tokenREQ, EMSI_REQ},
	{"ACK", tokenACK, EMSI_ACK},
	{"NAK", tokenNAK, EMSI_NAK},
	{"CLI", tokenCLI, EMSI_CLI},
	{"HBT", tokenHBT, EMSI_HBT},
}

// readToken reads bytes one-at-a-time and uses a sliding window to detect
// EMSI sequences. It respects both the step timeout (overall for this call)
// and the character timeout (per-byte).
//
// For fixed-length tokens (INQ, REQ, ACK, NAK, CLI, HBT) it detects the
// "**EMSI_XXX" or "EMSI_XXX" prefix, then reads the 4 CRC bytes and
// validates (logging a warning on mismatch but still returning the token).
//
// For DAT it detects "**EMSI_DAT" or "EMSI_DAT" and returns tokenDAT
// immediately without consuming the length bytes — the caller must use
// readEMSI_DAT() next.
//
// XON (0x11), XOFF (0x13), and NUL (0x00) are silently stripped via getcharFiltered.
func (cr *charReader) readToken(stepTimeout, charTimeout time.Duration, masterDeadline time.Time) emsiToken {
	deadline := time.Now().Add(stepTimeout)
	if !masterDeadline.IsZero() && masterDeadline.Before(deadline) {
		deadline = masterDeadline
	}

	// Sliding window: we look for "EMSI_" (5 chars) then the 3-char type.
	// The window is big enough for "**EMSI_DAT" (10 chars) or "**EMSI_XXXCCCC" (14 chars).
	// It lives on cr (see charReader.window).
	window := &cr.window

	for {
		if time.Now().After(deadline) {
			return tokenTimeout
		}

		// Cap character timeout at remaining step time
		remaining := time.Until(deadline)
		ct := min(charTimeout, remaining)
		if ct <= 0 {
			return tokenTimeout
		}

		b, err := cr.getcharFiltered(ct)
		if err != nil {
			if errors.Is(err, errCharTimeout) {
				continue // re-check step deadline at top of loop
			}
			if errors.Is(err, errCarrierLost) {
				return tokenCarrier
			}
			return tokenError
		}

		if cr.sniffForeign && !cr.sawEMSI && !cr.sawText && (b == foreignYooHoo || b == foreignTSync) {
			cr.foreignByte = b
			cr.wpos = 0
			return tokenForeign
		}
		// Only printable or 8-bit bytes are text; a C0 control byte is
		// line noise or a mailer's nudge. BinkleyTerm sends ^K (0x0B,
		// "stop output on an Opus") right after reading our banner and
		// then TSYNC; counting it disarmed the sniff and the FTS-0001
		// caller timed out (measured 2026-10-19 in the interop test zone).
		if b > ' ' && b != 0x7F {
			cr.sawText = true
		}

		// High-bit strip for window matching (FSC-0056 §7-bit)
		stripped := b & 0x7F

		// Shift window left and append
		if cr.wpos < len(window) {
			window[cr.wpos] = stripped
			cr.wpos++
		} else {
			copy(window[:], window[1:])
			window[len(window)-1] = stripped
		}

		// Check for "EMSI_" in the window at various positions
		// We look for both "**EMSI_" and bare "EMSI_" for non-compliant mailers
		tok := cr.matchToken(window[:cr.wpos])
		if tok == tokenINQ && cr.ignoreINQ {
			// The caller's own verb read back: an echo. Not answered —
			// answering it with a REQ made the echo of THAT look like
			// an answerer soliciting us.
			cr.wpos = 0
			continue
		}
		if tok != tokenNone {
			cr.wpos = 0
			cr.sawEMSI = true
			if tok != tokenINQ {
				cr.sawAnswer = true
			}
			return tok
		}
	}
}

// matchToken checks the current window for an EMSI sequence.
// Returns tokenNone if nothing matches yet.
// Fixed-length tokens are validated against their expected CRC; mismatches
// are rejected to prevent banner data from driving the FSM.
func (cr *charReader) matchToken(window []byte) emsiToken {
	w := string(window)

	// Look for "EMSI_DAT" with optional "**" prefix (no CRC on header — payload has its own)
	if idx := strings.Index(w, "EMSI_DAT"); idx >= 0 {
		return tokenDAT
	}

	// Look for fixed-length tokens: "EMSI_XXX" (8 chars) optionally preceded by "**"
	for _, def := range fixedTokenDefs {
		target := "EMSI_" + def.suffix // 8 chars
		idx := strings.Index(w, target)
		if idx < 0 {
			continue
		}
		afterPrefix := idx + len(target)
		crcCharsAvail := len(w) - afterPrefix
		if crcCharsAvail >= 4 {
			crcGot := w[afterPrefix : afterPrefix+4]
			crcExpected := def.fullCRC[len(def.fullCRC)-4:]

			if !isHexString(crcGot) {
				// Not valid hex after prefix — not a real EMSI token
				return tokenNone
			}

			if !strings.EqualFold(crcGot, crcExpected) {
				if cr.debug {
					cr.dbgFunc("EMSI: readToken: CRC mismatch for %s: got %q, expected %q",
						def.suffix, crcGot, crcExpected)
				}
				return tokenNone
			}
			return def.token
		}
		// Have the prefix but not all 4 CRC chars yet — wait for more bytes.
		if afterPrefix == len(w) || crcCharsAvail < 4 {
			return tokenNone
		}
	}

	return tokenNone
}

// isHexString returns true if s is non-empty and contains only hex digits.
func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// readEMSI_DAT — length-driven DAT payload reader
// ---------------------------------------------------------------------------

// readEMSI_DAT reads an EMSI_DAT payload after the "EMSI_DAT" header has
// already been detected and consumed by readToken. It reads:
//   - 4 hex chars → payload length
//   - payloadLen bytes (high-bit stripped)
//   - 4 hex chars → CRC
//
// Returns the reconstructed full packet string suitable for ParseEMSI_DAT.
func (cr *charReader) readEMSI_DAT(charTimeout time.Duration, masterDeadline time.Time, acceptFDLen bool) (string, error) {
	// Read 4 hex length chars
	lenHex := make([]byte, 4)
	for i := range 4 {
		ct := charTimeout
		if !masterDeadline.IsZero() {
			remaining := time.Until(masterDeadline)
			if remaining < ct {
				ct = remaining
			}
			if ct <= 0 {
				return "", fmt.Errorf("master timeout reading DAT length")
			}
		}
		b, err := cr.getcharFiltered(ct)
		if err != nil {
			return "", fmt.Errorf("reading DAT length byte %d: %w", i, err)
		}
		lenHex[i] = b & 0x7F
	}

	payloadLen, err := strconv.ParseInt(string(lenHex), 16, 32)
	if err != nil {
		return "", fmt.Errorf("invalid DAT length hex %q: %w", string(lenHex), err)
	}
	if payloadLen < 0 || payloadLen > 8192 {
		return "", fmt.Errorf("DAT length %d out of range", payloadLen)
	}

	// Read exactly payloadLen bytes with high-bit strip
	payload := make([]byte, payloadLen)
	for i := range int(payloadLen) {
		ct := charTimeout
		if !masterDeadline.IsZero() {
			remaining := time.Until(masterDeadline)
			if remaining < ct {
				ct = remaining
			}
			if ct <= 0 {
				return "", fmt.Errorf("master timeout reading DAT payload at byte %d/%d", i, payloadLen)
			}
		}
		b, err := cr.getcharFiltered(ct)
		if err != nil {
			return "", fmt.Errorf("reading DAT payload byte %d/%d: %w", i, payloadLen, err)
		}
		payload[i] = b & 0x7F
	}

	// Read 4 hex CRC chars
	crcHex := make([]byte, 4)
	for i := range 4 {
		ct := charTimeout
		if !masterDeadline.IsZero() {
			remaining := time.Until(masterDeadline)
			if remaining < ct {
				ct = remaining
			}
			if ct <= 0 {
				return "", fmt.Errorf("master timeout reading DAT CRC")
			}
		}
		b, err := cr.getcharFiltered(ct)
		if err != nil {
			return "", fmt.Errorf("reading DAT CRC byte %d: %w", i, err)
		}
		crcHex[i] = b & 0x7F
	}

	remoteCRC, err := strconv.ParseUint(string(crcHex), 16, 16)
	if err != nil {
		return "", fmt.Errorf("invalid DAT CRC hex %q: %w", string(crcHex), err)
	}

	// CRC is computed over "EMSI_DAT" + lenHex + payload (without ** prefix)
	crcData := append([]byte("EMSI_DAT"), lenHex...)
	crcData = append(crcData, payload...)
	localCRC := CalculateCRC16(crcData)

	if uint16(remoteCRC) != localCRC {
		// FrontDoor length bug: last byte is CR, retry with payload[:len-1]
		if acceptFDLen && payloadLen > 0 && payload[payloadLen-1] == '\r' {
			trimmed := payload[:payloadLen-1]
			crcData2 := append([]byte("EMSI_DAT"), lenHex...)
			crcData2 = append(crcData2, trimmed...)
			if CalculateCRC16(crcData2) == uint16(remoteCRC) {
				if cr.debug {
					cr.dbgFunc("EMSI: readEMSI_DAT: FrontDoor length bug workaround applied")
				}
				payload = trimmed
			} else {
				return "", fmt.Errorf("DAT CRC mismatch: local=%04X remote=%04X", localCRC, remoteCRC)
			}
		} else {
			return "", fmt.Errorf("DAT CRC mismatch: local=%04X remote=%04X", localCRC, remoteCRC)
		}
	}

	// Reconstruct full packet for ParseEMSI_DAT
	packet := fmt.Sprintf("**EMSI_DAT%s%s%s", string(lenHex), string(payload), string(crcHex))
	return packet, nil
}
