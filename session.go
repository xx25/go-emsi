package emsi

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
)

// CompletionReason indicates how the EMSI handshake finished
type CompletionReason string

const (
	ReasonNone     CompletionReason = ""         // Not completed yet
	ReasonComplete CompletionReason = "COMPLETE" // Normal handshake finished
	ReasonNCP      CompletionReason = "NCP"      // No Compatible Protocols (test mode)
	ReasonTimeout  CompletionReason = "TIMEOUT"  // Timed out waiting for response
	ReasonError    CompletionReason = "ERROR"    // Error during handshake
)

// DebugFunc is a callback for routing debug output to an external logger.
type DebugFunc func(format string, args ...any)

// Session represents an EMSI session
type Session struct {
	conn         net.Conn
	reader       *bufio.Reader
	writer       *bufio.Writer
	localAddress string
	systemName   string // Our system name
	sysop        string // Our sysop name
	location     string // Our location
	remoteInfo   *EMSIData
	config       *Config // EMSI configuration (FSC-0056.001 compliant defaults)
	debug        bool
	debugFunc    DebugFunc // Optional external debug logger
	bannerText   string    // Capture full banner text during handshake

	// Completion info
	completionReason CompletionReason
	handshakeTiming  HandshakeTiming

	// Master deadline for the current handshake (set by Handshake())
	masterDeadline time.Time

	// EMSI-II negotiation state (FSC-0088.001)
	emsi2Negotiated  bool   // Both sides presented EII
	selectedProtocol string // Final negotiated protocol

	// Answerer protocol selection (FSC-0056 / FSC-0088). When our DAT is
	// composed AFTER the caller's arrived (the answerer position — every
	// answerer path receives the remote DAT before runTXPhase, and the
	// originator composes with remoteInfo still nil), we select the FIRST
	// caller-listed protocol we support and present exactly that one in our
	// compatibility codes. The choice is recorded here so selectProtocol()
	// resolves to the very protocol we advertised — the wire codes and the
	// driven transfer protocol can never diverge.
	roleAnswerer      bool
	answererSelection string // "" = NCP (no caller-listed protocol we support)

	// inqSent latches "at least one EMSI_INQ went on the wire this
	// handshake" (set by sendEMSI_INQSingle, which every INQ write
	// routes through). It bounds the silent-peer escalation in
	// initialRetry to one announce. The REQ→INQ answer has its own
	// latch, reqAnswered.
	inqSent bool
	// reqAnswered latches "a REQ was answered with INQ". FSC-0056 step 2
	// answers the answerer's REQ with INQ whatever was sent before it:
	// FrontDoor honours only an INQ that follows its own REQ, so a
	// preamble INQ that crossed the REQ does not count. The latch caps a
	// REQ-doubling peer at one response INQ.
	reqAnswered bool
	// signedOn latches the FTS-0001 sign-on sent to a CR-whacking caller.
	signedOn bool

	// datSent latches "an EMSI_DAT of ours went out whole this
	// handshake", datAcked "the peer ACKed it", datPassword "the last
	// one carried a session password". A hangup after datSent is the
	// shape of a refused session (ErrHangupAfterDAT).
	datSent bool
	// nakResends counts the DAT resends a peer's NAKs have drawn in the
	// RX phase of this handshake (capped at MaxRetries).
	nakResends  int
	datAcked    bool
	datPassword bool

	// spoke reads the live answer from the handshake's reader (see
	// PeerSpokeEMSI); nil before a handshake has run.
	spoke func() bool
}

// PeerSpokeEMSI reports whether the peer sent at least one EMSI
// sequence — REQ, DAT, ACK, NAK, CLI or HBT, and INQ when we answer — during the
// handshake. False after a failed handshake means the peer never spoke
// EMSI at all (it answered with a banner, with silence, or with
// another protocol's bytes); that is the one case in which a caller
// configured for automatic handshake selection should try YooHoo or
// FTS-0001 on the same call. A peer that spoke EMSI and then failed is
// an EMSI peer with a problem, and gets no second handshake.
//
// For the CALLER an EMSI_INQ does not count: INQ is the caller's own
// verb, and reading it back means the far end echoes (Fido 12's BBS
// prompt does). The caller does not answer it either (charReader.
// ignoreINQ), so a line that echoes everything returns INQs and nothing
// else.
func (s *Session) PeerSpokeEMSI() bool {
	if s.spoke != nil {
		return s.spoke()
	}
	return false
}

// ForeignHandshakeError reports that the peer opened a different
// handshake instead of EMSI: Byte is 0xF1 (FTS-0006 YOOHOO) or 0xAE
// (FTS-0001 TSYNC). Only the ANSWERER raises it, and only in the
// initial phase, before any EMSI sequence has been exchanged. The byte
// has been consumed; everything after it is still on the connection
// (HandoffConn replays what the reader buffered), so the transport can
// hand the line to that protocol's answerer at once instead of waiting
// the EMSI timeout out and dropping a live caller.
type ForeignHandshakeError struct {
	Byte byte
}

// Error names the handshake the peer opened with.
func (e *ForeignHandshakeError) Error() string {
	switch e.Byte {
	case foreignYooHoo:
		return "peer opened a YooHoo (FTS-0006) handshake, not EMSI"
	case foreignTSync:
		return "peer opened an FTS-0001 (TSYNC) handshake, not EMSI"
	}
	return fmt.Sprintf("peer opened a non-EMSI handshake (0x%02x)", e.Byte)
}

// IsYooHoo reports a YOOHOO opener.
func (e *ForeignHandshakeError) IsYooHoo() bool { return e.Byte == foreignYooHoo }

// IsTSync reports a TSYNC opener.
func (e *ForeignHandshakeError) IsTSync() bool { return e.Byte == foreignTSync }

// HandshakeTiming records timing for each handshake phase
type HandshakeTiming struct {
	InitialPhase time.Duration // Time to get first EMSI response
	DATExchange  time.Duration // Time for DAT packet exchange
	Total        time.Duration // Total handshake time
}

// NewSessionWithInfoAndConfig creates a session on conn for the system
// at localAddress, announcing systemName, sysop and location. A nil cfg
// takes DefaultConfig(); a non-nil one is copied, so later changes to
// the caller's value do not reach the session.
func NewSessionWithInfoAndConfig(conn net.Conn, localAddress, systemName, sysop, location string, cfg *Config) *Session {
	if cfg == nil {
		cfg = DefaultConfig()
	} else {
		cfg = cfg.Copy() // Defensive copy to prevent shared mutation
	}
	return &Session{
		conn:         conn,
		reader:       bufio.NewReader(conn),
		writer:       bufio.NewWriter(conn),
		localAddress: localAddress,
		systemName:   systemName,
		sysop:        sysop,
		location:     location,
		config:       cfg,
		debug:        false,
	}
}

// SetDebug enables debug logging
func (s *Session) SetDebug(debug bool) {
	s.debug = debug
}

// SetDebugFunc sets an external debug logging function.
// When set, debug output is routed through this function instead of
// Config.Logger, so a caller can route EMSI debug output through its
// own logger.
func (s *Session) SetDebugFunc(fn DebugFunc) {
	s.debugFunc = fn
}

// dbg emits a debug message if debug mode is enabled.
// Routes to debugFunc if set, otherwise to s.config.Logger (slog).
// Config.Logger == nil is treated as slog.Default().
func (s *Session) dbg(format string, args ...any) {
	if !s.debug {
		return
	}
	if s.debugFunc != nil {
		s.debugFunc(format, args...)
		return
	}
	logger := s.config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.Debug(fmt.Sprintf(format, args...))
}

// GetCompletionReason returns how the handshake finished
func (s *Session) GetCompletionReason() CompletionReason {
	return s.completionReason
}

// GetHandshakeTiming returns timing information for the handshake phases
func (s *Session) GetHandshakeTiming() HandshakeTiming {
	return s.handshakeTiming
}

// IsEMSI2Mode returns true if EMSI-II mode was negotiated (both sides presented EII)
func (s *Session) IsEMSI2Mode() bool {
	return s.emsi2Negotiated
}

// GetSelectedProtocol returns the negotiated file transfer protocol
func (s *Session) GetSelectedProtocol() string {
	return s.selectedProtocol
}

// negotiateEMSI2 determines if EMSI-II mode is active based on mutual EII flag presence
func (s *Session) negotiateEMSI2() {
	// EMSI-II mode requires both sides to present EII
	if s.config.EnableEMSI2 && s.remoteInfo != nil && s.remoteInfo.HasEII {
		s.emsi2Negotiated = true
		if s.debug {
			s.dbg("EMSI: EMSI-II mode negotiated (both sides presented EII)")
		}
	} else {
		s.emsi2Negotiated = false
		if s.debug {
			if !s.config.EnableEMSI2 {
				s.dbg("EMSI: EMSI-I mode (local EII disabled)")
			} else if s.remoteInfo == nil {
				s.dbg("EMSI: EMSI-I mode (no remote info)")
			} else {
				s.dbg("EMSI: EMSI-I mode (remote did not present EII)")
			}
		}
	}
}

// selectProtocol implements protocol selection per FSC-0056.001 and FSC-0088.001.
// The caller's preference order is authoritative on both sides:
//
//   - As the ANSWERER we already picked the first caller-listed protocol we
//     support when composing our DAT (see sendEMSI_DAT) and advertised exactly
//     that one; the recorded selection is returned so the negotiated protocol
//     always equals the advertised one.
//   - As the CALLER, our own list IS the caller's preference order, so the
//     caller-prefs branch below (our list outer) applies it directly.
func (s *Session) selectProtocol() string {
	if s.roleAnswerer {
		s.selectedProtocol = s.answererSelection
		if s.debug {
			if s.selectedProtocol == "" {
				s.dbg("EMSI: No compatible protocol found (NCP, answerer)")
			} else {
				s.dbg("EMSI: Selected protocol %s (answerer, caller-prefs)", s.selectedProtocol)
			}
		}
		return s.selectedProtocol
	}
	if s.remoteInfo == nil || len(s.remoteInfo.Protocols) == 0 {
		return ""
	}

	// FSC-0088.001: EMSI-II mandates caller-prefs (caller lists in preference order)
	// FSC-0056.001: EMSI-I was ambiguous, but we use caller-prefs as well
	// CallerPrefsMode controls whether we strictly enforce this
	if s.config.CallerPrefsMode || s.emsi2Negotiated {
		// Caller-prefs: use OUR protocol order, find first match in remote's list
		for _, ourProto := range s.config.Protocols {
			for _, theirProto := range s.remoteInfo.Protocols {
				if strings.EqualFold(ourProto, theirProto) {
					s.selectedProtocol = ourProto
					if s.debug {
						s.dbg("EMSI: Selected protocol %s (caller-prefs)", ourProto)
					}
					return ourProto
				}
			}
		}
	} else {
		// Answerer-prefs (legacy EMSI-I): use THEIR protocol order
		for _, theirProto := range s.remoteInfo.Protocols {
			for _, ourProto := range s.config.Protocols {
				if strings.EqualFold(ourProto, theirProto) {
					s.selectedProtocol = ourProto
					if s.debug {
						s.dbg("EMSI: Selected protocol %s (answerer-prefs)", ourProto)
					}
					return ourProto
				}
			}
		}
	}

	if s.debug {
		s.dbg("EMSI: No compatible protocol found (NCP)")
	}
	return "" // NCP - No Compatible Protocol
}

// SetTimeout is a legacy API for backward compatibility.
// Sets MasterTimeout and scales other timeouts proportionally:
// - If timeout > MasterTimeout: scales up all timeouts proportionally
// - If timeout < MasterTimeout: caps all timeouts at the new value
// Used by existing code that expects a single timeout value.
func (s *Session) SetTimeout(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	if s.config == nil {
		s.config = DefaultConfig()
	}

	oldMaster := s.config.MasterTimeout
	if oldMaster <= 0 {
		oldMaster = 60 * time.Second // FSC default
	}

	// Scale factor for proportional adjustment
	scale := float64(timeout) / float64(oldMaster)

	// Scale helper: adjust timeout proportionally, but cap at new master timeout
	scaleTimeout := func(d time.Duration) time.Duration {
		if d <= 0 {
			return timeout
		}
		scaled := time.Duration(float64(d) * scale)
		if scaled > timeout {
			return timeout
		}
		return scaled
	}

	s.config.MasterTimeout = timeout
	s.config.StepTimeout = scaleTimeout(s.config.StepTimeout)
	s.config.FirstStepTimeout = scaleTimeout(s.config.FirstStepTimeout)
	s.config.CharacterTimeout = scaleTimeout(s.config.CharacterTimeout)
	s.config.InitialCRTimeout = scaleTimeout(s.config.InitialCRTimeout)
	s.config.PreventiveINQTimeout = scaleTimeout(s.config.PreventiveINQTimeout)
}

// ---------------------------------------------------------------------------
// FSM handshake phases
// ---------------------------------------------------------------------------

// isCaller resolves which side of the handshake this session plays.
// Config.Role wins when set; empty derives from InitialStrategy for
// backward compatibility with pre-Role consumers ("wait" is the
// answerer's shape, every announcing strategy — "send_inq", "send_cr",
// "" — is caller-shaped). Distinct from the roleAnswerer field, which
// records DAT-COMPOSITION position for protocol narrowing and is set
// only when our DAT is actually composed.
func (s *Session) isCaller() bool {
	switch s.config.Role {
	case RoleCaller:
		return true
	case RoleAnswerer:
		return false
	}
	return s.config.InitialStrategy != "wait"
}

// HandshakeCaller performs the handshake in the calling (originating)
// role: EMSI_REQ from the peer is answered with EMSI_INQ (FSC-0056
// session setup step 2) and silence is escalated with an unsolicited
// INQ — so a spec-strict answerer (The Brake! family) completes
// without per-deployment configuration. InitialStrategy still selects
// the preamble; "send_inq" additionally announces at connect so
// banner-first peers see our INQ without a REQ round-trip.
func (s *Session) HandshakeCaller() error {
	s.config.Role = RoleCaller
	return s.Handshake()
}

// HandshakeAnswerer performs the handshake in the answering role: read
// first, solicit a silent caller with EMSI_REQ, never send INQ.
func (s *Session) HandshakeAnswerer() error {
	s.config.Role = RoleAnswerer
	return s.Handshake()
}

// Handshake performs the EMSI handshake. The side this session plays is
// Config.Role; when unset it is derived from InitialStrategy for
// backward compatibility ("wait" → answerer, anything else → caller).
// New code should call HandshakeCaller / HandshakeAnswerer instead of
// relying on the derivation. Preamble is selected by
// config.InitialStrategy:
//   - "wait": nothing — read first (answerer shape)
//   - "send_cr": Send CRs to wake remote, then wait for EMSI
//   - "send_inq": Immediately send EMSI_INQ (caller announce)
func (s *Session) Handshake() error {
	handshakeStart := time.Now()
	s.completionReason = ReasonNone
	s.nakResends = 0
	masterDeadline := handshakeStart.Add(s.config.MasterTimeout)
	s.masterDeadline = masterDeadline

	// The per-character reads below set read deadlines on s.conn (getchar),
	// and the framed sends set write deadlines. Those belong to the handshake
	// only — the connection is handed straight to the file-transfer driver
	// next. A ZMODEM data phase that runs with RecvTimeout==0 never refreshes
	// the read deadline, so a leftover absolute deadline from here would make
	// every data-phase read fail "i/o timeout" the instant it elapses (and,
	// on a TCP conn, every write fail once the write deadline elapses). Clear
	// both — read and write — on every exit so nothing leaks past the
	// handshake. Harmless on the error paths (the caller abandons the conn).
	defer func() { _ = s.conn.SetDeadline(time.Time{}) }()

	if s.debug {
		s.dbg("EMSI: === Starting EMSI Handshake (FSM) ===")
		s.dbg("EMSI: Strategy: %s, PreventiveINQ: %v", s.config.InitialStrategy, s.config.PreventiveINQ)
		s.dbg("EMSI: Master timeout: %v, Step timeout: %v, Char timeout: %v",
			s.config.MasterTimeout, s.config.StepTimeout, s.config.CharacterTimeout)
		s.dbg("EMSI: Our address: %s", s.localAddress)
	}

	cr := newCharReader(s)

	// --- Phase 1: Initial Contact ---
	// The answerer watches for the opener of another handshake while
	// it waits for the caller's first EMSI sequence (see
	// ForeignHandshakeError); once an EMSI token has arrived the
	// session is EMSI and the watch is off.
	cr.sniffForeign = !s.isCaller()
	cr.ignoreINQ = s.isCaller()
	initialPhaseStart := time.Now()
	initTok, initDAT, err := s.runInitialPhase(cr, masterDeadline)
	cr.sniffForeign = false
	// Read at the END of the handshake (the reader outlives the initial
	// phase): a real sequence that arrives after an echoed INQ counts.
	s.spoke = func() bool {
		if s.isCaller() {
			// Our own EMSI_INQ read back is an echo, not a peer speaking EMSI.
			return cr.sawAnswer
		}
		return cr.sawEMSI
	}
	s.handshakeTiming.InitialPhase = time.Since(initialPhaseStart)

	// Capture banner text for fallback extraction
	s.bannerText = cr.getBannerText()

	if err != nil {
		s.completionReason = ReasonError
		s.handshakeTiming.Total = time.Since(handshakeStart)
		return err
	}

	if s.debug {
		s.dbg("EMSI: Initial phase completed in %v, token=%s", s.handshakeTiming.InitialPhase, initTok)
	}

	datExchangeStart := time.Now()

	// --- Phase 2 & 3: DAT exchange ---
	switch initTok {
	case tokenREQ:
		// Remote wants our DAT first, then we get theirs
		if err := s.runTXPhase(cr, masterDeadline); err != nil {
			s.completionReason = ReasonError
			s.handshakeTiming.Total = time.Since(handshakeStart)
			return fmt.Errorf("TX phase: %w", err)
		}
		if err := s.runRXPhase(cr, masterDeadline, false); err != nil {
			s.completionReason = ReasonError
			s.handshakeTiming.Total = time.Since(handshakeStart)
			return fmt.Errorf("RX phase: %w", err)
		}

	case tokenINQ:
		// Remote sent INQ — we already sent REQ in initial phase
		if err := s.runRXPhase(cr, masterDeadline, true); err != nil {
			s.completionReason = ReasonError
			s.handshakeTiming.Total = time.Since(handshakeStart)
			return fmt.Errorf("RX phase: %w", err)
		}
		if err := s.runTXPhase(cr, masterDeadline); err != nil {
			s.completionReason = ReasonError
			s.handshakeTiming.Total = time.Since(handshakeStart)
			return fmt.Errorf("TX phase: %w", err)
		}

	case tokenDAT:
		// Remote sent DAT directly — FSC-0056.001: ACK before processing
		if err := s.sendEMSI_ACK(); err != nil {
			if s.debug {
				s.dbg("EMSI: WARNING: Failed to send ACK: %v", err)
			}
		}
		if s.config.SendACKTwice {
			_ = s.sendEMSI_ACK()
		}
		info, parseErr := ParseEMSI_DAT(initDAT)
		if parseErr != nil {
			if s.debug {
				s.dbg("EMSI: DAT-first parse failed after ACK: %v (proceeding without remote info)", parseErr)
			}
		} else {
			s.remoteInfo = info
			s.logRemoteInfo()
		}
		// Send our DAT
		if err := s.runTXPhase(cr, masterDeadline); err != nil {
			s.completionReason = ReasonError
			s.handshakeTiming.Total = time.Since(handshakeStart)
			return fmt.Errorf("TX phase: %w", err)
		}

	default:
		// No EMSI token received — try banner extraction fallback
		s.bannerText = cr.getBannerText()
		if software := s.extractSoftwareFromBanner(); software != nil {
			s.remoteInfo = &EMSIData{
				MailerName:    software.Name,
				MailerVersion: software.Version,
				SystemName:    "[Extracted from banner]",
			}
			if software.Platform != "" {
				s.remoteInfo.MailerSerial = software.Platform
			}
			if s.debug {
				s.dbg("EMSI: Extracted software from banner: %s %s", software.Name, software.Version)
			}
		}

		s.completionReason = ReasonTimeout
		s.handshakeTiming.Total = time.Since(handshakeStart)
		bannerText := cr.getBannerText()
		if len(bannerText) > 0 {
			preview := formatResponsePreview(bannerText, 200)
			return fmt.Errorf("no EMSI token received\nReceived %d bytes: %s", len(bannerText), preview)
		}
		return fmt.Errorf("no EMSI token received (timeout)")
	}

	// Record timing
	s.handshakeTiming.DATExchange = time.Since(datExchangeStart)
	s.handshakeTiming.Total = time.Since(handshakeStart)

	// Capture final banner text
	s.bannerText = cr.getBannerText()

	// EMSI-II negotiation (FSC-0088.001)
	s.negotiateEMSI2()
	s.selectProtocol()

	// Determine completion reason based on protocol negotiation
	if len(s.config.Protocols) == 0 {
		s.completionReason = ReasonNCP // No Compatible Protocols (test mode)
	} else if s.selectedProtocol == "" && len(s.config.Protocols) > 0 {
		s.completionReason = ReasonNCP
	} else {
		s.completionReason = ReasonComplete
	}

	if s.debug {
		s.dbg("EMSI: === Handshake Complete (%s) ===", s.completionReason)
		s.dbg("EMSI: Timing: Initial=%v, DATExchange=%v, Total=%v",
			s.handshakeTiming.InitialPhase, s.handshakeTiming.DATExchange, s.handshakeTiming.Total)
	}

	return nil
}

// signOnForWhacker answers an FTS-0001 caller that keeps "whacking" CRs
// (FTS-0001 S2: "<cr> <sp> <cr> <sp>" until "?? <cr>s received") with
// the called system's sign-on, R1's "signon with <cr>s". D'Bridge 4 in
// FTS-0001 mode whacks a CR a second for 30 s and hangs up: our REQ
// lines' two CRs never satisfied it, four bare CRs did (measured
// 2026-10-19). Only after three CRs with no text: FrontDoor and InterMail
// send "\r \r" and their INQ at once, and keep the shape they were
// measured on.
//
// After a sign-on the quiet-slice solicit is off: the caller answers the
// sign-on (D'Bridge with TSYNC, Portal of Power with its INQ, each about
// 2-4 s later and after a pause), and a REQ sent into that pause crossed
// Portal's INQ, drew a second REQ pair, and Portal never ACKed our DAT
// (measured 2026-10-19, 4 calls in 5) — FrontDoor's and InterMail's
// crossing below. A caller that never answers gets the REQ at the end of
// the step, as every continuous whacker did before the sign-on.
func (s *Session) signOnForWhacker(cr *charReader) error {
	if s.signedOn || cr.crs < 3 || cr.sawText {
		return nil
	}
	s.signedOn = true
	if s.debug {
		s.dbg("EMSI: caller whacks CRs with no EMSI; sending an FTS-0001 sign-on")
	}
	_ = s.conn.SetWriteDeadline(s.writeDeadline())
	if _, err := s.writer.WriteString("\r\r\r\r"); err != nil {
		return err
	}
	return s.writer.Flush()
}

// runInitialPhase implements Phase 1: Initial Contact.
// Returns the token that ended the phase plus any DAT packet data.
func (s *Session) runInitialPhase(cr *charReader, masterDeadline time.Time) (emsiToken, string, error) {
	// Execute strategy-specific preamble
	switch s.config.InitialStrategy {
	case "send_cr":
		if err := s.initialSendCRs(cr, masterDeadline); err != nil {
			return tokenError, "", err
		}
	case "send_inq":
		// The INQ announce is the CALLING system's verb (FSC-0056);
		// an explicit RoleAnswerer never emits it whatever the
		// preamble strategy says — HandshakeAnswerer's contract wins
		// over a contradictory Config. (Strategy-derived sessions are
		// unaffected: "send_inq" with no Role derives the caller.)
		if s.isCaller() {
			if err := s.sendEMSI_INQ(); err != nil {
				return tokenError, "", fmt.Errorf("send_inq strategy: failed to send INQ: %w", err)
			}
		} else if s.debug {
			s.dbg("EMSI: Suppressing send_inq preamble for answerer role")
		}
	}
	// "wait" strategy: read first; a silent caller is solicited with
	// EMSI_REQ in the timeout branch below.

	// First read attempt uses FirstStepTimeout
	stepTimeout := s.config.FirstStepTimeout
	if stepTimeout <= 0 {
		stepTimeout = s.config.StepTimeout
	}

	var tok emsiToken
	if s.isCaller() || s.config.PreventiveINQ {
		tok = cr.readToken(stepTimeout, s.config.CharacterTimeout, masterDeadline)
	} else {
		// Answerer: read in one-second slices. A caller that sent a CR and
		// then stayed quiet for a whole further slice is waiting for our
		// REQ — qico and bforce nudge with bare CRs and send nothing else —
		// so solicit then, not at the end of the 10 s step. The quiet slice
		// is the point: FrontDoor and InterMail send "\r \r" and their INQ
		// right after it, and each fails on a REQ that reaches it BEFORE
		// that INQ (FrontDoor sends its DAT twice; InterMail ignores the
		// REQ and repeats INQ). Their INQ matches first and takes the
		// ordinary INQ→REQ path. "Quiet" means no byte at all: a slice
		// that ends part-way through an INQ is not quiet.
		deadline := time.Now().Add(stepTimeout)
		if !masterDeadline.IsZero() && masterDeadline.Before(deadline) {
			deadline = masterDeadline
		}
		crArmed := false // a CR has arrived, and the slice since was not yet quiet
		for {
			n0 := cr.nread
			tok = cr.readToken(min(time.Second, time.Until(deadline)), s.config.CharacterTimeout, masterDeadline)
			if tok != tokenTimeout || !time.Now().Before(deadline) {
				break
			}
			if crArmed && cr.nread == n0 && !s.signedOn {
				break
			}
			crArmed = cr.sawCR
			if err := s.signOnForWhacker(cr); err != nil {
				return tokenError, "", err
			}
		}
	}

	if tok == tokenForeign {
		return tokenForeign, "", &ForeignHandshakeError{Byte: cr.foreignByte}
	}

	if tok == tokenDAT {
		// Read the full DAT packet
		dat, err := cr.readEMSI_DAT(s.config.CharacterTimeout, masterDeadline, s.config.AcceptFDLenWithCR)
		if err != nil {
			if s.debug {
				s.dbg("EMSI: Initial phase: DAT header detected but read failed: %v", err)
			}
			// Fall through to retry/preventive INQ logic
			tok = tokenTimeout
		} else {
			return tokenDAT, dat, nil
		}
	}

	// Handle INQ: send REQ in response, then return INQ so Handshake knows the flow
	if tok == tokenINQ {
		if s.debug {
			s.dbg("EMSI: Received INQ, sending REQ")
		}
		if err := s.sendEMSI_REQ(); err != nil {
			return tokenError, "", fmt.Errorf("failed to send REQ after INQ: %w", err)
		}
		return tokenINQ, "", nil
	}

	// REQ = the answerer soliciting the caller (FSC-0056 session setup
	// step 2: "if received, transmit EMSI_INQ and attempt to handshake
	// immediately"). The caller answers with a single INQ and proceeds
	// straight to the TX phase — verified against The Brake! 718.a15,
	// which discards an unsolicited DAT and re-REQs forever if the INQ
	// never comes, and FrontDoor, which takes a DAT only after an INQ
	// sent AFTER its REQ (a preamble INQ that crossed the REQ does not
	// count). The reqAnswered latch caps a
	// REQ-doubling peer at one response INQ. Answerer role (REQ-on-REQ
	// is a collision / stale peer): keep the historical DAT-first
	// behaviour, no INQ.
	if tok == tokenREQ {
		if s.isCaller() && !s.reqAnswered {
			s.reqAnswered = true
			if s.debug {
				s.dbg("EMSI: Received REQ (caller), answering with INQ")
			}
			if err := s.sendEMSI_INQSingle(); err != nil {
				return tokenError, "", fmt.Errorf("failed to send INQ answering REQ: %w", err)
			}
		}
		return tok, "", nil
	}

	// ACK/NAK/CLI are noise during initial phase (stale from previous session
	// or non-compliant mailer). Treat like HBT: retry with step timeout.
	// HBT = keepalive, also restart step timer.
	if tok == tokenHBT || tok == tokenACK || tok == tokenNAK || tok == tokenCLI {
		if s.debug && tok != tokenHBT {
			s.dbg("EMSI: Initial phase: ignoring unexpected %s, retrying", tok)
		}
		return s.initialRetry(cr, masterDeadline, s.config.StepTimeout)
	}

	// Timeout or carrier with no EMSI — try PreventiveINQ if enabled
	if tok == tokenCarrier {
		return tokenCarrier, "", fmt.Errorf("carrier lost during initial phase")
	}
	if tok == tokenError {
		return tokenError, "", fmt.Errorf("I/O error during initial phase")
	}

	// tokenTimeout — no EMSI token inside the first step window.
	//
	// Caller: escalate with an unsolicited EMSI_INQ announce (FSC-0056
	// session setup step 3 — the calling side never solicits with REQ;
	// a caller that REQs a silent peer claims the answerer role on the
	// wire, and two answerers deadlock). PreventiveINQ keeps its legacy
	// meaning: force the same escalation regardless of role.
	if s.isCaller() || s.config.PreventiveINQ {
		if s.debug {
			s.dbg("EMSI: Initial phase timeout, sending INQ")
		}
		if err := s.sendEMSI_INQ(); err != nil {
			return tokenError, "", fmt.Errorf("failed to send INQ: %w", err)
		}

		// Second attempt — use PreventiveINQTimeout if set, otherwise StepTimeout
		retryTimeout := s.config.StepTimeout
		if s.config.PreventiveINQ && s.config.PreventiveINQTimeout > 0 {
			retryTimeout = s.config.PreventiveINQTimeout
		}
		return s.initialRetry(cr, masterDeadline, retryTimeout)
	}

	// Answerer solicitation (FSC-0056): a caller that sent no EMSI token
	// — only CRs (reached as soon as one arrives, above) or nothing through
	// the first step window — is waiting for the ANSWERING side to speak
	// first. The classic ifcico-lineage callers (qico 0.59.1, bforce 0.27)
	// and FrontDoor nudge the line with
	// bare CRs and send nothing until they see the answerer's EMSI_REQ.
	// Solicit with REQ and read again. Deliberately NOT sent as a preamble:
	// a caller that speaks first (a go-emsi caller sends INQ immediately)
	// would cross its INQ with a preamble REQ and see TWO REQs — the second
	// re-triggering a DAT resend after the answerer already finished.
	if s.debug {
		s.dbg("EMSI: Initial phase silent (answerer), sending solicit REQ")
	}
	if err := s.sendEMSI_REQ(); err != nil {
		return tokenError, "", fmt.Errorf("failed to send solicit REQ: %w", err)
	}
	return s.initialRetry(cr, masterDeadline, s.config.StepTimeout)
}

// initialRetry reads another token after sending INQ or receiving HBT.
// It is a loop, not a recursion: a peer may send any number of
// heartbeats before the master deadline, and each one must cost a read,
// never a stack frame.
func (s *Session) initialRetry(cr *charReader, masterDeadline time.Time, stepTimeout time.Duration) (emsiToken, string, error) {
	for {
		tok, data, again, err := s.initialRetryStep(cr, masterDeadline, &stepTimeout)
		if !again {
			return tok, data, err
		}
	}
}

// initialRetryStep is one read of initialRetry. again reports that the
// read was a heartbeat, or a silence the caller answered with its INQ,
// and another read is due; stepTimeout is updated for that read.
func (s *Session) initialRetryStep(cr *charReader, masterDeadline time.Time, stepTimeout *time.Duration) (tok emsiToken, data string, again bool, err error) {
	tok = cr.readToken(*stepTimeout, s.config.CharacterTimeout, masterDeadline)

	if tok == tokenForeign {
		return tokenForeign, "", false, &ForeignHandshakeError{Byte: cr.foreignByte}
	}
	if tok == tokenDAT {
		dat, err := cr.readEMSI_DAT(s.config.CharacterTimeout, masterDeadline, s.config.AcceptFDLenWithCR)
		if err != nil {
			return tokenTimeout, "", false, fmt.Errorf("incomplete DAT in initial retry: %w", err)
		}
		return tokenDAT, dat, false, nil
	}
	if tok == tokenINQ {
		if s.debug {
			s.dbg("EMSI: Received INQ in retry, sending REQ")
		}
		if err := s.sendEMSI_REQ(); err != nil {
			return tokenError, "", false, fmt.Errorf("failed to send REQ: %w", err)
		}
		return tokenINQ, "", false, nil
	}
	if tok == tokenREQ {
		// Same caller rule as runInitialPhase's REQ branch (FSC-0056
		// step 2/4): answer the solicitation with a single INQ, then
		// hand back to Handshake for the TX phase. Same latch.
		if s.isCaller() && !s.reqAnswered {
			s.reqAnswered = true
			if s.debug {
				s.dbg("EMSI: Received REQ in retry (caller), answering with INQ")
			}
			if err := s.sendEMSI_INQSingle(); err != nil {
				return tokenError, "", false, fmt.Errorf("failed to send INQ answering REQ: %w", err)
			}
		}
		return tokenREQ, "", false, nil
	}
	if tok == tokenHBT {
		// HBT again — restart, but check master deadline
		if time.Now().After(masterDeadline) {
			return tokenTimeout, "", false, fmt.Errorf("master timeout after HBT in initial phase")
		}
		return tokenHBT, "", true, nil
	}
	if tok == tokenCarrier {
		return tokenCarrier, "", false, fmt.Errorf("carrier lost during initial phase")
	}
	if tok == tokenTimeout {
		// Same caller escalation as runInitialPhase's timeout branch.
		// The first read can be routed here by protocol noise (HBT /
		// stale ACK / NAK / CLI) instead of timing out directly, and a
		// caller that then hears silence must still announce itself —
		// without this, one spec-legal HBT followed by silence
		// hard-failed the handshake with no INQ ever sent. The inqSent
		// latch bounds the escalation to once per handshake (the
		// announce sets it), so this cannot repeat.
		if (s.isCaller() || s.config.PreventiveINQ) && !s.inqSent {
			if s.debug {
				s.dbg("EMSI: Initial retry timeout, escalating with INQ")
			}
			if err := s.sendEMSI_INQ(); err != nil {
				return tokenError, "", false, fmt.Errorf("failed to send INQ: %w", err)
			}
			retryTimeout := *stepTimeout
			if s.config.PreventiveINQ && s.config.PreventiveINQTimeout > 0 {
				retryTimeout = s.config.PreventiveINQTimeout
			}
			*stepTimeout = retryTimeout
			return tokenTimeout, "", true, nil
		}
		return tokenTimeout, "", false, fmt.Errorf("timeout in initial phase retry")
	}
	return tok, "", false, fmt.Errorf("unexpected token %s in initial phase", tok)
}

// initialSendCRs sends CRs at InitialCRInterval to wake a remote BBS.
func (s *Session) initialSendCRs(cr *charReader, masterDeadline time.Time) error {
	if s.debug {
		s.dbg("EMSI: Strategy=send_cr: Sending CRs to trigger remote EMSI...")
	}

	deadline := time.Now().Add(s.config.InitialCRTimeout)
	if masterDeadline.Before(deadline) {
		deadline = masterDeadline
	}

	for time.Now().Before(deadline) {
		_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := s.writer.WriteString("\r"); err != nil {
			return fmt.Errorf("failed to send CR: %w", err)
		}
		if err := s.writer.Flush(); err != nil {
			return fmt.Errorf("failed to flush CR: %w", err)
		}

		time.Sleep(s.config.InitialCRInterval)

		// Check if we have data available
		_ = s.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := cr.reader.Peek(1); err == nil {
			if s.debug {
				s.dbg("EMSI: Strategy=send_cr: Got initial data from remote")
			}
			break
		}
	}
	return nil
}

// runTXPhase implements Phase 2: Send our EMSI_DAT and wait for ACK.
func (s *Session) runTXPhase(cr *charReader, masterDeadline time.Time) error {
	maxRetries := s.config.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 6
	}

	// Lost-INQ recovery bookkeeping — see the tokenREQ case below.
	reqSeen := 0
	recoveryINQSent := false
	// reqResend: the previous attempt ended because a REQ hold expired,
	// not on a NAK or a step timeout — resend at once, no RetryDelay.
	reqResend := false

	for retry := 0; retry < maxRetries; retry++ {
		if time.Now().After(masterDeadline) {
			return fmt.Errorf("master timeout in TX phase")
		}
		if retry > 0 && !reqResend && s.config.RetryDelay > 0 {
			time.Sleep(s.config.RetryDelay)
		}
		// A REQ still arriving after a hold is evidence the peer never
		// saw any INQ of ours — the lost-preamble case against a
		// Brake!-strict answerer that discards un-INQ'd DATs and re-REQs
		// forever. Escalate ONCE with a single INQ ahead of the resend.
		// This is a bounded interop extension, not spec behaviour, and
		// the signal is KNOWINGLY imprecise: no wire-observable rule can
		// distinguish "peer never saw my INQ" from "peer answers a seen
		// INQ with more REQs", so against a REQ-churning peer this fires
		// one redundant INQ (pinned by the REQ-churn regression test).
		if reqResend && s.isCaller() && reqSeen >= 2 && !recoveryINQSent {
			recoveryINQSent = true
			if s.debug {
				s.dbg("EMSI: TX: Repeated REQ, escalating with INQ before resend")
			}
			if err := s.sendEMSI_INQSingle(); err != nil {
				return fmt.Errorf("failed to send recovery INQ: %w", err)
			}
		}
		reqResend = false

		if s.debug {
			s.dbg("EMSI: TX: Sending EMSI_DAT (attempt %d/%d)", retry+1, maxRetries)
		}
		if err := s.sendEMSI_DAT(); err != nil {
			if s.datSent && isHangupWriteErr(err) {
				// A resend that cannot be written: the peer read the
				// DAT we sent before and dropped the line.
				return s.hangupAfterDAT(false, err)
			}
			return fmt.Errorf("failed to send EMSI_DAT: %w", err)
		}

		done, err := s.txAwaitACK(cr, masterDeadline, &reqSeen, &reqResend)
		if done || err != nil {
			return err
		}
	}

	return fmt.Errorf("TX phase: max retries (%d) exceeded", maxRetries)
}

// txREQHold is how long a REQ received while awaiting our ACK is held
// before it is taken as "resend": FSC-0056 step 2B sends a REQ back to
// waiting. Every REQ inside the hold is the same event. Answerers REQ in
// bursts — Argus/Radius/Taurus queue three at connect, Portal of Power
// sends one per byte while it reads our DAT's header (~16), FrontDoor a
// handful — and a resend per REQ put a second DAT in front of their ACK
// (the peer logs "Unexpected EMSI sequence") or used up every retry. The
// hold ENDS rather than slides, so a peer that re-REQs on a timer (The
// Brake!, ~1.1 s) still gets its resend.
const txREQHold = 2 * time.Second

// txAwaitACK reads the answer to the DAT just sent. done=true ends the TX
// phase (with err). done=false retries; *reqResend says whether a REQ
// hold (rather than a NAK or a step timeout) caused it.
func (s *Session) txAwaitACK(cr *charReader, masterDeadline time.Time, reqSeen *int, reqResend *bool) (done bool, err error) {
	hold := min(txREQHold, s.config.StepTimeout)
	var holdUntil time.Time // zero: no REQ pending
	for {
		timeout := s.config.StepTimeout
		if !holdUntil.IsZero() {
			timeout = time.Until(holdUntil)
			if timeout <= 0 {
				*reqResend = true
				return false, nil
			}
		}
		// HBT restarts the step timer (FSC-0056): each read has its own.
		switch tok := cr.readToken(timeout, s.config.CharacterTimeout, masterDeadline); tok {
		case tokenHBT:
			if s.debug {
				s.dbg("EMSI: TX: Received HBT, restarting step timer")
			}

		case tokenACK:
			if s.debug {
				s.dbg("EMSI: TX: Received ACK")
			}
			s.datAcked = true
			return true, nil

		case tokenNAK:
			if s.debug {
				s.dbg("EMSI: TX: Received NAK, retrying")
			}
			return false, nil

		case tokenREQ:
			*reqSeen++
			if holdUntil.IsZero() {
				holdUntil = time.Now().Add(hold)
			}
			if s.debug {
				s.dbg("EMSI: TX: Received REQ, holding for the ACK")
			}

		case tokenINQ:
			if s.debug {
				s.dbg("EMSI: TX: Received INQ, remote restarting")
			}
			return false, nil

		case tokenDAT:
			// Remote sent DAT before ACKing ours
			dat, rerr := cr.readEMSI_DAT(s.config.CharacterTimeout, masterDeadline, s.config.AcceptFDLenWithCR)
			if rerr != nil {
				if s.debug {
					s.dbg("EMSI: TX: Received DAT but read failed: %v", rerr)
				}
				return false, nil
			}
			// FSC-0056.001: send ACK before processing
			if ackErr := s.sendEMSI_ACK(); ackErr != nil {
				if s.debug {
					s.dbg("EMSI: TX: WARNING: Failed to send ACK: %v", ackErr)
				}
			}
			if s.config.SendACKTwice {
				_ = s.sendEMSI_ACK()
			}
			if s.remoteInfo != nil {
				// We already hold the peer's DAT (the answerer's TX phase
				// runs after its RX): this one is a retransmission, not the
				// caller's DAT arriving ahead of an ACK. ACKed again above;
				// the ACK of OURS is still owed, so keep waiting for it.
				if s.debug {
					s.dbg("EMSI: TX: Repeated remote DAT re-ACKed, still awaiting our ACK")
				}
				continue
			}
			info, parseErr := ParseEMSI_DAT(dat)
			if parseErr != nil {
				if s.debug {
					s.dbg("EMSI: TX: DAT parse failed after ACK: %v (proceeding)", parseErr)
				}
			} else {
				s.remoteInfo = info
				s.logRemoteInfo()
			}
			return true, nil

		case tokenTimeout:
			if !holdUntil.IsZero() {
				*reqResend = true
			} else if s.debug {
				s.dbg("EMSI: TX: Step timeout, retrying")
			}
			return false, nil

		case tokenCarrier:
			if s.datSent {
				return true, s.hangupAfterDAT(false, nil)
			}
			return true, fmt.Errorf("carrier lost in TX phase")

		default:
			if s.debug {
				s.dbg("EMSI: TX: Unexpected token %s", tok)
			}
			return false, nil
		}
	}
}

// runRXPhase implements Phase 3: Receive remote's EMSI_DAT.
// reqAlreadySent indicates whether REQ was already sent (e.g. in initial phase
// after receiving INQ), preventing a redundant REQ on the first try.
func (s *Session) runRXPhase(cr *charReader, masterDeadline time.Time, reqAlreadySent bool) error {
	// If we already have remoteInfo (from TX phase receiving DAT), skip RX
	if s.remoteInfo != nil {
		if s.debug {
			s.dbg("EMSI: RX: Remote info already available, skipping RX phase")
		}
		return nil
	}

	maxRetries := s.config.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 6
	}

	firstTry := true
	for retry := 0; retry < maxRetries; retry++ {
		if time.Now().After(masterDeadline) {
			return fmt.Errorf("master timeout in RX phase")
		}
		if retry > 0 && s.config.RetryDelay > 0 {
			time.Sleep(s.config.RetryDelay)
		}

		// Send REQ (or NAK on retry)
		if firstTry && (s.config.SkipFirstRXReq || reqAlreadySent) {
			if s.debug {
				s.dbg("EMSI: RX: Skipping first REQ")
			}
		} else if retry > 0 && s.config.SendNAKOnRetry {
			if s.debug {
				s.dbg("EMSI: RX: Sending NAK (retry %d)", retry)
			}
			_ = s.sendEMSI_NAK()
		} else {
			if s.debug {
				s.dbg("EMSI: RX: Sending REQ (attempt %d/%d)", retry+1, maxRetries)
			}
			if err := s.sendEMSI_REQ(); err != nil {
				if s.datAcked && isHangupWriteErr(err) {
					return s.hangupAfterDAT(true, err)
				}
				return fmt.Errorf("failed to send REQ: %w", err)
			}
		}
		firstTry = false

		// Wait for DAT. Only a failed DAT read or a step timeout is a
		// retry (and so a NAK): an INQ or REQ here is not a failure.
		if done, err := s.rxAwaitDAT(cr, masterDeadline); done {
			return err
		}
	}

	// Exhausted retries — try banner extraction fallback
	s.bannerText = cr.getBannerText()
	if software := s.extractSoftwareFromBanner(); software != nil {
		s.remoteInfo = &EMSIData{
			MailerName:    software.Name,
			MailerVersion: software.Version,
			SystemName:    "[Extracted from banner]",
		}
		if software.Platform != "" {
			s.remoteInfo.MailerSerial = software.Platform
		}
		if s.debug {
			s.dbg("EMSI: RX: Extracted software from banner: %s %s", software.Name, software.Version)
		}
		return nil
	}

	return fmt.Errorf("RX phase: max retries (%d) exceeded, no remote DAT received", maxRetries)
}

// rxAwaitDAT reads until the peer's DAT arrives. done=false means retry
// (the caller sends NAK or REQ next); done=true ends the RX phase with err.
func (s *Session) rxAwaitDAT(cr *charReader, masterDeadline time.Time) (done bool, err error) {
	for {
		switch tok := cr.readToken(s.config.StepTimeout, s.config.CharacterTimeout, masterDeadline); tok {
		case tokenHBT, tokenACK:
			// HBT restarts the step timer (FSC-0056); an ACK here is the
			// second copy of the one that ended our TX phase.
			if s.debug {
				s.dbg("EMSI: RX: Received %s, ignoring", tok)
			}

		case tokenDAT:
			dat, rerr := cr.readEMSI_DAT(s.config.CharacterTimeout, masterDeadline, s.config.AcceptFDLenWithCR)
			if rerr != nil {
				if s.debug {
					s.dbg("EMSI: RX: DAT read failed: %v, retrying", rerr)
				}
				return false, nil
			}
			return true, s.rxValidate(dat)

		case tokenINQ, tokenREQ:
			// A duplicate INQ (callers send it twice; answering it with a
			// NAK made FrontDoor resend a DAT we then mistook for the ACK
			// of ours), or a REQ that was queued before our DAT was ACKed.
			// Neither asks for anything: keep waiting.
			if s.debug {
				s.dbg("EMSI: RX: Received %s, ignoring", tok)
			}

		case tokenNAK:
			// A NAK asks for our DAT again — MaxRetries times at most in
			// one handshake. Uncapped, a peer could have us rebuild and
			// send the packet for every NAK it floods until the master
			// deadline: many times its own traffic, at no cost to it.
			maxResends := s.config.MaxRetries
			if maxResends <= 0 {
				maxResends = 6 // as the TX and RX phases read an unset MaxRetries
			}
			if s.nakResends >= maxResends {
				if s.debug && s.nakResends == maxResends {
					s.dbg("EMSI: RX: Received NAK, resend limit reached; ignoring further NAKs")
				}
				s.nakResends++
				continue
			}
			s.nakResends++
			if s.debug {
				s.dbg("EMSI: RX: Received NAK, resending our DAT")
			}
			_ = s.sendEMSI_DAT()

		case tokenTimeout:
			if s.debug {
				s.dbg("EMSI: RX: Step timeout, retrying")
			}
			return false, nil

		case tokenCarrier:
			if s.datAcked {
				return true, s.hangupAfterDAT(true, nil)
			}
			return true, fmt.Errorf("carrier lost in RX phase")

		default:
			if s.debug {
				s.dbg("EMSI: RX: Unexpected token %s", tok)
			}
			return false, nil
		}
	}
}

// rxValidate sends ACK then parses a received DAT packet.
// FSC-0056.001: transmit ACK before processing (CRC already validated by readEMSI_DAT).
func (s *Session) rxValidate(datPacket string) error {
	// Send ACK before processing per FSC-0056.001
	if err := s.sendEMSI_ACK(); err != nil {
		if s.debug {
			s.dbg("EMSI: RX: WARNING: Failed to send ACK: %v", err)
		}
	}
	if s.config.SendACKTwice {
		_ = s.sendEMSI_ACK()
	}

	info, err := ParseEMSI_DAT(datPacket)
	if err != nil {
		if s.debug {
			s.dbg("EMSI: RX: DAT parse failed after ACK: %v", err)
		}
		return fmt.Errorf("RX phase: DAT parse failed: %w", err)
	}

	s.remoteInfo = info
	s.logRemoteInfo()
	return nil
}

// logRemoteInfo logs parsed remote info at debug level.
func (s *Session) logRemoteInfo() {
	if !s.debug || s.remoteInfo == nil {
		return
	}
	s.dbg("EMSI: Parsed remote data:")
	s.dbg("EMSI:   System: %s", s.remoteInfo.SystemName)
	s.dbg("EMSI:   Location: %s", s.remoteInfo.Location)
	s.dbg("EMSI:   Sysop: %s", s.remoteInfo.Sysop)
	s.dbg("EMSI:   Mailer: %s %s", s.remoteInfo.MailerName, s.remoteInfo.MailerVersion)
	s.dbg("EMSI:   Addresses: %v", s.remoteInfo.Addresses)
}

// ---------------------------------------------------------------------------
// Public API (unchanged)
// ---------------------------------------------------------------------------

// GetRemoteInfo returns the collected remote node information
func (s *Session) GetRemoteInfo() *EMSIData {
	return s.remoteInfo
}

// Close closes the session
func (s *Session) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// ---------------------------------------------------------------------------
// Utilities (unchanged)
// ---------------------------------------------------------------------------

// formatResponsePreview formats response data for error messages.
// Returns text if data is 7-bit ASCII printable, otherwise hex dump.
func formatResponsePreview(data string, maxLen int) string {
	if len(data) == 0 {
		return "(empty)"
	}

	// Check if data is 7-bit ASCII printable (or common control chars)
	is7BitASCII := true
	for _, b := range []byte(data) {
		// Allow printable ASCII (32-126), tab, CR, LF
		if b < 32 && b != '\t' && b != '\r' && b != '\n' {
			is7BitASCII = false
			break
		}
		if b > 126 {
			is7BitASCII = false
			break
		}
	}

	if is7BitASCII {
		// Show as text, truncate if needed
		preview := data
		if len(preview) > maxLen {
			preview = preview[:maxLen] + "..."
		}
		// Replace control chars for display
		preview = strings.ReplaceAll(preview, "\r\n", "\\r\\n\n")
		preview = strings.ReplaceAll(preview, "\r", "\\r\n")
		preview = strings.ReplaceAll(preview, "\n", "\\n\n")
		return preview
	}

	// Show as hex dump
	hexLen := min(maxLen/3, len(data)) // Each byte takes ~3 chars in hex

	var hex strings.Builder
	for i := range hexLen {
		if i > 0 {
			hex.WriteByte(' ')
		}
		fmt.Fprintf(&hex, "%02X", data[i])
	}
	if hexLen < len(data) {
		hex.WriteString("...")
	}
	return hex.String()
}
