package emsi

// EMSI wire-write layer: the framed senders for each EMSI sequence
// (INQ/ACK/REQ/NAK and the composed EMSI_DAT with its answerer protocol
// narrowing), the write-deadline helper they share, and the session-password
// resolution/normalisation/redaction helpers the DAT composer and its debug
// logging use. The FSM drivers that call these senders live in session.go.

import (
	"fmt"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Wire-write methods
// ---------------------------------------------------------------------------

// writeDeadline returns a write deadline capped at the handshake's master
// deadline to prevent writes from extending beyond the overall timeout.
func (s *Session) writeDeadline() time.Time {
	deadline := time.Now().Add(s.config.MasterTimeout)
	if !s.masterDeadline.IsZero() && s.masterDeadline.Before(deadline) {
		deadline = s.masterDeadline
	}
	return deadline
}

// sendEMSI_INQSingle writes exactly one EMSI_INQ sequence. Used when a
// caller answers the answerer's EMSI_REQ solicitation: FSC-0056 session
// setup steps 2/4 use the singular "transmit EMSI_INQ" there — the SendINQTwice
// doubling belongs only to the unsolicited announce in sendEMSI_INQ.
func (s *Session) sendEMSI_INQSingle() error {
	_ = s.conn.SetWriteDeadline(s.writeDeadline())

	if _, err := s.writer.WriteString(EMSI_INQ + "\r"); err != nil {
		if s.debug {
			s.dbg("EMSI: sendEMSI_INQ: ERROR writing: %v", err)
		}
		return err
	}

	if err := s.writer.Flush(); err != nil {
		if s.debug {
			s.dbg("EMSI: sendEMSI_INQ: ERROR flushing: %v", err)
		}
		return err
	}
	s.inqSent = true
	return nil
}

// sendEMSI_INQ sends the EMSI inquiry announce. If SendINQTwice is
// configured, sends twice with INQInterval delay between sends (per
// FSC-0056.001 step 1).
func (s *Session) sendEMSI_INQ() error {
	if s.debug {
		s.dbg("EMSI: sendEMSI_INQ: Sending EMSI_INQ")
	}

	if err := s.sendEMSI_INQSingle(); err != nil {
		return err
	}

	// FSC-0056 step 1: "Transmit EMSI_INQ twice"
	if s.config.SendINQTwice {
		if s.config.INQInterval > 0 {
			time.Sleep(s.config.INQInterval)
		}
		_ = s.conn.SetWriteDeadline(s.writeDeadline())
		if _, err := s.writer.WriteString(EMSI_INQ + "\r"); err != nil {
			if s.debug {
				s.dbg("EMSI: sendEMSI_INQ: ERROR writing second INQ: %v", err)
			}
			return err
		}
		if err := s.writer.Flush(); err != nil {
			return err
		}
	}

	if s.debug {
		s.dbg("EMSI: sendEMSI_INQ: Successfully sent EMSI_INQ")
	}
	return nil
}

// sendEMSI_ACK sends EMSI acknowledgment
func (s *Session) sendEMSI_ACK() error {
	if s.debug {
		s.dbg("EMSI: Sending EMSI_ACK")
	}

	_ = s.conn.SetWriteDeadline(s.writeDeadline())

	if _, err := s.writer.WriteString(EMSI_ACK + "\r"); err != nil {
		return err
	}
	return s.writer.Flush()
}

// sendEMSI_REQ sends EMSI request. If SendREQTwice is configured, sends
// twice (per FSC-0056.001).
func (s *Session) sendEMSI_REQ() error {
	if s.debug {
		s.dbg("EMSI: Sending EMSI_REQ")
	}

	_ = s.conn.SetWriteDeadline(s.writeDeadline())

	if _, err := s.writer.WriteString(EMSI_REQ + "\r"); err != nil {
		return err
	}
	if err := s.writer.Flush(); err != nil {
		return err
	}

	if s.config.SendREQTwice {
		_ = s.conn.SetWriteDeadline(s.writeDeadline())
		if _, err := s.writer.WriteString(EMSI_REQ + "\r"); err != nil {
			return err
		}
		return s.writer.Flush()
	}
	return nil
}

// sendEMSI_NAK sends EMSI negative acknowledgment
func (s *Session) sendEMSI_NAK() error {
	if s.debug {
		s.dbg("EMSI: Sending EMSI_NAK")
	}

	_ = s.conn.SetWriteDeadline(s.writeDeadline())

	if _, err := s.writer.WriteString(EMSI_NAK + "\r"); err != nil {
		return err
	}
	return s.writer.Flush()
}

// remoteProtocols safely reads the caller's advertised protocol list off a
// possibly-nil remoteInfo.
func remoteProtocols(d *EMSIData) []string {
	if d == nil {
		return nil
	}
	return d.Protocols
}

// firstCallerProtocol returns the first protocol in the CALLER's advertised
// list that appears in ours — the FSC-0088 answerer selection rule ("The
// answering system selects and presents the FIRST protocol from the callers
// list that it supports"). The returned name uses OUR canonical casing so it
// matches the transfer-driver registry keys. "" = no compatible protocol.
func firstCallerProtocol(callers, ours []string) string {
	for _, theirs := range callers {
		for _, our := range ours {
			if strings.EqualFold(our, theirs) {
				return our
			}
		}
	}
	return ""
}

// sendEMSI_DAT sends our EMSI data packet
func (s *Session) sendEMSI_DAT() error {
	if s.debug {
		s.dbg("EMSI: sendEMSI_DAT: Preparing EMSI_DAT packet...")
	}

	// Create our EMSI data using configured protocols
	protocols := s.config.Protocols
	if len(protocols) == 0 {
		protocols = []string{"ZMO", "ZAP"} // Default protocols
	}

	// Answerer position: the caller's DAT has already arrived, so we select
	// the first caller-listed protocol we support and advertise exactly that
	// one. FSC-0056: "The answering system should only present one protocol
	// and it should be the first item in the compatibility_codes field";
	// FSC-0088 makes the caller's preference order mandatory.
	//
	// Narrowing is keyed on the resolved ROLE (isCaller: Config.Role,
	// falling back to the legacy InitialStrategy derivation), NOT merely
	// "remoteInfo != nil": an ORIGINATOR whose dialed peer answers
	// DAT-first (a legal FSC-0056 flow the Handshake tokenDAT branch already
	// anticipates) would ALSO have remoteInfo populated before composing —
	// and must still present its FULL caller-preference list, not narrow to
	// the peer's pick. Only the answerer narrows. (Pre-Role, a caller
	// explicitly set to RoleCaller but left on the "wait" strategy would
	// have narrowed here against a nil remoteInfo and advertised NCP —
	// the role resolver fixes that too.) remoteInfo can be
	// nil here only for a degenerate answerer that got no caller protocols;
	// firstCallerProtocol then yields NCP, matching the pre-existing
	// selectProtocol NCP verdict for that case.
	if !s.isCaller() {
		s.roleAnswerer = true
		s.answererSelection = firstCallerProtocol(remoteProtocols(s.remoteInfo), protocols)
		if s.answererSelection != "" {
			protocols = []string{s.answererSelection}
		} else {
			// No caller-listed protocol we support: advertise the explicit
			// NCP token. (An EMPTY list would fall back to cfg.Protocols
			// inside buildCompatibilityCodes and re-advertise everything.)
			protocols = []string{"NCP"}
		}
	}

	data := &EMSIData{
		SystemName:    s.systemName,
		Location:      s.location,
		Sysop:         s.sysop,
		Phone:         "-Unpublished-",
		Speed:         "9600",      // Numeric baud for compatibility
		Flags:         "CM,IFC,XA", // Traditional flags: Continuous Mail, IFCICO, Mail only
		MailerCode:    s.config.MailerCode,
		MailerName:    s.config.MailerName,
		MailerVersion: s.config.MailerVersion,
		MailerSerial:  "LNX",                    // Traditional OS identifier
		Addresses:     []string{s.localAddress}, // Bare address without @fidonet suffix
		Protocols:     protocols,
		Password:      s.resolveSessionPassword(),
	}

	// Use config-aware packet builder for EMSI-II support
	cfg := s.config
	if s.roleAnswerer && s.config.EnableEMSI2 && (s.remoteInfo == nil || !s.remoteInfo.HasEII) {
		// EMSI-II needs both sides, so EII answering an EMSI-I caller buys
		// nothing, and it costs mail: D'Bridge 4 reads only the FIRST
		// compatibility code, finds EII where it expects a protocol, logs
		// "No compatible protocol" and then deletes the mail it was sending.
		c := *s.config
		c.EnableEMSI2 = false
		cfg = &c
	}
	packet := CreateEMSI_DATWithConfig(data, cfg)

	if s.debug {
		s.dbg("EMSI: sendEMSI_DAT: Created EMSI_DAT packet (%d bytes)", len(packet))
		// Redact the session password before logging: the packet
		// carries it, and a debug log must not.
		loggable := redactPassword(packet, data.Password)
		if len(loggable) > 200 {
			s.dbg("EMSI: sendEMSI_DAT: DAT packet (first 200): %q", loggable[:200])
		} else {
			s.dbg("EMSI: sendEMSI_DAT: DAT packet: %q", loggable)
		}
	}

	_ = s.conn.SetWriteDeadline(s.writeDeadline())

	// Send the packet with CR
	if _, err := s.writer.WriteString(packet + "\r"); err != nil {
		if s.debug {
			s.dbg("EMSI: sendEMSI_DAT: ERROR writing packet: %v", err)
		}
		return fmt.Errorf("failed to write EMSI_DAT: %w", err)
	}

	// Send additional CR (some mailers expect double CR)
	if _, err := s.writer.WriteString("\r"); err != nil {
		if s.debug {
			s.dbg("EMSI: sendEMSI_DAT: ERROR writing additional CR: %v", err)
		}
		return fmt.Errorf("failed to write additional CR: %w", err)
	}

	if err := s.writer.Flush(); err != nil {
		if s.debug {
			s.dbg("EMSI: sendEMSI_DAT: ERROR flushing buffer: %v", err)
		}
		return fmt.Errorf("failed to flush EMSI_DAT: %w", err)
	}

	s.datSent = true
	s.datPassword = data.Password != ""
	if s.debug {
		s.dbg("EMSI: sendEMSI_DAT: Successfully sent EMSI_DAT packet")
	}

	return nil
}

// resolveSessionPassword picks the password to advertise in our
// outbound EMSI_DAT. The dynamic Config.SessionPasswordFn wins
// when set and returns non-empty (the answerer path looking up
// the per-peer secret); otherwise we fall back
// to the static Config.SessionPassword (the originator path with
// a single configured-up-front secret per dialed link).
//
// Both sources flow through normalizeOfferedPassword so the
// "no password" sentinels — empty,
// whitespace, and "-" (the binkp "no password expected" wire
// convention) — collapse to "" on the EMSI wire. Without this
// normalization a link configured with SessionPassword="-" would
// literally advertise `{ - }` in EMSI_DAT instead of the
// FSC-0056 "no shared-secret offered" empty field.
func (s *Session) resolveSessionPassword() string {
	pw := s.lookupSessionPassword()
	if pw == "" || s.isCaller() {
		return pw
	}
	// Answerer: echo the secret only to a caller that already presented
	// it. An answerer refuses a wrong password only AFTER the handshake,
	// so without this gate anyone claiming a configured AKA got the real
	// secret back in our DAT. A mismatch gets the empty field, the
	// ordinary unsecured answer every EMSI mailer handles; what the caller
	// sent is never echoed. Case-insensitive, per FSC-0056.
	var presented string
	if s.remoteInfo != nil {
		presented = normalizeOfferedPassword(s.remoteInfo.Password)
	}
	if presented == "" || !strings.EqualFold(presented, pw) {
		return ""
	}
	return pw
}

// lookupSessionPassword is the configured secret for the peer: the
// per-address lookup first, then the static fallback.
func (s *Session) lookupSessionPassword() string {
	if s.config.SessionPasswordFn != nil {
		var peerAddrs []string
		if s.remoteInfo != nil {
			peerAddrs = s.remoteInfo.Addresses
		}
		if pw := normalizeOfferedPassword(s.config.SessionPasswordFn(peerAddrs)); pw != "" {
			return pw
		}
	}
	return normalizeOfferedPassword(s.config.SessionPassword)
}

// normalizeOfferedPassword collapses the "no password" sentinels
// (empty, whitespace, "-") to "" so EMSI_DAT advertises the FSC-0056
// "no shared-secret offered" convention rather than putting the
// sentinel byte on the wire. Anything else goes on the wire trimmed.
func normalizeOfferedPassword(s string) string {
	if trimmed := strings.TrimSpace(s); trimmed != "" && trimmed != "-" {
		return trimmed
	}
	return ""
}

// redactPassword replaces every occurrence of password in packet
// with "***REDACTED***" so debug logging cannot leak the secret.
// A zero-length password is a no-op (and there is no secret to
// hide). Defensive against single-byte passwords landing inside
// unrelated bytes by accident — that is unfortunate but the
// alternative (parsing the EMSI_DAT to find the password field)
// adds parser-error risk on the redaction path.
func redactPassword(packet, password string) string {
	if password == "" {
		return packet
	}
	// The packet carries the password in its escaped wire form, which
	// differs from the raw one for braces, brackets, backslashes and
	// control bytes. Hide both spellings.
	if escaped := escapeEMSIField(password); escaped != password {
		packet = strings.ReplaceAll(packet, escaped, "***REDACTED***")
	}
	return strings.ReplaceAll(packet, password, "***REDACTED***")
}
