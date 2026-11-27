// Package emsi implements the EMSI handshake of FSC-0056, with the
// EMSI-II extensions of FSC-0088 — the session handshake FidoNet
// mailers use to identify each other and to agree on a file-transfer
// protocol before any mail moves.
//
// A Session runs the handshake on an established connection in either
// role: HandshakeCaller for the side that dialled, HandshakeAnswerer for
// the side that answered. Each side sends one EMSI_DAT packet carrying
// its addresses, session password, system and mailer identity, the
// transfer protocols it can run and its link options; GetRemoteInfo
// returns the peer's, GetSelectedProtocol the protocol both can run.
// The transfer phase itself is the caller's job, on HandoffConn.
//
// CreateEMSI_DATWithConfig and ParseEMSI_DAT are the packet codec on
// its own. ConfigManager keeps a global Config and per-address
// overrides.
//
// The package depends on the standard library only.
package emsi

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// EMSI protocol constants
const (
	EMSI_INQ = "**EMSI_INQC816"
	EMSI_REQ = "**EMSI_REQA77E"
	EMSI_ACK = "**EMSI_ACKA490"
	EMSI_NAK = "**EMSI_NAKEEC3"
	EMSI_CLI = "**EMSI_CLIFA8C"
	EMSI_HBT = "**EMSI_HBTEAEE"
	EMSI_DAT = "**EMSI_DAT"
)

// Link codes (FSC-0056.001 + FSC-0088.001)
const (
	// Base pickup/hold codes (mutually exclusive)
	LinkCodePUA = "PUA" // Pickup All addresses
	LinkCodePUP = "PUP" // Pickup Primary only
	LinkCodeNPU = "NPU" // No Pickup desired
	LinkCodeHAT = "HAT" // Hold All Traffic

	// Pickup qualifiers (FSC-0088.001)
	LinkQualPMO = "PMO" // Pickup Mail Only (ARCmail/Packets)
	LinkQualNFE = "NFE" // No Files/attaches (no TICs)
	LinkQualNXP = "NXP" // No compressed mail pickup
	LinkQualNRQ = "NRQ" // No file Requests accepted

	// Hold qualifiers (FSC-0088.001)
	LinkQualHNM = "HNM" // Hold Non-Mail (hold except mail)
	LinkQualHXT = "HXT" // Hold compressed mail (eXtended Traffic)
	LinkQualHFE = "HFE" // Hold Files/attaches (TICs)
	LinkQualHRQ = "HRQ" // Hold file Requests

	// Session options
	LinkQualFNC = "FNC" // Filename Conversion (8.3 format)
	LinkQualRMA = "RMA" // Multiple file requests capable
	LinkQualRH1 = "RH1" // Hydra batch separation
)

// Compatibility codes (FSC-0088.001)
const (
	CompatEII = "EII" // EMSI-II capable
	CompatDFB = "DFB" // Fall-back to FTS1/WAZOO
	CompatFRQ = "FRQ" // File Request on outbound
	CompatNRQ = "NRQ" // No Request capability

	// Deprecated (don't send in EMSI-II mode)
	CompatARC = "ARC" // ARCmail
	CompatXMA = "XMA" // Extended Mail
)

// EMSIData represents the EMSI handshake data
type EMSIData struct {
	// System information
	SystemName string
	Location   string
	Sysop      string
	Phone      string
	Speed      string
	Flags      string

	// Mailer information
	MailerCode    string // FTSC product code, hex ("FE", "10FF")
	MailerName    string
	MailerVersion string
	MailerSerial  string

	// Addresses
	Addresses []string

	// Capabilities
	Protocols    []string // ZMO, ZAP, DZA, JAN, HYD
	Capabilities []string // Additional capabilities

	// Password (for authentication)
	Password string

	// EMSI-II Fields (FSC-0088.001)
	EMSI2Mode      bool             // Both sides presented EII (set during negotiation)
	LinkCode       string           // Parsed base link code (PUA, PUP, NPU, HAT)
	LinkQualifiers []string         // Parsed link qualifiers (PMO, NFE, etc.)
	PerAKAFlags    map[int][]string // Per-address flags parsed from XXn format

	// Parsed compatibility flags (from remote)
	HasEII bool // Remote presented EII (EMSI-II capable)
	HasDFB bool // Remote presented DFB (fall-back capable)
	HasFRQ bool // Remote accepts file requests on outbound
	HasNRQ bool // Remote has no file request capability
	HasFNC bool // Remote requires filename conversion
	HasRMA bool // Remote supports multiple file requests (Hydra)
	HasRH1 bool // Remote uses Hydra batch separation
}

// buildLinkCodes constructs link codes string from config
// FSC-0088.001: For single-address, use PUA/PUP/NPU/HAT or PU0/HA0
// For multi-address, don't emit both PUA and PUn flags
func buildLinkCodes(cfg *Config, numAddresses int) string {
	var codes []string

	// Determine if we're using per-AKA flags
	hasPerAKAFlags := cfg.EnableEMSI2 && cfg.PerAKAFlags != nil && len(cfg.PerAKAFlags) > 0

	// FSC-0088.001: Neither PUA nor PUP should be presented if only one address
	// and per-AKA flags are being used. Use PU0/HA0 instead.
	if numAddresses == 1 && hasPerAKAFlags {
		// Single address with per-AKA config - use PU0/HA0 format
		if akaFlags, ok := cfg.PerAKAFlags[0]; ok {
			codes = append(codes, buildPerAKACodes(0, akaFlags)...)
		}
	} else if numAddresses > 1 && hasPerAKAFlags {
		// Multiple addresses with per-AKA config
		// FSC-0088.001: Use per-AKA flags, don't also emit PUA/PUP
		// Sort indices for deterministic output
		indices := make([]int, 0, len(cfg.PerAKAFlags))
		for idx := range cfg.PerAKAFlags {
			if idx < numAddresses { // Only include valid indices
				indices = append(indices, idx)
			}
		}
		sort.Ints(indices)
		for _, idx := range indices {
			codes = append(codes, buildPerAKACodes(idx, cfg.PerAKAFlags[idx])...)
		}
	} else {
		// No per-AKA flags or EMSI-I mode - use base link code
		if cfg.LinkCode != "" {
			codes = append(codes, cfg.LinkCode)
		} else {
			codes = append(codes, LinkCodePUA)
		}
	}

	// Add qualifiers (PMO, NFE, HXT, etc. without address suffix)
	codes = append(codes, cfg.LinkQualifiers...)

	// Add FNC as link-session option if required (EMSI-II)
	if cfg.EnableEMSI2 && cfg.RequireFNC {
		codes = append(codes, LinkQualFNC)
	}

	return strings.Join(codes, ",")
}

// buildPerAKACodes builds XXn format codes for a specific AKA index
func buildPerAKACodes(idx int, cfg *PerAKAConfig) []string {
	if cfg == nil {
		return nil
	}

	var codes []string
	idxStr := strconv.Itoa(idx)

	// Pickup flags
	if cfg.Pickup != nil && *cfg.Pickup {
		codes = append(codes, "PU"+idxStr)
	}
	if cfg.PickupMail != nil && *cfg.PickupMail {
		codes = append(codes, "PM"+idxStr)
	}
	if cfg.NoFiles != nil && *cfg.NoFiles {
		codes = append(codes, "NF"+idxStr)
	}
	if cfg.NoCompressed != nil && *cfg.NoCompressed {
		codes = append(codes, "NX"+idxStr)
	}
	if cfg.NoRequests != nil && *cfg.NoRequests {
		codes = append(codes, "NR"+idxStr)
	}

	// Hold flags
	if cfg.Hold != nil && *cfg.Hold {
		codes = append(codes, "HA"+idxStr)
	}
	if cfg.HoldNonMail != nil && *cfg.HoldNonMail {
		codes = append(codes, "HN"+idxStr)
	}
	if cfg.HoldCompress != nil && *cfg.HoldCompress {
		codes = append(codes, "HX"+idxStr)
	}
	if cfg.HoldFiles != nil && *cfg.HoldFiles {
		codes = append(codes, "HF"+idxStr)
	}
	if cfg.HoldRequests != nil && *cfg.HoldRequests {
		codes = append(codes, "HR"+idxStr)
	}

	return codes
}

// buildCompatibilityCodes constructs compatibility codes from config
// FSC-0088.001: EII must be FIRST if present, then protocols in preference order
func buildCompatibilityCodes(cfg *Config, dataProtocols []string) string {
	var codes []string

	// EMSI-II flag MUST be first per FSC-0088.001
	if cfg.EnableEMSI2 {
		codes = append(codes, CompatEII)
	}

	// Protocols in preference order (EMSI-II: caller-prefs)
	// Use dataProtocols if provided (backward compatibility), otherwise use config
	protocols := dataProtocols
	if len(protocols) == 0 {
		protocols = cfg.Protocols
	}
	if len(protocols) > 0 {
		codes = append(codes, protocols...)
	} else {
		codes = append(codes, "ZMO", "ZAP")
	}

	// DFB flag
	if cfg.EnableDFB {
		codes = append(codes, CompatDFB)
	}

	// File request flags
	if cfg.FileRequestCapable {
		codes = append(codes, CompatFRQ)
	}
	if cfg.NoFileRequests {
		codes = append(codes, CompatNRQ)
	}

	// Deprecated flags (only if not suppressed and not in EMSI-II mode)
	if !cfg.SuppressDeprecated && !cfg.EnableEMSI2 {
		codes = append(codes, CompatARC, CompatXMA)
	}

	return strings.Join(codes, ",")
}

// --- FSC-0056 field transparency -----------------------------------
//
// Inside a {...} data field a literal '}' is transmitted doubled
// ("}}"); inside an [...] IDENT sub-field a literal ']' is doubled
// ("]]"); a literal '\\' is doubled and a non-printable byte travels
// as a two-digit hex escape "\\HH". The writers below escape every
// free-text field and the readers reverse it, so an operator's system
// name (or a conformant peer's) carrying brace/bracket characters can
// no longer shift the whole field sequence.

// escapeEMSIField applies brace-field transparency to one outbound
// {...} field value. High-bit bytes (≥0x80) deliberately pass RAW
// even though a strict FSC-0056 reading wants 7-bit packets: the
// live interop peers (qico / bforce / ifcico lineage, with CP866
// system names) exchange 8-bit DAT fields unescaped, and hex-escaping
// them here while intake tolerantly refuses to decode non-control
// escapes (see unescapeEMSIField) would break our own round-trip
// before it helped any high-bit-stripping museum mailer. The price:
// a receiver that strips the high bit before its CRC check, as
// FSC-0056 says to and as readEMSI_DAT here does, rejects such a
// packet. Keep these fields 7-bit until the two sides agree.
func escapeEMSIField(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '}':
			b.WriteString("}}")
		case c == '\\':
			b.WriteString("\\\\")
		case c < 0x20 || c == 0x7F:
			fmt.Fprintf(&b, "\\%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// escapeEMSIBracketField applies bracket-sub-field transparency to
// one outbound [...] IDENT value (brace escaping included — the
// bracket run still lives inside a braced field).
func escapeEMSIBracketField(s string) string {
	s = escapeEMSIField(s)
	return strings.ReplaceAll(s, "]", "]]")
}

// unescapeEMSIField reverses escapeEMSIField ("}}" is undone by the
// tokenizer, which owns brace framing). Deliberately conservative on
// intake: "\\\\" undoubles, and a "\\HH" hex escape is decoded ONLY
// when HH lands in the control range our own escaper emits (<0x20 or
// 0x7F) — a legacy peer that never implemented FSC-0056 transparency
// and sends a literal Windows path ("C:\\BBS") must not have "\\BB"
// silently morph into byte 0xBB.
func unescapeEMSIField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		if s[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		if i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil &&
				(v < 0x20 || v == 0x7F) {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// tokenizeEMSIFields walks an EMSI_DAT payload and returns the
// content of each top-level {...} field in order, undoing ONLY the
// "}}" doubling (brace framing is the tokenizer's layer; backslash
// escapes belong to each field's consumer — unescaping here would
// double-process the IDENT field, whose nested [...] sub-structure
// carries its own escapes). Bytes between fields are ignored (the
// wire form is back-to-back fields).
func tokenizeEMSIFields(s string) []string {
	var fields []string
	var cur strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !in {
			if c == '{' {
				in = true
				cur.Reset()
			}
			continue
		}
		switch c {
		case '}':
			if i+1 < len(s) && s[i+1] == '}' {
				cur.WriteByte('}')
				i++
				continue
			}
			fields = append(fields, cur.String())
			in = false
		default:
			cur.WriteByte(c)
		}
	}
	if in {
		// Unterminated trailing field — keep what arrived (the CRC
		// check upstream already vouched for the frame; be tolerant).
		fields = append(fields, cur.String())
	}
	return fields
}

// CreateEMSI_DAT creates an EMSI_DAT packet (legacy version without config)
// Deprecated: Use CreateEMSI_DATWithConfig for EMSI-II support
func CreateEMSI_DAT(data *EMSIData) string {
	return CreateEMSI_DATWithConfig(data, nil)
}

// CreateEMSI_DATWithConfig creates an EMSI_DAT packet using configuration
func CreateEMSI_DATWithConfig(data *EMSIData, cfg *Config) string {
	// Use default config if none provided
	if cfg == nil {
		cfg = DefaultConfig()
	}
	// Build the data section
	var dataPart strings.Builder

	// {EMSI} identifier
	dataPart.WriteString("{EMSI}")

	// {addresses}
	dataPart.WriteString("{")
	dataPart.WriteString(strings.Join(data.Addresses, " "))
	dataPart.WriteString("}")

	// {password}
	dataPart.WriteString("{")
	if data.Password != "" {
		dataPart.WriteString(escapeEMSIField(data.Password))
	}
	dataPart.WriteString("}")

	// {link_codes} - link capabilities (built from config)
	dataPart.WriteString("{")
	dataPart.WriteString(buildLinkCodes(cfg, len(data.Addresses)))
	dataPart.WriteString("}")

	// {compatibility_codes} - protocol capabilities (built from config)
	// Pass data.Protocols for backward compatibility with legacy callers
	dataPart.WriteString("{")
	if len(cfg.Protocols) > 0 || len(data.Protocols) > 0 {
		dataPart.WriteString(buildCompatibilityCodes(cfg, data.Protocols))
	} else {
		dataPart.WriteString("NCP") // No Compatible Protocols
	}
	dataPart.WriteString("}")

	// {mailer_prod}{mailer_name}{mailer_version}{mailer_serial}
	// Note: These are separate braced fields, not one field
	//
	// Mailer product code — FSC-0056 defines this as the hex form of
	// the mailer's FTSC product code. Empty falls back to "FE", which
	// FTA-1005 §2 mandates for any product without an allocated code —
	// a product-neutral default; callers with a real code set
	// Config.MailerCode.
	prod := data.MailerCode
	if prod == "" {
		prod = "FE"
	}
	dataPart.WriteString("{")
	dataPart.WriteString(prod)
	dataPart.WriteString("}")
	dataPart.WriteString("{")
	dataPart.WriteString(escapeEMSIField(data.MailerName))
	dataPart.WriteString("}")
	dataPart.WriteString("{")
	dataPart.WriteString(escapeEMSIField(data.MailerVersion))
	dataPart.WriteString("}")
	dataPart.WriteString("{")
	dataPart.WriteString(escapeEMSIField(data.MailerSerial))
	dataPart.WriteString("}")

	// {extra_data} - IDENT block with bracketed fields
	dataPart.WriteString("{IDENT}")
	dataPart.WriteString("{")

	// IDENT has bracketed fields: [system][location][sysop][phone][baud][flags]
	dataPart.WriteString("[")
	dataPart.WriteString(escapeEMSIBracketField(data.SystemName))
	dataPart.WriteString("]")

	dataPart.WriteString("[")
	dataPart.WriteString(escapeEMSIBracketField(data.Location))
	dataPart.WriteString("]")

	dataPart.WriteString("[")
	dataPart.WriteString(escapeEMSIBracketField(data.Sysop))
	dataPart.WriteString("]")

	dataPart.WriteString("[")
	if data.Phone != "" {
		dataPart.WriteString(data.Phone)
	} else {
		dataPart.WriteString("-Unpublished-")
	}
	dataPart.WriteString("]")

	dataPart.WriteString("[")
	if data.Speed != "" {
		dataPart.WriteString(data.Speed)
	} else {
		dataPart.WriteString("TCP/IP")
	}
	dataPart.WriteString("]")

	dataPart.WriteString("[")
	if data.Flags != "" {
		dataPart.WriteString(data.Flags)
	} else {
		dataPart.WriteString("XA")
	}
	dataPart.WriteString("]")

	dataPart.WriteString("}")

	// Get the data part
	dataStr := dataPart.String()

	// Build the data section (without the ** prefix)
	lengthHex := fmt.Sprintf("%04X", len(dataStr))
	dataSection := fmt.Sprintf("EMSI_DAT%s%s", lengthHex, dataStr)

	// Calculate CRC16 of the data section (EMSI_DAT + length + data)
	// Note: CRC is calculated WITHOUT the ** prefix
	crc := CalculateCRC16([]byte(dataSection))

	// Build the final packet with ** prefix and CRC
	finalPacket := fmt.Sprintf("**%s%04X", dataSection, crc)

	return finalPacket
}

// extractBrackets extracts bracketed fields from IDENT data
func extractBrackets(data string) []string {
	var result []string
	var current strings.Builder
	inBracket := false

	for i := 0; i < len(data); i++ {
		c := data[i]
		switch c {
		case '[':
			if inBracket {
				current.WriteByte(c)
			} else {
				inBracket = true
			}
		case ']':
			if !inBracket {
				continue
			}
			// FSC-0056 sub-field transparency: a doubled "]]" is one
			// literal ']' inside the field, a single ']' closes it.
			if i+1 < len(data) && data[i+1] == ']' {
				current.WriteByte(']')
				i++
				continue
			}
			result = append(result, unescapeEMSIField(current.String()))
			current.Reset()
			inBracket = false
		default:
			if inBracket {
				current.WriteByte(c)
			}
		}
	}

	return result
}

// perAKAPattern matches per-AKA flags like PU2, HA3, PM0, etc.
var perAKAPattern = regexp.MustCompile(`^(PU|PM|NF|NX|NR|HA|HN|HX|HF|HR)(\d+)$`)

// LinkCodesResult holds the parsed link codes
type LinkCodesResult struct {
	BaseCode   string
	Qualifiers []string
	PerAKA     map[int][]string
	HasFNC     bool // Filename conversion required
	HasRMA     bool // Multiple file requests (Hydra)
	HasRH1     bool // Hydra batch separation
}

// parseLinkCodes parses link codes field including per-AKA flags (FSC-0088.001)
// Returns structured result with base code, qualifiers, per-AKA flags, and session options
func parseLinkCodes(field string) (string, []string, map[int][]string) {
	result := parseLinkCodesEx(field)
	return result.BaseCode, result.Qualifiers, result.PerAKA
}

// parseLinkCodesEx parses link codes with full EMSI-II support including session options
func parseLinkCodesEx(field string) *LinkCodesResult {
	result := &LinkCodesResult{
		PerAKA: make(map[int][]string),
	}
	codes := strings.Split(field, ",")

	for _, code := range codes {
		code = strings.TrimSpace(strings.ToUpper(code))
		if code == "" {
			continue
		}

		// Check for per-AKA flag (XXn format)
		if matches := perAKAPattern.FindStringSubmatch(code); matches != nil {
			idx, _ := strconv.Atoi(matches[2])
			result.PerAKA[idx] = append(result.PerAKA[idx], matches[1])
			continue
		}

		// Check for base link code
		switch code {
		case LinkCodePUA, LinkCodePUP, LinkCodeNPU, LinkCodeHAT:
			result.BaseCode = code
		// Link-session options (FSC-0088.001)
		case LinkQualFNC:
			result.HasFNC = true
		case LinkQualRMA:
			result.HasRMA = true
		case LinkQualRH1:
			result.HasRH1 = true
		default:
			// Assume it's a qualifier (PMO, NFE, HXT, etc.)
			result.Qualifiers = append(result.Qualifiers, code)
		}
	}

	// Default to PUA if no base code found
	if result.BaseCode == "" {
		result.BaseCode = LinkCodePUA
	}

	return result
}

// parseCompatibilityCodes extracts EMSI-II flags from compatibility field
// Note: FNC/RMA/RH1 are link-session options parsed from link codes, not compat codes
func parseCompatibilityCodes(field string, data *EMSIData) {
	codes := strings.Split(field, ",")

	for _, code := range codes {
		code = strings.TrimSpace(strings.ToUpper(code))
		switch code {
		case CompatEII:
			data.HasEII = true
		case CompatDFB:
			data.HasDFB = true
		case CompatFRQ:
			data.HasFRQ = true
		case CompatNRQ:
			data.HasNRQ = true
		case "NCP":
			// No compatible protocols - skip
		case CompatARC, CompatXMA:
			// Deprecated - ignore
		case LinkQualFNC, LinkQualRMA, LinkQualRH1:
			// FSC-0088.001: These are link-session options, not compatibility codes
			// They should be parsed from link codes field, ignore here
		default:
			// Protocol or other code - add to protocols if it looks like one
			if code != "" && len(code) == 3 {
				// Likely a protocol code (ZMO, ZAP, HYD, etc.)
				data.Protocols = append(data.Protocols, code)
			}
		}
	}
}

// ParseEMSI_DAT parses the fields of an EMSI_DAT packet. It does not
// check the packet's length field or CRC — a session does that while
// reading the packet off the wire — so on its own it is a field
// decoder, not a validator.
func ParseEMSI_DAT(packet string) (*EMSIData, error) {
	// Find and skip the EMSI_DAT header (may not be at the start if ACKs precede it)
	if idx := strings.Index(packet, "**EMSI_DAT"); idx >= 0 {
		if len(packet) < idx+14 {
			return nil, fmt.Errorf("emsi: EMSI_DAT packet too short")
		}
		packet = packet[idx+14:] // Skip **EMSI_DATxxxx (10 + 4 hex length)
	} else if strings.HasPrefix(packet, "EMSI_DAT") {
		if len(packet) < 12 {
			return nil, fmt.Errorf("emsi: EMSI_DAT packet too short")
		}
		packet = packet[12:] // Skip EMSI_DATxxxx (8 + 4 hex length)
	}

	// Find the data between braces
	data := &EMSIData{
		Addresses:    []string{},
		Protocols:    []string{},
		Capabilities: []string{},
	}

	// Field walk: tokenizeEMSIFields owns the FSC-0056 brace framing
	// ("}}" doubling + backslash escapes), so a peer's system name
	// carrying '}' can no longer shift the field sequence the way the
	// old naive Split on '}' did.
	parts := tokenizeEMSIFields(packet)
	skip := -1
	for i, part := range parts {
		if i == skip {
			continue
		}

		switch i {
		case 0: // EMSI identifier
			// Skip
		case 1: // Addresses
			addrs := strings.Fields(part)
			for _, addr := range addrs {
				if strings.Contains(addr, ":") && strings.Contains(addr, "/") {
					data.Addresses = append(data.Addresses, addr)
				}
			}
		case 2: // Password
			data.Password = unescapeEMSIField(part)
		case 3: // Link codes (FSC-0088.001 enhanced parsing)
			linkResult := parseLinkCodesEx(part)
			data.LinkCode = linkResult.BaseCode
			data.LinkQualifiers = linkResult.Qualifiers
			data.PerAKAFlags = linkResult.PerAKA
			data.HasFNC = linkResult.HasFNC
			data.HasRMA = linkResult.HasRMA
			data.HasRH1 = linkResult.HasRH1
		case 4: // Compatibility codes (protocols + EMSI-II flags)
			parseCompatibilityCodes(part, data)
		case 5: // Mailer product code (hex FTSC code; some mailers
			// send a non-hex placeholder — stored verbatim)
			data.MailerCode = unescapeEMSIField(part)
		case 6: // Mailer name
			data.MailerName = unescapeEMSIField(part)
		case 7: // Mailer version
			data.MailerVersion = unescapeEMSIField(part)
		case 8: // Mailer serial/OS
			data.MailerSerial = unescapeEMSIField(part)
		default: // Extra data (9 and beyond)
			// IDENT comes as a separate field followed by bracketed data in the next field
			if part == "IDENT" && i+1 < len(parts) {
				// The next field carries the bracketed sub-fields.
				brackets := extractBrackets(parts[i+1])
				if len(brackets) > 0 {
					data.SystemName = brackets[0]
				}
				if len(brackets) > 1 {
					data.Location = brackets[1]
				}
				if len(brackets) > 2 {
					data.Sysop = brackets[2]
				}
				if len(brackets) > 3 {
					data.Phone = brackets[3]
				}
				// brackets[4] would be baud
				if len(brackets) > 5 {
					data.Flags = brackets[5]
				}
				// Consume the bracketed field so the generic
				// key:value fallthrough below never sees it.
				skip = i + 1
				continue
			}

			// Also parse simple key:value fields
			extras := strings.Split(part, ",")
			for _, extra := range extras {
				if strings.HasPrefix(extra, "SNAME:") {
					sname := strings.TrimPrefix(extra, "SNAME:")
					if data.SystemName == "" {
						data.SystemName = sname
					}
				} else if strings.HasPrefix(extra, "LOC:") {
					loc := strings.TrimPrefix(extra, "LOC:")
					if data.Location == "" {
						data.Location = loc
					}
				} else if strings.HasPrefix(extra, "SYSOP:") {
					sysop := strings.TrimPrefix(extra, "SYSOP:")
					if data.Sysop == "" {
						data.Sysop = sysop
					}
				} else if strings.HasPrefix(extra, "PHONE:") {
					phone := strings.TrimPrefix(extra, "PHONE:")
					if data.Phone == "" {
						data.Phone = phone
					}
				} else if strings.HasPrefix(extra, "FLAGS:") {
					flags := strings.TrimPrefix(extra, "FLAGS:")
					if data.Flags == "" {
						data.Flags = flags
					}
				}
			}
		}
	}

	return data, nil
}

// CalculateCRC16 calculates the CRC-16/XMODEM EMSI uses: polynomial
// 0x1021 with a zero initial value (not the 0xFFFF-initialised CCITT
// variant).
func CalculateCRC16(data []byte) uint16 {
	return crc16(data)
}
