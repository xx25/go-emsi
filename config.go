package emsi

import (
	"log/slog"
	"time"
)

// Config holds EMSI handshake configuration
// Defaults are FSC-0056.001 compliant
type Config struct {
	// Timeouts (FSC-0056.001: T1=20s step, T2=60s master)
	MasterTimeout    time.Duration `yaml:"master_timeout"`     // T2: 60s
	StepTimeout      time.Duration `yaml:"step_timeout"`       // T1: 20s
	FirstStepTimeout time.Duration `yaml:"first_step_timeout"` // First try: 10s
	CharacterTimeout time.Duration `yaml:"character_timeout"`  // Char read: 5s

	// Retry Settings (FSC-0056.001: 6 retries)
	MaxRetries int           `yaml:"max_retries"` // 6
	RetryDelay time.Duration `yaml:"retry_delay"` // 1s

	// Role pins which side of the FSC-0056 handshake this session
	// plays: RoleCaller (we dialed) or RoleAnswerer (we answered the
	// call). The role — not InitialStrategy — decides the responses
	// the FSM gives: a caller answers the answerer's EMSI_REQ
	// solicitation with EMSI_INQ (FSC-0056 session setup step 2) and
	// escalates to an unsolicited INQ on silence; an answerer solicits
	// a silent caller with EMSI_REQ and never sends INQ.
	//
	// Empty ("") derives the role from InitialStrategy for backward
	// compatibility with pre-Role consumers: "wait" is the answerer's
	// shape, anything else ("send_inq", "send_cr", "") is caller-
	// shaped. New code should set the role explicitly — most simply
	// via Session.HandshakeCaller / Session.HandshakeAnswerer — and
	// treat InitialStrategy purely as the wake-up preamble choice.
	// Not a YAML/per-node knob: the same node dials AND answers, so
	// the role belongs to the session, set by the transport driver.
	Role string `yaml:"-"`

	// Initial Handshake Behavior. InitialStrategy selects only the
	// PREAMBLE — what we transmit before the first read:
	//   "wait"     — nothing; read first (the answerer's shape)
	//   "send_cr"  — bare CRs to wake a remote BBS front-end
	//   "send_inq" — announce with EMSI_INQ immediately (caller)
	// Response behaviour is driven by Role (see above).
	InitialStrategy   string        `yaml:"initial_strategy"`    // "wait" (answerer-shaped default)
	InitialCRInterval time.Duration `yaml:"initial_cr_interval"` // 500ms (if send_cr)
	InitialCRTimeout  time.Duration `yaml:"initial_cr_timeout"`  // 5s (if send_cr)

	// EMSI_INQ Behavior
	PreventiveINQ        bool          `yaml:"preventive_inq"`         // false (standard)
	PreventiveINQTimeout time.Duration `yaml:"preventive_inq_timeout"` // 5s
	SendINQTwice         bool          `yaml:"send_inq_twice"`         // true (FSC-0056)
	INQInterval          time.Duration `yaml:"inq_interval"`           // 200ms

	// EMSI_REQ/ACK Behavior
	SendREQTwice   bool `yaml:"send_req_twice"`    // true
	SendACKTwice   bool `yaml:"send_ack_twice"`    // true (de facto standard)
	SendNAKOnRetry bool `yaml:"send_nak_on_retry"` // true

	// Compatibility
	AcceptFDLenWithCR bool `yaml:"accept_fd_len_with_cr"` // true (FrontDoor bug)

	// RX Phase Behavior
	SkipFirstRXReq bool `yaml:"skip_first_rx_req"` // true (FSC-0056: caller waits on first RX try)

	// Protocol Features
	Protocols []string `yaml:"protocols"` // ["ZMO", "ZAP"]

	// EMSI-II Features (FSC-0088.001)
	EnableEMSI2        bool `yaml:"enable_emsi2"`         // Advertise EII flag
	EnableDFB          bool `yaml:"enable_dfb"`           // Advertise DFB (fall-back) flag
	CallerPrefsMode    bool `yaml:"caller_prefs_mode"`    // true = EMSI-II caller-prefs (default)
	FileRequestCapable bool `yaml:"file_request_capable"` // Advertise FRQ flag
	NoFileRequests     bool `yaml:"no_file_requests"`     // Advertise NRQ flag
	RequireFNC         bool `yaml:"require_fnc"`          // Request 8.3 filename conversion

	// Link Codes (expanded from single PUA)
	LinkCode       string   `yaml:"link_code"`       // PUA, PUP, NPU, HAT (default: PUA)
	LinkQualifiers []string `yaml:"link_qualifiers"` // PMO, NFE, NXP, NRQ, HNM, HXT, HFE, HRQ

	// Per-AKA Flags (for multi-address systems, FSC-0088.001)
	PerAKAFlags map[int]*PerAKAConfig `yaml:"per_aka_flags"` // Key is address index (0-based)

	// Deprecated flags control (EMSI-II: don't send ARC, XMA)
	SuppressDeprecated bool `yaml:"suppress_deprecated"` // Don't send ARC, XMA in EMSI-II

	// Logger is the optional slog.Logger that EMSI debug output is
	// routed to when SetDebug(true) is in effect AND no DebugFunc
	// callback is installed. nil is treated as slog.Default().
	Logger *slog.Logger `yaml:"-"`

	// SessionPassword is the shared secret we put in our outbound
	// EMSI_DAT's password field, so the answerer can authenticate
	// us. Empty means "no password" — sent as the empty password
	// field, which is FSC-0056's "no shared-secret offered"
	// convention. Comparison on the receiving side is case-
	// insensitive per FSC-0056.
	//
	// SessionPassword is the right model for ORIGINATORS — the
	// caller knows who they're dialing and has the secret for that
	// link configured up front. ANSWERERS don't know who's calling
	// until the peer's EMSI_DAT arrives, so SessionPasswordFn is
	// the better fit there (see below).
	SessionPassword string `yaml:"-"`

	// MailerName / MailerVersion are advertised in our outbound
	// EMSI_DAT's Mailer name/version fields. Both default to the
	// empty string — sendEMSI_DAT emits them as-is, with no
	// fallback. Empty MailerName is wire-legal per FSC-0056, but a
	// caller is expected to set both.
	MailerName    string `yaml:"-"`
	MailerVersion string `yaml:"-"`

	// MailerCode is the hex FTSC product code advertised in our
	// outbound EMSI_DAT's mailer-product-code field ("FE", "10FF").
	// Empty ⇒ the packet builder emits "FE", FTA-1005's mandated
	// value for products without an allocated code — correct for any
	// consumer that hasn't registered one.
	MailerCode string `yaml:"-"`

	// SessionPasswordFn is a dynamic lookup invoked by sendEMSI_DAT
	// just before our outbound DAT goes on the wire. If non-nil it
	// receives the peer's parsed EMSI_DAT addresses (already
	// populated by then for the answerer path; nil on the originator
	// who sends DAT first) and returns the shared secret to advertise.
	// An answerer uses it to look up the secret for the peer that
	// just identified itself.
	//
	// Return semantics: a non-trivial return value wins over
	// SessionPassword. A "trivial" return — empty string, whitespace-
	// only, or the "-" no-auth sentinel — is treated as "no dynamic
	// value, fall back to SessionPassword" (NOT as "force empty").
	// Callers that need to override SessionPassword with an explicit
	// empty must set SessionPassword="" directly; the Fn callback is
	// for resolving per-peer secrets, not for clearing the static
	// fallback.
	SessionPasswordFn func(peerAddresses []string) string `yaml:"-"`
}

// Handshake roles for Config.Role. See the Role field doc for the
// derivation rule that applies when Role is left empty.
const (
	RoleCaller   = "caller"
	RoleAnswerer = "answerer"
)

// PerAKAConfig holds link flags for a specific AKA index (FSC-0088.001)
// Flags use XXn format in EMSI packets (e.g., PU2, HA3)
type PerAKAConfig struct {
	// Pickup flags
	Pickup       *bool `yaml:"pickup,omitempty"`        // PUn
	PickupMail   *bool `yaml:"pickup_mail,omitempty"`   // PMn (mail only)
	NoFiles      *bool `yaml:"no_files,omitempty"`      // NFn (no TICs/attaches)
	NoCompressed *bool `yaml:"no_compressed,omitempty"` // NXn (no compressed mail)
	NoRequests   *bool `yaml:"no_requests,omitempty"`   // NRn (no file requests)

	// Hold flags
	Hold         *bool `yaml:"hold,omitempty"`          // HAn
	HoldNonMail  *bool `yaml:"hold_non_mail,omitempty"` // HNn (hold except mail)
	HoldCompress *bool `yaml:"hold_compress,omitempty"` // HXn (hold compressed)
	HoldFiles    *bool `yaml:"hold_files,omitempty"`    // HFn (hold TICs/attaches)
	HoldRequests *bool `yaml:"hold_requests,omitempty"` // HRn (hold requests)
}

// DefaultConfig returns FSC-0056.001 compliant defaults
// Note: Some values are practical optimizations or de facto standards,
// documented inline where they deviate from strict FSC-0056.001.
func DefaultConfig() *Config {
	return &Config{
		// FSC-0056.001 standard timeouts
		MasterTimeout:    60 * time.Second, // T2 (FSC-0056.001)
		StepTimeout:      20 * time.Second, // T1 (FSC-0056.001)
		FirstStepTimeout: 10 * time.Second, // Practical optimization (not in spec)
		CharacterTimeout: 5 * time.Second,  // Practical default (not in spec)

		// FSC-0056.001 standard retries
		MaxRetries: 6,               // FSC-0056.001
		RetryDelay: 1 * time.Second, // Practical default

		// Initial preamble: read first. NOTE this is the ANSWERING
		// side's shape — FSC-0056's calling side announces with
		// EMSI_INQ (session setup steps 2/3), it never just waits. A
		// caller left on this default historically deadlocked against
		// strict answerers (The Brake! discards an unsolicited DAT and
		// re-REQs forever). Kept as the
		// default only for backward compatibility with the legacy
		// Handshake() role derivation; dialing consumers should use
		// HandshakeCaller (role) + "send_inq" (preamble).
		InitialStrategy:   "wait",
		InitialCRInterval: 500 * time.Millisecond, // Used with "send_cr" strategy
		InitialCRTimeout:  5 * time.Second,        // Used with "send_cr" strategy

		// EMSI_INQ behavior
		PreventiveINQ:        false, // Not in FSC-0056 (configurable)
		PreventiveINQTimeout: 5 * time.Second,
		SendINQTwice:         true, // FSC-0056.001 recommends
		INQInterval:          200 * time.Millisecond,

		// Packet behavior
		SendREQTwice:   true, // FSC-0056.001
		SendACKTwice:   true, // De facto standard (all mailers do this)
		SendNAKOnRetry: true, // FSC-0056.001

		// Compatibility workarounds (enabled by default)
		AcceptFDLenWithCR: true, // FrontDoor bug workaround

		// RX phase: caller should not send REQ on first try per FSC-0056.001
		// (answering system sends REQ; caller waits then sends NAK on retry)
		SkipFirstRXReq: true,

		// Minimum protocol set
		Protocols: []string{"ZMO", "ZAP"},

		// EMSI-II defaults (conservative - EMSI-I compatible)
		EnableEMSI2:        false, // Don't advertise EII by default
		EnableDFB:          false, // Don't advertise DFB by default
		CallerPrefsMode:    true,  // EMSI-II requires caller-prefs
		FileRequestCapable: false, // Don't advertise FRQ by default
		NoFileRequests:     false, // Don't send NRQ unless explicitly disabled
		RequireFNC:         false, // Don't request filename conversion
		LinkCode:           "PUA", // Default: Pickup All
		LinkQualifiers:     nil,   // No qualifiers by default
		PerAKAFlags:        nil,   // No per-AKA flags by default
		SuppressDeprecated: false, // Send ARC, XMA for EMSI-I compat
	}
}

// Copy creates a deep copy of config
func (c *Config) Copy() *Config {
	cp := *c
	cp.Protocols = make([]string, len(c.Protocols))
	copy(cp.Protocols, c.Protocols)
	// Deep copy LinkQualifiers
	if c.LinkQualifiers != nil {
		cp.LinkQualifiers = make([]string, len(c.LinkQualifiers))
		copy(cp.LinkQualifiers, c.LinkQualifiers)
	}
	// Deep copy PerAKAFlags
	if c.PerAKAFlags != nil {
		cp.PerAKAFlags = make(map[int]*PerAKAConfig)
		for k, v := range c.PerAKAFlags {
			if v != nil {
				cp.PerAKAFlags[k] = v.Copy()
			}
		}
	}
	return &cp
}

// Copy creates a copy of PerAKAConfig
func (p *PerAKAConfig) Copy() *PerAKAConfig {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}
