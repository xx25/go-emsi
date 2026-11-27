package emsi

import (
	"strings"
	"sync"
	"time"
)

// NodeOverride holds per-node configuration overrides
// Only non-nil fields override the global config
type NodeOverride struct {
	// Timeouts
	MasterTimeout    *time.Duration `yaml:"master_timeout,omitempty"`
	StepTimeout      *time.Duration `yaml:"step_timeout,omitempty"`
	FirstStepTimeout *time.Duration `yaml:"first_step_timeout,omitempty"`
	CharacterTimeout *time.Duration `yaml:"character_timeout,omitempty"`

	// Retry Settings
	MaxRetries *int           `yaml:"max_retries,omitempty"`
	RetryDelay *time.Duration `yaml:"retry_delay,omitempty"`

	// Initial Handshake
	InitialStrategy   *string        `yaml:"initial_strategy,omitempty"`
	InitialCRInterval *time.Duration `yaml:"initial_cr_interval,omitempty"`
	InitialCRTimeout  *time.Duration `yaml:"initial_cr_timeout,omitempty"`

	// EMSI_INQ Behavior
	PreventiveINQ        *bool          `yaml:"preventive_inq,omitempty"`
	PreventiveINQTimeout *time.Duration `yaml:"preventive_inq_timeout,omitempty"`
	SendINQTwice         *bool          `yaml:"send_inq_twice,omitempty"`
	INQInterval          *time.Duration `yaml:"inq_interval,omitempty"`

	// EMSI_REQ/ACK Behavior
	SendREQTwice   *bool `yaml:"send_req_twice,omitempty"`
	SendACKTwice   *bool `yaml:"send_ack_twice,omitempty"`
	SendNAKOnRetry *bool `yaml:"send_nak_on_retry,omitempty"`

	// Compatibility
	AcceptFDLenWithCR *bool `yaml:"accept_fd_len_with_cr,omitempty"`

	// RX Phase Behavior
	SkipFirstRXReq *bool `yaml:"skip_first_rx_req,omitempty"`

	// Protocol Features - pointer allows explicit empty list for NCP
	Protocols *[]string `yaml:"protocols,omitempty"`

	// EMSI-II Overrides (FSC-0088.001)
	EnableEMSI2        *bool                 `yaml:"enable_emsi2,omitempty"`
	EnableDFB          *bool                 `yaml:"enable_dfb,omitempty"`
	CallerPrefsMode    *bool                 `yaml:"caller_prefs_mode,omitempty"`
	FileRequestCapable *bool                 `yaml:"file_request_capable,omitempty"`
	NoFileRequests     *bool                 `yaml:"no_file_requests,omitempty"`
	RequireFNC         *bool                 `yaml:"require_fnc,omitempty"`
	LinkCode           *string               `yaml:"link_code,omitempty"`
	LinkQualifiers     *[]string             `yaml:"link_qualifiers,omitempty"`
	PerAKAFlags        map[int]*PerAKAConfig `yaml:"per_aka_flags,omitempty"`
	SuppressDeprecated *bool                 `yaml:"suppress_deprecated,omitempty"`
}

// ConfigManager manages global config and per-node overrides
// Thread-safe for concurrent access
type ConfigManager struct {
	mu        sync.RWMutex
	global    *Config
	overrides map[string]*NodeOverride // key: normalized FidoNet address
}

// NewConfigManager creates a config manager with FSC-0056.001 defaults
func NewConfigManager() *ConfigManager {
	return &ConfigManager{
		global:    DefaultConfig(),
		overrides: make(map[string]*NodeOverride),
	}
}

// NewConfigManagerWithConfig creates a config manager with custom global config
// Merges non-zero non-bool fields from provided config, then applies default-false
// bool fields that are set to true. This properly handles partial YAML configs.
//
// Note: To override default-true bools (like SendINQTwice) to false, use NodeOverride
// which supports pointer bools for proper set/unset distinction.
func NewConfigManagerWithConfig(global *Config) *ConfigManager {
	merged := DefaultConfig()
	if global != nil {
		// Merge non-bool fields (safe for partial configs)
		merged.MergeFrom(global)
		// Apply default-false bools that are explicitly set to true
		// This avoids zeroing default-true bools like SendINQTwice
		merged.applyDefaultFalseBoolsFrom(global)
	}
	return &ConfigManager{
		global:    merged,
		overrides: make(map[string]*NodeOverride),
	}
}

// GetConfigForNode returns effective config for a specific node
// Returns a copy, safe for concurrent use
func (m *ConfigManager) GetConfigForNode(addr string) *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cfg := m.global.Copy()
	if override, ok := m.overrides[normalizeConfigAddress(addr)]; ok {
		cfg.ApplyOverride(override)
	}
	return cfg
}

// SetOverride sets per-node override
// The override is defensively copied to prevent shared mutation.
func (m *ConfigManager) SetOverride(addr string, override *NodeOverride) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if override != nil {
		override = override.Copy()
	}
	m.overrides[normalizeConfigAddress(addr)] = override
}

// LoadOverrides loads per-node overrides from a map (typically from YAML)
// Overrides are defensively copied to prevent shared mutation.
func (m *ConfigManager) LoadOverrides(overrides map[string]*NodeOverride) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for addr, override := range overrides {
		if override != nil {
			override = override.Copy()
		}
		m.overrides[normalizeConfigAddress(addr)] = override
	}
}

// Copy creates a copy of NodeOverride
// Since all fields are pointers to immutable primitives, a shallow copy is sufficient.
func (n *NodeOverride) Copy() *NodeOverride {
	if n == nil {
		return nil
	}
	cp := *n
	// Deep copy Protocols slice if present
	if n.Protocols != nil {
		protocols := make([]string, len(*n.Protocols))
		copy(protocols, *n.Protocols)
		cp.Protocols = &protocols
	}
	// Deep copy LinkQualifiers slice if present
	if n.LinkQualifiers != nil {
		qualifiers := make([]string, len(*n.LinkQualifiers))
		copy(qualifiers, *n.LinkQualifiers)
		cp.LinkQualifiers = &qualifiers
	}
	// Deep copy PerAKAFlags map if present
	if n.PerAKAFlags != nil {
		cp.PerAKAFlags = make(map[int]*PerAKAConfig)
		for k, v := range n.PerAKAFlags {
			if v != nil {
				cp.PerAKAFlags[k] = v.Copy()
			}
		}
	}
	return &cp
}

// MergeFrom merges non-zero values from another config
// Used to apply partial YAML configs over defaults
// NOTE: Bool fields are NOT merged - use MergeFromComplete for full config merging
func (c *Config) MergeFrom(other *Config) {
	if other == nil {
		return
	}
	c.mergeNonBoolFields(other)
}

// MergeFromComplete merges ALL fields including bools from another config.
// Non-bool fields use non-zero merge semantics; bool fields are copied directly.
// WARNING: This will zero default-true bools if other has them as false.
// For partial YAML configs, use MergeFrom + applyDefaultFalseBoolsFrom instead.
func (c *Config) MergeFromComplete(other *Config) {
	if other == nil {
		return
	}
	c.mergeNonBoolFields(other)

	// Copy all bool fields - caller indicates they want complete merge
	c.PreventiveINQ = other.PreventiveINQ
	c.SendINQTwice = other.SendINQTwice
	c.SendREQTwice = other.SendREQTwice
	c.SendACKTwice = other.SendACKTwice
	c.SendNAKOnRetry = other.SendNAKOnRetry
	c.AcceptFDLenWithCR = other.AcceptFDLenWithCR
	c.EnableEMSI2 = other.EnableEMSI2
	c.EnableDFB = other.EnableDFB
	c.CallerPrefsMode = other.CallerPrefsMode
	c.FileRequestCapable = other.FileRequestCapable
	c.NoFileRequests = other.NoFileRequests
	c.RequireFNC = other.RequireFNC
	c.SuppressDeprecated = other.SuppressDeprecated
	c.SkipFirstRXReq = other.SkipFirstRXReq
}

// applyDefaultFalseBoolsFrom applies bool fields that default to false when set to true.
// Since we can't distinguish "not set" from "explicitly false" with non-pointer bools,
// we only apply true values. This fixes the bug where enable_emsi2: true was ignored
// while preserving default-true bools like SendINQTwice in partial configs.
//
// Note: To set bools to false (override default-true values), use NodeOverride which
// uses pointer bools and can properly distinguish set vs unset.
func (c *Config) applyDefaultFalseBoolsFrom(other *Config) {
	if other == nil {
		return
	}
	// Only apply true values - false could mean "not set" in YAML
	// All these bools default to false, so true means explicitly enabled
	if other.PreventiveINQ {
		c.PreventiveINQ = true
	}
	if other.EnableEMSI2 {
		c.EnableEMSI2 = true
	}
	if other.EnableDFB {
		c.EnableDFB = true
	}
	if other.FileRequestCapable {
		c.FileRequestCapable = true
	}
	if other.NoFileRequests {
		c.NoFileRequests = true
	}
	if other.RequireFNC {
		c.RequireFNC = true
	}
	if other.SuppressDeprecated {
		c.SuppressDeprecated = true
	}
	if other.SkipFirstRXReq {
		c.SkipFirstRXReq = true
	}
}

// mergeNonBoolFields merges non-zero non-bool values from another config
func (c *Config) mergeNonBoolFields(other *Config) {
	if other.MasterTimeout != 0 {
		c.MasterTimeout = other.MasterTimeout
	}
	if other.StepTimeout != 0 {
		c.StepTimeout = other.StepTimeout
	}
	if other.FirstStepTimeout != 0 {
		c.FirstStepTimeout = other.FirstStepTimeout
	}
	if other.CharacterTimeout != 0 {
		c.CharacterTimeout = other.CharacterTimeout
	}
	if other.MaxRetries != 0 {
		c.MaxRetries = other.MaxRetries
	}
	if other.RetryDelay != 0 {
		c.RetryDelay = other.RetryDelay
	}
	if other.InitialStrategy != "" {
		c.InitialStrategy = other.InitialStrategy
	}
	if other.InitialCRInterval != 0 {
		c.InitialCRInterval = other.InitialCRInterval
	}
	if other.InitialCRTimeout != 0 {
		c.InitialCRTimeout = other.InitialCRTimeout
	}
	if other.PreventiveINQTimeout != 0 {
		c.PreventiveINQTimeout = other.PreventiveINQTimeout
	}
	if other.INQInterval != 0 {
		c.INQInterval = other.INQInterval
	}
	// Protocols: check for non-nil (not length) to allow empty slice for NCP
	if other.Protocols != nil {
		c.Protocols = make([]string, len(other.Protocols))
		copy(c.Protocols, other.Protocols)
	}

	// EMSI-II non-bool fields
	if other.LinkCode != "" {
		c.LinkCode = other.LinkCode
	}
	if other.LinkQualifiers != nil {
		c.LinkQualifiers = make([]string, len(other.LinkQualifiers))
		copy(c.LinkQualifiers, other.LinkQualifiers)
	}
	if other.PerAKAFlags != nil {
		c.PerAKAFlags = make(map[int]*PerAKAConfig)
		for k, v := range other.PerAKAFlags {
			if v != nil {
				c.PerAKAFlags[k] = v.Copy()
			}
		}
	}

	// Runtime/identity fields (yaml:"-"): never populated from YAML,
	// but a programmatically-built global passed to
	// NewConfigManagerWithConfig must not lose them in the merge.
	// Role rides here so an always-one-role consumer (a tool
	// that only ever dials) can pin it once on its global config.
	if other.Role != "" {
		c.Role = other.Role
	}
	if other.Logger != nil {
		c.Logger = other.Logger
	}
	if other.SessionPassword != "" {
		c.SessionPassword = other.SessionPassword
	}
	if other.SessionPasswordFn != nil {
		c.SessionPasswordFn = other.SessionPasswordFn
	}
	if other.MailerName != "" {
		c.MailerName = other.MailerName
	}
	if other.MailerVersion != "" {
		c.MailerVersion = other.MailerVersion
	}
	if other.MailerCode != "" {
		c.MailerCode = other.MailerCode
	}
}

// ApplyOverride applies non-nil override fields to config
func (c *Config) ApplyOverride(override *NodeOverride) {
	if override == nil {
		return
	}
	// Timeouts
	if override.MasterTimeout != nil {
		c.MasterTimeout = *override.MasterTimeout
	}
	if override.StepTimeout != nil {
		c.StepTimeout = *override.StepTimeout
	}
	if override.FirstStepTimeout != nil {
		c.FirstStepTimeout = *override.FirstStepTimeout
	}
	if override.CharacterTimeout != nil {
		c.CharacterTimeout = *override.CharacterTimeout
	}
	// Retry Settings
	if override.MaxRetries != nil {
		c.MaxRetries = *override.MaxRetries
	}
	if override.RetryDelay != nil {
		c.RetryDelay = *override.RetryDelay
	}
	// Initial Handshake
	if override.InitialStrategy != nil {
		c.InitialStrategy = *override.InitialStrategy
	}
	if override.InitialCRInterval != nil {
		c.InitialCRInterval = *override.InitialCRInterval
	}
	if override.InitialCRTimeout != nil {
		c.InitialCRTimeout = *override.InitialCRTimeout
	}
	// EMSI_INQ Behavior
	if override.PreventiveINQ != nil {
		c.PreventiveINQ = *override.PreventiveINQ
	}
	if override.PreventiveINQTimeout != nil {
		c.PreventiveINQTimeout = *override.PreventiveINQTimeout
	}
	if override.SendINQTwice != nil {
		c.SendINQTwice = *override.SendINQTwice
	}
	if override.INQInterval != nil {
		c.INQInterval = *override.INQInterval
	}
	// EMSI_REQ/ACK Behavior
	if override.SendREQTwice != nil {
		c.SendREQTwice = *override.SendREQTwice
	}
	if override.SendACKTwice != nil {
		c.SendACKTwice = *override.SendACKTwice
	}
	if override.SendNAKOnRetry != nil {
		c.SendNAKOnRetry = *override.SendNAKOnRetry
	}
	// Compatibility
	if override.AcceptFDLenWithCR != nil {
		c.AcceptFDLenWithCR = *override.AcceptFDLenWithCR
	}
	// RX Phase
	if override.SkipFirstRXReq != nil {
		c.SkipFirstRXReq = *override.SkipFirstRXReq
	}
	// Protocols - pointer allows explicit empty list for NCP
	if override.Protocols != nil {
		c.Protocols = make([]string, len(*override.Protocols))
		copy(c.Protocols, *override.Protocols)
	}

	// EMSI-II Overrides (FSC-0088.001)
	if override.EnableEMSI2 != nil {
		c.EnableEMSI2 = *override.EnableEMSI2
	}
	if override.EnableDFB != nil {
		c.EnableDFB = *override.EnableDFB
	}
	if override.CallerPrefsMode != nil {
		c.CallerPrefsMode = *override.CallerPrefsMode
	}
	if override.FileRequestCapable != nil {
		c.FileRequestCapable = *override.FileRequestCapable
	}
	if override.NoFileRequests != nil {
		c.NoFileRequests = *override.NoFileRequests
	}
	if override.RequireFNC != nil {
		c.RequireFNC = *override.RequireFNC
	}
	if override.LinkCode != nil {
		c.LinkCode = *override.LinkCode
	}
	if override.LinkQualifiers != nil {
		c.LinkQualifiers = make([]string, len(*override.LinkQualifiers))
		copy(c.LinkQualifiers, *override.LinkQualifiers)
	}
	if override.PerAKAFlags != nil {
		c.PerAKAFlags = make(map[int]*PerAKAConfig)
		for k, v := range override.PerAKAFlags {
			if v != nil {
				c.PerAKAFlags[k] = v.Copy()
			}
		}
	}
	if override.SuppressDeprecated != nil {
		c.SuppressDeprecated = *override.SuppressDeprecated
	}
}

// normalizeConfigAddress converts "999:1/2021.0" to "999:1/2021"
func normalizeConfigAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimSuffix(addr, ".0")
	return addr
}
