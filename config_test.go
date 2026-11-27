package emsi

import (
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	// Test FSC-0056.001 standard timeouts
	if cfg.MasterTimeout != 60*time.Second {
		t.Errorf("MasterTimeout: expected 60s, got %v", cfg.MasterTimeout)
	}
	if cfg.StepTimeout != 20*time.Second {
		t.Errorf("StepTimeout: expected 20s, got %v", cfg.StepTimeout)
	}
	if cfg.FirstStepTimeout != 10*time.Second {
		t.Errorf("FirstStepTimeout: expected 10s, got %v", cfg.FirstStepTimeout)
	}
	if cfg.CharacterTimeout != 5*time.Second {
		t.Errorf("CharacterTimeout: expected 5s, got %v", cfg.CharacterTimeout)
	}

	// Test FSC-0056.001 standard retries
	if cfg.MaxRetries != 6 {
		t.Errorf("MaxRetries: expected 6, got %d", cfg.MaxRetries)
	}
	if cfg.RetryDelay != 1*time.Second {
		t.Errorf("RetryDelay: expected 1s, got %v", cfg.RetryDelay)
	}

	// Test initial handshake defaults
	if cfg.InitialStrategy != "wait" {
		t.Errorf("InitialStrategy: expected 'wait', got %q", cfg.InitialStrategy)
	}
	if cfg.InitialCRInterval != 500*time.Millisecond {
		t.Errorf("InitialCRInterval: expected 500ms, got %v", cfg.InitialCRInterval)
	}
	if cfg.InitialCRTimeout != 5*time.Second {
		t.Errorf("InitialCRTimeout: expected 5s, got %v", cfg.InitialCRTimeout)
	}

	// Test EMSI_INQ behavior
	if cfg.PreventiveINQ != false {
		t.Errorf("PreventiveINQ: expected false, got %v", cfg.PreventiveINQ)
	}
	if cfg.SendINQTwice != true {
		t.Errorf("SendINQTwice: expected true, got %v", cfg.SendINQTwice)
	}
	if cfg.INQInterval != 200*time.Millisecond {
		t.Errorf("INQInterval: expected 200ms, got %v", cfg.INQInterval)
	}

	// Test packet behavior
	if cfg.SendREQTwice != true {
		t.Errorf("SendREQTwice: expected true, got %v", cfg.SendREQTwice)
	}
	if cfg.SendACKTwice != true {
		t.Errorf("SendACKTwice: expected true, got %v", cfg.SendACKTwice)
	}
	if cfg.SendNAKOnRetry != true {
		t.Errorf("SendNAKOnRetry: expected true, got %v", cfg.SendNAKOnRetry)
	}

	// Test compatibility
	if cfg.AcceptFDLenWithCR != true {
		t.Errorf("AcceptFDLenWithCR: expected true, got %v", cfg.AcceptFDLenWithCR)
	}

	// Test protocols
	if len(cfg.Protocols) != 2 || cfg.Protocols[0] != "ZMO" || cfg.Protocols[1] != "ZAP" {
		t.Errorf("Protocols: expected [ZMO, ZAP], got %v", cfg.Protocols)
	}
}

func TestConfigCopy(t *testing.T) {
	orig := DefaultConfig()
	orig.Protocols = []string{"ZMO", "ZAP", "HYD"}

	cp := orig.Copy()

	// Verify copy has same values
	if cp.MasterTimeout != orig.MasterTimeout {
		t.Errorf("Copy MasterTimeout mismatch")
	}
	if len(cp.Protocols) != len(orig.Protocols) {
		t.Errorf("Copy Protocols length mismatch")
	}

	// Modify copy and verify original unchanged
	cp.MasterTimeout = 30 * time.Second
	cp.Protocols[0] = "DZA"

	if orig.MasterTimeout != 60*time.Second {
		t.Errorf("Original MasterTimeout was modified")
	}
	if orig.Protocols[0] != "ZMO" {
		t.Errorf("Original Protocols was modified")
	}
}

func TestEMSI2ConfigDefaults(t *testing.T) {
	cfg := DefaultConfig()

	// EMSI-II should be disabled by default for backward compatibility
	if cfg.EnableEMSI2 != false {
		t.Errorf("EnableEMSI2: expected false (backward compat), got %v", cfg.EnableEMSI2)
	}
	if cfg.EnableDFB != false {
		t.Errorf("EnableDFB: expected false, got %v", cfg.EnableDFB)
	}
	if cfg.CallerPrefsMode != true {
		t.Errorf("CallerPrefsMode: expected true (EMSI-II spec), got %v", cfg.CallerPrefsMode)
	}
	if cfg.FileRequestCapable != false {
		t.Errorf("FileRequestCapable: expected false, got %v", cfg.FileRequestCapable)
	}
	if cfg.NoFileRequests != false {
		t.Errorf("NoFileRequests: expected false, got %v", cfg.NoFileRequests)
	}
	if cfg.RequireFNC != false {
		t.Errorf("RequireFNC: expected false, got %v", cfg.RequireFNC)
	}
	if cfg.LinkCode != "PUA" {
		t.Errorf("LinkCode: expected 'PUA', got %q", cfg.LinkCode)
	}
	if cfg.LinkQualifiers != nil {
		t.Errorf("LinkQualifiers: expected nil, got %v", cfg.LinkQualifiers)
	}
	if cfg.PerAKAFlags != nil {
		t.Errorf("PerAKAFlags: expected nil, got %v", cfg.PerAKAFlags)
	}
	if cfg.SuppressDeprecated != false {
		t.Errorf("SuppressDeprecated: expected false, got %v", cfg.SuppressDeprecated)
	}
}

// TestPerAKAFlagsConfig tests PerAKAConfig handling
func TestPerAKAFlagsConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableEMSI2 = true

	// Create per-AKA flags
	pickup := true
	hold := true
	holdRequests := true

	cfg.PerAKAFlags = map[int]*PerAKAConfig{
		0: {Pickup: &pickup},
		1: {Hold: &hold, HoldRequests: &holdRequests},
	}

	// Test copy preserves per-AKA flags
	cp := cfg.Copy()
	if cp.PerAKAFlags == nil {
		t.Fatal("Copy should preserve PerAKAFlags")
	}
	if len(cp.PerAKAFlags) != 2 {
		t.Errorf("Copy PerAKAFlags length: expected 2, got %d", len(cp.PerAKAFlags))
	}
	if cp.PerAKAFlags[0] == nil || cp.PerAKAFlags[0].Pickup == nil || !*cp.PerAKAFlags[0].Pickup {
		t.Error("Copy PerAKAFlags[0].Pickup not preserved")
	}
	if cp.PerAKAFlags[1] == nil || cp.PerAKAFlags[1].Hold == nil || !*cp.PerAKAFlags[1].Hold {
		t.Error("Copy PerAKAFlags[1].Hold not preserved")
	}

	// Verify deep copy (modification doesn't affect original)
	newValue := false
	cp.PerAKAFlags[0].Pickup = &newValue
	if !*cfg.PerAKAFlags[0].Pickup {
		t.Error("Modifying copy affected original PerAKAFlags")
	}
}

// TestPerAKAConfigCopy tests PerAKAConfig.Copy method
func TestPerAKAConfigCopy(t *testing.T) {
	pickup := true
	hold := true

	orig := &PerAKAConfig{
		Pickup: &pickup,
		Hold:   &hold,
	}

	cp := orig.Copy()

	// Verify copy has same values
	if cp.Pickup == nil || !*cp.Pickup {
		t.Error("Copy should preserve Pickup")
	}
	if cp.Hold == nil || !*cp.Hold {
		t.Error("Copy should preserve Hold")
	}

	// Verify nil copy
	var nilConfig *PerAKAConfig
	if nilConfig.Copy() != nil {
		t.Error("Copy of nil should return nil")
	}
}
