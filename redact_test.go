package emsi

import (
	"strings"
	"testing"
)

// TestRedactPasswordReplacesAllOccurrences pins the debug-log fix:
// the password substring must be replaced in the redacted copy,
// however many times it appears (the wire packet usually contains
// the password exactly once, but the helper is defensive).
func TestRedactPasswordReplacesAllOccurrences(t *testing.T) {
	got := redactPassword("hello s3cr3t world s3cr3t", "s3cr3t")
	assert.Equal(t, "hello ***REDACTED*** world ***REDACTED***", got)
	assert.False(t, strings.Contains(got, "s3cr3t"))
}

// TestRedactPasswordEmptyIsNoOp pins that an empty password leaves
// the input untouched — otherwise we'd replace every empty
// substring (Go's strings.ReplaceAll on "" does a defined thing
// but we want a clean "no secret to redact" no-op).
func TestRedactPasswordEmptyIsNoOp(t *testing.T) {
	got := redactPassword("**EMSI_DAT{...}", "")
	assert.Equal(t, "**EMSI_DAT{...}", got)
}

// TestResolveSessionPasswordPrefersDynamic pins that
// Config.SessionPasswordFn wins over Config.SessionPassword when
// non-nil AND returns a non-empty value — an answerer's
// per-peer-lookup model.
func TestResolveSessionPasswordPrefersDynamic(t *testing.T) {
	s := &Session{
		config: &Config{
			SessionPassword: "static",
			SessionPasswordFn: func(addrs []string) string {
				if len(addrs) == 0 {
					return ""
				}
				return "dynamic-for-" + addrs[0]
			},
		},
		remoteInfo: &EMSIData{Addresses: []string{"999:1/469@fidonet"}},
	}
	assert.Equal(t, "dynamic-for-999:1/469@fidonet", s.resolveSessionPassword())
}

// TestResolveSessionPasswordFallsBackToStatic pins the originator
// path: SessionPasswordFn nil, the static field is used.
func TestResolveSessionPasswordFallsBackToStatic(t *testing.T) {
	s := &Session{
		config: &Config{SessionPassword: "static-only"},
	}
	assert.Equal(t, "static-only", s.resolveSessionPassword())
}

// TestResolveSessionPasswordFnEmptyFallsBackToStatic pins that
// the callback returning empty (unknown peer) falls back to the
// static field, NOT silently dropping to "" — important for
// scenarios where an answerer has a default-for-no-match secret
// configured via SessionPassword.
func TestResolveSessionPasswordFnEmptyFallsBackToStatic(t *testing.T) {
	s := &Session{
		config: &Config{
			SessionPassword:   "fallback",
			SessionPasswordFn: func(_ []string) string { return "" },
		},
	}
	assert.Equal(t, "fallback", s.resolveSessionPassword())
}

// TestNormalizeOfferedPasswordCollapsesSentinels pins the
// "no password" normalization: empty, whitespace-only, and the "-"
// no-auth sentinel collapse to "" so EMSI_DAT advertises the
// FSC-0056 "no shared-secret offered" empty field instead of
// literally putting "-" or whitespace on the wire.
func TestNormalizeOfferedPasswordCollapsesSentinels(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", ""},
		{"-", ""},
		{"   ", ""},
		{"  -  ", ""},
		{"secret", "secret"},
		{"  secret  ", "secret"}, // trim, but keep the value
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, normalizeOfferedPassword(tc.in),
			"normalizeOfferedPassword(%q)", tc.in)
	}
}

// TestResolveSessionPasswordStaticSentinelGoesOutAsEmpty pins the
// rule at the resolver layer: a link configured with
// SessionPassword="-" must NOT advertise "-" in EMSI_DAT.
func TestResolveSessionPasswordStaticSentinelGoesOutAsEmpty(t *testing.T) {
	s := &Session{config: &Config{SessionPassword: "-"}}
	assert.Equal(t, "", s.resolveSessionPassword())
}

// TestResolveSessionPasswordFnSentinelFallsBackToStatic pins the
// dynamic side: a lookup returning "-" for a known peer
// (e.g. a configured-but-no-password link) is treated as "no
// password" and the resolver moves on to the static fallback.
func TestResolveSessionPasswordFnSentinelFallsBackToStatic(t *testing.T) {
	s := &Session{
		config: &Config{
			SessionPassword:   "fallback",
			SessionPasswordFn: func(_ []string) string { return "-" },
		},
	}
	assert.Equal(t, "fallback", s.resolveSessionPassword(),
		`Fn returning "-" must be treated as no-secret-offered and the static fallback wins`)
}
