package emsi

import (
	"strings"
	"testing"
)

// TestEMSIFieldTransparencyRoundTrip pins FSC-0056 escaping through a
// full create→parse cycle: braces in mailer strings, brackets and
// backslashes in IDENT sub-fields (the old
// naive '}'-split shifted every later field, and the bracket reader
// lost everything after a literal ']').
func TestEMSIFieldTransparencyRoundTrip(t *testing.T) {
	data := &EMSIData{
		Addresses:     []string{"999:1/2021@fidonet"},
		Password:      "secret",
		MailerName:    "Fido{Mail}",
		MailerVersion: "1.0",
		MailerSerial:  "-",
		SystemName:    "Cool BBS [v2]",
		Location:      `C:\BBS`,
		Sysop:         "Test Sysop",
	}
	packet := CreateEMSI_DAT(data)
	got, err := ParseEMSI_DAT(packet)
	require.NoError(t, err)

	assert.Equal(t, []string{"999:1/2021@fidonet"}, got.Addresses,
		"a '}' in an earlier field must not shift the field sequence")
	assert.Equal(t, "secret", got.Password)
	assert.Equal(t, "Fido{Mail}", got.MailerName)
	assert.Equal(t, "Cool BBS [v2]", got.SystemName,
		"a literal ']' in an IDENT sub-field must survive (']]' doubling)")
	assert.Equal(t, `C:\BBS`, got.Location,
		"a literal backslash must survive the escape round-trip")
	assert.Equal(t, "Test Sysop", got.Sysop)
}

// TestUnescapeEMSIFieldConservative pins the intake tolerance rule: a
// legacy peer's literal backslash text must never be hex-decoded (the
// "C:\BBS → C:\xBBS" corruption), while control-range
// escapes — the only ones our writer emits — decode.
func TestUnescapeEMSIFieldConservative(t *testing.T) {
	assert.Equal(t, `C:\BBS\FIDO`, unescapeEMSIField(`C:\BBS\FIDO`),
		`"\BB" from a non-escaping peer is literal text, not byte 0xBB`)
	assert.Equal(t, "a\tb", unescapeEMSIField(`a\09b`), "control-range hex escapes decode")
	assert.Equal(t, `a\b`, unescapeEMSIField(`a\\b`), "doubled backslash undoubles")
	assert.Equal(t, `trailing\`, unescapeEMSIField(`trailing\`))
}

// TestTokenizeEMSIFieldsFraming pins the '}}'-doubling framing and
// that the tokenizer does NOT double-process nested escapes (the
// IDENT field reaches its bracket reader intact).
func TestTokenizeEMSIFieldsFraming(t *testing.T) {
	fields := tokenizeEMSIFields("{EMSI}{a}}b}{plain}")
	require.Len(t, fields, 3)
	assert.Equal(t, "EMSI", fields[0])
	assert.Equal(t, "a}b", fields[1])
	assert.Equal(t, "plain", fields[2])

	// Escapes pass through untouched — the consumer unescapes once.
	fields = tokenizeEMSIFields(`{x\\y}`)
	require.Len(t, fields, 1)
	assert.Equal(t, `x\\y`, fields[0])
}

// TestExtractBracketsDoubling pins the ']]' sub-field rule.
func TestExtractBracketsDoubling(t *testing.T) {
	got := extractBrackets("[one][two ]] half][three]")
	require.Len(t, got, 3)
	assert.Equal(t, "one", got[0])
	assert.Equal(t, "two ] half", got[1])
	assert.Equal(t, "three", got[2])
}

// TestParseEMSIDATPlainStillWorks guards the common case: a DAT with
// no escapes anywhere parses field-for-field as before.
func TestParseEMSIDATPlainStillWorks(t *testing.T) {
	data := &EMSIData{
		Addresses:     []string{"999:2/100@fidonet", "999:2/101@fidonet"},
		Password:      "pw",
		MailerName:    "TestMailer",
		MailerVersion: "1.0",
		MailerSerial:  "-",
		SystemName:    "Postmortem",
		Location:      "Somewhere",
		Sysop:         "SysOp",
	}
	packet := CreateEMSI_DAT(data)
	assert.False(t, strings.Contains(packet, `\\`),
		"clean strings must be identity-mapped on the wire")
	got, err := ParseEMSI_DAT(packet)
	require.NoError(t, err)
	assert.Equal(t, data.Addresses, got.Addresses)
	assert.Equal(t, "TestMailer", got.MailerName)
	assert.Equal(t, "Postmortem", got.SystemName)
}
