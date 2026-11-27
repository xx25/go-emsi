package emsi

import "testing"

// Every token the matcher knows must be reported, or the oracle would
// bless banner text that derails a peer. This is the test that keeps
// ContainsToken honest as fixedTokenDefs grows.
func TestContainsTokenFindsEveryFixedToken(t *testing.T) {
	for _, def := range fixedTokenDefs {
		if !ContainsToken([]byte(def.fullCRC)) {
			t.Errorf("ContainsToken missed %s (%q)", def.suffix, def.fullCRC)
		}
		// Embedded in surrounding banner text, which is how it would
		// actually arrive in an operator's contact block.
		wrapped := "welcome to the node " + def.fullCRC + " please write"
		if !ContainsToken([]byte(wrapped)) {
			t.Errorf("ContainsToken missed embedded %s", def.suffix)
		}
	}
}

func TestContainsTokenFindsDATWithAndWithoutPrefix(t *testing.T) {
	if !ContainsToken([]byte("**EMSI_DAT0044")) {
		t.Error("missed prefixed EMSI_DAT")
	}
	// The matcher does not require the "**" prefix, so neither may the
	// oracle — this is precisely the case a naive scrub would miss.
	if !ContainsToken([]byte("see EMSI_DAT for details")) {
		t.Error("missed bare EMSI_DAT")
	}
}

// FSC-0056's 7-bit tolerance: the matcher strips the high bit before
// matching, so a token with parity bits set is still a token.
func TestContainsTokenStripsTheHighBit(t *testing.T) {
	high := make([]byte, 0, len(EMSI_INQ))
	for i := 0; i < len(EMSI_INQ); i++ {
		high = append(high, EMSI_INQ[i]|0x80)
	}
	if !ContainsToken(high) {
		t.Error("missed a high-bit-set EMSI_INQ; a raw substring check would too")
	}
}

func TestContainsTokenIgnoresOrdinaryText(t *testing.T) {
	safe := []string{
		"",
		"TestMailer node 999:2/100 -- sysop Test Operator",
		"Write: mail@example.org or netmail to 999:2/100",
		"EMSI without the underscore",
		"EMSI_XYZ is not a registered token",
		"**not a token**",
		"================================================",
	}
	for _, s := range safe {
		if ContainsToken([]byte(s)) {
			t.Errorf("ContainsToken flagged safe text %q", s)
		}
	}
}

// A token whose CRC is wrong is not a token — matchToken rejects it,
// and the oracle must agree, or it would refuse harmless text.
func TestContainsTokenRejectsABadCRC(t *testing.T) {
	if ContainsToken([]byte("**EMSI_INQ0000")) {
		t.Error("flagged EMSI_INQ with a bad CRC; matchToken rejects it")
	}
}

// The window slides, so a token must be found at any offset — including
// one longer than the 14-byte window itself.
func TestContainsTokenFindsATokenAtAnyOffset(t *testing.T) {
	for _, pad := range []int{0, 1, 13, 14, 100} {
		data := make([]byte, pad)
		for i := range data {
			data[i] = 'x'
		}
		data = append(data, []byte(EMSI_REQ)...)
		if !ContainsToken(data) {
			t.Errorf("missed a token at offset %d", pad)
		}
	}
}
