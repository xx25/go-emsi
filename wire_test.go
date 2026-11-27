package emsi

import (
	"fmt"
	"testing"
)

// The handshake tests run this package against itself, so they cannot
// notice a wrong constant. These pin the wire as FSC-0056 writes it.

func TestFixedTokensCarryTheirOwnCRC(t *testing.T) {
	// Each fixed token is "**" + "EMSI_xxx" + four hex digits: the
	// CRC-16/XMODEM of the eight characters after the asterisks.
	for token, want := range map[string]string{
		EMSI_INQ: "**EMSI_INQC816",
		EMSI_REQ: "**EMSI_REQA77E",
		EMSI_ACK: "**EMSI_ACKA490",
		EMSI_NAK: "**EMSI_NAKEEC3",
		EMSI_CLI: "**EMSI_CLIFA8C",
		EMSI_HBT: "**EMSI_HBTEAEE",
	} {
		if token != want {
			t.Errorf("token %q, want %q", token, want)
		}
		body, crc := token[2:10], token[10:]
		if got := fmt.Sprintf("%04X", CalculateCRC16([]byte(body))); got != crc {
			t.Errorf("%s: CRC %s, the token says %s", body, got, crc)
		}
	}
}

func TestCRCKnownVector(t *testing.T) {
	// CRC-16/XMODEM check value.
	if got := CalculateCRC16([]byte("123456789")); got != 0x31c3 {
		t.Errorf("CRC = %#04x, want 0x31c3", got)
	}
}

// With no mailer name configured the DAT carries an empty one — never a
// built-in product name.
func TestNoBuiltInMailerIdentity(t *testing.T) {
	dat := CreateEMSI_DATWithConfig(&EMSIData{
		SystemName: "System", Sysop: "Sysop", Location: "Place",
		Addresses: []string{"999:1/2@testnet"}, Protocols: []string{"ZAP"},
	}, DefaultConfig())
	parsed, err := ParseEMSI_DAT(dat)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.MailerName != "" || parsed.MailerVersion != "" {
		t.Errorf("mailer identity %q %q, want empty", parsed.MailerName, parsed.MailerVersion)
	}
}
