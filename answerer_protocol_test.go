package emsi

// FSC-0056 / FSC-0088 answerer protocol selection:
//
//	"The answering system selects and presents the FIRST protocol from the
//	 callers list that it supports. The answering system must present only
//	 ONE protocol." (FSC-0088, Protocol Capabilities)
//
// The answerer composes its DAT after the caller's arrived (remoteInfo set),
// so sendEMSI_DAT narrows the advertised list to that single selection —
// recorded so selectProtocol() resolves to the very protocol advertised.

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestFirstCallerProtocol(t *testing.T) {
	cases := []struct {
		name    string
		callers []string
		ours    []string
		want    string
	}{
		{"caller order wins over ours", []string{"ZMO", "TCP"}, []string{"TCP", "ZAP", "ZMO"}, "ZMO"},
		{"first caller entry unsupported falls to next", []string{"HYD", "ZAP"}, []string{"ZAP", "ZMO"}, "ZAP"},
		{"case-insensitive, our canonical casing returned", []string{"zap"}, []string{"ZAP"}, "ZAP"},
		{"no overlap", []string{"HYD", "JAN"}, []string{"ZAP", "ZMO"}, ""},
		{"caller listed nothing", nil, []string{"ZAP"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, firstCallerProtocol(tc.callers, tc.ours))
		})
	}
}

// answererDAT drives sendEMSI_DAT on a session that already holds the
// caller's DAT (the answerer position) and returns the parsed packet.
func answererDAT(t *testing.T, cfg *Config, callerProtocols []string) (*EMSIData, *Session) {
	t.Helper()
	return answererDATFrom(t, cfg, &EMSIData{
		Addresses: []string{"999:1/1042"},
		Protocols: callerProtocols,
	})
}

func answererDATFrom(t *testing.T, cfg *Config, caller *EMSIData) (*EMSIData, *Session) {
	t.Helper()
	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()

	s := NewSessionWithInfoAndConfig(ours, "999:2/100", "Sys", "Op", "Loc", cfg)
	s.remoteInfo = caller

	got := make(chan string, 1)
	go func() {
		_ = theirs.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		var sb strings.Builder
		for {
			n, err := theirs.Read(buf)
			sb.Write(buf[:n])
			if err != nil || strings.HasSuffix(sb.String(), "\r\r") {
				got <- sb.String()
				return
			}
		}
	}()
	require.NoError(t, s.sendEMSI_DAT())

	raw := strings.TrimRight(<-got, "\r")
	parsed, err := ParseEMSI_DAT(raw)
	require.NoError(t, err)
	return parsed, s
}

// TestAnswererDATPresentsSingleCallerProtocol: the answerer advertises
// exactly ONE protocol — the first caller-listed one it supports — and
// selectProtocol resolves to that same protocol.
func TestAnswererDATPresentsSingleCallerProtocol(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"TCP", "ZAP", "DZA", "ZMO"} // our preference: TCP first

	// The caller prefers ZMO — its order is authoritative.
	parsed, s := answererDAT(t, cfg, []string{"ZMO", "TCP"})
	assert.Equal(t, []string{"ZMO"}, parsed.Protocols,
		"answerer presents exactly the first caller-listed protocol it supports")
	assert.Equal(t, "ZMO", s.selectProtocol(),
		"the negotiated protocol equals the advertised one")
	assert.Equal(t, "ZMO", s.GetSelectedProtocol())
}

// TestOriginatorDATFirstStillPresentsFullList is the regression for the
// DAT-first hazard: an ORIGINATOR (InitialStrategy "send_inq") whose dialed
// peer answers with its DAT directly has remoteInfo populated before it
// composes its own DAT — but must STILL advertise its full caller-preference
// list, never narrow to the peer's pick. Role is keyed on InitialStrategy,
// not "remoteInfo != nil", so this holds.
func TestOriginatorDATFirstStillPresentsFullList(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq" // originator
	cfg.Protocols = []string{"TCP", "ZAP", "DZA", "ZMO"}

	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()
	s := NewSessionWithInfoAndConfig(ours, "999:2/100", "Sys", "Op", "Loc", cfg)
	// Peer answered DAT-first: remoteInfo is set BEFORE we compose ours.
	s.remoteInfo = &EMSIData{Addresses: []string{"999:1/1042"}, Protocols: []string{"ZMO", "ZAP"}}

	got := make(chan string, 1)
	go func() {
		_ = theirs.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		var sb strings.Builder
		for {
			n, err := theirs.Read(buf)
			sb.Write(buf[:n])
			if err != nil || strings.HasSuffix(sb.String(), "\r\r") {
				got <- sb.String()
				return
			}
		}
	}()
	require.NoError(t, s.sendEMSI_DAT())
	parsed, err := ParseEMSI_DAT(strings.TrimRight(<-got, "\r"))
	require.NoError(t, err)
	assert.Equal(t, []string{"TCP", "ZAP", "DZA", "ZMO"}, parsed.Protocols,
		"originator keeps its full list even when the peer's DAT arrived first")
	assert.False(t, s.roleAnswerer, "the dialer is never the answerer")
}

// TestAnswererDATNoCompatibleProtocol: no overlap with the caller's list →
// the DAT carries the explicit NCP token and selection resolves to none.
func TestAnswererDATNoCompatibleProtocol(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"ZAP", "ZMO"}

	parsed, s := answererDAT(t, cfg, []string{"HYD", "JAN"})
	assert.Empty(t, parsed.Protocols, "no transfer protocol advertised")
	assert.Equal(t, "", s.selectProtocol(), "NCP resolves to no protocol")
}

// TestAnswererDATAdvertisesNRQ: with NoFileRequests set (an answerer
// with no file-request processor), the answerer's DAT
// carries NRQ per FSC-0088 ("presented ONLY IF the mailer does not have a
// file request server").
func TestAnswererDATAdvertisesNRQ(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"ZAP", "ZMO"}
	cfg.NoFileRequests = true

	parsed, _ := answererDAT(t, cfg, []string{"ZAP"})
	assert.True(t, parsed.HasNRQ, "answerer advertises NRQ while no FREQ server exists")
	assert.False(t, parsed.HasFRQ)
}

// TestAnswererDATAdvertisesFRQ: with the FREQ responder enabled the
// answerer advertises FRQ (accepts file requests) and NOT NRQ.
func TestAnswererDATAdvertisesFRQ(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"ZAP", "ZMO"}
	cfg.FileRequestCapable = true

	parsed, _ := answererDAT(t, cfg, []string{"ZAP"})
	assert.True(t, parsed.HasFRQ, "answerer advertises FRQ when freq.enabled")
	assert.False(t, parsed.HasNRQ)
}

// TestOriginatorDATStillPresentsFullList: the originator composes its DAT
// before any remote info exists — the full preference list must go out
// unchanged (the caller's list is what the answerer selects from).
func TestOriginatorDATStillPresentsFullList(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InitialStrategy = "send_inq" // the real originator config
	cfg.Protocols = []string{"TCP", "ZAP", "DZA", "ZMO"}

	ours, theirs := net.Pipe()
	defer ours.Close()
	defer theirs.Close()
	s := NewSessionWithInfoAndConfig(ours, "999:2/100", "Sys", "Op", "Loc", cfg)
	// remoteInfo deliberately nil — the originator position.

	got := make(chan string, 1)
	go func() {
		_ = theirs.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		var sb strings.Builder
		for {
			n, err := theirs.Read(buf)
			sb.Write(buf[:n])
			if err != nil || strings.HasSuffix(sb.String(), "\r\r") {
				got <- sb.String()
				return
			}
		}
	}()
	require.NoError(t, s.sendEMSI_DAT())
	parsed, err := ParseEMSI_DAT(strings.TrimRight(<-got, "\r"))
	require.NoError(t, err)
	assert.Equal(t, []string{"TCP", "ZAP", "DZA", "ZMO"}, parsed.Protocols,
		"originator advertises its full preference list")
}

// TestAnswererDATOmitsEIIForEMSI1Caller: EII answers only a caller that
// presented it. D'Bridge 4 reads just the first compatibility code, so
// {EII,DZA} was "No compatible protocol" there — and it then deleted the
// mail it was sending. An EII caller still gets EII, first (FSC-0088).
func TestAnswererDATOmitsEIIForEMSI1Caller(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"ZAP", "DZA"}
	cfg.EnableEMSI2 = true

	parsed, s := answererDATFrom(t, cfg, &EMSIData{Addresses: []string{"999:7/19"}, Protocols: []string{"DZA"}})
	assert.False(t, parsed.HasEII, "no EII for a caller that did not present it")
	assert.Equal(t, []string{"DZA"}, parsed.Protocols)
	assert.True(t, s.config.EnableEMSI2, "the session config is not mutated")

	parsed, _ = answererDATFrom(t, cfg, &EMSIData{Addresses: []string{"999:7/19"}, Protocols: []string{"DZA"}, HasEII: true})
	assert.True(t, parsed.HasEII, "an EMSI-II caller still gets EII")
}

// TestAnswererDATEchoesSecretOnlyOnMatch: the answerer's DAT carries the
// configured secret only when the caller's DAT presented it. A caller that
// merely claims a configured AKA gets the empty field, never the secret and
// never an echo of what it sent.
func TestAnswererDATEchoesSecretOnlyOnMatch(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Protocols = []string{"ZAP"}
	cfg.SessionPasswordFn = func(addrs []string) string {
		for _, a := range addrs {
			if a == "999:1/1042" {
				return "s3cret"
			}
		}
		return ""
	}
	for _, tc := range []struct{ addr, presented, want string }{
		{"999:1/1042", "s3cret", "s3cret"},
		{"999:1/1042", "S3CRET", "s3cret"},
		{"999:1/1042", "guessed", ""},
		{"999:1/1042", "", ""},
		{"999:1/1042", "-", ""},
		{"999:1/9999", "s3cret", ""}, // unknown peer: nothing configured
	} {
		parsed, _ := answererDATFrom(t, cfg, &EMSIData{
			Addresses: []string{tc.addr}, Protocols: []string{"ZAP"}, Password: tc.presented,
		})
		assert.Equal(t, tc.want, parsed.Password, "caller %s presenting %q", tc.addr, tc.presented)
	}
}
