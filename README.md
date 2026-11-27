# emsi

Pure Go implementation of the EMSI handshake (FSC-0056, with the EMSI-II extensions of FSC-0088) — the session handshake FidoNet mailers use to identify each other and agree on a file-transfer protocol.

This is a library package — there is no CLI. It runs the handshake on an established connection (a modem line, a TCP socket), in either role, and reports who the peer is and which protocol was chosen. The file transfer that follows is not part of this package.

An EMSI handshake exchanges one `EMSI_DAT` packet in each direction: addresses, a session password, system and mailer identity, the transfer protocols each side can run, and link options. The caller's protocol order decides.

## Features

- Both roles: `HandshakeCaller` and `HandshakeAnswerer`, with the FSC-0056 timers (T1, T2) and retry count as configurable defaults
- The `EMSI_DAT` codec on its own: `CreateEMSI_DATWithConfig`, `ParseEMSI_DAT`, `CalculateCRC16`, for tools that only need to build or read a packet
- EMSI-II (FSC-0088): the `EII` flag, caller-preference protocol selection, link codes and qualifiers, per-address flags, `FRQ`/`NRQ`/`FNC`/`DFB`
- Per-peer configuration: `ConfigManager` holds a global `Config` and per-address overrides
- Session passwords, static or looked up per peer once the peer has identified itself (`SessionPasswordFn`); our password is redacted from the debug dump of the packet we send
- A caller that is refused after sending its `EMSI_DAT` gets an error that says so (`ErrHangupAfterDAT`) rather than a bare "carrier lost"
- An answerer recognises a caller that opens with a different handshake — YooHoo or FTS-0001's TSYNC — and reports it (`ForeignHandshakeError`) so it can switch; `PeerSpokeEMSI` tells a caller whether the peer ever answered in EMSI (a line that echoes every byte back, returning the caller's own `EMSI_INQ`, does not count, and the caller does not answer its own echoed INQ)
- Bytes read past the end of the handshake are not lost: `HandoffConn` replays them ahead of the live connection for the transfer phase
- Field escaping that round-trips braces, brackets and backslashes in system and mailer strings (7-bit text; see the note on 8-bit text below)
- Tolerates what mailers in the field actually send: banners before the first token, doubled and bursted `EMSI_REQ`, a strict answerer that discards an unannounced `EMSI_DAT`, FrontDoor's length-with-CR quirk
- Standard library only; no dependencies
- Interoperable with qico, bforce, ifcico, BinkleyTerm and FrontDoor

## Install

```
go get github.com/xx25/go-emsi
```

## Usage

```go
package main

import (
	"errors"
	"log"
	"net"

	"github.com/xx25/go-emsi"
)

func main() {
	conn, err := net.Dial("tcp", "node.example.org:60179")
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	cfg := emsi.DefaultConfig()
	cfg.InitialStrategy = "send_inq"       // a caller announces itself at once
	cfg.Protocols = []string{"ZAP", "ZMO"} // our preference order
	cfg.MailerName = "ExampleMailer"
	cfg.MailerVersion = "1.0"
	cfg.SessionPassword = "secret"

	sess := emsi.NewSessionWithInfoAndConfig(conn,
		"999:1/2@testnet", "Example System", "Sysop Name", "Somewhere", cfg)

	if err := sess.HandshakeCaller(); err != nil {
		if errors.Is(err, emsi.ErrHangupAfterDAT) {
			log.Fatalf("refused, probably the password: %v", err)
		}
		log.Fatal(err)
	}
	if sess.GetCompletionReason() != emsi.ReasonComplete {
		// A nil error with another reason: the peer never sent a usable
		// EMSI_DAT, or shares no protocol with us. There is no session.
		log.Fatalf("no session: %s", sess.GetCompletionReason())
	}

	remote := sess.GetRemoteInfo()
	log.Printf("connected to %v (%s, %s %s), protocol %s",
		remote.Addresses, remote.SystemName, remote.MailerName, remote.MailerVersion,
		sess.GetSelectedProtocol())

	// Run the transfer phase on HandoffConn, not on conn: it carries
	// any bytes the peer sent right behind the handshake.
	_ = sess.HandoffConn()
}
```

The answering side builds the session the same way and calls `HandshakeAnswerer`. To authenticate callers it sets `Config.SessionPasswordFn`, which receives the addresses the caller announced and returns the secret configured for that peer; comparing the password the caller presented (`GetRemoteInfo().Password`, case-insensitively per FSC-0056) is the answerer's job.

## Configuration

`DefaultConfig()` returns FSC-0056's T1, T2 and retry count, and this package's own choices for the rest; the main fields:

| Field | Meaning | Default |
|---|---|---|
| `MasterTimeout` | Bound on the whole handshake (T2) | 60 s |
| `StepTimeout` | Bound on one step (T1) | 20 s |
| `FirstStepTimeout` | Bound on the first step | 10 s |
| `CharacterTimeout` | Bound on one character | 5 s |
| `MaxRetries`, `RetryDelay` | Retries per step and the pause between them | 6, 1 s |
| `InitialStrategy` | What is sent before the first read: `"wait"`, `"send_cr"`, `"send_inq"`. A caller should set `"send_inq"`; with `"wait"` it sits out the first step before announcing itself | `"wait"` |
| `Protocols` | Transfer protocols we can run, in preference order | `ZMO`, `ZAP` |
| `SessionPassword`, `SessionPasswordFn` | The secret we present: fixed, or looked up from the peer's addresses | none |
| `MailerName`, `MailerVersion` | Our mailer identity in `EMSI_DAT` | empty |
| `EnableEMSI2` | Advertise `EII` | false |
| `CallerPrefsMode` | The caller's protocol order decides | true |
| `FileRequestCapable`, `NoFileRequests` | Advertise `FRQ` / `NRQ` | false |
| `LinkCode`, `LinkQualifiers`, `PerAKAFlags` | Link options | `PUA`, none |
| `Logger` | Where `SetDebug(true)` output goes | `slog.Default()` |

The remaining fields tune wire details (doubled `INQ`/`REQ`/`ACK`, preventive `INQ`, the FrontDoor length quirk); their defaults are what interoperates. The `yaml` struct tags are there for callers that load a `Config` from a file; the package itself reads none.

## Errors

| Error | Meaning |
|---|---|
| `ErrHangupAfterDAT` | The peer hung up after our `EMSI_DAT` went out — how an answerer refuses a password, an unlisted address or a busy line. The concrete type is `*HangupAfterDATError` |
| `*ForeignHandshakeError` | Answerer only: the caller opened with YooHoo or TSYNC instead of EMSI (`IsYooHoo`, `IsTSync`) |

Other failures (timeouts, carrier loss, a bad CRC after the retries) are returned as plain errors.

**A nil error is not yet a session.** Check `GetCompletionReason()`: `ReasonComplete` means both `EMSI_DAT` packets were exchanged and a protocol was chosen. `ReasonNCP` comes back with a nil error when the peer shares no protocol with us — and also when the peer never sent its `EMSI_DAT` but printed a banner the package recognised, in which case `GetRemoteInfo()` holds only a mailer name read from that banner, which the peer can make say anything. Failures report `ReasonError`.

## Security

- **The password is not secret on the wire.** `EMSI_DAT` carries the session password in the clear. It identifies a peer on a trusted line; it does not protect one on an open network.
- **An `EMSI_DAT` is the peer's claim.** Addresses, names and flags are whatever the remote side wrote. An answerer must decide what a claimed address is allowed to do, and must compare the presented password itself.
- **`Handshake` takes no context.** It ends on its own timers or when the connection is closed. `MasterTimeout` bounds the waits, but not the pauses between retries (`RetryDelay`, `INQInterval`, `InitialCRInterval`) or a slow `SessionPasswordFn`, and write bounds need a connection that honours deadlines.
- **Debug output is not safe to publish.** `SetDebug(true)` logs protocol detail. Our own password is redacted from the packet dump; do not treat the rest as free of what the peer sent.
- **8-bit text does not survive.** FSC-0056 is a 7-bit protocol: the receiver strips the high bit before checking the CRC, while this package writes free-text fields as given. A system name, sysop or location with bytes above 0x7F makes the packet fail its CRC at a receiver that follows the spec — this package's own included. Keep those fields ASCII.
- **There is no encryption here.**

## License

MIT — see [LICENSE](LICENSE).
