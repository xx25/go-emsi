package emsi

// Wire-safety oracle for text a mailer writes to a line before the
// handshake — the greeting a human caller sees.
//
// FSC-0056 sanctions banner text ahead of EMSI and every mailer of this
// lineage scans past it, which is exactly why the text must not contain
// a sequence that scan would match: the peer would stop treating the
// bytes as a banner and start treating them as protocol.
//
// The check lives HERE, beside the matcher it must agree with, rather
// than with whatever renders a banner. A copy of the token rules
// kept anywhere else would drift the moment the matcher gained a token,
// and the failure mode of that drift is silent: text that passes a
// stale check and derails a peer's state machine on the wire.

// ContainsToken reports whether data would drive an EMSI token match if
// a peer read it. It mirrors readToken's sliding window — same 14-byte
// span, same high-bit strip (FSC-0056 §7-bit), same matchToken — minus
// the timeouts and the XON/XOFF/NUL filtering, neither of which applies
// to a byte slice already in hand.
//
// Intended for tests and validators that must prove a banner is inert.
// It is deliberately conservative: it reports true for a token appearing
// anywhere, at any offset, with or without the "**" prefix, because
// matchToken does not require the prefix either.
func ContainsToken(data []byte) bool {
	var cr charReader // zero value: debug off, so matchToken logs nothing
	var window [14]byte
	wpos := 0

	for _, b := range data {
		stripped := b & 0x7F
		if wpos < len(window) {
			window[wpos] = stripped
			wpos++
		} else {
			copy(window[:], window[1:])
			window[len(window)-1] = stripped
		}
		if cr.matchToken(window[:wpos]) != tokenNone {
			return true
		}
	}
	return false
}
