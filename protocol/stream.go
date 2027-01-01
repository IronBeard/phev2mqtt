package protocol

import (
	"encoding/hex"

	log "github.com/sirupsen/logrus"
)

const maxPacketLength = 257

// NewFromBytesWithRemainder decodes complete protocol frames from a TCP byte
// stream. An incomplete, plausible frame is retained from its first byte;
// bytes inside that frame must never be scanned as independent frame starts.
func NewFromBytesWithRemainder(data []byte, key *SecurityKey) ([]*PhevMessage, []byte) {
	msgs := make([]*PhevMessage, 0)
	safeDiscard := 0
	incompleteAt := -1

	for offset := 0; offset < len(data); {
		dat, xor, _ := ValidateAndDecodeMessage(data[offset:])
		if len(dat) == 0 {
			if isIncompleteFrame(data[offset:]) {
				incompleteAt = offset
				break
			}
			offset++
			continue
		}

		// A valid checksum alone is not sufficient to establish a frame
		// boundary. Random payload bytes can produce short checksum-valid
		// sequences; reject impossible lengths and unknown message types
		// before DecodeFromBytes can mutate the rolling security-key state.
		if !isProtocolFrame(dat) {
			offset++
			continue
		}

		p := &PhevMessage{}
		if err := p.DecodeFromBytes(XorMessageWith(dat, xor), key); err != nil {
			logDecodeError(err, data[offset:])
			offset++
			continue
		}
		p.OriginalXored = append([]byte(nil), data[offset:offset+len(dat)]...)
		p.Xor = xor
		msgs = append(msgs, p)

		offset += len(dat)
		safeDiscard = offset
	}

	keepFrom := len(data) - maxPacketLength
	if incompleteAt >= 0 {
		keepFrom = incompleteAt
	} else if keepFrom < safeDiscard {
		keepFrom = safeDiscard
	}
	if keepFrom < 0 {
		keepFrom = 0
	}
	if keepFrom >= len(data) {
		return msgs, nil
	}
	return msgs, append([]byte(nil), data[keepFrom:]...)
}

// isProtocolFrame validates the framing properties that can be checked
// without changing protocol state.
func isProtocolFrame(data []byte) bool {
	if len(data) < 5 || int(data[1])+2 != len(data) {
		return false
	}
	switch data[0] {
	case CmdOutPingReq, CmdInPingResp, CmdOutSend, CmdInResp,
		CmdInMy24StartReq, CmdOutMy24StartResp,
		CmdInMy18StartReq, CmdOutMy18StartResp,
		CmdInMy14StartReq, CmdOutMy14StartResp,
		CmdInBadEncoding, CmdInDecodeFailure,
		CmdInStartResp, CmdOutStartSendMy18, CmdInUnkn4:
		return true
	default:
		return false
	}
}

// isIncompleteFrame recognises a known protocol message whose header is
// present but whose declared body has not all arrived yet. The third wire
// byte is the XOR value, so it also lets us recover the decoded type/length.
func isIncompleteFrame(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	xor := data[2]
	typ := data[0] ^ xor
	switch typ {
	case CmdOutPingReq, CmdInPingResp, CmdOutSend, CmdInResp,
		CmdInMy24StartReq, CmdOutMy24StartResp,
		CmdInMy18StartReq, CmdOutMy18StartResp,
		CmdInMy14StartReq, CmdOutMy14StartResp,
		CmdInBadEncoding, CmdInDecodeFailure,
		CmdInStartResp, CmdOutStartSendMy18, CmdInUnkn4:
	default:
		return false
	}

	frameLength := int(data[1]^xor) + 2
	return frameLength >= 5 && frameLength <= maxPacketLength && len(data) < frameLength
}

func logDecodeError(err error, data []byte) {
	log.Errorf("decode error: %v (data %s)", err, hex.EncodeToString(data))
}
