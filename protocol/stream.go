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
	return newFromBytesWithRemainder(data, key, isProtocolFrame, isKnownProtocolType)
}

// NewFromVehicleBytesWithRemainder parses frames received by the client from
// the vehicle. It excludes client-to-vehicle message types before decoding,
// because DecodeFromBytes updates rolling-key state for some message types.
func NewFromVehicleBytesWithRemainder(data []byte, key *SecurityKey) ([]*PhevMessage, []byte) {
	return newFromBytesWithRemainder(data, key, isVehicleToClientFrame, isVehicleToClientType)
}

func newFromBytesWithRemainder(data []byte, key *SecurityKey, validFrame func([]byte) bool, validType func(byte) bool) ([]*PhevMessage, []byte) {
	msgs := make([]*PhevMessage, 0)
	safeDiscard := 0
	incompleteAt := -1

	for offset := 0; offset < len(data); {
		dat, xor, _ := ValidateAndDecodeMessage(data[offset:])
		if len(dat) == 0 {
			if isIncompleteFrame(data[offset:], validType) {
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
		if !validFrame(dat) {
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
	return isKnownProtocolType(data[0])
}

func isKnownProtocolType(typ byte) bool {
	switch typ {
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

func isVehicleToClientType(typ byte) bool {
	switch typ {
	case CmdInPingResp, CmdInResp,
		CmdInMy24StartReq, CmdInMy18StartReq, CmdInMy14StartReq,
		CmdInBadEncoding, CmdInDecodeFailure, CmdInStartResp, CmdInUnkn4:
		return true
	default:
		return false
	}
}

func isVehicleToClientFrame(data []byte) bool {
	return isProtocolFrame(data) && isVehicleToClientType(data[0])
}

func isIncompleteFrame(data []byte, validType func(byte) bool) bool {
	if len(data) < 3 {
		return false
	}
	xor := data[2]
	typ := data[0] ^ xor
	if !validType(typ) {
		return false
	}
	frameLength := int(data[1]^xor) + 2
	return frameLength >= 5 && frameLength <= maxPacketLength && len(data) < frameLength
}

func logDecodeError(err error, data []byte) {
	log.Errorf("decode error: %v (data %s)", err, hex.EncodeToString(data))
}
