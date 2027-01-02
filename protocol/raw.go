package protocol

import (
	"bytes"
	"encoding/hex"
	log "github.com/sirupsen/logrus"
	"math/rand"
	"sync"
)

type SecurityState int

const (
	SecurityEmpty = iota
	SecurityKeyProposed
	SecurityKeyAccepted
)

// SecurityKey implements the algorithm for the session encoding/decoding
// keys.
type SecurityKey struct {
	mu          sync.Mutex
	State       SecurityState
	proposedKey []byte
	securityKey byte
	keyMap      []byte
	sNum, rNum  byte
}

func (s *SecurityKey) GenerateProposal() []byte {
	s.proposedKey = make([]byte, 8)
	for i := 0; i < 8; i++ {
		s.proposedKey[i] = byte(rand.Intn(256))
	}
	s.State = SecurityKeyProposed
	return s.proposedKey
}

func (s *SecurityKey) AcceptProposal() {
	s.Update(append([]byte{0x0, 0x0, 0x0, 0x0}, s.proposedKey...))
	s.State = SecurityKeyAccepted
}

// Generate the security keys from the 0x5e/0x4e initialisation
// packets. The payload for these packets runs through the below
// algorithm which initially generates a security key from the data,
// then from this security key a key map is generated, essentially an
// array of session keys which are rotated through.
func (s *SecurityKey) Update(packet []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(packet) < 12 {
		s.keyMap = []byte{}
		s.securityKey = 0x0
		s.sNum = 0
		s.rNum = 0
		log.Debugf("%%PHEV_SEC_KEY_CLEAR%% Cleared security key")
		return
	}
	result := (packet[4] & 0x8) >> 3
	result |= (packet[5] & 0x8) >> 2
	result |= (packet[6] & 0x8) >> 1
	result |= (packet[7] & 0x8)
	result |= (packet[8] & 0x8) << 1
	result |= (packet[9] & 0x8) << 2
	result |= (packet[10] & 0x8) << 3
	result |= (packet[11] & 0x8) << 4
	s.securityKey = byte(result)
	s.keyMap = make([]byte, 256)
	for i := range s.keyMap {
		s.keyMap[i] = byte(i)
	}
	index := 0
	for i := 0; i < 256; i++ {
		index += int(s.keyMap[i])
		index += int(s.securityKey)
		index %= 256
		temp := s.keyMap[i]
		s.keyMap[i] = s.keyMap[index]
		s.keyMap[index] = temp
	}
	s.sNum = 0
	s.rNum = 0
	log.Debugf("%%PHEV_SEC_KEY_UPDATE%% Updated security key")
}

func (s *SecurityKey) RKey(increment bool) byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keyMap) == 0 {
		log.Tracef("r_key=empty")
		return 0
	}
	ret := s.rNum
	if increment {
		s.rNum++
	}
	log.Tracef("r_key=%d", s.keyMap[ret])
	return s.keyMap[ret]
}

func (s *SecurityKey) SKey(increment bool) byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.keyMap) == 0 {
		log.Tracef("s_key=empty")
		return 0
	}
	ret := s.sNum
	if increment {
		s.sNum++
	}
	log.Tracef("s_key=%d", s.keyMap[ret])
	return s.keyMap[ret]
}

// Resync moves the send-key index to the slot the vehicle says it expects next.
func (s *SecurityKey) Resync(expected byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := bytes.IndexByte(s.keyMap, expected)
	if idx < 0 {
		log.Warnf("vehicle reported unknown send key 0x%02x; cannot resynchronise", expected)
		return
	}
	if byte(idx) == s.sNum {
		return
	}
	log.Infof("resynchronised send key index from %d to %d", s.sNum, idx)
	s.sNum = byte(idx)
}

func XorMessageWith(message []byte, xor byte) []byte {
	msg := make([]byte, len(message))
	for i := range message {
		msg[i] = message[i] ^ xor
	}
	return msg
}

func Checksum(message []byte) byte {
	length := message[1] + 2
	b := byte(0)
	for i := byte(0); ; i++ {
		if i >= length-1 {
			break
		}
		b += message[i]
	}
	return b
}

func ValidateChecksum(message []byte) bool {
	length := int(message[1]) + 2
	// Every protocol frame has at least type, length, ack, register and
	// checksum bytes. Reject malformed short candidates before checksum
	// validation so stream resynchronisation cannot accept them as frames.
	if length < 5 || len(message) < length {
		return false
	}
	wantSum := message[length-1]
	return Checksum(message) == wantSum
}

// Validate and decode message. Returns the decoded/validated message,
// plus any trailing data.
func ValidateAndDecodeMessage(message []byte) ([]byte, byte, []byte) {
	if len(message) < 4 {
		log.Debugf("Short msg\n")
		return nil, 0, nil
	}
	xor := message[2]
	msg := XorMessageWith(message, xor)
	if !ValidateChecksum(msg) {
		xor ^= 1
		msg = XorMessageWith(message, xor)
		if !ValidateChecksum(msg) {
			log.Debugf("Bad sum for (%s)\n", hex.EncodeToString(message))
			return nil, 0, nil
		}
	}
	length := msg[1] + 2
	if len(message) > int(length) {
		return msg[:length], xor, message[length:]
	}
	return msg[:length], xor, nil
}
