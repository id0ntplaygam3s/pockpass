package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// controlFrame builds a relay-generated control frame (section 5.4.1). Field
// order is fixed by the struct so the wire format is deterministic.
type controlFrameJSON struct {
	Type    string `json:"type"`
	Status  string `json:"status,omitempty"`
	Role    string `json:"role,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

func controlFrame(frameType string, fields map[string]string) []byte {
	f := controlFrameJSON{
		Type:    frameType,
		Status:  fields["status"],
		Role:    fields["role"],
		Code:    fields["code"],
		Message: fields["message"],
	}
	b, err := json.Marshal(f)
	if err != nil {
		return []byte(`{"type":"relay_error","code":"internal","message":"relay error"}`)
	}
	return b
}

func newBytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// validSessionID accepts exactly 32 hexadecimal characters (128 bits) and returns
// the canonical lowercase form, so "AB.." and "ab.." cannot create two sessions
// with the same identity.
func validSessionID(s string) (string, bool) {
	if len(s) != 32 {
		return "", false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(b), true
}

// constantTimeEqual compares a secret without leaking its contents through timing
// (section 5.3, section 12.2). It does not hide length - the stdlib compare exits
// early when the lengths differ - which is acceptable here: the token's length is
// a public range (32-256 characters, checked in config.go), never a secret.
func constantTimeEqual(secret, candidate string) bool {
	return subtle.ConstantTimeCompare([]byte(secret), []byte(candidate)) == 1
}

// decodeAuthFrame parses the extension's first frame strictly. It is the only
// place the relay parses peer JSON that carries a secret, and the parsed token is
// never logged or returned in any error string (section 5.7).
type authFrameJSON struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

func decodeAuthFrame(payload []byte) (authFrameJSON, error) {
	// The auth frame is a text frame, so the 1 KB text cap of section 5.4 applies
	// before anything is parsed: an oversized body never reaches the token compare.
	if len(payload) == 0 || len(payload) > maxTextFrameBytes {
		return authFrameJSON{}, errFrameTooLarge
	}
	var frame authFrameJSON
	dec := json.NewDecoder(newBytesReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&frame); err != nil {
		return authFrameJSON{}, errFrameMalformed
	}
	if frame.Type != "auth" || frame.Token == "" {
		return authFrameJSON{}, errAuthFrame
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return authFrameJSON{}, errFrameMalformed
	}
	return frame, nil
}

type createSessionRequest struct {
	SessionID string `json:"session_id"`
	TTL       int    `json:"ttl"`
}

// decodeCreateSessionRequest parses the POST /session body strictly: unknown
// fields, trailing documents and non-integer ttl are all rejected (section 5.2).
func decodeCreateSessionRequest(r io.Reader) (createSessionRequest, error) {
	var req createSessionRequest
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return createSessionRequest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return createSessionRequest{}, errors.New("request body contains trailing data")
	}
	return req, nil
}
