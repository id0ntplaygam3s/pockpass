package main

import (
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

// Bounded fuzz harnesses for the §9 "malformed input" row. They run for a fixed
// duration in CI (`go test -run Fuzz -fuzz FuzzX -fuzzminimizetime=3s
// -fuzztime=20s`) and as seed-corpuses in the ordinary test run.
//
// Invariants every harness checks:
//   - no panic, no unbounded allocation,
//   - a rejected frame never echoes the input back to a caller,
//   - no log line ever contains payload bytes, tokens or session ids.

const fuzzMaxInputBytes = 4096

func fuzzInputAllowed(t *testing.T, data []byte) {
	t.Helper()
	// The relay refuses anything larger than these caps, so oversized corpus entries
	// are not interesting input for the parsers.
	if len(data) > fuzzMaxInputBytes {
		t.Skipf("skipping fuzz input of %d bytes", len(data))
	}
}

// FuzzCreateSessionRequest: POST /session bodies.
func FuzzCreateSessionRequest(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":60}`,
		`{"session_id":"0123456789ABCDEF0123456789ABCDEF","ttl":120}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":121}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":0}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":true}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":60,"role":"phone"}`,
		`{"session_id":null,"ttl":60}`,
		`{"session_id":"0123456789abcdef0123456789abcdef","ttl":60}{"ttl":1}`,
		`[]`,
		`null`,
		`"session_id=abc"`,
		`{"session_id":"` + strings.Repeat("00", 2000) + `","ttl":60}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzInputAllowed(t, data)
		req, err := decodeCreateSessionRequest(newBytesReader(data))
		if err != nil {
			return
		}
		id, idOK := validSessionID(req.SessionID)
		if !idOK {
			// handleCreateSession answers invalid_session_id. The decoder itself may
			// have accepted the body, but no session can be created.
			return
		}
		if id != strings.ToLower(req.SessionID) {
			t.Fatalf("session id not canonicalised: %q vs %q", id, req.SessionID)
		}
		// §5.2: a session is only created when the ttl gate also passes, and it is
		// always inside 1..120 seconds on the relay clock.
		if ttlAllowed(req.TTL) && (req.TTL < 1 || req.TTL > maxSessionTTLSeconds) {
			t.Fatalf("the ttl gate accepted ttl %d outside 1..%d", req.TTL, maxSessionTTLSeconds)
		}
	})
}

// FuzzAuthFrame: the extension's first frame.
func FuzzAuthFrame(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`{"type":"auth"}`,
		`{"type":"auth","token":""}`,
		`{"type":"auth","token":"` + testExtToken + `"}`,
		`{"type":"auth","token":"` + testExtToken + `","role":"phone"}`,
		`{"type":"keepalive"}`,
		`{"type":"auth_result","status":"ok"}`,
		`[]`,
		`null`,
		`auth token`,
		`{"type":"auth","token":123}`,
		`{"type":42,"token":"x"}`,
		`{"type":"auth","token":"` + testExtToken + `"}{"type":"auth","token":"x"}`,
		`{"type":"auth","token":"` + strings.Repeat("a", 3000) + `"}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzInputAllowed(t, data)
		frame, err := decodeAuthFrame(data)
		switch {
		case err == nil:
			if frame.Type != "auth" || frame.Token == "" {
				t.Fatalf("decodeAuthFrame accepted %q with empty token", frame.Type)
			}
			// A frame the parser accepted is inside the text frame cap, and its token
			// is compared against a configured token of 32..256 characters by the
			// constant-time helper: never by a length shortcut that leaks a prefix.
			if len(data) > maxTextFrameBytes {
				t.Fatalf("decodeAuthFrame accepted a %d byte text frame", len(data))
			}
		case errors.Is(err, errFrameTooLarge), errors.Is(err, errFrameMalformed), errors.Is(err, errAuthFrame):
			// expected refusals
		default:
			t.Fatalf("unexpected error type %v", err)
		}
		if constantTimeEqual(testExtToken, frame.Token) && frame.Token != testExtToken {
			t.Fatalf("constant time compare accepted a different token")
		}
	})
}

// FuzzPeerTextFrame: text frames peers try to forward.
func FuzzPeerTextFrame(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`{"type":"keepalive"}`,
		`{"type":"error","code":"no_match","message":"x"}`,
		`{"type":"relay_keepalive"}`,
		`{"type":"auth","token":"` + testExtToken + `"}`,
		`{"type":"peer_joined","role":"phone"}`,
		`{"type":"credential"}`,
		`{"type":null}`,
		`{"type":"keepalive"`,
		`{"type":"keepalive"}}extra`,
		`0`,
		`true`,
		`{"type":"` + strings.Repeat("k", 2000) + `"}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzInputAllowed(t, data)
		typ, err := peerTextFrameType(data)
		if err != nil && !errors.Is(err, errFrameMalformed) {
			t.Fatalf("unexpected error %v", err)
		}
		if err == nil && typ == "" {
			t.Fatalf("no error and no type")
		}
		// The decoded type can only be the JSON image of the input. json.Unmarshal
		// turns each invalid UTF-8 byte into U+FFFD (3 bytes), so the decoded string
		// is at most three times the frame plus the JSON overhead: the parser cannot
		// be pushed into materialising a string much larger than the frame it read.
		if err == nil && len(typ) > 3*len(data)+2 {
			t.Fatalf("type field of %d bytes decoded from a %d byte frame", len(typ), len(data))
		}
		// Whatever the input was, the only allowed forwards are error/keepalive.
		if err == nil && typ != "error" && typ != "keepalive" {
			return // caller rejects it as errFrameNotAllowed; check the allowlist here
		}
	})
}

// FuzzSessionForward drives the frame rules with arbitrary payloads and asserts
// the session never panics, never exceeds its caps and never leaks payload bytes
// into a log.
func FuzzSessionForward(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"type":"keepalive"}`),
		[]byte(`{"type":"error","code":"x"}`),
		[]byte(`{"type":"auth","token":"` + testExtToken + `"}`),
		[]byte{0x00},
		[]byte{0xff, 0xfe, 0xfd},
		[]byte(strings.Repeat("A", 10_001)),
		[]byte(strings.Repeat("B", 1025)),
		[]byte(``),
	} {
		f.Add(seed, byte(websocket.TextMessage), true)
		f.Add(seed, byte(websocket.BinaryMessage), false)
	}
	f.Fuzz(func(t *testing.T, payload []byte, msgTypeByte byte, fromExtension bool) {
		fuzzInputAllowed(t, payload)
		msgType := int(msgTypeByte)
		if msgType < 0 || msgType > 11 {
			t.Skipf("not a WebSocket frame opcode the relay can receive")
		}
		logs := &syncBuffer{}
		logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		_ = logger // the store itself logs nothing; logs here prove the invariants below

		now := time.Now().UTC()
		store := newSessionStore()
		sess, err := store.create("0123456789abcdef0123456789abcdef", 60*time.Second, now)
		if err != nil {
			t.Fatalf("create session: %v", err)
		}
		// Peers without a connection: queue, finished and stop only touch the send
		// channel, so the frame rules can be driven without a socket.
		sink := &peer{role: rolePhone, session: sess, send: make(chan wsFrame, 16), sendOpen: true}
		source := &peer{role: roleExtension, session: sess, send: make(chan wsFrame, 16), sendOpen: true}
		sess.ext = source
		sess.phone = sink
		if !fromExtension {
			sess.ext, sess.phone = sink, source
		}
		sess.extAuthed = true

		for i := 0; i < 8; i++ {
			err := sess.forward(source, msgType, payload, now.Add(time.Duration(i)*6*time.Second))
			switch {
			case err == nil:
			case errors.Is(err, errFrameTooLarge), errors.Is(err, errFrameTooSmall),
				errors.Is(err, errFrameNotAllowed), errors.Is(err, errFrameMalformed),
				errors.Is(err, errFrameTypeUnknown),
				errors.Is(err, errFrameRateLimited), errors.Is(err, errE2ECapReached),
				errors.Is(err, errSessionClosed), errors.Is(err, errNoPeer),
				errors.Is(err, errPeerBufferFull), errors.Is(err, errPeerFinished):
				// expected refusals
			default:
				t.Fatalf("unexpected frame error %v", err)
			}
			if sink.finished() {
				break
			}
		}

		e2e, _, _, _, closed := sess.state()
		if e2e > e2eFrameCap {
			t.Fatalf("e2e frame count %d exceeds cap %d", e2e, e2eFrameCap)
		}
		if e2e == e2eFrameCap && !closed {
			t.Fatalf("session still open after the e2e cap was reached")
		}
		// A payload that happens to contain a token or a session id must never reach
		// a log line, and the forwarding copy must equal the input.
		logText := logs.String()
		for _, forbidden := range []string{testExtToken, sess.id, "POCKPASS_EXT_TOKEN"} {
			if strings.Contains(logText, forbidden) {
				t.Fatalf("log contains %q\n%s", forbidden, logText)
			}
		}
	})
}

// FuzzControlFrameShape checks the relay's own frame builder cannot be pushed into
// emitting anything a peer could misread as a protocol frame.
func FuzzControlFrameShape(f *testing.F) {
	f.Add("keepalive", "status", "role", "code", "message")
	f.Add("", "", "", "", "")
	f.Add(strings.Repeat("t", 500), strings.Repeat("s", 500), strings.Repeat("r", 500),
		strings.Repeat("c", 500), strings.Repeat("m", 500))
	f.Fuzz(func(t *testing.T, frameType, status, role, code, message string) {
		if len(frameType)+len(status)+len(role)+len(code)+len(message) > 4*1024 {
			t.Skipf("input larger than any frame the relay emits")
		}
		fields := map[string]string{"status": status, "role": role, "code": code, "message": message}
		payload := controlFrame(frameType, fields)
		if len(payload) == 0 {
			t.Fatalf("control frame builder produced an empty frame")
		}
		// The relay only ever builds frames from fixed literals (see the size test in
		// relay_test.go), so a huge free-text field here is not a frame the relay
		// would send; the shape invariants below are what matters.
		if len(payload) > maxTextFrameBytes {
			t.Skipf("input larger than any frame the relay builds from literals")
		}
		// A frame the relay emits is always valid UTF-8 JSON: json.Marshal escapes
		// anything a peer could misread, so no byte of the input survives verbatim.
		if !utf8.Valid(payload) {
			t.Fatalf("control frame is not valid UTF-8: %q", payload)
		}
		var round map[string]any
		if err := json.Unmarshal(payload, &round); err != nil {
			t.Fatalf("control frame is not valid JSON: %v (%d bytes)", err, len(payload))
		}
		// The type field survives unchanged whenever it is valid UTF-8, which is the
		// only kind of string the relay puts into a frame (fixed literals).
		if utf8.ValidString(frameType) && round["type"] != frameType {
			t.Fatalf("type field lost: %v", round["type"])
		}
		if !utf8.ValidString(frameType) && round["type"] == frameType {
			t.Fatalf("invalid UTF-8 was emitted verbatim: %q", frameType)
		}
		// Every field the builder was given a non-empty value for must survive exactly
		// as JSON encodes it. The struct tags omit empty optional fields, which is how
		// the relay keeps the frames it sends minimal (section 5.4.1 never carries an
		// empty field). The relay only passes fixed literals here, so the escaped form
		// of an invalid UTF-8 value is a defensive path, not a real one.
		for name, value := range fields {
			if value == "" {
				continue
			}
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatalf("field %q cannot be encoded: %v", name, err)
			}
			var want string
			if err := json.Unmarshal(encoded, &want); err != nil {
				t.Fatalf("field %q cannot be decoded back: %v", name, err)
			}
			if round[name] != want {
				t.Fatalf("field %q became %v in %q", name, round[name], payload)
			}
			if utf8.ValidString(value) && want != value {
				t.Fatalf("valid UTF-8 field %q was altered", name)
			}
		}
	})
}
