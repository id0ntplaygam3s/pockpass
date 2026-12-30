package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

// Test fixtures are fake per-test values: no real token, no real extension id.
const (
	testExtID    = "abcdefghijklmnopabcdefghijklmnop"
	testExtToken = "test-token-0123456789abcdef0123456789abcdef"
	testOrigin   = "chrome-extension://" + testExtID
)

// syncBuffer captures the relay's structured logs so tests can assert what was
// and was not written.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testEnv struct {
	t    *testing.T
	cfg  config
	srv  *server
	hs   *httptest.Server
	logs *syncBuffer
}

func newTestEnv(t *testing.T, mutate func(*config)) *testEnv {
	t.Helper()
	cfg := config{
		listenAddr:       "127.0.0.1:0",
		extID:            testExtID,
		extOrigin:        testOrigin,
		extToken:         testExtToken,
		requireTLSHeader: false,
		relayKeepalive:   200 * time.Millisecond,
		phoneSendTimeout: sendTimeoutPhone,
		ackTimeout:       ackTimeoutExtension,
		logLevel:         "debug",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv := newServer(cfg, logger)
	srv.phoneAttachTimeout = 400 * time.Millisecond
	srv.extAuthTimeout = authTimeoutExtension
	hs := httptest.NewServer(srv.handler())

	// The same janitors main() starts, so expiry and relay keepalive are exercised
	// end to end rather than only through direct calls.
	ctx, cancel := context.WithCancel(context.Background())
	go srv.reapLoop(ctx)
	go srv.keepaliveLoop(ctx)

	t.Cleanup(func() {
		hs.Close()
		cancel()
		if t.Failed() {
			t.Logf("relay logs for %s:\n%s", t.Name(), logs.String())
		}
	})
	return &testEnv{t: t, cfg: cfg, srv: srv, hs: hs, logs: logs}
}

func (e *testEnv) wsURL(path string) string {
	return "ws" + strings.TrimPrefix(e.hs.URL, "http") + path
}

// createSession issues POST /session with the given headers and body.
func (e *testEnv) createSession(headers map[string]string, body string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.hs.URL+"/session", strings.NewReader(body))
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("POST /session: %v", err)
	}
	return resp
}

// validSessionID returns a fresh random 32-hex session id.
func randomSessionID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b[:])
}

// newSession creates a session with the correct Origin and token, asserting 201.
func (e *testEnv) newSession(ttl int) string {
	e.t.Helper()
	id := randomSessionID(e.t)
	resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
		fmt.Sprintf(`{"session_id":%q,"ttl":%d}`, id, ttl))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body := readAll(resp)
		e.t.Fatalf("expected 201, got %d: %s", resp.StatusCode, body)
	}
	return id
}

func readAll(resp *http.Response) string {
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return strings.TrimSpace(buf.String())
}

func (e *testEnv) dial(role, sessionID string, header http.Header) (*websocket.Conn, int, error) {
	e.t.Helper()
	d := websocket.Dialer{HandshakeTimeout: 4 * time.Second}
	conn, resp, err := d.Dial(e.wsURL("/connect?session_id="+sessionID+"&role="+role), header)
	status := 0
	if resp != nil {
		status = resp.StatusCode
		// After a successful WebSocket upgrade (101), resp.Body is the hijacked
		// connection — closing it tears down the WebSocket. Only close for
		// non-upgrade error responses.
		if resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
	if conn != nil {
		// A client connection a test stops referring to is closed by the runtime, not by
		// the test: Go installs a finalizer on every socket it opens (net/fd_posix.go
		// setAddr: runtime.SetFinalizer(fd, (*netFD).Close)), so a connection that is no
		// longer reachable from the test body is torn down at whatever moment the garbage
		// collector runs. The relay then sees a peer that "went away" and closes the
		// session with 1001, which is how a lifetime test starts failing at random.
		// Registering the close here keeps the connection reachable - and therefore open
		// - until the test ends, and gives it a deterministic end.
		e.t.Cleanup(func() { _ = conn.Close() })
	}
	return conn, status, err
}

func (e *testEnv) dialOK(role, sessionID string, header http.Header) *websocket.Conn {
	e.t.Helper()
	conn, status, err := e.dial(role, sessionID, header)
	if err != nil {
		e.t.Fatalf("dial role=%s: status=%d err=%v", role, status, err)
	}
	return conn
}

// dialExtension connects as the extension with the correct browser Origin.
func (e *testEnv) dialExtension(sessionID string) *websocket.Conn {
	e.t.Helper()
	return e.dialOK(roleExtension, sessionID, http.Header{"Origin": []string{testOrigin}})
}

// dialPhone connects as the phone: a native client sends no Origin header.
func (e *testEnv) dialPhone(sessionID string) *websocket.Conn {
	e.t.Helper()
	return e.dialOK(rolePhone, sessionID, nil)
}

func sendText(t *testing.T, conn *websocket.Conn, payload string) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte(payload)); err != nil {
		t.Fatalf("write text frame: %v", err)
	}
}

func sendBinary(t *testing.T, conn *websocket.Conn, payload []byte) {
	t.Helper()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		t.Fatalf("write binary frame: %v", err)
	}
}

func sendAuth(t *testing.T, conn *websocket.Conn, token string) {
	t.Helper()
	sendText(t, conn, fmt.Sprintf(`{"type":"auth","token":%q}`, token))
}

// authOK authenticates an extension connection and waits for auth_result ok.
func (e *testEnv) authOK(conn *websocket.Conn) {
	e.t.Helper()
	sendAuth(e.t, conn, testExtToken)
	frame := e.waitForControl(conn, "auth_result", 3*time.Second)
	if frame["status"] != "ok" {
		e.t.Fatalf("expected auth_result ok, got %v", frame)
	}
}

// nextFrame reads one frame, failing the test if nothing arrives in time.
func (e *testEnv) nextFrame(conn *websocket.Conn, within time.Duration) (int, []byte) {
	e.t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(within))
	msgType, payload, err := conn.ReadMessage()
	if err != nil {
		e.t.Fatalf("read frame: %v", err)
	}
	return msgType, payload
}

// waitForControl reads frames until a control frame of the wanted type arrives.
// relay_keepalive and peer_joined frames are expected background traffic and are
// skipped; so is a keepalive frame forwarded from the other peer, which the relay may
// deliver at any moment. Any other unexpected frame fails the test.
func (e *testEnv) waitForControl(conn *websocket.Conn, wantType string, within time.Duration) map[string]any {
	e.t.Helper()
	deadline := time.Now().Add(within)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			e.t.Fatalf("timed out waiting for control frame type=%q", wantType)
		}
		msgType, payload := e.nextFrame(conn, remaining)
		if msgType == websocket.BinaryMessage {
			e.t.Fatalf("expected control frame %q, got a binary frame of %d bytes", wantType, len(payload))
		}
		var frame map[string]any
		if err := json.Unmarshal(payload, &frame); err != nil {
			e.t.Fatalf("control frame %q is not JSON: %v (%s)", wantType, err, payload)
		}
		got, _ := frame["type"].(string)
		if got == wantType {
			return frame
		}
		// Legitimate traffic that may arrive while a peer waits for something else:
		// the relay's own keepalives, pairing announcements, and a keepalive forwarded
		// from the other peer.
		if got != "relay_keepalive" && got != "peer_joined" && got != "keepalive" {
			e.t.Fatalf("expected control frame %q, got %v", wantType, frame)
		}
	}
}

// TestEmittedControlFrameSizes pins the frames the relay actually sends: each one is
// a fixed literal inside the 1 KB text frame cap of section 5.4.2, valid UTF-8 JSON,
// and carries no session or payload bytes.
func TestEmittedControlFrameSizes(t *testing.T) {
	emitted := map[string][]byte{
		"auth_result ok":       controlFrame("auth_result", map[string]string{"status": "ok"}),
		"auth_result fail":     controlFrame("auth_result", map[string]string{"status": "fail"}),
		"peer_joined phone":    controlFrame("peer_joined", map[string]string{"role": rolePhone}),
		"peer_joined ext":      controlFrame("peer_joined", map[string]string{"role": roleExtension}),
		"relay_keepalive":      controlFrame("relay_keepalive", nil),
		"relay_error attached": controlFrame("relay_error", map[string]string{"code": "phone_attached", "message": "session already has a phone"}),
		"relay_error no ext":   controlFrame("relay_error", map[string]string{"code": "no_extension_attached", "message": "no authenticated extension for this session"}),
		"relay_error frame":    controlFrame("relay_error", map[string]string{"code": frameRejectCode(errFrameTooLarge), "message": "frame rejected by relay"}),
		"relay_error expired":  controlFrame("relay_error", map[string]string{"code": "session_expired", "message": "session closed by relay"}),
	}
	for name, frame := range emitted {
		if len(frame) == 0 {
			t.Fatalf("%s frame is empty", name)
		}
		if len(frame) > maxTextFrameBytes {
			t.Fatalf("%s frame is %d bytes, over the %d byte cap", name, len(frame), maxTextFrameBytes)
		}
		if !utf8.Valid(frame) {
			t.Fatalf("%s frame is not valid UTF-8: %q", name, frame)
		}
		var round map[string]any
		if err := json.Unmarshal(frame, &round); err != nil {
			t.Fatalf("%s frame is not JSON: %v", name, err)
		}
	}
}

// expectRelayError waits for a relay-generated error frame (§5.4.1) with the given
// code. A peer is not allowed to send relay_error, so seeing one proves the relay
// generated it.
func (e *testEnv) expectRelayError(conn *websocket.Conn, code string, timeout time.Duration) map[string]any {
	e.t.Helper()
	frame := e.waitForControl(conn, "relay_error", timeout)
	if frame["code"] != code {
		e.t.Fatalf("relay_error code %v, want %q (%v)", frame["code"], code, frame)
	}
	return frame
}

// expectPeerJoined waits for the pairing announcement naming the given role: each
// peer learns which role is bound on the other side (section 5.4.1).
func (e *testEnv) expectPeerJoined(conn *websocket.Conn, role string) map[string]any {
	e.t.Helper()
	frame := e.waitForControl(conn, "peer_joined", 3*time.Second)
	if frame["role"] != role {
		e.t.Fatalf("peer_joined role %v, want %q", frame["role"], role)
	}
	return frame
}

// readBinary reads the next binary frame, skipping relay keepalives and pairing
// announcements.
func (e *testEnv) readBinary(conn *websocket.Conn, within time.Duration) []byte {
	e.t.Helper()
	deadline := time.Now().Add(within)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			e.t.Fatalf("timed out waiting for a binary frame")
		}
		msgType, payload := e.nextFrame(conn, remaining)
		if msgType == websocket.BinaryMessage {
			return payload
		}
		var frame map[string]any
		if err := json.Unmarshal(payload, &frame); err != nil {
			e.t.Fatalf("unexpected text frame: %s", payload)
		}
		if got, _ := frame["type"].(string); got != "relay_keepalive" && got != "peer_joined" {
			e.t.Fatalf("expected a binary frame, got %v", frame)
		}
	}
}

// expectClose reads until the relay closes the connection and returns the close code.
func (e *testEnv) expectClose(conn *websocket.Conn, within time.Duration) int {
	e.t.Helper()
	deadline := time.Now().Add(within)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			e.t.Fatalf("timed out waiting for the relay to close the connection")
		}
		_ = conn.SetReadDeadline(time.Now().Add(remaining))
		_, _, err := conn.ReadMessage()
		if err == nil {
			continue // skip frames until the close arrives
		}
		var ce *websocket.CloseError
		if errors.As(err, &ce) {
			return ce.Code
		}
		return -1 // transport error, no close frame
	}
}

// waitForClose reads frames until the relay closes this connection and reports the close
// code, how long the connection survived, and which control frames arrived on the way.
//
// There is deliberately no "expectNoClose(conn, window)" helper built on read timeouts:
// gorilla/websocket makes a connection unusable once a read attempt hits its deadline, so
// probing an empty window would poison the connection for every later read and turn the
// next assertion into a spurious i/o timeout. "Not dropped early" is therefore expressed
// as a lower bound on the time the close took to arrive, and "still being written to" as
// the control frames this helper observed while it waited.
func (e *testEnv) waitForClose(conn *websocket.Conn, within time.Duration) (int, time.Duration, []string) {
	e.t.Helper()
	start := time.Now()
	deadline := start.Add(within)
	seen := []string{}
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			e.t.Fatalf("connection was not closed within %v (frames seen: %v)", within, seen)
		}
		// The whole remaining window goes to every read: no read of this helper is
		// allowed to time out.
		_ = conn.SetReadDeadline(time.Now().Add(remaining))
		msgType, payload, err := conn.ReadMessage()
		if err == nil {
			if msgType != websocket.TextMessage {
				seen = append(seen, "binary")
				continue
			}
			var frame map[string]any
			if err := json.Unmarshal(payload, &frame); err != nil {
				e.t.Fatalf("control frame is not JSON: %v (%s)", err, payload)
			}
			typ, _ := frame["type"].(string)
			if typ == "relay_error" {
				// Record which reason the relay gave, not just that it gave one.
				if code, ok := frame["code"].(string); ok {
					typ = typ + ":" + code
				}
			}
			seen = append(seen, typ)
			continue
		}
		var ce *websocket.CloseError
		if errors.As(err, &ce) {
			return ce.Code, time.Since(start), seen
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			e.t.Fatalf("read timed out before the relay closed the connection (frames seen: %v)", seen)
		}
		e.t.Fatalf("read frame: %v (frames seen: %v)", err, seen)
	}
}

// sawFrame reports whether waitForClose observed a control frame of the given type.
func sawFrame(seen []string, typ string) bool {
	for _, s := range seen {
		if s == typ {
			return true
		}
	}
	return false
}

func (e *testEnv) activeSessions() int {
	e.t.Helper()
	resp, err := http.Get(e.hs.URL + "/health")
	if err != nil {
		e.t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("health status %d", resp.StatusCode)
	}
	var body struct {
		Status         string `json:"status"`
		UptimeSeconds  int64  `json:"uptime_seconds"`
		ActiveSessions int    `json:"active_sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		e.t.Fatalf("health decode: %v", err)
	}
	if body.Status != "ok" {
		e.t.Fatalf("health status field %q", body.Status)
	}
	return body.ActiveSessions
}

// --- section 5.5 and general HTTP surface ---

func TestHealthEndpoint(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, err := http.Get(e.hs.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content type %q", got)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("status field: %v", body["status"])
	}
	if _, ok := body["uptime_seconds"]; !ok {
		t.Fatalf("uptime_seconds missing")
	}
	if _, ok := body["active_sessions"]; !ok {
		t.Fatalf("active_sessions missing")
	}
	if got, ok := body["ack_timeout_seconds"]; !ok {
		t.Fatalf("ack_timeout_seconds missing")
	} else if got != float64(10) {
		t.Fatalf("ack_timeout_seconds %v, want the 10 s spec default", got)
	}
	// The value must track the server's own row-F table, not a constant: a relay run with a
	// different ACK_TIMEOUT_SECONDS reports what will actually bound the pairing.
	e.srv.ackTimeout = 45 * time.Second
	resp2, err := http.Get(e.hs.URL + "/health")
	if err != nil {
		t.Fatalf("second GET /health: %v", err)
	}
	defer resp2.Body.Close()
	var body2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&body2); err != nil {
		t.Fatalf("second decode: %v", err)
	}
	if body2["ack_timeout_seconds"] != float64(45) {
		t.Fatalf("ack_timeout_seconds %v after reconfiguration, want 45", body2["ack_timeout_seconds"])
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff header missing")
	}
}

func TestHealthReportsVersion(t *testing.T) {
	// Run 20: the options page's connection test reads body.version from the health
	// response and falls back to 'unknown' when the field is missing. The relay must
	// report the same version string that -version prints, so the two can never drift.
	e := newTestEnv(t, nil)
	resp, err := http.Get(e.hs.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got, ok := body["version"]
	if !ok {
		t.Fatalf("version missing from the health body")
	}
	if got != version {
		t.Fatalf("version %v, want the -version string %q", got, version)
	}
}

func TestUnknownPathAndMethod(t *testing.T) {
	e := newTestEnv(t, nil)
	resp, err := http.Get(e.hs.URL + "/nope")
	if err != nil {
		t.Fatalf("GET /nope: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path: got %d", resp.StatusCode)
	}
	// Wrong method on a known path: Go's mux answers 405 for method mismatches.
	resp, err = http.Get(e.hs.URL + "/session")
	if err != nil {
		t.Fatalf("GET /session: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /session: got %d, want 405", resp.StatusCode)
	}
	resp, err = http.Post(e.hs.URL+"/health", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /health: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /health: got %d, want 405", resp.StatusCode)
	}
}

// --- section 5.2 POST /session ---

func TestPostSessionOriginRequired(t *testing.T) {
	// Section 9, "hostile web page creates fake session": a web page cannot set a
	// chrome-extension:// Origin, so it is rejected with 401.
	for _, tc := range []struct {
		name   string
		origin string
	}{
		{"missing origin", ""},
		{"web page origin", "https://evil.example"},
		{"wrong extension id", "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
		{"extension origin as phone", "https://phone.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			headers := map[string]string{"X-Ext-Token": testExtToken}
			if tc.origin != "" {
				headers["Origin"] = tc.origin
			}
			resp := e.createSession(headers, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401 (%s)", resp.StatusCode, readAll(resp))
			}
			if n := e.activeSessions(); n != 0 {
				t.Fatalf("session created despite rejected Origin: %d active", n)
			}
		})
	}
}

func TestPostSessionTokenRequired(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"missing token", ""},
		{"wrong token", "wrong-token-00000000000000000000000000"},
		{"token prefix of the real one", testExtToken[:len(testExtToken)-3]},
		{"token suffix of the real one", "x" + testExtToken[1:]},
		{"empty token", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			headers := map[string]string{"Origin": testOrigin}
			if tc.token != "" {
				headers["X-Ext-Token"] = tc.token
			}
			resp := e.createSession(headers, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401 (%s)", resp.StatusCode, readAll(resp))
			}
		})
	}
}

func TestPostSessionBodyValidation(t *testing.T) {
	valid := randomSessionID(t)
	cases := []struct {
		name string
		body string
		want int
	}{
		{"empty body", "", http.StatusBadRequest},
		{"not json", "session_id=abc", http.StatusBadRequest},
		{"json array", `["a"]`, http.StatusBadRequest},
		{"missing ttl", `{"session_id":"` + valid + `"}`, http.StatusBadRequest},
		{"missing session id", `{"ttl":60}`, http.StatusBadRequest},
		{"ttl as string", `{"session_id":"` + valid + `","ttl":"60"}`, http.StatusBadRequest},
		{"ttl as float", `{"session_id":"` + valid + `","ttl":60.5}`, http.StatusBadRequest},
		{"ttl zero", `{"session_id":"` + valid + `","ttl":0}`, http.StatusBadRequest},
		{"ttl negative", `{"session_id":"` + valid + `","ttl":-5}`, http.StatusBadRequest},
		{"ttl above cap", `{"session_id":"` + valid + `","ttl":121}`, http.StatusBadRequest},
		{"ttl far above cap", `{"session_id":"` + valid + `","ttl":99999}`, http.StatusBadRequest},
		{"session id too short", `{"session_id":"abcd","ttl":60}`, http.StatusBadRequest},
		{"session id too long", `{"session_id":"` + valid + `00","ttl":60}`, http.StatusBadRequest},
		{"session id not hex", `{"session_id":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz","ttl":60}`, http.StatusBadRequest},
		{"session id empty", `{"session_id":"","ttl":60}`, http.StatusBadRequest},
		{"unknown field", `{"session_id":"` + valid + `","ttl":60,"role":"phone"}`, http.StatusBadRequest},
		{"trailing document", `{"session_id":"` + valid + `","ttl":60}{"ttl":1}`, http.StatusBadRequest},
		{"ttl at cap accepted", `{"session_id":"` + valid + `","ttl":120}`, http.StatusCreated},
		{"ttl minimum accepted", `{"session_id":"` + valid + `","ttl":1}`, http.StatusCreated},
		{"uppercase session id accepted and canonicalised", `{"session_id":"` + strings.ToUpper(valid) + `","ttl":60}`, http.StatusCreated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken}, tc.body)
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d (%s)", resp.StatusCode, tc.want, readAll(resp))
			}
		})
	}
}

func TestPostSessionOversizedBody(t *testing.T) {
	e := newTestEnv(t, nil)
	padding := strings.Repeat("a", 4096)
	resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
		`{"session_id":"`+randomSessionID(t)+`","ttl":60,"note":"`+padding+`"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized body status %d, want 400", resp.StatusCode)
	}
}

func TestPostSessionDuplicateConflict(t *testing.T) {
	e := newTestEnv(t, nil)
	id := randomSessionID(t)
	body := fmt.Sprintf(`{"session_id":%q,"ttl":60}`, id)
	first := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken}, body)
	first.Body.Close()
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("first create: %d", first.StatusCode)
	}
	second := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken}, body)
	defer second.Body.Close()
	if second.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate create: got %d, want 409", second.StatusCode)
	}
	if n := e.activeSessions(); n != 1 {
		t.Fatalf("expected 1 active session, got %d", n)
	}
}

func TestSessionExpiryUsesRelayClock(t *testing.T) {
	// Section 4.8 and 5.2: the relay's own clock enforces the TTL.
	e := newTestEnv(t, nil)
	id := e.newSession(1)
	if n := e.activeSessions(); n != 1 {
		t.Fatalf("expected 1 active session, got %d", n)
	}
	time.Sleep(1200 * time.Millisecond)
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("expired session still counted: %d", n)
	}
	conn, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{testOrigin}})
	if err == nil {
		conn.Close()
		t.Fatalf("expired session accepted an extension connection")
	}
	if status != http.StatusForbidden {
		t.Fatalf("expired session status %d, want 403", status)
	}
}

func TestSessionExpiredNotifiesPeers(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(1)
	ext := e.dialExtension(id)
	e.authOK(ext)
	e.expectRelayError(ext, "session_expired", 8*time.Second)
	if code := e.expectClose(ext, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
}

// --- section 5.3 WebSocket connect ---

func TestConnectRoleValidation(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	for _, role := range []string{"", "Phone", "EXTENSION", "attacker", "extension;role=phone"} {
		conn, status, err := e.dial(role, id, http.Header{"Origin": []string{testOrigin}})
		if err == nil {
			conn.Close()
			t.Fatalf("role %q accepted", role)
		}
		if status != http.StatusBadRequest {
			t.Fatalf("role %q status %d, want 400", role, status)
		}
	}
}

func TestConnectSessionIDValidation(t *testing.T) {
	e := newTestEnv(t, nil)
	for _, id := range []string{"", "abcd", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", randomSessionID(t) + "00"} {
		conn, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{testOrigin}})
		if err == nil {
			conn.Close()
			t.Fatalf("session id %q accepted", id)
		}
		if status != http.StatusBadRequest {
			t.Fatalf("session id %q status %d, want 400", id, status)
		}
	}
	// A well-formed but unknown session id is refused without revealing whether it
	// ever existed (section 9).
	conn, status, err := e.dial(roleExtension, randomSessionID(t), http.Header{"Origin": []string{testOrigin}})
	if err == nil {
		conn.Close()
		t.Fatalf("unknown session accepted")
	}
	if status != http.StatusForbidden {
		t.Fatalf("unknown session status %d, want 403", status)
	}
}

func TestExtensionUpgradeOriginCheck(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	for _, origin := range []string{"", "https://evil.example", "chrome-extension://otherextensionotherextension0", "null", "chrome-extension://"} {
		conn, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{origin}})
		if err == nil {
			conn.Close()
			t.Fatalf("extension upgrade accepted with Origin %q", origin)
		}
		if status != http.StatusForbidden {
			t.Fatalf("Origin %q status %d, want 403", origin, status)
		}
	}
}

func TestPhoneUpgradeRejectsBrowserOrigin(t *testing.T) {
	// Section 9: a hostile web page must not be able to join as a phone.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	for _, origin := range []string{"https://evil.example", "http://localhost:8080", "null", testOrigin} {
		conn, status, err := e.dial(rolePhone, id, http.Header{"Origin": []string{origin}})
		if err == nil {
			conn.Close()
			t.Fatalf("phone upgrade accepted with Origin %q", origin)
		}
		if status != http.StatusForbidden {
			t.Fatalf("Origin %q status %d, want 403", origin, status)
		}
	}
}

func TestExtensionAuthRequiredWithinThreeSeconds(t *testing.T) {
	// Section 5.3 and 12.2: 3 s auth timeout for role=extension.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	start := time.Now()
	ext := e.dialExtension(id)
	// Send nothing at all.
	code := e.expectClose(ext, 10*time.Second)
	elapsed := time.Since(start)
	if code != closePolicyViolation {
		t.Fatalf("close code %d, want %d", code, closePolicyViolation)
	}
	if elapsed < 2500*time.Millisecond || elapsed > 4500*time.Millisecond {
		t.Fatalf("auth timeout fired after %v, want about 3 s", elapsed)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session left open after auth timeout: %d active", n)
	}
}

func TestExtensionAuthWrongTokenClosesSession(t *testing.T) {
	for _, token := range []string{
		"wrong-token-00000000000000000000000000",
		testExtToken[:len(testExtToken)-1],
		testExtToken + "x",
		"",
		"TEST-TOKEN-0123456789ABCDEF0123456789ABCDEF",
	} {
		e := newTestEnv(t, nil)
		id := e.newSession(60)
		ext := e.dialExtension(id)
		sendAuth(t, ext, token)
		frame := e.waitForControl(ext, "auth_result", 3*time.Second)
		if frame["status"] != "fail" {
			t.Fatalf("expected auth_result fail, got %v", frame)
		}
		if code := e.expectClose(ext, 3*time.Second); code != closePolicyViolation {
			t.Fatalf("close code %d, want %d", code, closePolicyViolation)
		}
		if n := e.activeSessions(); n != 0 {
			t.Fatalf("session left open after failed auth: %d active", n)
		}
		if strings.Contains(e.logs.String(), testExtToken) {
			t.Fatalf("relay log contains the configured token")
		}
	}
}

func TestExtensionAuthFrameShapeRejected(t *testing.T) {
	// A phone cannot authenticate as an extension, and no other first frame is
	// accepted (section 5.3).
	for _, tc := range []struct {
		name    string
		payload string
		binary  bool
	}{
		{"keepalive first", `{"type":"keepalive"}`, false},
		{"error first", `{"type":"error","code":"x"}`, false},
		{"auth without token", `{"type":"auth"}`, false},
		{"auth with extra field", `{"type":"auth","token":"test-token-0123456789abcdef0123456789abcdef","role":"phone"}`, false},
		{"auth as array", `["auth","test-token-0123456789abcdef0123456789abcdef"]`, false},
		{"trailing document", `{"type":"auth","token":"test-token-0123456789abcdef0123456789abcdef"}{"type":"auth","token":"test-token-0123456789abcdef0123456789abcdef"}`, false},
		{"not json", `auth test-token`, false},
		{"auth as binary", `{"type":"auth","token":"test-token-0123456789abcdef0123456789abcdef"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, nil)
			id := e.newSession(60)
			ext := e.dialExtension(id)
			if tc.binary {
				sendBinary(t, ext, []byte(tc.payload))
			} else {
				sendText(t, ext, tc.payload)
			}
			frame := e.waitForControl(ext, "auth_result", 3*time.Second)
			if frame["status"] != "fail" {
				t.Fatalf("expected auth_result fail, got %v", frame)
			}
			if code := e.expectClose(ext, 3*time.Second); code != closePolicyViolation {
				t.Fatalf("close code %d, want %d", code, closePolicyViolation)
			}
		})
	}
}

func TestFirstAuthFrameNeverLogged(t *testing.T) {
	// Section 12.2: the first auth frame is never logged, and no log line carries
	// a token or payload bytes.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	sendAuth(t, ext, testExtToken)
	e.waitForControl(ext, "auth_result", 3*time.Second)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)
	payload := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 40)
	sendBinary(t, phone, payload)
	e.nextFrame(ext, 3*time.Second)
	ext.Close()
	phone.Close()
	time.Sleep(150 * time.Millisecond)

	logs := e.logs.String()
	for _, forbidden := range []string{
		testExtToken,
		`"type":"auth"`,
		`{"type":"auth"`,
		id,
		"de ad be ef",
		"deadbeefdeadbeef",
		"deadbeef",
		testOrigin,
	} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("log contains forbidden value %q\nlogs:\n%s", forbidden, logs)
		}
	}
	if !strings.Contains(logs, "auth_ok") {
		t.Fatalf("expected an auth_ok event in the logs\nlogs:\n%s", logs)
	}
}

func TestPhoneRejectedWithoutAuthenticatedExtension(t *testing.T) {
	// Section 5.3 step 3: no authenticated extension, no phone.
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
	id := e.newSession(60)
	phone := e.dialPhone(id)
	e.expectRelayError(phone, "no_extension_attached", 3*time.Second)
	if code := e.expectClose(phone, 3*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session left open: %d active", n)
	}
}

func TestPhoneWaitsForExtensionAuthentication(t *testing.T) {
	// A phone may arrive before the extension has authenticated. It is held for the
	// attach window and then works normally (section 5.3 step 3, 12.2).
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
	id := e.newSession(60)
	phone := e.dialPhone(id)
	ext := e.dialExtension(id)
	e.authOK(ext)
	// The phone that arrived before its extension learns which role joined it, and
	// the extension learns a phone is bound (section 5.4.1).
	e.expectPeerJoined(phone, roleExtension)
	e.expectPeerJoined(ext, rolePhone)
	payload := []byte("credential-ciphertext")
	sendBinary(t, phone, payload)
	if got := e.readBinary(ext, 3*time.Second); !bytes.Equal(got, payload) {
		t.Fatalf("credential forwarded as %q", got)
	}
}

func TestSecondPhoneRejected(t *testing.T) {
	// Section 5.3 step 4: first phone wins, rejected with a close frame.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	first := e.dialPhone(id)
	e.expectPeerJoined(first, roleExtension)

	second, status, err := e.dial(rolePhone, id, nil)
	if err != nil {
		t.Fatalf("second phone dial failed before upgrade: status=%d err=%v", status, err)
	}
	defer second.Close()
	e.expectRelayError(second, "phone_attached", 3*time.Second)
	if code := e.expectClose(second, 3*time.Second); code != closePolicyViolation {
		t.Fatalf("close code %d, want %d", code, closePolicyViolation)
	}
	// The session and the first phone survive the rejected attempt.
	if n := e.activeSessions(); n != 1 {
		t.Fatalf("active sessions after rejected phone: %d", n)
	}
	sendBinary(t, first, []byte("credential"))
	e.readBinary(ext, 3*time.Second)
}

func TestSecondExtensionRejected(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	first := e.dialExtension(id)
	e.authOK(first)
	_, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{testOrigin}})
	if err == nil {
		t.Fatalf("second extension upgrade was accepted")
	}
	if status != http.StatusForbidden {
		t.Fatalf("second extension status %d, want 403", status)
	}
	if n := e.activeSessions(); n != 1 {
		t.Fatalf("active sessions after rejected extension: %d", n)
	}
}

func TestExtensionConnectedButUnauthenticatedBlocksPhone(t *testing.T) {
	// The extension socket exists but has not passed auth, so the phone is not
	// bound to it (section 5.3 step 3).
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
	id := e.newSession(60)
	ext := e.dialExtension(id)
	// The extension socket exists but has not sent its auth frame, so the phone is
	// not bound to it.
	phone := e.dialPhone(id)
	e.expectRelayError(phone, "no_extension_attached", 3*time.Second)
	if code := e.expectClose(phone, 3*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
	ext.Close()
}

func TestEndToEndCredentialAndAckFlow(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	credential := bytes.Repeat([]byte{0x01, 0x02, 0x03, 0xff}, 30)
	sendBinary(t, phone, credential)
	if got := e.readBinary(ext, 3*time.Second); !bytes.Equal(got, credential) {
		t.Fatalf("credential mismatch: %d bytes received", len(got))
	}
	ack := bytes.Repeat([]byte{0xaa, 0xbb}, 30)
	sendBinary(t, ext, ack)
	if got := e.readBinary(phone, 3*time.Second); !bytes.Equal(got, ack) {
		t.Fatalf("ack mismatch: %d bytes received", len(got))
	}
	// Section 5.4.4: both E2E frames exchanged, the relay closes the session.
	if code := e.expectClose(ext, 5*time.Second); code != closeNormal {
		t.Fatalf("extension close code %d, want %d", code, closeNormal)
	}
	if code := e.expectClose(phone, 5*time.Second); code != closeNormal {
		t.Fatalf("phone close code %d, want %d", code, closeNormal)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session state not freed: %d active", n)
	}
}

func TestE2EBinaryFrameCapTwo(t *testing.T) {
	// Section 5.4.4 and section 9 "Max E2E frame cap reached (2)".
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	for i := 0; i < 2; i++ {
		sendBinary(t, ext, bytes.Repeat([]byte{byte(i + 1)}, 200))
	}
	first := e.readBinary(phone, 3*time.Second)
	second := e.readBinary(phone, 3*time.Second)
	if first[0] != 1 || second[0] != 2 {
		t.Fatalf("binary frames arrived out of order: %d, %d", first[0], second[0])
	}
	// Both sides are closed: the third frame has nowhere to go.
	if code := e.expectClose(phone, 5*time.Second); code != closeNormal {
		t.Fatalf("phone close code %d, want %d", code, closeNormal)
	}
	if code := e.expectClose(ext, 5*time.Second); code != closeNormal {
		t.Fatalf("extension close code %d, want %d", code, closeNormal)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session not freed after cap: %d active", n)
	}
}

func TestBinaryFrameSizeLimit(t *testing.T) {
	// Section 5.4: binary frames are capped at 10 KB by the relay.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	sendBinary(t, phone, bytes.Repeat([]byte{0x42}, maxBinaryFrameBytes))
	e.readBinary(ext, 3*time.Second)

	sendBinary(t, phone, bytes.Repeat([]byte{0x43}, maxBinaryFrameBytes+1))
	e.expectRelayError(phone, "frame_too_large", 3*time.Second)
	if code := e.expectClose(phone, 3*time.Second); code != closePolicyViolation {
		t.Fatalf("close code %d, want %d", code, closePolicyViolation)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session not closed after oversized frame: %d active", n)
	}
}

func TestTextFrameSizeLimit(t *testing.T) {
	// Section 5.4: text frames are capped at 1 KB.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	big := `{"type":"error","code":"x","message":"` + strings.Repeat("m", maxTextFrameBytes) + `"}`
	if len(big) <= maxTextFrameBytes {
		t.Fatalf("test payload too small")
	}
	sendText(t, phone, big)
	e.expectRelayError(phone, "frame_too_large", 3*time.Second)
	if code := e.expectClose(phone, 3*time.Second); code != closePolicyViolation {
		t.Fatalf("close code %d, want %d", code, closePolicyViolation)
	}
}

func TestPeerTextFrameAllowlist(t *testing.T) {
	// Section 5.4.1 and 5.4.2: peers may only send error and keepalive text frames,
	// and those frames travel to the other peer unchanged.
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	sendText(t, phone, `{"type":"error","code":"no_match","message":"No credential found for this origin"}`)
	got := e.waitForControl(ext, "error", 3*time.Second)
	if got["code"] != "no_match" {
		t.Fatalf("forwarded error frame: %v", got)
	}
	sendText(t, ext, `{"type":"keepalive"}`)
	if got := e.waitForControl(phone, "keepalive", 3*time.Second); got["type"] != "keepalive" {
		t.Fatalf("forwarded keepalive frame: %v", got)
	}
}

func TestPeerTextFrameAllowlistRejected(t *testing.T) {
	payloads := []string{
		`{"type":"auth","token":"` + testExtToken + `"}`,
		`{"type":"auth_result","status":"ok"}`,
		`{"type":"peer_joined","role":"phone"}`,
		`{"type":"relay_keepalive"}`,
		`{"type":"credential"}`,
		`{"type":"relay_error","code":"x","message":"x"}`,
		`{"type":"ack"}`,
		`{"code":"no_type_field"}`,
		`{}`,
		``,
		`not json at all`,
		`{"type":42}`,
	}
	for _, payload := range payloads {
		t.Run("payload_"+strings.ReplaceAll(payload, " ", "_"), func(t *testing.T) {
			e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
			id := e.newSession(60)
			ext := e.dialExtension(id)
			e.authOK(ext)
			phone := e.dialPhone(id)
			e.expectPeerJoined(phone, roleExtension)
			sendText(t, phone, payload)
			frame := e.waitForControl(phone, "relay_error", 3*time.Second)
			code, _ := frame["code"].(string)
			if code != "frame_type_not_allowed" && code != "frame_malformed" {
				t.Fatalf("payload %q produced %q", payload, code)
			}
			if code := e.expectClose(phone, 3*time.Second); code != closePolicyViolation {
				t.Fatalf("close code %d, want %d", code, closePolicyViolation)
			}
			ext.Close()
			if n := e.activeSessions(); n != 0 {
				t.Fatalf("session not freed: %d active", n)
			}
		})
	}
}

// TestKeepaliveFramesExemptFromE2ECap pins the other half of the §5.3 frame-cap table:
// keepalive frames are peer frames, but they are not binary E2E frames, so a session can
// carry keepalives and still complete with its two binary frames. The rate-limit half of
// the same table is pinned per peer by TestKeepaliveBudgetIsPerPeer in timeout_test.go.
func TestKeepaliveFramesExemptFromE2ECap(t *testing.T) {
	// Section 5.3 frame caps and section 5.4.4.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	sendText(t, ext, `{"type":"keepalive"}`)
	e.waitForControl(phone, "keepalive", 3*time.Second)

	sendBinary(t, ext, bytes.Repeat([]byte{1}, 200))
	if got := e.readBinary(phone, 3*time.Second); got[0] != 1 {
		t.Fatalf("first binary frame did not arrive: %d", got[0])
	}

	// A keepalive from the other peer, inside the same 5 s window: legal, because the
	// allowance is per peer, and harmless, because it is not an E2E frame.
	sendText(t, phone, `{"type":"keepalive"}`)
	e.waitForControl(ext, "keepalive", 3*time.Second)

	sendBinary(t, ext, bytes.Repeat([]byte{2}, 200))
	if got := e.readBinary(phone, 3*time.Second); got[0] != 2 {
		t.Fatalf("second binary frame did not arrive: %d", got[0])
	}

	// Two binary frames were enough to finish the session: the keepalives never consumed
	// the cap, and the cap closed it the normal way (§5.4.4, 1000).
	if code := e.expectClose(phone, 5*time.Second); code != closeNormal {
		t.Fatalf("phone close code %d, want %d", code, closeNormal)
	}
	if code := e.expectClose(ext, 5*time.Second); code != closeNormal {
		t.Fatalf("extension close code %d, want %d", code, closeNormal)
	}
	if logs := e.logs.String(); strings.Contains(logs, "frame_rejected") || strings.Contains(logs, "frame_rate_limited") {
		t.Fatalf("legal keepalives were treated as a frame violation:\n%s", logs)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("session not freed after the cap: %d active", n)
	}
}

func TestControlFrameRateLimit(t *testing.T) {
	// Section 5.3: 10 control or error frames per second per session.
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	for i := 0; i < controlFramesPerSecond; i++ {
		sendText(t, ext, `{"type":"error","code":"probe","message":"x"}`)
	}
	for i := 0; i < controlFramesPerSecond; i++ {
		frame := e.waitForControl(phone, "error", 3*time.Second)
		if frame["code"] != "probe" {
			t.Fatalf("forwarded error frame %d: %v", i, frame)
		}
	}
	sendText(t, ext, `{"type":"error","code":"over_limit","message":"x"}`)
	e.expectRelayError(ext, "frame_rate_limited", 3*time.Second)
	if code := e.expectClose(ext, 3*time.Second); code != closePolicyViolation {
		t.Fatalf("close code %d, want %d", code, closePolicyViolation)
	}
}

func TestEmptyFramesRejected(t *testing.T) {
	t.Run("empty text frame", func(t *testing.T) {
		e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
		id := e.newSession(60)
		ext := e.dialExtension(id)
		e.authOK(ext)
		phone := e.dialPhone(id)
		sendText(t, phone, ``)
		e.expectRelayError(phone, "frame_malformed", 3*time.Second)
		if code := e.expectClose(phone, 3*time.Second); code != closePolicyViolation {
			t.Fatalf("close code %d, want %d", code, closePolicyViolation)
		}
	})
	t.Run("empty binary frame", func(t *testing.T) {
		e := newTestEnv(t, func(c *config) { c.relayKeepalive = 5 * time.Second })
		id := e.newSession(60)
		ext := e.dialExtension(id)
		e.authOK(ext)
		phone := e.dialPhone(id)
		sendBinary(t, phone, []byte{})
		e.expectRelayError(phone, "frame_empty", 3*time.Second)
		if code := e.expectClose(phone, 3*time.Second); code != closePolicyViolation {
			t.Fatalf("close code %d, want %d", code, closePolicyViolation)
		}
	})
}

func TestSessionClosedAfterEitherPeerDisconnects(t *testing.T) {
	// Section 5.3 step 5: any side disconnecting closes the session.
	for _, who := range []string{"extension", "phone"} {
		t.Run(who, func(t *testing.T) {
			e := newTestEnv(t, nil)
			id := e.newSession(60)
			ext := e.dialExtension(id)
			e.authOK(ext)
			phone := e.dialPhone(id)
			e.expectPeerJoined(phone, roleExtension)
			if n := e.activeSessions(); n != 1 {
				t.Fatalf("expected 1 active session, got %d", n)
			}
			// The peer left behind is closed with the "went away" code (section 5.4.5).
			if who == "extension" {
				ext.Close()
				if code := e.expectClose(phone, 5*time.Second); code != closeGoingAway {
					t.Fatalf("close code %d, want %d", code, closeGoingAway)
				}
			} else {
				phone.Close()
				if code := e.expectClose(ext, 5*time.Second); code != closeGoingAway {
					t.Fatalf("close code %d, want %d", code, closeGoingAway)
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for e.activeSessions() != 0 {
				if time.Now().After(deadline) {
					t.Fatalf("session state not freed after %s disconnect", who)
				}
				time.Sleep(50 * time.Millisecond)
			}
		})
	}
}

// TestSilentPeerSurvivesUntilTheSessionExpires pins rows C and E of the §5.3 timeout
// table: a peer that receives but never sends is NOT dropped by a read-idle deadline,
// because the protocol expects no frame from it while it waits for the other side. It
// survives to the session lifetime and is closed with 1013 and session_expired, which is
// the answer the phone can act on by showing "expired, scan again".
//
// This test replaces TestReadIdleDeadlineDropsAPeerThatSendsNothing, which pinned the
// 3.3.0 behaviour (drop at IDLE_TIMEOUT_SECONDS with close 1001). DECISIONS D27 recorded
// the disagreement with the pairing window and D31 records the resolution; the old
// behaviour is preserved as evidence in docs/receipts/task3-01-old-code-behavior.log.
func TestSilentPeerSurvivesUntilTheSessionExpires(t *testing.T) {
	e := newTestEnv(t, func(c *config) {
		c.relayKeepalive = 100 * time.Millisecond // relay keepalives keep flowing
	})
	e.srv.phoneSendTimeout = 10 * time.Second // row D must not be what ends this session
	id := e.newSession(2)                     // row G: 2 s on the relay clock
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	// The phone sends nothing at all. It must still be connected, and the relay must
	// still be writing relay_keepalive frames to it: a peer that receives is not a dead
	// peer, and row D is 10 s here, so no phase deadline may end this session. The close
	// that does arrive is the session lifetime's.
	code, elapsed, seen := e.waitForClose(phone, 4*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("phone close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "relay_keepalive") {
		t.Fatalf("the relay stopped writing to a phone that is only receiving: %v", seen)
	}
	if !sawFrame(seen, "relay_error:session_expired") {
		t.Fatalf("a silent phone must be told session_expired, not dropped silently: %v", seen)
	}
	if elapsed < 1200*time.Millisecond {
		t.Fatalf("phone was closed after %v: a peer that sends nothing while it waits must survive to the 2 s session lifetime", elapsed)
	}
	if code := e.expectClose(phone, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("phone close code %d, want %d", code, closeTryAgainLater)
	}
	if code := e.expectClose(ext, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("extension close code %d, want %d", code, closeTryAgainLater)
	}
	logs := e.logs.String()
	if strings.Contains(logs, "frame_rejected") {
		t.Fatalf("a session lifetime expiry must not be reported as a frame violation:\n%s", logs)
	}
	if !strings.Contains(logs, "session_expired") {
		t.Fatalf("expected a session_expired log line:\n%s", logs)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.activeSessions() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("session state not freed after the session lifetime")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestPerIPSessionRateLimit pins the §5.6 create limit.
func TestPerIPSessionRateLimit(t *testing.T) {
	// Section 5.6: 10 sessions per minute per IP.
	e := newTestEnv(t, nil)
	var lastStatus int
	for i := 0; i < maxSessionsPerIP; i++ {
		resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
			fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
		body := readAll(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("session %d: got %d (%s)", i+1, resp.StatusCode, body)
		}
	}
	resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
		fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	lastStatus = resp.StatusCode
	retry := resp.Header.Get("Retry-After")
	body := readAll(resp)
	resp.Body.Close()
	if lastStatus != http.StatusTooManyRequests {
		t.Fatalf("11th session: got %d (%s), want 429", lastStatus, body)
	}
	if retry == "" {
		t.Fatalf("429 without Retry-After")
	}
	// Rejected attempts must not create sessions.
	if n := e.activeSessions(); n != maxSessionsPerIP {
		t.Fatalf("active sessions %d, want %d", n, maxSessionsPerIP)
	}
}

func TestPerIPConnectRateLimit(t *testing.T) {
	// Section 5.6: 5 new connections per minute per IP, counted before any role or
	// Origin check so a flood cannot outrun the limiter.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	for i := 0; i < maxConnectsPerIP; i++ {
		_, _, err := e.dial(roleExtension, id, http.Header{"Origin": []string{"https://evil.example"}})
		if err == nil {
			t.Fatalf("connect %d should have been rejected on Origin", i+1)
		}
	}
	conn, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{testOrigin}})
	if err == nil {
		conn.Close()
		t.Fatalf("6th connect accepted")
	}
	if status != http.StatusTooManyRequests {
		t.Fatalf("6th connect status %d, want 429", status)
	}
}

func TestRequireTLSHeaderRefusesCleartext(t *testing.T) {
	// Section 5.1 and 12.2: plain HTTP is refused when REQUIRE_TLS_HEADER is set,
	// which is the deployment where a sidecar terminates TLS. The sidecar's address is named in
	// TRUSTED_PROXIES here, because since D37 a forwarded X-Forwarded-Proto from an address the relay
	// did not name is refused rather than believed (proxy_test.go measures that refusal).
	e := newTestEnv(t, func(c *config) {
		c.requireTLSHeader = true
		c.trustedProxies = mustProxies(t, "127.0.0.1")
	})
	id := randomSessionID(t)
	resp := e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
		fmt.Sprintf(`{"session_id":%q,"ttl":60}`, id))
	body := readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cleartext POST /session: got %d (%s), want 403", resp.StatusCode, body)
	}
	resp = e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-Proto": "https"},
		fmt.Sprintf(`{"session_id":%q,"ttl":60}`, id))
	body = readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /session with X-Forwarded-Proto https: got %d (%s)", resp.StatusCode, body)
	}
	resp = e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-Proto": "http"},
		fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	body = readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("X-Forwarded-Proto http: got %d (%s), want 403", resp.StatusCode, body)
	}

	_, status, err := e.dial(roleExtension, id, http.Header{"Origin": []string{testOrigin}})
	if err == nil || status != http.StatusForbidden {
		t.Fatalf("cleartext upgrade: status=%d err=%v, want 403", status, err)
	}
	if resp, err := http.Get(e.hs.URL + "/health"); err == nil {
		body = readAll(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/health under REQUIRE_TLS_HEADER: %d (%s)", resp.StatusCode, body)
		}
	} else {
		t.Fatalf("/health request failed: %v", err)
	}
}

func TestForwardedForOnlyTrustedBehindTLSSidecar(t *testing.T) {
	// The per-IP limiter trusts X-Forwarded-For only when REQUIRE_TLS_HEADER is set, i.e. when a
	// sidecar sits in front of the relay, and since D37 only when that sidecar's address is named in
	// TRUSTED_PROXIES. The TCP peer here is 127.0.0.1, so naming 127.0.0.1 is what stands for "the
	// sidecar is the only thing between the client and us".
	e := newTestEnv(t, func(c *config) {
		c.requireTLSHeader = true
		c.trustedProxies = mustProxies(t, "127.0.0.1")
	})
	for i := 0; i < maxSessionsPerIP; i++ {
		resp := e.createSession(map[string]string{
			"Origin": testOrigin, "X-Ext-Token": testExtToken,
			"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.0.9",
		}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("session %d from forwarded IP: %d", i+1, resp.StatusCode)
		}
	}
	resp := e.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken,
		"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.0.9, 10.0.0.1",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("forwarded IP limiter: got %d, want 429", resp.StatusCode)
	}
	// A different forwarded IP still has its own budget.
	resp = e.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken,
		"X-Forwarded-Proto": "https", "X-Forwarded-For": "10.0.0.10",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("separate forwarded IP budget: got %d, want 201", resp.StatusCode)
	}
}

func TestRelayKeepaliveSentToPeers(t *testing.T) {
	// Section 5.4.1: the relay sends a text keepalive to each attached peer.
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 150 * time.Millisecond })
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	for i := 0; i < 2; i++ {
		frame := e.waitForControl(ext, "relay_keepalive", 2*time.Second)
		if frame["type"] != "relay_keepalive" {
			t.Fatalf("keepalive frame: %v", frame)
		}
	}
	frame := e.waitForControl(phone, "relay_keepalive", 2*time.Second)
	if frame["type"] != "relay_keepalive" {
		t.Fatalf("phone keepalive: %v", frame)
	}
	// Keepalive traffic does not consume the E2E cap (section 5.4.4).
	payload := bytes.Repeat([]byte{0x11}, 64)
	sendBinary(t, phone, payload)
	e.readBinary(ext, 3*time.Second)
	sendBinary(t, ext, payload)
	e.readBinary(phone, 3*time.Second)
	if code := e.expectClose(ext, 5*time.Second); code != closeNormal {
		t.Fatalf("close code %d, want %d", code, closeNormal)
	}
}

func TestRelayForwardsOpaquePayloadsUnchanged(t *testing.T) {
	// The relay must not inspect, re-encode or reorder binary payloads.
	e := newTestEnv(t, nil)
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	// A payload that looks like the relay's own framing must still travel untouched.
	tricky := []byte(`{"type":"auth_result","status":"ok"}`)
	sendBinary(t, phone, tricky)
	if got := e.readBinary(ext, 3*time.Second); !bytes.Equal(got, tricky) {
		t.Fatalf("payload altered: got %q", got)
	}
	binary := make([]byte, 59) // the ack frame size of section 7.2
	for i := range binary {
		binary[i] = byte(i * 7 % 256)
	}
	sendBinary(t, ext, binary)
	if got := e.readBinary(phone, 3*time.Second); !bytes.Equal(got, binary) {
		t.Fatalf("binary ack altered")
	}
	if strings.Contains(e.logs.String(), "auth_result") {
		t.Fatalf("relay logged the content of a binary payload:\n%s", e.logs.String())
	}
}

func TestNoSecretsInStartupErrors(t *testing.T) {
	cfg, err := loadConfig(map[string]string{
		"POCKPASS_EXT_ID":    testExtID,
		"POCKPASS_EXT_TOKEN": "short",
	})
	if err == nil {
		t.Fatalf("expected a configuration error")
	}
	if strings.Contains(err.Error(), "short") || cfg.extToken != "" {
		t.Fatalf("configuration error leaked the token: %v", err)
	}
}

// TestRelayControlFrameSpecShapes is the spec-anchored counterpart of
// FuzzControlFrameShape and it was added while investigating B9. The fuzz target hands the
// builder arbitrary free text and checks encoding invariants; this table checks what section
// 5.4.1 actually promises, and it is derived from the schema column of that section's table
// rather than from the builder. Each row pins the frame byte for byte: the frame type, the
// members that may appear, their order, and the fact that a field the relay does not fill is
// absent rather than present-and-empty ("relay_keepalive" is {"type":"relay_keepalive"}, not
// {"type":"relay_keepalive","status":""}). Which fields a call site fills is a separate claim, and
// it is pinned by TestRelayControlFrameCallSitesUseSpecFrameTypes below rather than by this table.
func TestRelayControlFrameSpecShapes(t *testing.T) {
	cases := []struct {
		name      string
		frameType string
		fields    map[string]string
		want      string
		members   []string
	}{
		{"auth_result ok", "auth_result", map[string]string{"status": "ok"},
			`{"type":"auth_result","status":"ok"}`, []string{"type", "status"}},
		{"auth_result fail", "auth_result", map[string]string{"status": "fail"},
			`{"type":"auth_result","status":"fail"}`, []string{"type", "status"}},
		{"peer_joined phone", "peer_joined", map[string]string{"role": rolePhone},
			`{"type":"peer_joined","role":"phone"}`, []string{"type", "role"}},
		{"peer_joined extension", "peer_joined", map[string]string{"role": roleExtension},
			`{"type":"peer_joined","role":"extension"}`, []string{"type", "role"}},
		{"relay_keepalive", "relay_keepalive", nil,
			`{"type":"relay_keepalive"}`, []string{"type"}},
		{"relay_error with an empty optional field", "relay_error",
			map[string]string{"code": "auth_failed", "message": "authentication failed", "status": ""},
			`{"type":"relay_error","code":"auth_failed","message":"authentication failed"}`,
			[]string{"type", "code", "message"}},
		{"relay_error", "relay_error", map[string]string{"code": "session_expired", "message": "session closed by relay"},
			`{"type":"relay_error","code":"session_expired","message":"session closed by relay"}`,
			[]string{"type", "code", "message"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := controlFrame(tc.frameType, tc.fields)
			if string(payload) != tc.want {
				t.Fatalf("frame is %s, section 5.4.1 says %s", payload, tc.want)
			}
			// Text frames carry the 1 KB cap of section 5.4, and every frame the relay emits
			// is valid UTF-8 JSON.
			if len(payload) > maxTextFrameBytes {
				t.Fatalf("frame is %d bytes, over the %d byte text cap", len(payload), maxTextFrameBytes)
			}
			if !utf8.Valid(payload) {
				t.Fatalf("frame is not valid UTF-8: %q", payload)
			}
			var round map[string]any
			if err := json.Unmarshal(payload, &round); err != nil {
				t.Fatalf("frame is not JSON: %v", err)
			}
			if len(round) != len(tc.members) {
				t.Fatalf("frame has %d members %v, section 5.4.1 allows %d %v", len(round), keysOf(round), len(tc.members), tc.members)
			}
			for _, member := range tc.members {
				value, ok := round[member]
				if !ok {
					t.Fatalf("member %q is missing from %s", member, payload)
				}
				text, ok := value.(string)
				if !ok || text == "" {
					t.Fatalf("member %q is %v, want a non-empty string", member, value)
				}
			}
			for member := range round {
				if !slices.Contains(tc.members, member) {
					t.Fatalf("member %q is not part of the %s schema of section 5.4.1", member, tc.frameType)
				}
			}
		})
	}
}

// TestRelayControlFrameCallSitesUseSpecFrameTypes closes the half of section 5.4.1 that no
// fuzz target can express: the relay can only ever emit a frame type that some call site
// passes it, so the set of emitted types is closed by the source. Every controlFrame call in
// the relay's own (non-test) source must pass one of the four section 5.4.1 literals, and each
// of the four must actually be emitted somewhere, so an unimplemented or mistyped frame type
// fails here instead of hiding behind a passing fuzz job. Test files are skipped on purpose:
// the fuzz target feeds the builder arbitrary text precisely to show the encoder cannot be
// pushed into emitting something else, and that experiment is not a claim about relay types.
func TestRelayControlFrameCallSitesUseSpecFrameTypes(t *testing.T) {
	allowed := map[string]int{"auth_result": 0, "peer_joined": 0, "relay_error": 0, "relay_keepalive": 0}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("scanning the package source: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no .go files in the package directory: the scan would pass by finding nothing")
	}
	call := regexp.MustCompile(`controlFrame\("([^"]*)"`)
	sites := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		for _, match := range call.FindAllStringSubmatch(string(source), -1) {
			sites++
			count, ok := allowed[match[1]]
			if !ok {
				t.Fatalf("%s calls controlFrame with %q, which is not a frame type of section 5.4.1", name, match[1])
			}
			allowed[match[1]] = count + 1
		}
	}
	// A scan that finds nothing is not a pass. Eight call sites exist today (session.go and
	// server.go); the floor is one per frame type so removing a frame from the relay is a
	// deliberate edit to this line rather than a silent regression.
	if sites < 4 {
		t.Fatalf("only %d controlFrame call sites found in the relay source (%v): the builder is used, so the scan is not reading the right files", sites, allowed)
	}
	for frameType, count := range allowed {
		if count == 0 {
			t.Fatalf("no call site emits %q, which section 5.4.1 requires the relay to send", frameType)
		}
	}
}

// TestPeerReadCauseLabelSeparatesACloseFrameFromADeadline pins the diagnostics the §4 disconnect
// investigation added to readLoop. The distinction it has to keep is narrow and load-bearing: a peer
// that sent a close frame, a peer whose transport disappeared, and a peer that merely hit a socket
// deadline all arrive here as one `ReadMessage` error, and the relay's next action (and what the
// remaining peer is told) depends on which one it was.
//
// The second thing it pins is a section 5.7 rule rather than a behaviour: the text of a close frame is
// chosen by the peer, so no part of the label may contain it. The sentinel below is therefore something
// a peer would plausibly put on the wire, and the assertion is that it never reaches a log field.
func TestPeerReadCauseLabelSeparatesACloseFrameFromADeadline(t *testing.T) {
	const peerChosen = "the peer picked this reason"

	// The deadline case is measured, not modelled: an expired read deadline on a real loopback
	// socket is the error a read of a stalled peer produces.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := listener.Accept(); err != nil {
		t.Fatalf("accept: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
	var deadlineErr error
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		deadlineErr = err
	} else {
		t.Fatal("a read past its deadline returned no error, so the deadline case below is not measured")
	}

	cases := []struct {
		name      string
		err       error
		wantLabel string
		wantCode  int
		wantOp    string
	}{
		{"close frame 1000", &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: peerChosen}, "peer_close_frame", 1000, ""},
		{"transport gone, no close frame", &websocket.CloseError{Code: websocket.CloseAbnormalClosure, Text: peerChosen}, "peer_close_frame", 1006, ""},
		{"the relay already wrote the close", websocket.ErrCloseSent, "close_already_written", 0, ""},
		{"peer sent past the read limit", websocket.ErrReadLimit, "read_limit_exceeded", 0, ""},
		{"transport reached end of stream", io.EOF, "eof", 0, ""},
		{"socket read deadline", deadlineErr, "read_deadline", 0, "read"},
		{"a cause the relay does not recognise", errors.New(peerChosen), "unclassified", 0, ""},
	}
	allowed := map[string]bool{
		"peer_close_frame": true, "close_already_written": true, "read_limit_exceeded": true,
		"eof": true, "read_deadline": true, "network_error": true, "unclassified": true,
	}

	for _, tc := range cases {
		label, code, op := readErrorLabel(tc.err)
		if label != tc.wantLabel || code != tc.wantCode || op != tc.wantOp {
			t.Errorf("%s: got (%q, %d, %q), want (%q, %d, %q)", tc.name, label, code, op,
				tc.wantLabel, tc.wantCode, tc.wantOp)
		}
		if !allowed[label] {
			t.Errorf("%s: label %q is not one of the labels the relay chooses", tc.name, label)
		}
		if strings.Contains(label, peerChosen) || strings.Contains(op, peerChosen) {
			t.Errorf("%s: the peer-chosen string reached the log fields (%q, %q)", tc.name, label, op)
		}
	}
}

func keysOf(frame map[string]any) []string {
	names := make([]string, 0, len(frame))
	for name := range frame {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
