package main

import (
	"strings"
	"testing"
	"time"
)

// The tests of the §5.3 timeout table, one per row. They read like the table:
//
//   row  phase                 anchored at                  default  env var
//   A    extension_auth        extension WebSocket open      3 s     (fixed)
//   B    phone_attach          phone WebSocket open         10 s     (fixed, capped by TTL)
//   C    extension_wait_phone  extension auth               (none)   bounded only by TTL
//   D    phone_send            phone paired with extension  10 s     PHONE_SEND_TIMEOUT_SECONDS
//   E    extension_wait_cred   phone sends encapsulated key (none)   bounded only by TTL
//   F    extension_ack         credential forwarded         10 s     ACK_TIMEOUT_SECONDS
//   G    session lifetime      POST /session                60 s     TTL_SECONDS
//   H    relay keepalive       session                     20 s     RELAY_KEEPALIVE_SECONDS
//
// A deadline that is bounded only by the session lifetime has no timer: rows C and E
// exist so that a peer waiting for a human being is not dropped for waiting.

// TestExtensionAuthDeadlineIsNotExtendedByRelayKeepalives pins row A. The relay writes
// relay_keepalive frames into the session during the auth window; writes to a peer are
// not reads from that peer, so the 3 s window stands.
func TestExtensionAuthDeadlineIsNotExtendedByRelayKeepalives(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 100 * time.Millisecond })
	e.srv.extAuthTimeout = 1 * time.Second
	id := e.newSession(60)
	start := time.Now()
	ext := e.dialExtension(id)
	// Send nothing. relay_keepalive frames arrive, and they do not move the deadline.
	e.waitForControl(ext, "relay_keepalive", 3*time.Second)
	code := e.expectClose(ext, 5*time.Second)
	elapsed := time.Since(start)
	if code != closePolicyViolation {
		t.Fatalf("close code %d, want %d for a missing auth frame", code, closePolicyViolation)
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("row A deadline fired after %v, want about the 1 s it was configured to", elapsed)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("active sessions %d, want 0", n)
	}
}

// TestPhoneAttachDeadlineClosesWithTryAgainLater pins row B as shipped: a phone that
// joins a session whose extension never authenticates is told no_extension_attached and
// closed with 1013, the code that says "a fresh QR may work".
func TestPhoneAttachDeadlineClosesWithTryAgainLater(t *testing.T) {
	e := newTestEnv(t, nil) // phoneAttachTimeout is 400 ms in the test environment
	id := e.newSession(60)
	phone := e.dialPhone(id)
	e.expectRelayError(phone, "no_extension_attached", 5*time.Second)
	if code := e.expectClose(phone, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
}

// TestPhoneAttachDeadlineIsCappedBySessionLifetime pins the row B against row G
// interaction: the 10 s attach window is capped at the remaining session lifetime, and
// when the lifetime is what actually ran out the peers are told session_expired, not
// no_extension_attached.
func TestPhoneAttachDeadlineIsCappedBySessionLifetime(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.phoneAttachTimeout = 30 * time.Second
	id := e.newSession(1) // row G: one second, relay clock
	phone := e.dialPhone(id)
	e.expectRelayError(phone, "session_expired", 5*time.Second)
	if code := e.expectClose(phone, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
	logs := e.logs.String()
	if strings.Contains(logs, "no_extension_attached") {
		t.Fatalf("a session whose lifetime elapsed must report session_expired, not no_extension_attached:\n%s", logs)
	}
}

// TestExtensionWaitForPhoneIsBoundedOnlyBySessionLifetime pins row C, the row D27 was
// about: an authenticated extension whose phone has not arrived is not dropped by any
// silence deadline. It survives to the session lifetime and is closed with 1013 and
// session_expired, which is the answer a client can act on.
func TestExtensionWaitForPhoneIsBoundedOnlyBySessionLifetime(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 100 * time.Millisecond })
	id := e.newSession(2)
	ext := e.dialExtension(id)
	e.authOK(ext)
	// 1,2 s into a 2 s session the extension is still connected and still being written
	// to: nothing about it is stale. The proof is what waitForClose sees on the way to the
	// close - relay_keepalive frames keep arriving - and how long the close took, which is
	// the session lifetime and not any silence deadline.
	code, elapsed, seen := e.waitForClose(ext, 4*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "relay_keepalive") {
		t.Fatalf("the relay stopped writing to an extension that is only waiting: %v", seen)
	}
	if !sawFrame(seen, "relay_error:session_expired") {
		t.Fatalf("a waiting extension must be told session_expired: %v", seen)
	}
	if elapsed < 1200*time.Millisecond {
		t.Fatalf("extension dropped after %v while it waited for a phone; row C arms no timer at all, so only the 2 s session lifetime may close it", elapsed)
	}
	logs := e.logs.String()
	if strings.Contains(logs, "peer_closed") {
		t.Fatalf("the relay must not report a waiting extension as a disconnected peer:\n%s", logs)
	}
}

// TestPhoneSendDeadlineDropsAPhoneThatNeverSendsACredential pins row D and row E
// together. The extension is silent because row E says it may be; the phone is silent
// when the protocol expects its encapsulated key, so row D closes the session with
// 1013 and phone_send_timeout. A legal keepalive from the extension cannot save it.
func TestPhoneSendDeadlineDropsAPhoneThatNeverSendsACredential(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 100 * time.Millisecond })
	e.srv.phoneSendTimeout = 800 * time.Millisecond
	e.srv.ackTimeout = 20 * time.Second
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	// One legal keepalive from the extension. It reaches the phone, proving the phone
	// is connected, and it does not reset the phone's own deadline.
	sendText(t, ext, `{"type":"keepalive"}`)

	code, elapsed, seen := e.waitForClose(phone, 3*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("phone close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "keepalive") {
		t.Fatalf("the keepalive the extension sent was never forwarded to the phone: %v", seen)
	}
	if !sawFrame(seen, "relay_error:"+timeoutCode(phasePhoneSend)) {
		t.Fatalf("the phone was not told %s: %v", timeoutCode(phasePhoneSend), seen)
	}
	// The window the phone actually survived is what pins the row: the deadline fired no
	// earlier than its 800 ms and no later than that plus scheduling slack, so the
	// keepalive that crossed the session neither cut it short nor bought the phone silence.
	if elapsed < 600*time.Millisecond {
		t.Fatalf("row D closed the phone after %v, want about %v: the deadline ran before it was due", elapsed, 800*time.Millisecond)
	} else if elapsed > 1800*time.Millisecond {
		t.Fatalf("row D closed the phone only after %v: a keepalive from the other peer appears to have extended the deadline", elapsed)
	}
	code, _, seen = e.waitForClose(ext, 3*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("extension close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "relay_error:"+timeoutCode(phasePhoneSend)) {
		t.Fatalf("the extension was not told %s either: %v", timeoutCode(phasePhoneSend), seen)
	}
	logs := e.logs.String()
	if strings.Contains(logs, "peer_closed") {
		t.Fatalf("a phone that sends nothing is not a phone that disconnected:\n%s", logs)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("active sessions %d, want 0", n)
	}
}

// TestExtensionAckDeadlineDropsAnExtensionThatNeverAcks pins row F. The phone delivered
// its encapsulated key and the credential reached the extension; the extension then
// says nothing, so the ack deadline closes the session with 1013 and
// extension_ack_timeout. Without this row a phone would deliver a credential into a
// session that never finishes.
func TestExtensionAckDeadlineDropsAnExtensionThatNeverAcks(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 100 * time.Millisecond })
	e.srv.phoneSendTimeout = 20 * time.Second
	e.srv.ackTimeout = 800 * time.Millisecond
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)

	credential := make([]byte, 60) // a stand-in encapsulated key plus ciphertext
	for i := range credential {
		credential[i] = byte(3 * i % 251)
	}
	sendBinary(t, phone, credential)
	if got := e.readBinary(ext, 3*time.Second); len(got) != len(credential) {
		t.Fatalf("credential did not reach the extension: %d bytes", len(got))
	}

	// The extension answers with a legal keepalive and nothing else.
	sendText(t, ext, `{"type":"keepalive"}`)
	code, elapsed, seen := e.waitForClose(ext, 3*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("extension close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "relay_error:"+timeoutCode(phaseExtensionAck)) {
		t.Fatalf("the extension was not told %s: %v", timeoutCode(phaseExtensionAck), seen)
	}
	// Same shape as row D: the ack deadline ran at its own anchor (the credential reaching
	// the extension) and the extension's legal keepalive did not push it out.
	if elapsed < 600*time.Millisecond {
		t.Fatalf("row F closed the extension after %v, want about %v: the ack deadline ran before it was due", elapsed, 800*time.Millisecond)
	} else if elapsed > 1800*time.Millisecond {
		t.Fatalf("row F closed the extension only after %v: a keepalive appears to have extended the ack deadline", elapsed)
	}
	code, _, seen = e.waitForClose(phone, 3*time.Second)
	if code != closeTryAgainLater {
		t.Fatalf("phone close code %d, want %d", code, closeTryAgainLater)
	}
	if !sawFrame(seen, "relay_error:"+timeoutCode(phaseExtensionAck)) {
		t.Fatalf("the phone was not told %s either: %v", timeoutCode(phaseExtensionAck), seen)
	}
	if n := e.activeSessions(); n != 0 {
		t.Fatalf("active sessions %d, want 0", n)
	}
}

// TestPhaseDeadlineIsCappedBySessionLifetime pins row G over rows D and F: a phase
// deadline can never outlive the session it belongs to, and when the lifetime is what
// elapsed the peers hear session_expired.
func TestPhaseDeadlineIsCappedBySessionLifetime(t *testing.T) {
	e := newTestEnv(t, nil)
	e.srv.phoneSendTimeout = 30 * time.Second
	e.srv.ackTimeout = 30 * time.Second
	id := e.newSession(1)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(phone, roleExtension)
	e.expectRelayError(phone, "session_expired", 5*time.Second)
	if code := e.expectClose(phone, 5*time.Second); code != closeTryAgainLater {
		t.Fatalf("close code %d, want %d", code, closeTryAgainLater)
	}
	logs := e.logs.String()
	if strings.Contains(logs, timeoutCode(phasePhoneSend)) {
		t.Fatalf("a deadline capped by the session lifetime must report session_expired:\n%s", logs)
	}
}

// TestKeepaliveBudgetIsPerPeer pins the §5.3 frame cap and the D31 rule that a keepalive
// from one peer cannot buy silence for the other. Each peer carries its own 1-per-5 s
// allowance, so a session may carry two keepalives per 5 s; the relay's own
// relay_keepalive frames are not part of the budget at all.
func TestKeepaliveBudgetIsPerPeer(t *testing.T) {
	e := newTestEnv(t, func(c *config) { c.relayKeepalive = 10 * time.Second })
	e.srv.phoneSendTimeout = 20 * time.Second
	id := e.newSession(60)
	ext := e.dialExtension(id)
	e.authOK(ext)
	phone := e.dialPhone(id)
	e.expectPeerJoined(ext, rolePhone)

	// Keepalive 1 from the extension is legal and reaches the phone.
	sendText(t, ext, `{"type":"keepalive"}`)
	e.waitForControl(phone, "keepalive", 3*time.Second)
	// Keepalive 1 from the phone is legal too, even though the extension has just
	// spent its own allowance. Under the per-session budget of spec 3.3.0 this frame
	// was rejected, because the extension had consumed the single session slot.
	sendText(t, phone, `{"type":"keepalive"}`)
	e.waitForControl(ext, "keepalive", 3*time.Second)
	// The extension's second keepalive inside 5 s is its own violation.
	sendText(t, ext, `{"type":"keepalive"}`)
	e.expectRelayError(ext, "frame_rate_limited", 3*time.Second)
	if code := e.expectClose(ext, 3*time.Second); code != closePolicyViolation {
		t.Fatalf("close code %d, want %d for a peer that exceeds its own budget", code, closePolicyViolation)
	}
}

// TestTimeoutTableConfiguration pins the operator-facing half of the table: the two
// phase deadlines are tunable inside a bound, and the knob spec 3.3.0 exposed is refused
// with an explanation instead of being accepted and ignored.
func TestTimeoutTableConfiguration(t *testing.T) {
	base := map[string]string{
		"POCKPASS_EXT_ID":    testExtID,
		"POCKPASS_EXT_TOKEN": testExtToken,
	}
	cfg, err := loadConfig(base)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.phoneSendTimeout != sendTimeoutPhone || cfg.ackTimeout != ackTimeoutExtension {
		t.Fatalf("defaults: phone send %v, ack %v; want %v and %v",
			cfg.phoneSendTimeout, cfg.ackTimeout, sendTimeoutPhone, ackTimeoutExtension)
	}

	env := map[string]string{}
	for k, v := range base {
		env[k] = v
	}
	env["PHONE_SEND_TIMEOUT_SECONDS"] = "45"
	env["ACK_TIMEOUT_SECONDS"] = "120"
	cfg, err = loadConfig(env)
	if err != nil {
		t.Fatalf("in-range phase deadlines rejected: %v", err)
	}
	if cfg.phoneSendTimeout != 45*time.Second || cfg.ackTimeout != 120*time.Second {
		t.Fatalf("phase deadlines not applied: %v / %v", cfg.phoneSendTimeout, cfg.ackTimeout)
	}

	for _, bad := range []struct {
		name  string
		value string
	}{
		{"PHONE_SEND_TIMEOUT_SECONDS", "4"},
		{"PHONE_SEND_TIMEOUT_SECONDS", "121"},
		{"PHONE_SEND_TIMEOUT_SECONDS", "0"},
		{"PHONE_SEND_TIMEOUT_SECONDS", "-1"},
		{"PHONE_SEND_TIMEOUT_SECONDS", "ten"},
		{"ACK_TIMEOUT_SECONDS", "4"},
		{"ACK_TIMEOUT_SECONDS", "121"},
		{"ACK_TIMEOUT_SECONDS", ""},
	} {
		if bad.value == "" {
			continue // empty means unset, which is the default
		}
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		env[bad.name] = bad.value
		if _, err := loadConfig(env); err == nil {
			t.Fatalf("%s=%s accepted, want a configuration error", bad.name, bad.value)
		} else if !strings.Contains(err.Error(), bad.name) {
			t.Fatalf("error for %s=%s does not name the variable: %v", bad.name, bad.value, err)
		}
	}

	env = map[string]string{}
	for k, v := range base {
		env[k] = v
	}
	env["IDLE_TIMEOUT_SECONDS"] = "45"
	_, err = loadConfig(env)
	if err == nil {
		t.Fatalf("IDLE_TIMEOUT_SECONDS accepted, want it refused as removed")
	}
	for _, want := range []string{"IDLE_TIMEOUT_SECONDS", "no longer supported", "PHONE_SEND_TIMEOUT_SECONDS", "ACK_TIMEOUT_SECONDS"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("removal error does not explain itself, missing %q: %v", want, err)
		}
	}
}
