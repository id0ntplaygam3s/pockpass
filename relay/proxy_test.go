package main

// Sections 5.1.1 and 5.6: X-Forwarded-Proto and X-Forwarded-For are assertions made by whoever
// sits between the client and the relay. They are only evidence when the relay was told to believe
// that particular address, so TRUSTED_PROXIES is what these tests are about. The empty default -
// believe nothing - is a rule with a name, not an accident, and the refusal tests here are what
// keep it from quietly becoming "trust whatever arrives".

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// mustProxies turns the operator's TRUSTED_PROXIES spelling into a config field, so a test names
// proxies the way a deployment does rather than inventing a second representation.
func mustProxies(t *testing.T, value string) []netip.Prefix {
	t.Helper()
	prefixes, err := parseTrustedProxies(value)
	if err != nil {
		t.Fatalf("parseTrustedProxies(%q): %v", value, err)
	}
	return prefixes
}

func TestForwardedProtoNeedsANamedProxy(t *testing.T) {
	// The deployment shape docker-compose.yml uses in its tailscale profile: the sidecar is the
	// only address the relay believes, and its X-Forwarded-Proto is what satisfies section 5.1.
	e := newTestEnv(t, func(c *config) {
		c.requireTLSHeader = true
		c.trustedProxies = mustProxies(t, "127.0.0.0/8")
	})
	id := randomSessionID(t)
	resp := e.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-Proto": "https",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, id))
	body := readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("attested HTTPS from a named proxy: got %d (%s), want 201", resp.StatusCode, body)
	}

	// The same request with the assertion missing is still refused: naming a proxy does not make
	// the relay assume TLS, it only lets that proxy say TLS happened.
	resp = e.createSession(map[string]string{"Origin": testOrigin, "X-Ext-Token": testExtToken},
		fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	body = readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("named proxy without the header: got %d (%s), want 403", resp.StatusCode, body)
	}
	if !strings.Contains(body, "tls_required") {
		t.Fatalf("named proxy without the header said %q, want tls_required", body)
	}
}

func TestForwardedProtoFromAnUnaddressedPeerIsRefused(t *testing.T) {
	// REQUIRE_TLS_HEADER=true with TRUSTED_PROXIES unset is the posture the relay warns about at
	// startup. A client that writes its own X-Forwarded-Proto: https is exactly the request this
	// row exists to refuse: the header is a claim, and nobody the relay named made it.
	e := newTestEnv(t, func(c *config) { c.requireTLSHeader = true })
	id := randomSessionID(t)
	resp := e.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-Proto": "https",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, id))
	body := readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("self-asserted HTTPS with no proxy named: got %d (%s), want 403\n%s",
			resp.StatusCode, body, e.logs.String())
	}
	if !strings.Contains(body, "tls_required") {
		t.Fatalf("self-asserted HTTPS said %q, want tls_required", body)
	}

	// A proxy address outside the named range does not become trusted because it behaves like one.
	e2 := newTestEnv(t, func(c *config) {
		c.requireTLSHeader = true
		c.trustedProxies = mustProxies(t, "10.255.255.254")
	})
	resp = e2.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-Proto": "https",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	body = readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("peer outside the named proxy: got %d (%s), want 403\n%s",
			resp.StatusCode, body, e2.logs.String())
	}
}

func TestForwardedForNeedsANamedProxy(t *testing.T) {
	// Section 5.6 limits are per client address. If X-Forwarded-For were trusted by default, a
	// client could rewrite its own address on every request and buy an unlimited budget, so the
	// default posture keys every request to the TCP peer that sent it.
	e := newTestEnv(t, nil)
	for i := 0; i < maxSessionsPerIP; i++ {
		resp := e.createSession(map[string]string{
			"Origin": testOrigin, "X-Ext-Token": testExtToken,
			"X-Forwarded-For": fmt.Sprintf("10.0.%d.%d", i/256, i%256),
		}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("session %d: got %d, want 201", i+1, resp.StatusCode)
		}
	}
	resp := e.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-For": "10.9.9.9",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	body := readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a forwarded address bought a fresh budget: got %d (%s), want 429", resp.StatusCode, body)
	}

	// Behind a named proxy the same header does key the limiter, which is what makes the §5.6
	// limits mean anything on a tailnet: every phone shares the sidecar's address otherwise.
	e2 := newTestEnv(t, func(c *config) { c.trustedProxies = mustProxies(t, "127.0.0.0/8") })
	for i := 0; i < maxSessionsPerIP; i++ {
		resp := e2.createSession(map[string]string{
			"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-For": "10.0.0.9",
		}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("named proxy session %d: got %d, want 201", i+1, resp.StatusCode)
		}
	}
	resp = e2.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-For": "10.0.0.9",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the named proxy's own budget was not spent: got %d, want 429", resp.StatusCode)
	}
	resp = e2.createSession(map[string]string{
		"Origin": testOrigin, "X-Ext-Token": testExtToken, "X-Forwarded-For": "10.0.0.10",
	}, fmt.Sprintf(`{"session_id":%q,"ttl":60}`, randomSessionID(t)))
	body = readAll(resp)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("a second client behind the same proxy: got %d (%s), want 201", resp.StatusCode, body)
	}
}

func TestTrustedProxiesConfiguration(t *testing.T) {
	base := map[string]string{
		"POCKPASS_EXT_ID": testExtID, "POCKPASS_EXT_TOKEN": testExtToken,
	}
	env := func(extra map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	// The default posture: no proxy named, so nothing forwarded is believed.
	cfg, err := loadConfig(env(nil))
	if err != nil {
		t.Fatalf("default loadConfig: %v", err)
	}
	if len(cfg.trustedProxies) != 0 {
		t.Fatalf("default TRUSTED_PROXIES gave %d entries, want 0", len(cfg.trustedProxies))
	}

	cases := []struct {
		value string
		want  int
	}{
		{"10.10.0.9", 1},                   // a bare address means that one address
		{"10.10.0.0/24, 172.18.0.0/16", 2}, // a comma-separated allowlist
		{"2001:db8::1", 1},                 // and a v6 address means that one address
		{" 10.10.0.9/24 ", 1},              // the file may be spaced like a config file
		{"10.10.0.9/24,", 1},               // and a trailing comma is a comma, not a second proxy
	}
	for _, c := range cases {
		cfg, err := loadConfig(env(map[string]string{"TRUSTED_PROXIES": c.value}))
		if err != nil {
			t.Fatalf("TRUSTED_PROXIES=%q: %v", c.value, err)
		}
		if len(cfg.trustedProxies) != c.want {
			t.Fatalf("TRUSTED_PROXIES=%q gave %d entries, want %d", c.value, len(cfg.trustedProxies), c.want)
		}
	}

	// Every refusal here is a way to make the allowlist mean nothing while the file still claims
	// the relay sits behind a proxy.
	bad := []string{
		"0.0.0.0/0",
		"::/0",
		"not-a-proxy",
		"10.10.0.9/33",
		"10.10.0.9/24,sidecar",
	}
	for _, value := range bad {
		if _, err := loadConfig(env(map[string]string{"TRUSTED_PROXIES": value})); err == nil {
			t.Fatalf("TRUSTED_PROXIES=%q was accepted", value)
		} else if !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
			t.Fatalf("TRUSTED_PROXIES=%q refused for the wrong reason: %v", value, err)
		}
	}
}

// TestOriginCheckedBeforeUpgrade pins the order handleConnect uses: the role and Origin rules of
// §5.3 are decided before the connection is upgraded, so a rejected client receives the JSON error
// of §5.2 rather than a half-open WebSocket. Upgrader.CheckOrigin returning true is only safe
// because of that order, and this is the test that says so.
func TestOriginCheckedBeforeUpgrade(t *testing.T) {
	e := newTestEnv(t, nil)
	id := e.newSession(60)

	cases := []struct {
		name   string
		role   string
		origin string
		status int
		detail string
	}{
		{"extension with the wrong Origin", roleExtension, "https://evil.invalid", http.StatusForbidden, "origin_rejected"},
		{"extension with no Origin", roleExtension, "", http.StatusForbidden, "origin_rejected"},
		{"phone carrying an Origin", rolePhone, testOrigin, http.StatusForbidden, "origin_rejected"},
		// With a correct Origin the request reaches the upgrader, which answers 400 with its own
		// plain-text "Bad Request" because this is a plain GET: proof that the 403 rows above came
		// from the role/Origin rules and not from the upgrade machinery, since only those rules answer
		// in the JSON shape of §5.2.
		{"extension with the right Origin reaches the upgrader", roleExtension, testOrigin, http.StatusBadRequest, "Bad Request"},
	}
	for _, c := range cases {
		req, err := http.NewRequest(http.MethodGet, e.hs.URL+"/connect?session_id="+id+"&role="+c.role, nil)
		if err != nil {
			t.Fatalf("%s: request: %v", c.name, err)
		}
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: do: %v", c.name, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: read body: %v", c.name, err)
		}
		if resp.StatusCode != c.status {
			t.Fatalf("%s: got %d (%s), want %d\n%s", c.name, resp.StatusCode, body, c.status, e.logs.String())
		}
		if !strings.Contains(string(body), c.detail) {
			t.Fatalf("%s: body %q does not say %q", c.name, body, c.detail)
		}
		if c.status != http.StatusBadRequest {
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("%s: body is not the JSON error of §5.2: %q", c.name, body)
			}
		}
	}
}
