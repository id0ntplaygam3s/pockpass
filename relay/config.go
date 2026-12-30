package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Protocol constants. These come from docs/PROTOCOL.md and are not configurable:
// changing them would break interoperability with the phone and the extension.
const (
	// §5.2: TTL is 1-120 seconds and is enforced from the relay clock.
	maxSessionTTLSeconds = 120
	defaultSessionTTL    = 60

	// §5.4: binary E2E frames <= 10 KB, text frames <= 1 KB.
	maxBinaryFrameBytes = 10_000
	maxTextFrameBytes   = 1_024

	// §5.4.4: two binary E2E frames per session (credential + ack).
	e2eFrameCap = 2

	// §5.3: the extension must send its auth frame within 3 seconds.
	authTimeoutExtension = 3 * time.Second

	// §5.3 / §12.2 row B: a phone may wait at most 10 seconds for the session's
	// extension to authenticate, capped at the remaining session lifetime.
	attachTimeoutPhone = 10 * time.Second

	// §5.3 row D: the phone must send its first binary frame (the HPKE
	// encapsulated key, §5.4.3) within this window of being paired with the
	// authenticated extension.
	sendTimeoutPhone = 10 * time.Second

	// §5.3 row F: the extension must send the encrypted acknowledgement within
	// this window of the credential being forwarded to it (§5.4.4).
	ackTimeoutExtension = 10 * time.Second

	// Bounds for the two operator-tunable phase deadlines above. A bounded
	// parameter cannot be used to hold a half-open session open for minutes.
	minPhaseTimeoutSeconds = 5
	maxPhaseTimeoutSeconds = 120

	// §5.3 frame caps: control/error frames 10 per second per session,
	// keepalive frames 1 per 5 seconds per peer.
	controlFramesPerSecond = 10
	keepaliveMinGap        = 5 * time.Second

	// §5.6: per-IP sliding windows.
	rateWindow        = time.Minute
	maxSessionsPerIP  = 10
	maxConnectsPerIP  = 5
	rateWindowEntries = 64 // hard bound on memory a single IP can force us to allocate

	// §5.2 request body is tiny; anything larger is refused before parsing.
	maxRequestBodyBytes = 1_024

	// §7.2 encrypted ack frame is 59 bytes; §4.8 QR payload is under 1 KB. The
	// relay never inspects payloads, so only the size caps above apply.
	minBinaryFrameBytes = 1
)

// ttlAllowed is the §5.2 ttl gate: 1-120 seconds, checked on every request.
func ttlAllowed(ttl int) bool {
	return ttl >= 1 && ttl <= maxSessionTTLSeconds
}

// config holds everything the relay needs. Secrets appear here and are never
// passed to the logger (§5.7, §12.2).
type config struct {
	listenAddr       string
	extID            string
	extOrigin        string
	extToken         string
	requireTLSHeader bool
	// trustedProxies is the §5.1.1/§5.6 proxy allowlist from TRUSTED_PROXIES. A forwarded
	// X-Forwarded-Proto or X-Forwarded-For counts only when the TCP peer that sent it is one of
	// these addresses. The empty default trusts no forwarded header at all.
	trustedProxies []netip.Prefix
	relayKeepalive time.Duration
	// phoneSendTimeout and ackTimeout are rows D and F of the §5.3 timeout table.
	// Rows A, B, C, E and G are protocol constants or the session lifetime and are
	// deliberately not operator-tunable.
	phoneSendTimeout time.Duration
	ackTimeout       time.Duration
	logLevel         string
}

var errConfig = errors.New("relay: invalid configuration")

// loadConfig reads the relay configuration from the environment. Error messages
// never echo secret values.
func loadConfig(env map[string]string) (config, error) {
	cfg := config{
		listenAddr:       envOr(env, "LISTEN_ADDR", "127.0.0.1:8080"),
		relayKeepalive:   20 * time.Second,
		phoneSendTimeout: sendTimeoutPhone,
		ackTimeout:       ackTimeoutExtension,
		logLevel:         envOr(env, "LOG_LEVEL", "info"),
	}

	cfg.extID = strings.TrimSpace(env["POCKPASS_EXT_ID"])
	if err := validateExtensionID(cfg.extID); err != nil {
		return config{}, err
	}
	cfg.extOrigin = "chrome-extension://" + cfg.extID

	cfg.extToken = env["POCKPASS_EXT_TOKEN"]
	if err := validateToken(cfg.extToken); err != nil {
		return config{}, err
	}

	switch v := strings.TrimSpace(env["REQUIRE_TLS_HEADER"]); {
	case v == "" || strings.EqualFold(v, "false") || v == "0":
		cfg.requireTLSHeader = false
	case strings.EqualFold(v, "true") || v == "1":
		cfg.requireTLSHeader = true
	default:
		return config{}, fmt.Errorf("%w: REQUIRE_TLS_HEADER must be true or false", errConfig)
	}

	trustedProxies, err := parseTrustedProxies(env["TRUSTED_PROXIES"])
	if err != nil {
		return config{}, err
	}
	cfg.trustedProxies = trustedProxies

	if v := strings.TrimSpace(env["RELAY_KEEPALIVE_SECONDS"]); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil || secs < 5 || secs > 300 {
			return config{}, fmt.Errorf("%w: RELAY_KEEPALIVE_SECONDS must be an integer in 5..300", errConfig)
		}
		cfg.relayKeepalive = time.Duration(secs) * time.Second
	}
	// Rows D and F of the §5.3 timeout table. 10 s is the default; a site with a
	// slow phone UI may need more, and the bounds keep either deadline from being
	// collapsed to something no real client can meet or stretched out long enough to
	// hold a half-open session open for minutes.
	if v := strings.TrimSpace(env["PHONE_SEND_TIMEOUT_SECONDS"]); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil || secs < minPhaseTimeoutSeconds || secs > maxPhaseTimeoutSeconds {
			return config{}, fmt.Errorf("%w: PHONE_SEND_TIMEOUT_SECONDS must be an integer in %d..%d",
				errConfig, minPhaseTimeoutSeconds, maxPhaseTimeoutSeconds)
		}
		cfg.phoneSendTimeout = time.Duration(secs) * time.Second
	}
	if v := strings.TrimSpace(env["ACK_TIMEOUT_SECONDS"]); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil || secs < minPhaseTimeoutSeconds || secs > maxPhaseTimeoutSeconds {
			return config{}, fmt.Errorf("%w: ACK_TIMEOUT_SECONDS must be an integer in %d..%d",
				errConfig, minPhaseTimeoutSeconds, maxPhaseTimeoutSeconds)
		}
		cfg.ackTimeout = time.Duration(secs) * time.Second
	}
	// IDLE_TIMEOUT_SECONDS was the single read-idle deadline of spec 3.3.0. It no
	// longer exists: §5.3 now names one deadline per protocol phase, and a peer that
	// sends nothing when the protocol expects a frame is dropped by that phase's
	// deadline. Rejecting the variable is safer than accepting it and ignoring it,
	// which would tell an operator that a setting that does nothing had taken effect.
	if strings.TrimSpace(env["IDLE_TIMEOUT_SECONDS"]) != "" {
		return config{}, fmt.Errorf("%w: IDLE_TIMEOUT_SECONDS is no longer supported; the §5.3 phase deadlines replaced it (use PHONE_SEND_TIMEOUT_SECONDS and ACK_TIMEOUT_SECONDS, %d..%d)",
			errConfig, minPhaseTimeoutSeconds, maxPhaseTimeoutSeconds)
	}

	switch strings.ToLower(cfg.logLevel) {
	case "debug", "info", "warn", "error":
	default:
		return config{}, fmt.Errorf("%w: LOG_LEVEL must be debug, info, warn or error", errConfig)
	}

	return cfg, nil
}

// parseTrustedProxies reads TRUSTED_PROXIES: a comma-separated list of IP addresses and CIDR
// prefixes whose forwarded assertions the relay is allowed to believe (§5.1.1, §5.6). A bare
// address means that one address; 10.10.0.9/24 means that subnet.
//
// The empty default is deliberate: a relay that names no proxy believes no X-Forwarded-Proto and
// no X-Forwarded-For, so a deployment cannot be talked into trusting a header its own client wrote.
// A prefix covering every address is refused for the same reason: it would turn the knob off with
// two characters and leave the file claiming the relay sits behind a trusted proxy.
func parseTrustedProxies(value string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.ContainsRune(entry, '/') {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("%w: TRUSTED_PROXIES entry %q is not a CIDR prefix", errConfig, entry)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%w: TRUSTED_PROXIES entry %q would trust every address; name the proxy instead", errConfig, entry)
			}
			out = append(out, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: TRUSTED_PROXIES entry %q is not an IP address or CIDR prefix", errConfig, entry)
		}
		if ip.Zone() != "" {
			ip = ip.WithZone("")
		}
		bits := 32
		if ip.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(ip, bits))
	}
	return out, nil
}

// validateExtensionID accepts a Chromium extension ID: 32 lowercase
// alphanumeric characters from the base32 alphabet (a-z, 2-7) or hex
// (0-9, a-f), plus underscore. Chrome derives the ID from the manifest
// key using SHA-1; different build tools may encode the result differently,
// so we accept the full lowercase alphanumeric range.
func validateExtensionID(id string) error {
	if len(id) != 32 {
		return fmt.Errorf("%w: POCKPASS_EXT_ID must be 32 characters", errConfig)
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			continue
		}
		return fmt.Errorf("%w: POCKPASS_EXT_ID may only contain lowercase letters, digits, and underscore", errConfig)
	}
	return nil
}

func validateToken(token string) error {
	if len(token) < 32 || len(token) > 256 {
		return fmt.Errorf("%w: POCKPASS_EXT_TOKEN must be 32..256 characters", errConfig)
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%w: POCKPASS_EXT_TOKEN must be printable ASCII without spaces", errConfig)
		}
	}
	return nil
}

func envOr(env map[string]string, key, fallback string) string {
	if v, ok := env[key]; ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func environ() map[string]string {
	out := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			out[k] = v
		}
	}
	return out
}
