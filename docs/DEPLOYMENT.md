# Deployment Guide — making the relay reachable, and making it speak TLS

The relay itself serves plain HTTP and knows nothing about certificates. A production
deployment has to answer two questions:

1. **How do the browser and the phone reach the relay?** Any private link works:
   a tailnet, a LAN, a WireGuard tunnel. The relay needs no public internet exposure.
2. **Who terminates TLS?** The clients require `wss://` (the release Android build
   refuses cleartext relays, and the extension dials the address you configured).
   Something in front of the relay must end TLS and forward the request over HTTP.

The relay enforces the second answer itself, and the enforcement is peer-address based
(spec 5.1.1): with `REQUIRE_TLS_HEADER=true` it accepts `X-Forwarded-Proto: https`
**only from a peer named in `TRUSTED_PROXIES`**. The header is an assertion — any
client can write it — so it is evidence only about addresses you chose to believe.
Reach the relay without going through your proxy and it answers `403 tls_required`;
that refusal is measured by the smoke suite's `tls` and `tls-unnamed` groups.

Every option below satisfies both questions. Pick by what you already run.

| Option | TLS ends at | Public exposure | What you need |
|---|---|---|---|
| 1. Tailscale (sidecar or host) | Tailscale's listener | none | a Tailscale account (free for personal use) |
| 2. Your own reverse proxy + public cert | nginx / Caddy | yes (mitigated by relay auth) | a domain or a public cert |
| 3. Private CA | nginx / Caddy | none or LAN-only | cert distribution to every device |
| 4. WireGuard tunnel | a proxy at the far end | none | WireGuard on both ends |
| 5. Port forwarding | **not viable alone** — see §5 | — | — |

The shape this guide's example deployment (`deploy/compose.yml`) implements is option 1
plus option 2's proxy: relay and nginx on one host with host networking, Tailscale
optional. That shape has been walked end to end on the owner's own relay (run 16: scan,
credential delivery, biometric gate, fill-without-submit, ack and field clearing over
`wss` through Tailscale on TrueNAS — see `README.md`, Status).

---

## 1. Tailscale — the easiest private link

Tailscale gives every device a stable private address and (with MagicDNS + HTTPS
certificates enabled in the admin console) a hostname with an automatic certificate.
Three shapes, in increasing order of what you manage yourself:

### 1a. The shipped compose sidecar (recommended first run)

The repository's root `docker-compose.yml` ships the relay behind a digest-pinned
Tailscale sidecar on a bridge network with an explicit subnet (`10.220.0.0/24`).
Tailscale Serve terminates TLS on the tailnet and forwards to `relay:8080`, adding
`X-Forwarded-Proto` and `X-Forwarded-For`. The relay's `TRUSTED_PROXIES` default names
that subnet, because the sidecar's address on it is the only peer whose headers count.

```bash
cp .env.example .env      # POCKPASS_EXT_ID, POCKPASS_EXT_TOKEN, TS_AUTHKEY
docker compose up --build -d
docker compose ps          # both services "running" and "healthy"
curl -k https://pockpass-relay.<your-tailnet>.ts.net/health
# {"status":"ok","uptime_seconds":7,"active_sessions":0,"ack_timeout_seconds":60,"version":"1.0.0-phase1"}
# (ack_timeout_seconds echoes the configured ACK_TIMEOUT_SECONDS; the shipped
# compose sets 60; version is the relay's own -version string)
```

Nothing is published on a host port: there is no `ports:` block, so the only way in is
the tailnet. See "Self-hosting the relay" below, for the full runbook.

### 1b. Tailscale on the host, Serve in front of any relay process

If the relay runs outside Docker (or on a host you do not want a sidecar in), run
`tailscale` on that host and Serve to it:

```bash
tailscale serve --json '{
  "443": {
    "tcp": [{"addr": "127.0.0.1", "port": 18080}],
    "tlsCertMode": "auto"
  }
}'
```

Serve terminates TLS on the host and forwards over loopback. Two correct settings,
and they are not the same shape ("How the TLS requirement works" below):

- Serve straight to the relay with no HTTP hop you control: `REQUIRE_TLS_HEADER=false`
  and `TRUSTED_PROXIES` unset — TLS ended before the relay, and there is no proxy to name.
- A proxy you configured yourself in front of the relay: `REQUIRE_TLS_HEADER=true` and
  name that proxy's address (loopback for a same-host Serve hop).

### 1c. Tailscale hostname + your own nginx (the production shape)

When you want your own TLS listener — for control over headers, timeouts, or logging —
keep Tailscale as the private link and terminate TLS yourself with a certificate for
the tailnet hostname. That is exactly `deploy/compose.yml` + `deploy/relay-tls.conf`:
nginx on the host network proxies `127.0.0.1:6001` to the relay, and the Tailscale
sidecar (or the host's `tailscaled`) delivers traffic from `100.64.0.0/10`, which
`TRUSTED_PROXIES` names.

The certificate comes from Tailscale's own ACME service — see "Generating
certificates" below.

### Tailscale ACL suggestion

Restrict the relay's ports to your own devices. Generic shape — replace the node
references with your tailnet's:

```json
{
  "acls": [
    { "action": "accept", "src": ["your-phone"], "dst": ["your-relay-host:443"] },
    { "action": "accept", "src": ["your-laptop"], "dst": ["your-relay-host:443"] }
  ],
  "ssh": [],
  "tagOwners": {},
  "derpMap": null,
  "nodeAttrs": []
}
```

### Trade-offs

| Pros | Cons |
|------|------|
| No certificates to manage in 1a/1b | Only reachable from your tailnet |
| Automatic cert provisioning | Requires a Tailscale account and a running daemon |
| No open ports on the host firewall | Tailscale is a third-party dependency |
| Field-verified end to end (run 16) | Android allows one active VPN at a time: Tailscale on the phone competes with other VPN apps |

---

## 2. Your own reverse proxy with a public certificate

For a deployment that must be reachable without Tailscale on the client side (for
example a phone that will not run it), put a real TLS listener in front of the relay.
The relay's own auth — extension id, shared token, per-client rate limits (§5.6) —
is the last line of defense, not the first.

### Caddy (automatic Let's Encrypt)

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:18080 {
        transport http {
            read_timeout 75s
        }
    }
}
```

Relay configuration:

```bash
REQUIRE_TLS_HEADER=true
TRUSTED_PROXIES=127.0.0.1
```

Caddy forwards `X-Forwarded-Proto: https` and `X-Forwarded-For` automatically, and
passes `Origin` through unchanged. Caddy's default `read_timeout` is 30 s; a slow scan
may hold a session open for 100+ seconds (the §5.3.1 session cap is 120 s), so raise
it — the value above keeps the session's own deadline the one that fires.

### nginx

The load-bearing parts are in `deploy/relay-tls.conf` (WebSocket upgrade headers,
`X-Forwarded-Proto`, `X-Forwarded-For`, unchanged `Origin`, a 120 s read timeout).
The short version:

```nginx
proxy_set_header X-Forwarded-Proto  https;
proxy_set_header X-Forwarded-For    $remote_addr;
proxy_set_header Origin             $http_origin;
proxy_http_version 1.1;
proxy_set_header Upgrade    $http_upgrade;   # /connect is a WebSocket upgrade
proxy_set_header Connection "upgrade";
proxy_read_timeout 120s;                     # longer than any session deadline
```

With nginx on the same host as the relay, the relay's peer is loopback:

```bash
TRUSTED_PROXIES=127.0.0.1,::1
```

### Trade-offs

| Pros | Cons |
|------|------|
| Works for any client, no extra daemon | Requires a domain (Caddy) or cert management |
| Free certificates with Caddy | Publicly reachable: mitigated by relay auth, not removed |
| Full control of headers and timeouts | You own renewal and rotation |

---

## 3. Private CA (self-signed or internal CA)

For LAN-only or air-gapped deployments where no public CA is available.

### Setup

```bash
# Generate a throwaway test CA and server cert
openssl req -x509 -newkey rsa:4096 -keyout ca.key -out ca.crt \
  -days 365 -nodes -subj "/CN=Pockpass CA" \
  -addext "subjectAltName=DNS:relay.test,IP:10.0.2.2"

# Server cert signed by the CA
openssl req -newkey rsa:4096 -keyout relay.key -out relay.csr \
  -nodes -subj "/CN=relay.test"
openssl x509 -req -in relay.csr -CA ca.crt -CAkey ca.key \
  -out relay.crt -days 365 -extfile <(printf "subjectAltName=DNS:relay.test,IP:10.0.2.2")
```

### Android trust configuration

Put `ca.crt` in `android/a1-shell/src/debug/res/raw/` and reference it from a
`network_security_config.xml`:

```xml
<network-security-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="@raw/ca" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```

The release build must have **no** custom trust anchors and **no** cleartext traffic.
Add a build check that fails if either appears in a release manifest/config:

```groovy
// In build.gradle (debug source set only)
android {
    sourceSets {
        debug {
            res.srcDirs += ['src/debug/res']
        }
        release {
            // No custom res dirs — no trust anchors in release
        }
    }
}
```

A test or lint rule should verify `network_security_config.xml` is absent or has no
`<trust-anchors>` in the release source set.

### Trade-offs

| Pros | Cons |
|------|------|
| No public CA dependency | CA must be distributed to every client device |
| Full control over cert lifecycle | Certificate rotation is manual |
| Works air-gapped | No automatic revocation |

---

## 4. WireGuard tunnel

WireGuard is a one-directional option where Tailscale is not wanted: a point-to-point
encrypted tunnel between the relay host and the devices that dial it, no third-party
coordination service.

- One WireGuard interface per device, keys exchanged out of band.
- The relay host binds the relay (or its TLS proxy) to the tunnel address only.
- TLS still has to end somewhere: run the same nginx/Caddy from §2 on the tunnel
  address, with a certificate for a name the clients resolve (split DNS, `/etc/hosts`,
  or a private CA from §3 — a public CA will not issue for a bare tunnel IP).
- `TRUSTED_PROXIES` names the proxy as in §2; the tunnel itself is not a proxy.

| Pros | Cons |
|------|------|
| No third-party dependency | Manual key management, no MagicDNS or auto certs |
| Works where Tailscale is blocked | One tunnel config per device |
| Kernel WireGuard is fast and audited | You own reachability, MTU, roaming |

---

## 5. Port forwarding — why it is not an option on its own

Forwarding a host port to the relay **cannot work with the shipped clients**, and the
reason is worth stating precisely:

- The relay serves plain HTTP only; it has no TLS listener. A client dialing
  `wss://host:port` directly at the relay gets a plaintext HTTP server on the other
  side — the release Android build refuses cleartext relays by design (M2b-3), and
  even a debug build would carry the credential sealed but the session in the clear.
- With `REQUIRE_TLS_HEADER=true` (the posture every example here ships) the relay
  answers `403 tls_required` to exactly that direct connection, because no trusted
  proxy forwarded it.

So "port forwarding" is only meaningful **in front of a TLS proxy**: forward
`443` to nginx/Caddy (§2), never the relay's own port. What forwarding adds is public
reachability, which this project treats as out of scope (`README.md`, deployment
assumptions): the relay's auth — extension id, shared token, per-client rate limits —
is then the only thing between the internet and your pairing endpoint. Prefer options
1–4 unless you have a reason to be public, and if you are, keep
`REQUIRE_TLS_HEADER=true` and a named proxy anyway.

---

## Generating certificates (`tailscale cert`)

For option 1c — your own nginx in front of a Tailscale-delivered relay — the
certificate comes from Tailscale's ACME service, keyed to the node's MagicDNS name:

```bash
# On any tailnet device (the relay host, or your laptop):
tailscale cert --cert-file relay.crt --key-file relay.key pockpass-relay.<your-tailnet>.ts.net
```

Requirements and properties:

- MagicDNS **and** HTTPS certificates must be enabled in the Tailscale admin console
  (DNS and Encryption pages). Without them `tailscale cert` fails with a clear error.
- The name must be a MagicDNS name of a node on your tailnet — the sidecar's
  `hostname:` (option 1a), the host's own name (1b/1c), or a tailnet alias. It is not
  issued for arbitrary domains.
- Certificates are short-lived (90 days) and renew automatically only while the
  service that requested them runs; for a static nginx, script the renewal
  (`tailscale cert` is idempotent) or let Tailscale Serve hold the certificate
  instead (options 1a/1b).
- The key and cert are ordinary PEM files: mount them into nginx read-only, as
  `deploy/compose.yml` does.

For a public hostname instead, use your CA of choice (Caddy obtains and renews
Let's Encrypt certificates by itself; certbot does the same for nginx).

---

## Relay extension ID

The relay must know the extension's identity to enforce §6.2b: every handler that touches a
credential, a pairing config or an approval first checks `chrome.runtime.id` against the
expected ID. The relay compares its own `POCKPASS_EXT_ID` environment variable against
the ID sent by the extension during the WebSocket handshake.

```bash
POCKPASS_EXT_ID=fdimhliihoogdmfajjnakhookoecgldh
```

This value is derived from the `key` field in `extension/manifest.json` (the base64 of the
RSA-2048 SPKI SubjectPublicKeyInfo). The committed `extension/EXTENSION_ID` file is the
canonical source and is regenerated by `extension/scripts/gen-ext-id.mjs`. CI runs
`gen-ext-id.mjs --check` and `check-ext-id-hardcoded.mjs` on every push to verify
consistency.

Never change the `key` in `manifest.json` without also updating `POCKPASS_EXT_ID` in
every deployment configuration (compose file, systemd drop-in, CI secrets, etc.),
because a mismatch causes §6.2b to reject all extension connections.

## Relay header passthrough

The relay's Origin check must see the extension's real Origin. A reverse proxy must
forward the `Origin` header unchanged:

```nginx
proxy_set_header Origin $http_origin;
```

Caddy does this by default. nginx may need explicit configuration.

## Client IP / forwarded headers

The relay must not trust `X-Forwarded-For` blindly. It only believes it from a peer
named in `TRUSTED_PROXIES` (see "How the TLS requirement works" below). The
§5.6 rate-limit key is derived from the same allowlist: from a named proxy the key
is that proxy's `X-Forwarded-For`, from anyone else it is the TCP peer address.

## How the TLS requirement works

The relay itself serves plain HTTP and is reachable only on the internal compose
network: there is no `ports:` mapping, so nothing is exposed on your host. The
`tailscale` service terminates TLS on the tailnet and forwards to `relay:8080`
(`tailscale/serve.json`), adding `X-Forwarded-Proto` and `X-Forwarded-For`.

With `REQUIRE_TLS_HEADER=true` (what the compose file sets) the relay refuses, with `403
tls_required`, any request that did not arrive over TLS **and was not forwarded by a peer named in
`TRUSTED_PROXIES`** (spec 5.1.1). The header is an assertion made by whoever sends it: a client can
write `X-Forwarded-Proto: https` as easily as a proxy can, so it counts only from an address you
chose to believe. That is what makes it impossible to bypass the sidecar by reaching the container
directly - and it is why `TRUSTED_PROXIES` has to name the sidecar. Leave it empty and the relay is
fail-closed: it accepts genuine TLS and refuses every forwarded request, including the sidecar's,
which is why it logs `no_trusted_proxies_named` at startup. The same list decides the §5.6
rate-limit key: from a named proxy the key is that proxy's `X-Forwarded-For` (so each phone gets its
own window), from anyone else it is the TCP peer address, so no client can widen its own budget.

If you proxy with nginx or Caddy instead, set all three, and name the proxy:

```nginx
proxy_set_header X-Forwarded-Proto  https;
proxy_set_header X-Forwarded-For    $remote_addr;
proxy_http_version 1.1;
proxy_set_header Upgrade    $http_upgrade;   # /connect is a WebSocket upgrade
proxy_set_header Connection "upgrade";
proxy_read_timeout 75s;                       # longer than the keepalive interval
```

```bash
# nginx on the same host as the relay, so the relay's peer is loopback:
TRUSTED_PROXIES=127.0.0.1,::1
```

Two shapes are correct and they are not the same shape:

| Your deployment | `REQUIRE_TLS_HEADER` | `TRUSTED_PROXIES` |
|---|---|---|
| Tailscale Serve straight to the relay, no HTTP hop between them (`tailscale serve` on the same host, or Serve's own listener on the tailnet) | `false` | leave unset: TLS ended before the relay, and there is no proxy to name |
| the shipped compose file, or nginx/Caddy in front of the relay | `true` | the proxy's address or subnet: `10.220.0.0/24` in the compose file, `127.0.0.1` for a same-host nginx |

An entry is an IP address or a CIDR prefix, nothing else. A hostname is not accepted (the relay
resolves nothing, and a proxy you name by name is a proxy an attacker's DNS can move), a bare
address means exactly that address, and `0.0.0.0/0` is rejected: two characters would switch the rule
off while the configuration still claimed a trusted proxy.

## Self-hosting the relay

The relay is one small static binary, published on Docker Hub as
`id0ntplaygam3s/pockpass-relay`. For a production deployment, resolve the tag to a
digest once and pin it: `docker buildx imagetools inspect
id0ntplaygam3s/pockpass-relay:latest`. The recommended first deployment is the relay
behind the Tailscale sidecar in the root `docker-compose.yml` (option 1a above). If you do not
want Tailscale, `cd relay && docker build -t pockpass-relay .` still produces a
working image; you then terminate TLS yourself, set `X-Forwarded-Proto: https` on the
proxied request, **and name that proxy in `TRUSTED_PROXIES`** — without the name, the
header is not believed and the relay refuses the request (see "How the TLS requirement
works" above).

`docker compose logs relay` shows structured JSON lines. They contain no credential
material, no tokens, no session ids, and no browser origins (§5.7): each session gets
a random 8-byte log reference so you can correlate lines without leaking identifiers.

## Verifying a deployment

```bash
# Health: the relay answers with its own settings, including the ack window it
# enforces (the value shown reflects ACK_TIMEOUT_SECONDS as configured) and the
# version string that -version prints:
curl -sk https://<your-relay-hostname>/health
# {"status":"ok","uptime_seconds":7,"active_sessions":0,"ack_timeout_seconds":60,"version":"1.0.0-phase1"}

# Auth is required for the extension role, and only your extension id may connect:
curl -sk -X POST https://<your-relay-hostname>/session \
  -H 'Origin: chrome-extension://<your-ext-id>' -H 'X-Ext-Token: <wrong-token>'
# HTTP 401, {"error":"unauthorized"}
```

The full suite is `bash docs/smoke/run-smoke.sh` (11 groups: HTTP + WebSocket
behaviour, the phone-first ordering, pairing, the E2E frame cap, the auth-failure path,
TLS with and without a named proxy, the §5.3.1 phase deadlines, and rate limits)
against a freshly started container on `127.0.0.1:18080` with throwaway test values,
plus one container that must refuse to start because it is configured with the removed
`IDLE_TIMEOUT_SECONDS`. It includes the two TLS refusals that prove `TRUSTED_PROXIES`
is load-bearing, prints `SMOKE PASS all 11 groups + startup-rejection` and exits
non-zero on any failed check.
