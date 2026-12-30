# First Real Test — Quick Reference

One-page checklist. No code changes needed; this is deployment and verification.

---

## 1. Deploy the production relay

Build and run from the repository root:

```bash
docker compose -f relay/docker-compose.yml up --build -d
```

Or set a session token via environment:

```bash
export POCKPASS_EXT_TOKEN='<your-session-token>'
docker compose -f relay/docker-compose.yml up --build -d
```

The relay image is `golang:1.25.14-bookworm` (build) + `alpine:3.23` (runtime), both digest-pinned.

## 2. Tailscale Serve (tailnet only — never Funnel)

On the relay host, replace the Caddy container with a Tailscale Serve rule:

```bash
# Stop the Caddy container (if running)
docker compose -f relay/docker-compose.yml stop caddy

# Serve the relay on a tailnet hostname
tailscale serve --env=POCKPASS_EXT_ID='<ext-id>' --env=POCKPASS_EXT_TOKEN='<token>' \
  'https://<tailnet-hostname>.<tailnet-name>.ts.net:443 -> http://127.0.0.1:8080'
```

Or without docker compose (relay runs directly):

```bash
POCKPASS_EXT_ID='<ext-id>' POCKPASS_EXT_TOKEN='<token>' \
  tailscale serve 'https://<tailnet-hostname>.<tailnet-name>.ts.net:443 -> http://127.0.0.1:8080'
```

**Never use `tailscale funnel`** — it exposes the relay to the public internet.

## 3. Relay URL format

**Extension (Chrome):** `wss://<host>:<port>`

Examples:
- Local loopback (debug): `ws://127.0.0.1:8080` (with `allowInsecureLoopback` enabled)
- Tailscale: `wss://relay-hostname.tailnet-name.ts.net:443`
- Remote with Caddy TLS: `wss://relay.example.com:443`

**Phone app (Android):** Same `wss://` format. Enter via the app's Relay Settings screen.

## 4. Session token rules

- **Length:** 32–256 characters
- **Allowed:** printable ASCII (0x21–0x7E), no spaces
- **Environment variable:** `POCKPASS_EXT_TOKEN`
- The relay refuses to start without a valid token.
- The token is never transmitted over the wire; it is used to authenticate the extension-to-relay connection.

Generate a token:

```bash
openssl rand -hex 32   # 64 hex chars, within 32..256
```

## 5. Verify the relay is up

### From the desktop (after pairing starts):

```bash
# Check the relay container is running
docker ps | grep pockpass-relay

# Check relay logs for session creation
docker logs pockpass-relay-1 2>&1 | grep session_created

# Check WebSocket connections
docker logs pockpass-relay-1 2>&1 | grep -E 'connected|disconnected'
```

### From the phone (before pairing):

1. Open the Pockpass app on the phone.
2. Go to **Relay Settings**.
3. Enter the relay URL (e.g., `wss://relay-hostname.tailnet-name.ts.net:443`).
4. Tap **Save**.
5. Check logcat for the saved setting:

```bash
adb logcat -s com.pockpass.android/RelaySettings | grep "relay_setting"
# Expected: name=relay_setting status=ok source=phone_settings url=wss://...
```

## 6. What to capture and send back

After a failed or successful pairing attempt, collect:

1. **Extension side:**
   - Browser console log (F12 → Console tab)
   - Extension popup screenshot (showing the current state)
   - `chrome://extensions` page (showing the extension is loaded)

2. **Phone side:**
   - Screenshot of the app (showing the pairing state)
   - Logcat output: `adb logcat -d > phone-logcat.txt`
   - Relay Settings screen showing the saved URL

3. **Relay side:**
   - Relay logs: `docker logs pockpass-relay-1 > relay-logs.txt`

4. **Network:**
   - If TLS is involved: `openssl s_client -connect <host>:443 -servername <host>` output
   - Wireshark/tcpdump capture if the issue is network-level

Send all files in a single archive. Include:
- Browser version (`chrome://version`)
- Android version and API level
- Relay image version (from `docker inspect`)
