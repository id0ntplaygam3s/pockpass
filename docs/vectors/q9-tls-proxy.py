#!/usr/bin/env python3
"""M2b-10: a TLS-terminating proxy in front of the production relay image.

Why this exists. Amendment B says TLS termination is not the relay's job: the relay serves plain
HTTP and reads an attestation from whoever terminated TLS in front of it. That leaves a hole in the
Android evidence. Until now every phone dial has been `ws://`, so the phone's TLS path (TlsPolicy,
hostname verification, the debug-only trust anchors) had never carried a real session. This proxy is
the missing piece: it terminates TLS with a throwaway certificate and forwards to the relay over
plain HTTP, setting `X-Forwarded-Proto: https` exactly as section 5.1.1 requires.

Nothing in the protocol changes. The relay source is the same pinned production image; only its
configuration differs (REQUIRE_TLS_HEADER=true, TRUSTED_PROXIES=<the proxy's address>). The
certificate is a throwaway CA generated for this run and installed in the emulator's *user* trust
store, which is what <debug-overrides><certificates src="user"/> reads; a release build ignores that
store, which is the point of M2b-3.

Two modes, and the second one is the control:
  normal mode          forwards `X-Forwarded-Proto: https`   -> the relay accepts the session
  --omit-forwarded-proto  forwards nothing                   -> the relay answers 403 tls_required
Both are the same proxy, the same relay and the same client; only the attestation differs, so the
refusal is measured to come from the header and not from something else in the setup.

Run:
  python3 docs/vectors/q9-tls-proxy.py --cert <leaf.pem> --key <leaf.key> \
      --listen 0.0.0.0:8443 --upstream 127.0.0.1:8092
"""
import argparse
import http.client
import socket
import ssl
import sys
import threading
import time

HEAD_MAX = 32768
IDLE_TIMEOUT_SECONDS = 180


def log(msg: str) -> None:
    print(msg, flush=True)


def read_head(conn: socket.socket) -> bytes | None:
    """Read one HTTP/1.1 request head (up to and including the blank line), or None on a clean close."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) >= HEAD_MAX:
            return None
        try:
            chunk = conn.recv(4096)
        except (ssl.SSLError, socket.timeout, ConnectionResetError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def split_head(head: bytes) -> tuple[str, str, list[tuple[str, str]]]:
    """Split a request head into method, path, and header pairs, preserving order."""
    lines = head.split(b"\r\n")
    request = lines[0].decode("latin-1")
    parts = request.split(" ")
    method, path = parts[0], parts[1] if len(parts) > 1 else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, _, value = line.decode("latin-1").partition(":")
        headers.append((name.strip(), value.strip()))
    return method, path, headers


def header(headers: list[tuple[str, str]], name: str) -> str:
    for k, v in headers:
        if k.lower() == name.lower():
            return v
    return ""


def forward_plain(method: str, path: str, headers: list[tuple[str, str]], body: bytes,
                  upstream: tuple[str, int]) -> tuple[int, bytes]:
    """Forward one non-WebSocket request and return (status, response bytes)."""
    conn = http.client.HTTPConnection(upstream[0], upstream[1], timeout=30)
    hdrs = {k: v for k, v in headers if k.lower() not in ("proxy-connection",)}
    conn.request(method, path, body=body if body else None, headers=hdrs)
    resp = conn.getresponse()
    payload = resp.read()
    # resp.read() hands back the *de-chunked* body, so the framing header has to be rewritten before the
    # response is handed on: relaying `Transfer-Encoding: chunked` above a plain body is what a strict
    # HTTP/1.1 parser (node's, and Chrome's fetch path) refuses with HPE_INVALID_CHUNK_SIZE. Content-Length
    # is the honest description of what is about to be sent. The WebSocket path never comes through here.
    header_lines = [f"HTTP/1.1 {resp.status} {resp.reason}".encode("latin-1")]
    for k, v in resp.getheaders():
        if k.lower() in ("transfer-encoding", "content-length"):
            continue
        header_lines.append(f"{k}: {v}".encode("latin-1"))
    header_lines.append(f"Content-Length: {len(payload)}".encode("latin-1"))
    conn.close()
    return resp.status, b"\r\n".join(header_lines) + b"\r\n\r\n" + payload


def pump(a: socket.socket, b: socket.socket, label: str, counter: list[int]) -> None:
    """Copy bytes a -> b until either side closes."""
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            counter[0] += len(data)
            b.sendall(data)
    except (ssl.SSLError, socket.timeout, ConnectionResetError, OSError):
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn: ssl.SSLSocket, args, upstream: tuple[str, int], peer: str, conn_no: int) -> None:
    tls_version = conn.version() or "(unknown)"
    cipher = conn.cipher()
    cipher_name = cipher[0] if cipher else "(none)"
    conn.settimeout(IDLE_TIMEOUT_SECONDS)
    request_no = 0
    while True:
        head = read_head(conn)
        if head is None:
            break
        head_end = head.index(b"\r\n\r\n") + 4
        rest = head[head_end:]
        method, path, headers = split_head(head[:head_end])
        request_no += 1
        wants_upgrade = header(headers, "upgrade").lower() == "websocket"
        content_length = int(header(headers, "content-length") or 0)
        while len(rest) < content_length:
            more = conn.recv(min(4096, content_length - len(rest)))
            if not more:
                break
            rest += more
        body, tail = rest[:content_length], rest[content_length:]

        out_headers = list(headers)
        if not args.omit_forwarded_proto:
            out_headers.append(("X-Forwarded-Proto", "https"))
            out_headers.append(("X-Forwarded-For", peer.split(":")[0]))
        head_out = f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
        for k, v in out_headers:
            head_out += f"{k}: {v}\r\n".encode("latin-1")
        head_out += b"\r\n"

        peer_ip = peer.split(":")[0]
        stamp = time.strftime("%H:%M:%S")
        if not wants_upgrade:
            status, response = forward_plain(method, path, out_headers, body, upstream)
            conn.sendall(response)
            log(f"tls_proxy: t={stamp} conn={conn_no} req={request_no} peer={peer} "
                f"tls={tls_version} cipher={cipher_name} {method} {path} upgrade=none "
                f"forwarded_proto={'https' if not args.omit_forwarded_proto else 'omitted'} "
                f"xff={peer_ip} upstream={upstream[0]}:{upstream[1]} status={status}")
            if tail:
                # A pipelined follow-up request: loop reads it next.
                continue
            continue

        raw = socket.create_connection(upstream, timeout=30)
        raw.sendall(head_out)
        up_counter = [0]
        down_counter = [0]
        t1 = threading.Thread(target=pump, args=(raw, conn, "up->client", down_counter), daemon=True)
        t1.start()
        try:
            while t1.is_alive():
                data = conn.recv(65536)
                if not data:
                    break
                up_counter[0] += len(data)
                raw.sendall(data)
        except (ssl.SSLError, socket.timeout, ConnectionResetError, OSError):
            pass
        finally:
            for s in (raw, conn):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            t1.join(timeout=5)
            log(f"tls_proxy: t={stamp} conn={conn_no} req={request_no} peer={peer} "
                f"tls={tls_version} cipher={cipher_name} {method} {path} upgrade=websocket "
                f"forwarded_proto={'https' if not args.omit_forwarded_proto else 'omitted'} "
                f"xff={peer_ip} upstream={upstream[0]}:{upstream[1]} "
                f"bytes_to_relay={up_counter[0]} bytes_to_client={down_counter[0]}")
        # A WebSocket upgrade ends this connection: there is no next request head to read.
        return


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--listen", default="0.0.0.0:8443")
    ap.add_argument("--upstream", default="127.0.0.1:8092")
    ap.add_argument("--omit-forwarded-proto", action="store_true",
                    help="control mode: relay must answer 403 tls_required")
    args = ap.parse_args()

    listen_host, listen_port = args.listen.rsplit(":", 1)
    up_host, up_port = args.upstream.rsplit(":", 1)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((listen_host, int(listen_port)))
    srv.listen(16)
    log(f"tls_proxy: listen={listen_host}:{listen_port} upstream={up_host}:{up_port} "
        f"mode={'omit_forwarded_proto' if args.omit_forwarded_proto else 'forward_https'} "
        f"min_tls=1.2 cert={args.cert}")

    conn_no = 0
    while True:
        try:
            raw, peer = srv.accept()
        except KeyboardInterrupt:
            log("tls_proxy: stopped")
            return 0
        conn_no += 1
        threading.Thread(
            target=serve, args=(raw, peer, ctx, args, (up_host, int(up_port)), conn_no), daemon=True
        ).start()


def serve(raw: socket.socket, peer, ctx, args, upstream, conn_no: int) -> None:
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError) as exc:
        # A client that refuses this certificate lands here. That is the point of a throwaway CA:
        # an untrusting client is visible in the proxy log rather than silently accepted.
        log(f"tls_proxy: conn={conn_no} peer={peer} handshake_fail "
            f"error={type(exc).__name__} detail={str(exc)[:120]}")
        try:
            raw.close()
        except OSError:
            pass
        return
    try:
        handle(conn, args, upstream, f"{peer[0]}:{peer[1]}", conn_no)
    finally:
        try:
            conn.close()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
