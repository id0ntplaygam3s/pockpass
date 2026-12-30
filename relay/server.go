package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const (
	writeTimeout  = 10 * time.Second
	shutdownDrain = 5 * time.Second
	reapInterval  = time.Second
	closeFlush    = 50 * time.Millisecond
)

const (
	roleExtension = "extension"
	rolePhone     = "phone"
)

// server implements the relay API of section 5. It holds no cryptographic state:
// binary E2E frames are copied byte for byte from one peer to the other and are
// never parsed, stored or logged (section 5.1).
type server struct {
	cfg      config
	log      *slog.Logger
	store    *sessionStore
	sessions *rateLimiter
	connects *rateLimiter
	start    time.Time
	upgrader websocket.Upgrader
	// now and the phase timeouts are injectable so tests can drive TTL and deadline
	// behaviour precisely. Their production values are the §5.3 timeout table.
	now                func() time.Time
	phoneAttachTimeout time.Duration
	extAuthTimeout     time.Duration
	phoneSendTimeout   time.Duration
	ackTimeout         time.Duration
}

// phaseTimeout returns the §5.3 deadline of a phase. Rows C and E of the table are
// bounded only by the session lifetime and have no timeout of their own, so they get
// no label and 0 here.
func (s *server) phaseTimeout(phase string) time.Duration {
	switch phase {
	case phaseExtensionAuth:
		return s.extAuthTimeout
	case phasePhoneAttach:
		return s.phoneAttachTimeout
	case phasePhoneSend:
		return s.phoneSendTimeout
	case phaseExtensionAck:
		return s.ackTimeout
	default:
		return 0
	}
}

// socketReadDeadline is the WebSocket read deadline the relay sets on every peer
// connection. It is not a peer-liveness timeout: §5.3 gives each protocol phase its
// own deadline, armed at the protocol event that starts that phase and never
// refreshed by a read. What is left here is a socket backstop for a peer that neither
// sends nor closes its connection: the session lifetime plus slack, so that the reap
// loop always closes an expired session before the socket does and the peer sees
// session_expired with close code 1013 instead of a bare dropped connection.
func (s *server) socketReadDeadline(sess *session) time.Duration {
	const deadlineSlack = 2 * reapInterval
	d := time.Until(sess.expiresAt) + deadlineSlack
	if d < deadlineSlack {
		d = deadlineSlack
	}
	return d
}

func newServer(cfg config, logger *slog.Logger) *server {
	s := &server{
		cfg:                cfg,
		log:                logger,
		store:              newSessionStore(),
		sessions:           newRateLimiter(maxSessionsPerIP, rateWindow),
		connects:           newRateLimiter(maxConnectsPerIP, rateWindow),
		start:              time.Now().UTC(),
		now:                time.Now,
		phoneAttachTimeout: attachTimeoutPhone,
		extAuthTimeout:     authTimeoutExtension,
		phoneSendTimeout:   cfg.phoneSendTimeout,
		ackTimeout:         cfg.ackTimeout,
	}
	// Origin checks are done explicitly in handleConnect so the relay can answer
	// with the status codes sections 5.2 and 5.3 require (401 and 403) instead of
	// the opaque 403 gorilla produces from CheckOrigin. Hence this stays permissive
	// and every role gets its own Origin rule below.
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(*http.Request) bool { return true },
	}
	return s
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /session", s.handleCreateSession)
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /connect", s.handleConnect)
	mux.HandleFunc("/", s.handleUnknown)
	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// No CORS header is emitted on purpose: POST /session is called by the
		// extension through host_permissions, never from a web page (section 6.2b).
		next.ServeHTTP(w, r)
	})
}

// knownPaths are the endpoints of section 5.2, 5.3 and 5.5. A known path reached
// with the wrong method answers 405, so a client typo is distinguishable from an
// unknown path.
var knownPaths = map[string]bool{"/session": true, "/connect": true, "/health": true}

func (s *server) handleUnknown(w http.ResponseWriter, r *http.Request) {
	if knownPaths[r.URL.Path] {
		s.log.Warn("request_wrong_method", "path", r.URL.Path, "method", r.Method, "ip", s.clientIP(r))
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.URL.Path != "/" {
		s.log.Info("request_unknown_path", "path", r.URL.Path, "ip", s.clientIP(r))
	}
	writeJSONError(w, http.StatusNotFound, "not_found")
}

// --- POST /session (section 5.2) ---

func (s *server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if !s.transportAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "tls_required")
		return
	}
	ip := s.clientIP(r)
	if !s.sessions.allow(ip, s.now()) {
		w.Header().Set("Retry-After", strconv.Itoa(s.sessions.retryAfter(ip, s.now())))
		writeJSONError(w, http.StatusTooManyRequests, "session_rate_limited")
		return
	}
	// A web page cannot set Origin to chrome-extension://<id> (section 6.2b).
	if !constantTimeEqual(s.cfg.extOrigin, r.Header.Get("Origin")) {
		s.log.Warn("session_rejected_origin", "ip", ip)
		writeJSONError(w, http.StatusUnauthorized, "origin_rejected")
		return
	}
	// The token value is never logged, in any outcome (section 5.7).
	if !constantTimeEqual(s.cfg.extToken, r.Header.Get("X-Ext-Token")) {
		s.log.Warn("session_rejected_token", "ip", ip)
		writeJSONError(w, http.StatusUnauthorized, "token_rejected")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	req, err := decodeCreateSessionRequest(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	sessionID, ok := validSessionID(req.SessionID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid_session_id")
		return
	}
	if !ttlAllowed(req.TTL) {
		writeJSONError(w, http.StatusBadRequest, "invalid_ttl")
		return
	}

	now := s.now()
	sess, err := s.store.create(sessionID, time.Duration(req.TTL)*time.Second, now)
	if err != nil {
		s.log.Warn("session_duplicate", "ip", ip)
		writeJSONError(w, http.StatusConflict, "session_exists")
		return
	}
	// The session must know which server's timeout table arms its phase deadlines
	// (section 5.3). The store lock is already released here, so taking the session
	// lock cannot invert the lock order.
	sess.bindServer(s)
	// No session_id in the log: only the random per-session log reference
	// (section 12.2).
	s.log.Info("session_created", "log_ref", sess.logRef, "ip", ip, "ttl_seconds", req.TTL,
		"active_sessions", s.store.active(now))

	writeJSON(w, http.StatusCreated, map[string]any{
		"session_id": sessionID,
		"expires_at": sess.expiresAt.UTC().Format(time.RFC3339),
	})
}

// --- GET /health (section 5.5) ---

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	// Run 16: the health body carries the relay's own row-F ack window so an extension can clamp the
	// offer it promises to the deadline that will actually end the pairing. It is an operational
	// parameter, not a protocol value: no frame carries it, and §5.3.1 rule 5 is unchanged.
	// Run 20: version joins it for the same reason - the options page's connection test reads
	// body.version and said 'unknown' until the relay actually sent it.
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"uptime_seconds":      int64(now.Sub(s.start).Seconds()),
		"active_sessions":     s.store.active(now),
		"ack_timeout_seconds": int64(s.ackTimeout.Seconds()),
		"version":             version,
	})
}

// --- GET /connect (section 5.3) ---

func (s *server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !s.transportAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "tls_required")
		return
	}
	q := r.URL.Query()
	role := q.Get("role")
	if role != roleExtension && role != rolePhone {
		writeJSONError(w, http.StatusBadRequest, "invalid_role")
		return
	}
	sessionID, ok := validSessionID(q.Get("session_id"))
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid_session_id")
		return
	}

	ip := s.clientIP(r)
	if !s.connects.allow(ip, s.now()) {
		w.Header().Set("Retry-After", strconv.Itoa(s.connects.retryAfter(ip, s.now())))
		writeJSONError(w, http.StatusTooManyRequests, "connect_rate_limited")
		return
	}

	// A browser always sends Origin on a WebSocket upgrade, so an Origin on a
	// phone connection means a web page tried to join as a phone (section 5.3).
	switch role {
	case roleExtension:
		if !constantTimeEqual(s.cfg.extOrigin, r.Header.Get("Origin")) {
			s.log.Warn("connect_rejected_origin", "ip", ip, "role", role)
			writeJSONError(w, http.StatusForbidden, "origin_rejected")
			return
		}
	case rolePhone:
		if r.Header.Get("Origin") != "" {
			s.log.Warn("connect_rejected_origin", "ip", ip, "role", role)
			writeJSONError(w, http.StatusForbidden, "origin_rejected")
			return
		}
	}

	sess, ok := s.store.get(sessionID, s.now())
	if !ok {
		// One answer for unknown and expired: do not disclose which (section 9).
		writeJSONError(w, http.StatusForbidden, "session_unavailable")
		return
	}
	// A session armed by the HTTP path needs the server's deadlines of §5.3.
	sess.mu.Lock()
	sess.srv = s
	sess.mu.Unlock()

	if role == roleExtension {
		sess.mu.Lock()
		taken := sess.ext != nil && !sess.ext.finished()
		sess.mu.Unlock()
		if taken {
			writeJSONError(w, http.StatusForbidden, "extension_attached")
			return
		}
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.log.Warn("upgrade_failed", "ip", ip, "role", role)
		return
	}
	// The read limit carries headroom so an oversized frame is rejected with an
	// explanatory error frame instead of a bare protocol close (section 5.4).
	conn.SetReadLimit(maxBinaryFrameBytes + 16*1024)
	conn.SetPingHandler(func(msg string) error {
		return conn.WriteControl(websocket.PongMessage, []byte(msg), s.now().Add(writeTimeout))
	})
	p := &peer{conn: conn, role: role, session: sess, send: make(chan wsFrame, 16), sendOpen: true}
	go s.writeLoop(p)

	if role == roleExtension {
		s.serveExtension(p, sess)
		return
	}
	s.servePhone(p, sess)
}

// serveExtension runs the auth handshake of section 5.3 and then forwards frames.
func (s *server) serveExtension(p *peer, sess *session) {
	if err := sess.attachExt(p); err != nil {
		s.log.Warn("attach_rejected", "log_ref", sess.logRef, "role", p.role, "reason", err.Error())
		s.sendPeerError(p, "extension_attached", "session already has an extension")
		s.shutdownPeer(p, closePolicyViolation, "extension_attached")
		return
	}

	// Row A of §5.3: the first frame must be the auth frame, within 3 seconds of the
	// WebSocket open. That frame is never logged and its token never leaves this
	// function (section 5.7).
	_ = p.conn.SetReadDeadline(s.now().Add(s.phaseTimeout(phaseExtensionAuth)))
	msgType, payload, err := p.conn.ReadMessage()
	if err != nil {
		s.failAuth(p, sess, errAuthTimeout)
		return
	}
	if msgType != websocket.TextMessage || len(payload) > maxTextFrameBytes {
		s.failAuth(p, sess, errAuthFrame)
		return
	}
	frame, err := decodeAuthFrame(payload)
	if err != nil {
		s.failAuth(p, sess, err)
		return
	}
	if !constantTimeEqual(s.cfg.extToken, frame.Token) {
		s.failAuth(p, sess, errAuthToken)
		return
	}

	sess.completeExtAuth(p)
	s.log.Info("auth_ok", "log_ref", sess.logRef, "role", p.role)
	s.readLoop(p, sess)
}

// failAuth rejects the connection and closes the session: an unauthenticated
// extension cannot complete it, and closing removes the target for further token
// guessing.
func (s *server) failAuth(p *peer, sess *session, reason error) {
	// A fixed category only: no frame content and no token ever reaches the log.
	category := "auth_failed"
	switch {
	case errors.Is(reason, errAuthTimeout):
		category = "auth_timeout"
	case errors.Is(reason, errAuthToken):
		category = "auth_token_rejected"
	case errors.Is(reason, errAuthFrame):
		category = "auth_frame_invalid"
	case errors.Is(reason, errFrameMalformed):
		category = "auth_frame_malformed"
	}
	s.log.Warn(category, "log_ref", sess.logRef)
	_ = p.queue(wsFrame{msgType: websocket.TextMessage,
		payload: controlFrame("auth_result", map[string]string{"status": "fail"})})
	s.shutdownPeer(p, closePolicyViolation, "auth_failed")
	sess.closeSession("auth_failed", closePolicyViolation)
}

// servePhone enforces "a phone is accepted only after an authenticated extension is
// attached" and "first phone wins" (section 5.3).
func (s *server) servePhone(p *peer, sess *session) {
	if err := sess.attachPhone(p); err != nil {
		// Second phone on a live session: rejected with a close frame (5.3 step 4).
		s.sendPeerError(p, "phone_attached", "session already has a phone")
		s.shutdownPeer(p, closePolicyViolation, "phone_attached")
		return
	}

	if !sess.extensionAuthenticated() {
		// Row B of §5.3: the session exists but its extension has not authenticated
		// yet, so the phone waits at most 10 seconds, capped at the remaining session
		// lifetime (§5.2). The session lifetime is the outer bound of every phase, so
		// when both deadlines have elapsed the reap loop's session_expired / 1013 is
		// the truthful reason and this timer must not preempt it.
		wait := s.phaseTimeout(phasePhoneAttach)
		sess.mu.Lock()
		if remaining := sess.expiresAt.Sub(s.now()); wait > remaining {
			wait = remaining
		}
		sess.mu.Unlock()
		timer := time.AfterFunc(wait, func() {
			if sess.extensionAuthenticated() {
				return
			}
			if !s.now().Before(sess.expiresAt) {
				return // the lifetime expired first: the reap loop reports session_expired
			}
			s.sendPeerError(p, "no_extension_attached", "no authenticated extension for this session")
			s.shutdownPeer(p, closeTryAgainLater, "no_extension_attached")
			sess.closeSession("no_extension_attached", closeTryAgainLater)
		})
		sess.mu.Lock()
		if p.finished() {
			timer.Stop()
		} else {
			p.waitTimer = timer
		}
		sess.mu.Unlock()
	}

	s.readLoop(p, sess)
}

// readLoop applies the frame rules to everything a peer sends.
func (s *server) readLoop(p *peer, sess *session) {
	for {
		// Not a peer-liveness timeout: see socketReadDeadline. The phase deadlines of
		// §5.3 are armed by protocol events, and a deadline refreshed by reads cannot
		// express "the phone must send its credential within 10 s of the pairing".
		_ = p.conn.SetReadDeadline(s.now().Add(s.socketReadDeadline(sess)))
		msgType, payload, err := p.conn.ReadMessage()
		if err != nil {
			if sess.isClosed() {
				// The relay closed this session - by the §5.2 lifetime, by a §5.3 phase
				// deadline, or by a frame rule - and the close it sent is why this read
				// failed. Calling that a peer disconnect would contradict §5.4.5, which
				// reserves 1001 for a peer that simply went away, and would erase the
				// reason the peers were just told. The session and its state are already
				// closed and removed, so there is nothing left to clean up here.
				return
			}
			label, closeCode, op := readErrorLabel(err)
			fields := []any{"log_ref", sess.logRef, "role", p.role, "read_error", label}
			if closeCode != 0 {
				fields = append(fields, "peer_close_code", closeCode)
			}
			if op != "" {
				fields = append(fields, "read_error_op", op)
			}
			s.log.Info("peer_closed", fields...)
			s.detachPeer(p, sess, "peer_disconnected", closeGoingAway)
			return
		}
		switch msgType {
		case websocket.TextMessage, websocket.BinaryMessage:
			if err := sess.forward(p, msgType, payload, s.now()); err != nil {
				code := frameRejectCode(err)
				// Only sizes and categories are logged, never frame contents (5.7).
				s.log.Warn("frame_rejected", "log_ref", sess.logRef, "role", p.role,
					"frame_type", frameTypeName(msgType), "frame_bytes", len(payload), "reason", code)
				s.sendPeerError(p, code, "frame rejected by relay")
				s.detachPeer(p, sess, "frame_rejected", closePolicyViolation)
				return
			}
		default:
			// Control frames other than ping/pong are not part of relay framing.
			s.detachPeer(p, sess, "frame_type_not_allowed", closePolicyViolation)
			return
		}
	}
}

// readErrorLabel explains why a peer read failed, using labels the relay chooses.
//
// The error is classified instead of printed. Two parts of a websocket read error are
// data the peer picked: the close frame's reason string, and any text a peer managed to
// place in an error. Section 5.7 keeps frame contents and peer-chosen strings out of the
// log, so only a fixed label, the numeric close code, and the "read"/"write"/"dial" verb
// of a network operation are carried. Nothing about a credential, a token, a key or a
// frame body can reach this line: the values come from error types, not from bytes read
// off the socket.
//
// It exists because the previous line said only "peer_closed". When a session ended
// because a peer went away, nothing recorded whether the peer closed the WebSocket with
// a code, dropped the TCP connection, or hit the socket read deadline - which is the
// distinction the intermittently failing timeout and frame-limit tests need in order to
// be diagnosed (docs/BLOCKERS.md B11). The close the peers receive is unchanged.
func readErrorLabel(err error) (label string, closeCode int, op string) {
	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		return "peer_close_frame", closeErr.Code, ""
	}
	switch {
	case errors.Is(err, websocket.ErrCloseSent):
		return "close_already_written", 0, ""
	case errors.Is(err, websocket.ErrReadLimit):
		return "read_limit_exceeded", 0, ""
	case errors.Is(err, io.EOF):
		return "eof", 0, ""
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		op = opErr.Op
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "read_deadline", 0, op
	}
	if opErr != nil {
		return "network_error", 0, op
	}
	return "unclassified", 0, op
}

func frameTypeName(msgType int) string {
	switch msgType {
	case websocket.TextMessage:
		return "text"
	case websocket.BinaryMessage:
		return "binary"
	default:
		return "other"
	}
}

func frameRejectCode(err error) string {
	switch {
	case errors.Is(err, errFrameTooLarge):
		return "frame_too_large"
	case errors.Is(err, errFrameTooSmall):
		return "frame_empty"
	case errors.Is(err, errFrameNotAllowed):
		return "frame_type_not_allowed"
	case errors.Is(err, errFrameMalformed):
		return "frame_malformed"
	case errors.Is(err, errFrameRateLimited):
		return "frame_rate_limited"
	case errors.Is(err, errE2ECapReached):
		return "e2e_cap_reached"
	case errors.Is(err, errNoPeer), errors.Is(err, errPeerBufferFull), errors.Is(err, errPeerFinished):
		return "no_peer"
	case errors.Is(err, errSessionClosed):
		return "session_closed"
	default:
		return "frame_rejected"
	}
}

// detachPeer closes the session when either side goes away (section 5.3 step 5) and
// frees the state immediately (section 5.3 step 6). The close code tells the peers
// which case happened, as section 5.4.5 requires: 1001 when a peer simply went away,
// 1008 when it broke the frame rules of section 5.4.
func (s *server) detachPeer(p *peer, sess *session, reason string, code int) {
	sess.mu.Lock()
	if sess.ext == p {
		sess.ext = nil
	}
	if sess.phone == p {
		sess.phone = nil
	}
	sess.mu.Unlock()
	s.shutdownPeer(p, code, reason)
	sess.closeSession(reason, code)
}

// sendPeerError queues a relay-generated relay_error frame (§5.4.1). The message is
// a fixed string: nothing a client sent is echoed back. A peer is not allowed to
// send this frame type (§5.4.2), so it cannot imitate one.
func (s *server) sendPeerError(p *peer, code, message string) {
	_ = p.queue(wsFrame{msgType: websocket.TextMessage, payload: controlFrame("relay_error", map[string]string{
		"code":    code,
		"message": message,
	})})
}

func (s *server) shutdownPeer(p *peer, code int, reason string) {
	p.stop(code, reason)
}

// writeLoop owns every write on one connection: queued frames first, then the close
// frame, then the socket. Writing the close frame last means a rejection never
// discards a frame that was already accepted.
func (s *server) writeLoop(p *peer) {
	conn := p.conn
	defer conn.Close()
	for f := range p.send {
		_ = conn.SetWriteDeadline(s.now().Add(writeTimeout))
		if err := conn.WriteMessage(f.msgType, f.payload); err != nil {
			s.log.Debug("write_failed", "log_ref", p.session.logRef, "role", p.role)
			p.session.closeSession("write_failed", closeGoingAway)
			return
		}
	}
	code, reason := p.closeInfo()
	if code == 0 {
		code = closeNormal
	}
	if reason == "" {
		reason = "session closed"
	}
	_ = conn.SetWriteDeadline(s.now().Add(writeTimeout))
	if err := conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason)); err != nil {
		s.log.Debug("close_write_failed", "log_ref", p.session.logRef, "role", p.role)
		return
	}
	// Let the peer read the close frame before the TCP close.
	time.Sleep(closeFlush)
}

// keepaliveLoop sends the relay's own text keepalive to every attached peer, so both
// peers and any NAT between them see traffic on an idle session (section 5.4.1).
func (s *server) keepaliveLoop(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.relayKeepalive)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			frame := controlFrame("relay_keepalive", nil)
			for _, sess := range s.store.snapshot() {
				sess.mu.Lock()
				for _, p := range []*peer{sess.ext, sess.phone} {
					if p != nil && !sess.closed && !p.finished() {
						_ = p.queue(wsFrame{msgType: websocket.TextMessage, payload: frame})
					}
				}
				sess.mu.Unlock()
			}
		}
	}
}

// reapLoop closes expired sessions on the relay clock (sections 4.8 and 5.2).
func (s *server) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n := s.store.reap(s.now()); n > 0 {
				s.log.Info("sessions_expired", "count", n)
			}
			// L1: the per-IP limiter maps only shrink when a key is touched again, so
			// one-shot client addresses would grow them for the life of the process.
			// The reaper's tick is the relay clock already running: sweep both maps
			// there, silently - a sweep is memory hygiene, not a security event.
			s.sessions.sweep(s.now())
			s.connects.sweep(s.now())
		}
	}
}

// transportAllowed enforces the TLS rule of section 5.1: the relay itself serves plain HTTP, so
// when REQUIRE_TLS_HEADER is true a request is accepted only if TLS is attested - either the relay
// terminated it, or a proxy named in TRUSTED_PROXIES set X-Forwarded-Proto: https. An attestation
// from an address the relay was not told to trust is not an attestation: anyone who can reach the
// relay can write that header.
func (s *server) transportAllowed(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !s.cfg.requireTLSHeader {
		return true
	}
	return s.peerIsTrustedProxy(r) && constantTimeEqual("https", r.Header.Get("X-Forwarded-Proto"))
}

// peerIsTrustedProxy reports whether the TCP peer address is one the operator named in
// TRUSTED_PROXIES. An empty allowlist trusts nothing, which is the default posture.
func (s *server) peerIsTrustedProxy(r *http.Request) bool {
	if len(s.cfg.trustedProxies) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if ip.Zone() != "" {
		ip = ip.WithZone("")
	}
	for _, p := range s.cfg.trustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP resolves the key for the per-IP limits of section 5.6. X-Forwarded-For is the key only
// when the request arrived from a proxy named in TRUSTED_PROXIES; otherwise the key is the TCP peer
// address, so a client cannot widen its own budget by writing a header. The first entry that parses
// as an IP address is used, and the value is a rate-limit key only: it authorises nothing.
func (s *server) clientIP(r *http.Request) string {
	if len(s.cfg.trustedProxies) > 0 && s.peerIsTrustedProxy(r) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := xff
			if i := strings.IndexByte(first, ','); i >= 0 {
				first = first[:i]
			}
			first = strings.TrimSpace(first)
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	addr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code})
}
