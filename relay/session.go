package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// WebSocket close codes used by the relay.
const (
	closeNormal          = websocket.CloseNormalClosure
	closeGoingAway       = websocket.CloseGoingAway
	closePolicyViolation = websocket.ClosePolicyViolation
	closeTryAgainLater   = 1013 // retry with a fresh QR
)

var (
	errSessionClosed    = errors.New("session closed")
	errExtAttached      = errors.New("session already has an extension")
	errPhoneAttached    = errors.New("session already has a phone")
	errFrameTooLarge    = errors.New("frame exceeds the size limit")
	errFrameTooSmall    = errors.New("frame is empty")
	errFrameNotAllowed  = errors.New("text frame type is not on the allowlist")
	errFrameMalformed   = errors.New("text frame is not a JSON object with a type field")
	errFrameTypeUnknown = errors.New("unsupported frame type")
	errFrameRateLimited = errors.New("frame rate limit exceeded")
	errE2ECapReached    = errors.New("E2E frame cap reached")
	errNoPeer           = errors.New("no peer attached")
	errPeerFinished     = errors.New("peer connection already finished")
	errPeerBufferFull   = errors.New("peer send buffer is full")
	errAuthFrame        = errors.New("first frame must be an auth frame")
	errAuthToken        = errors.New("auth token rejected")
	errAuthTimeout      = errors.New("auth timeout")
)

// peer is one side of a session. Frames leave through a buffered channel so the
// reader loop can never block on a slow peer.
//
// Lock order is always session.mu -> peer.sendMu: queue() and stop() may take
// sendMu but never session.mu, so no cycle is possible.
type peer struct {
	conn        *websocket.Conn
	role        string
	session     *session
	send        chan wsFrame
	sendMu      sync.Mutex
	sendOpen    bool
	writeClose  int
	closeReason string
	waitTimer   *time.Timer
	// keepaliveAt is when this peer last sent a keepalive. The §5.3 keepalive budget
	// is per peer, so each side of a session carries its own allowance and neither
	// side can spend the other's.
	keepaliveAt time.Time
}

type wsFrame struct {
	msgType int
	payload []byte
}

// queue hands a frame to the peer writer. A peer that stops draining gets the
// frame dropped and errPeerBufferFull returned; the caller holds the session lock
// and closes the session.
func (p *peer) queue(f wsFrame) error {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if !p.sendOpen {
		return errPeerFinished
	}
	select {
	case p.send <- f:
		return nil
	default:
		return errPeerBufferFull
	}
}

// stop marks the peer finished and closes the send channel. The writer goroutine
// then finishes any queued frame, writes the close frame and closes the socket.
// Repeated calls are no-ops.
func (p *peer) stop(code int, reason string) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if !p.sendOpen {
		return
	}
	p.writeClose, p.closeReason = code, reason
	if p.waitTimer != nil {
		p.waitTimer.Stop()
		p.waitTimer = nil
	}
	p.sendOpen = false
	close(p.send)
}

func (p *peer) finished() bool {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return !p.sendOpen
}

func (p *peer) closeInfo() (int, string) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return p.writeClose, p.closeReason
}

// session is the relay's whole view of a pairing. Nothing here is persisted and
// nothing here is cryptographic: the relay forwards opaque binary frames and never
// holds keys, tokens or payloads (sections 5.1 and 5.7).
type session struct {
	mu        sync.Mutex
	id        string
	logRef    string // random per-session log reference, never sent to a peer
	createdAt time.Time
	expiresAt time.Time
	ext       *peer
	phone     *peer
	extAuthed bool
	e2eFrames int
	controlAt []time.Time
	closed    bool
	reason    string
	store     *sessionStore
	// srv supplies the phase deadlines of §5.3. It is set when the session is
	// created by the HTTP server, and is nil for the bare sessions unit tests build
	// directly in a store; armPhaseLocked treats a nil srv as "no deadlines".
	srv *server
	// timers holds one armed deadline per phase label of §5.3. A timer is armed at
	// the protocol event that anchors a phase and stopped when the protocol event
	// that ends the phase happens. It is never refreshed by a read, a text frame or
	// a keepalive: only those two events move a deadline, which is what keeps a
	// live peer from buying silence for a silent one.
	timers map[string]*time.Timer
}

// The phases of §5.3 that carry a deadline. A label is what the relay logs, and
// "<label>_timeout" is the §5.4.5 error code the peers are told. Every phase
// deadline closes with closeTryAgainLater: a deadline is a transient condition
// ("scan a fresh QR"), not a policy violation. Rows C and E of the table have no
// label and no timer on purpose: the pairing window must survive a user who takes a
// minute to read the origin and approve with biometrics, and the session lifetime of
// §5.2 already bounds them.
const (
	phaseExtensionAuth = "extension_auth" // row A, anchored by the WebSocket open
	phasePhoneAttach   = "phone_attach"   // row B, anchored by the phone WebSocket open
	phasePhoneSend     = "phone_send"     // row D, anchored by the pairing
	phaseExtensionAck  = "extension_ack"  // row F, anchored by the credential forwarding
)

// timeoutCode maps a phase to its §5.4.5 error code, e.g. "phone_send_timeout".
func timeoutCode(phase string) string { return phase + "_timeout" }

func newSession(id string, ttl time.Duration, store *sessionStore, now time.Time) *session {
	return &session{
		id:        id,
		logRef:    newLogRef(),
		createdAt: now,
		expiresAt: now.Add(ttl),
		store:     store,
		timers:    make(map[string]*time.Timer),
	}
}

// newLogRef is a random handle used only in relay logs, so operators can correlate
// the lines of one session without putting the session_id in a log (section 12.2).
func newLogRef() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}

func (s *session) otherOf(p *peer) *peer {
	if p == s.ext {
		return s.phone
	}
	return s.ext
}

// attachExt binds an extension connection. The connection is not authenticated
// yet; extAuthed is set once the auth handshake succeeds.
func (s *session) attachExt(p *peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSessionClosed
	}
	if s.ext != nil && !s.ext.finished() {
		return errExtAttached
	}
	s.ext = p
	return nil
}

// completeExtAuth answers the extension's auth handshake, records that the
// extension is authenticated, starts the phone send deadline (row D of §5.3) when a
// phone is already bound, and, if a phone is waiting, announces the pairing (section
// 5.3 step 3). The auth_result frame is queued before any peer_joined frame so the
// extension always sees its own handshake result first.
func (s *session) completeExtAuth(p *peer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || p.finished() {
		return
	}
	_ = p.queue(wsFrame{msgType: websocket.TextMessage,
		payload: controlFrame("auth_result", map[string]string{"status": "ok"})})
	s.extAuthed = true
	announcePeersLocked(s)
	// The extension authenticating is the event that ends row B's wait, so a phone that
	// connected first has its waiting timer cancelled rather than left to expire.
	if s.phone != nil && s.phone.waitTimer != nil {
		s.phone.waitTimer.Stop()
		s.phone.waitTimer = nil
	}
	// Row D is anchored by the pairing. This is the pairing event for the
	// extension-first ordering and for a phone that connected while the extension was
	// authenticating; armPhaseLocked will not move a deadline attachPhone armed
	// earlier.
	if s.phone != nil && !s.phone.finished() {
		s.armPhaseLocked(phasePhoneSend)
	}
}

// attachPhone reserves the phone slot. First phone wins: while a phone is attached
// or waiting, another phone connection is rejected (section 5.3 step 4).
func (s *session) attachPhone(p *peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSessionClosed
	}
	if s.phone != nil && !s.phone.finished() {
		return errPhoneAttached
	}
	s.phone = p
	if s.extAuthed {
		announcePeersLocked(s)
		// Row D of §5.3 starts here for the phone-after-extension ordering. A
		// deadline armed here can never outlive the session: armPhaseLocked caps it
		// at the remaining lifetime.
		s.armPhaseLocked(phasePhoneSend)
	}
	return nil
}

func (s *session) extensionAuthenticated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.extAuthed && !s.closed
}

// isClosed reports whether the relay has already closed this session.
func (s *session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// phoneExtensionGap reports how long the session has been waiting for an
// authenticated extension, for tests and logs.
func (s *session) state() (e2e int, hasExt, hasPhone, authed, closed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.e2eFrames, s.ext != nil && !s.ext.finished(), s.phone != nil && !s.phone.finished(), s.extAuthed, s.closed
}

// announcePeersLocked sends the peer_joined frames of §5.4.1 once the session has
// an authenticated extension and a phone: each peer is told which role is now bound
// on the other side, so a phone that connected before its extension learns when the
// extension authenticated. Called with s.mu held, from the extension auth event and
// from the phone attach event; those two events are mutually exclusive, so exactly
// one announcement is sent per session.
func announcePeersLocked(s *session) {
	if s.closed || !s.extAuthed {
		return
	}
	if s.ext == nil || s.ext.finished() || s.phone == nil || s.phone.finished() {
		return
	}
	_ = s.ext.queue(wsFrame{msgType: websocket.TextMessage,
		payload: controlFrame("peer_joined", map[string]string{"role": rolePhone})})
	_ = s.phone.queue(wsFrame{msgType: websocket.TextMessage,
		payload: controlFrame("peer_joined", map[string]string{"role": roleExtension})})
}

// bindServer records the server whose §5.3 timeout table arms this session's phase
// deadlines. It is called once, when the session enters the store. The lock is needed
// even though the session is brand new: it is in the map already, so a peer dial on
// another goroutine may already hold it.
//
// No deadline is armed here. Row B of §5.3 is anchored by a phone connecting, not by
// the session being created, and rows D and F are anchored by the pairing and by
// credential forwarding; see servePhone and attachPhone.
func (s *session) bindServer(sv *server) {
	s.mu.Lock()
	s.srv = sv
	s.mu.Unlock()
}

// armPhaseLocked arms the deadline of one phase, anchored at the current time on the
// relay clock, and records the timer so the matching protocol event can cancel it.
// Calling it again while a timer for that phase is already armed is a no-op: a deadline
// is anchored once, by the event that starts the phase, so a late or repeated event
// cannot push it further out.
//
// A deadline is never armed beyond the session's own expiry, because the §5.2 lifetime is
// the outer bound of every phase. When a phase deadline would only have run for as long as
// the session was going to live anyway, no timer is armed at all: two deadlines on the same
// instant would make the reported reason a matter of scheduling, and the truthful reason is
// the one the reap loop reports - session_expired, the way §5.2 reports it, to both peers.
//
// Called with s.mu held.
func (s *session) armPhaseLocked(phase string) {
	if s.closed || s.srv == nil {
		return
	}
	if _, armed := s.timers[phase]; armed {
		return
	}
	deadline := s.srv.phaseTimeout(phase)
	if deadline <= 0 {
		return // this row is bounded only by the session lifetime
	}
	now := s.srv.now()
	if remaining := s.expiresAt.Sub(now); deadline >= remaining {
		return // row G is the only deadline that can fire for this phase
	}
	label := phase
	announced := deadline // logged by the deadline, not re-read under the session lock
	timer := time.AfterFunc(deadline, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return
		}
		reason := timeoutCode(label)
		if !s.srv.now().Before(s.expiresAt) {
			reason = "session_expired"
		}
		s.srv.log.Warn("phase_deadline", "log_ref", s.logRef, "phase", label,
			"timeout", announced.String(), "reason", reason)
		s.notifyClosedLocked(reason)
		s.closeLocked(reason, closeTryAgainLater)
	})
	s.timers[label] = timer
}

// noteEventLocked records that the protocol event ending a phase happened, so that
// phase's deadline is cancelled. A frame that is not one of these events - a text
// frame, a keepalive, a relay_keepalive, a keepalive from a peer whose counterpart
// is gone - cancels nothing, which is what keeps the phase deadlines independent of
// peer traffic.
//
// Called with s.mu held.
func (s *session) noteEventLocked(phase string) {
	if t, ok := s.timers[phase]; ok {
		t.Stop()
		delete(s.timers, phase)
	}
}

// cancelTimersLocked drops every armed deadline of a session that is closing.
// Called with s.mu held.
func (s *session) cancelTimersLocked() {
	for phase, t := range s.timers {
		t.Stop()
		delete(s.timers, phase)
	}
}

// forward applies the frame rules of sections 5.3 and 5.4 to a frame received from
// one peer. Binary frames are opaque: counted, size-checked and copied, never
// parsed or logged.
func (s *session) forward(from *peer, msgType int, payload []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errSessionClosed
	}

	switch msgType {
	case websocket.BinaryMessage:
		if len(payload) > maxBinaryFrameBytes {
			return errFrameTooLarge
		}
		if len(payload) < minBinaryFrameBytes {
			return errFrameTooSmall
		}
		other := s.otherOf(from)
		if other == nil || other.finished() {
			// Nothing to forward to: the frame is not counted, but the sender is
			// disconnected by the caller because it has no peer.
			return errNoPeer
		}
		if s.e2eFrames >= e2eFrameCap {
			s.closeLocked("e2e_cap_exceeded", closePolicyViolation)
			return errE2ECapReached
		}
		s.e2eFrames++
		switch from.role {
		case rolePhone:
			// Row D of §5.3 ends: the phone has sent its first binary frame.
			s.noteEventLocked(phasePhoneSend)
		case roleExtension:
			// Row F ends: the extension has answered with its ack.
			s.noteEventLocked(phaseExtensionAck)
		}
		buf := make([]byte, len(payload))
		copy(buf, payload)
		if err := other.queue(wsFrame{msgType: websocket.BinaryMessage, payload: buf}); err != nil {
			return err
		}
		if from.role == rolePhone && s.e2eFrames == 1 && s.extAuthed {
			// Row F is anchored by the credential reaching the extension (§5.4.4).
			s.armPhaseLocked(phaseExtensionAck)
		}
		if s.e2eFrames >= e2eFrameCap {
			// Section 5.4.4: credential and ack exchanged, the session is finished.
			s.closeLocked("session_complete", closeNormal)
		}
		return nil

	case websocket.TextMessage:
		if len(payload) > maxTextFrameBytes {
			return errFrameTooLarge
		}
		typ, err := peerTextFrameType(payload)
		if err != nil {
			return err
		}
		switch typ {
		case "keepalive":
			if !s.keepaliveAllowedLocked(from, now) {
				return errFrameRateLimited
			}
		case "error":
			if !s.controlAllowedLocked(now) {
				return errFrameRateLimited
			}
		default:
			// auth, auth_result, peer_joined, relay_error, relay_keepalive and every
			// other type
			// are relay-only: a peer may not inject them (section 5.4.1).
			return errFrameNotAllowed
		}
		other := s.otherOf(from)
		if other == nil || other.finished() {
			return nil // nothing to forward to is not an error
		}
		return other.queue(wsFrame{msgType: websocket.TextMessage, payload: append([]byte(nil), payload...)})

	default:
		// ReadMessage never hands back a control frame opcode, so this is the
		// defensive path: anything that is not text or binary is refused.
		return errFrameTypeUnknown
	}
}

// keepaliveAllowedLocked enforces 1 keepalive per 5 seconds per peer (§5.3). The
// budget is per peer and not per session: a session may carry two keepalives per 5
// seconds, one from each side, and neither peer can spend the other's allowance. The
// relay's own relay_keepalive frames are not counted here at all, which is why a
// keepalive from a live peer cannot buy silence for a silent one: nothing a peer
// sends resets another peer's obligations.
func (s *session) keepaliveAllowedLocked(from *peer, now time.Time) bool {
	if from == nil {
		return false
	}
	if !from.keepaliveAt.IsZero() && now.Before(from.keepaliveAt.Add(keepaliveMinGap)) {
		return false
	}
	from.keepaliveAt = now
	return true
}

// controlAllowedLocked enforces 10 control or error frames per second per session
// with a sliding window (section 5.3).
func (s *session) controlAllowedLocked(now time.Time) bool {
	window := s.controlAt[:0]
	for _, t := range s.controlAt {
		if now.Sub(t) < time.Second {
			window = append(window, t)
		}
	}
	if len(window) >= controlFramesPerSecond {
		s.controlAt = window
		return false
	}
	window = append(window, now)
	s.controlAt = window
	return true
}

// peerTextFrameType extracts only the "type" field of a peer text frame. Nothing
// else in the frame is retained or logged (section 5.7).
func peerTextFrameType(payload []byte) (string, error) {
	var frame struct {
		Type string `json:"type"`
	}
	dec := json.NewDecoder(newBytesReader(payload))
	if err := dec.Decode(&frame); err != nil {
		return "", errFrameMalformed
	}
	if frame.Type == "" {
		return "", errFrameMalformed
	}
	return frame.Type, nil
}

// closeSession closes both peers and frees the session state (section 5.3 step 6).
func (s *session) closeSession(reason string, code int) {
	s.mu.Lock()
	s.closeLocked(reason, code)
	s.mu.Unlock()
}

// closeLocked must be called with s.mu held.
func (s *session) closeLocked(reason string, code int) {
	if s.closed {
		return
	}
	s.closed = true
	s.reason = reason
	s.cancelTimersLocked()
	if s.ext != nil {
		s.ext.stop(code, reason)
	}
	if s.phone != nil {
		s.phone.stop(code, reason)
	}
	if s.store != nil {
		s.store.remove(s.id)
	}
}

// sessionStore owns the in-memory session map. All state is volatile (section 5.1).
//
// Lock order is session.mu -> sessionStore.mu. A store method may delete a session
// from the map while holding its own lock, but it closes such a session only after
// releasing the lock, so the two locks can never form a cycle.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[string]*session
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[string]*session)}
}

func (st *sessionStore) create(id string, ttl time.Duration, now time.Time) (*session, error) {
	st.mu.Lock()
	var stale *session
	if existing, ok := st.sessions[id]; ok {
		if now.Before(existing.expiresAt) {
			st.mu.Unlock()
			return nil, errors.New("session already exists")
		}
		delete(st.sessions, id)
		stale = existing
	}
	s := newSession(id, ttl, st, now)
	st.sessions[id] = s
	st.mu.Unlock()
	if stale != nil {
		stale.closeSession("expired", closeTryAgainLater)
	}
	return s, nil
}

// get returns a live session and prunes an expired one.
func (st *sessionStore) get(id string, now time.Time) (*session, bool) {
	st.mu.Lock()
	s, ok := st.sessions[id]
	if !ok {
		st.mu.Unlock()
		return nil, false
	}
	if !now.Before(s.expiresAt) {
		delete(st.sessions, id)
		st.mu.Unlock()
		s.closeSession("expired", closeTryAgainLater)
		return nil, false
	}
	st.mu.Unlock()
	return s, true
}

func (st *sessionStore) remove(id string) {
	st.mu.Lock()
	delete(st.sessions, id)
	st.mu.Unlock()
}

// active prunes sessions whose TTL elapsed and reports how many are live (5.5).
func (st *sessionStore) active(now time.Time) int {
	st.mu.Lock()
	var expired []*session
	for id, s := range st.sessions {
		if !now.Before(s.expiresAt) {
			expired = append(expired, s)
			delete(st.sessions, id)
		}
	}
	n := len(st.sessions)
	st.mu.Unlock()
	for _, s := range expired {
		s.closeSession("expired", closeTryAgainLater)
	}
	return n
}

func (st *sessionStore) closeAll(reason string, code int) {
	st.mu.Lock()
	sessions := make([]*session, 0, len(st.sessions))
	for _, s := range st.sessions {
		sessions = append(sessions, s)
	}
	st.sessions = make(map[string]*session)
	st.mu.Unlock()
	for _, s := range sessions {
		s.closeSession(reason, code)
	}
}

// snapshot returns the live sessions for the keepalive broadcast.
func (st *sessionStore) snapshot() []*session {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]*session, 0, len(st.sessions))
	for _, s := range st.sessions {
		out = append(out, s)
	}
	return out
}

// reap closes sessions whose TTL elapsed on the relay clock and tells both peers
// why, so a peer learns the session ended instead of waiting for a timeout
// (sections 4.8 and 5.2).
func (st *sessionStore) reap(now time.Time) int {
	st.mu.Lock()
	var expired []*session
	for _, s := range st.sessions {
		if !now.Before(s.expiresAt) {
			expired = append(expired, s)
		}
	}
	st.mu.Unlock()
	for _, s := range expired {
		s.mu.Lock()
		if !s.closed {
			s.notifyClosedLocked("session_expired")
		}
		s.mu.Unlock()
		// The aggregate count line alone cannot answer "how did this session end?" for
		// one log_ref, so each expiry is logged on its own session as well (§12.2).
		if s.srv != nil {
			s.srv.log.Info("session_expired", "log_ref", s.logRef,
				"ttl_seconds", int64(s.expiresAt.Sub(s.createdAt)/time.Second))
		}
		s.closeSession("session_expired", closeTryAgainLater)
	}
	return len(expired)
}

// notifyClosedLocked queues a control error frame before closing. It must be
// called with s.mu held.
func (s *session) notifyClosedLocked(reason string) {
	frame := controlFrame("relay_error", map[string]string{
		"code":    reason,
		"message": "session closed by relay",
	})
	for _, p := range []*peer{s.ext, s.phone} {
		if p != nil && !p.finished() {
			_ = p.queue(wsFrame{msgType: websocket.TextMessage, payload: frame})
		}
	}
}
