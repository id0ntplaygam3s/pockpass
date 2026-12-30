package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// version is reported by -version, by the GET /health body, and in the startup log line.
const version = "1.0.0-phase1"

func main() {
	healthURL := flag.String("healthcheck", "", "GET this URL once and exit 0 when the relay is healthy (container healthcheck)")
	showVersion := flag.Bool("version", false, "print the relay version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("pockpass-relay", version)
		return
	}
	if *healthURL != "" {
		os.Exit(runHealthCheck(*healthURL))
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	// JSON lines on stderr: structured, and the only sink. Log retention is the
	// operator's logging driver (section 5.7, see docker-compose.yml).
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func run() error {
	cfg, err := loadConfig(environ())
	if err != nil {
		return err
	}
	logger := newLogger(cfg.logLevel)
	srv := newServer(cfg, logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpServer := &http.Server{
		Addr:              cfg.listenAddr,
		Handler:           srv.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		// IdleTimeout bounds an idle keep-alive HTTP connection that never upgraded.
		// It is not part of §5.3: an upgraded connection is hijacked, and its deadlines
		// are the phase deadlines armed by protocol events plus the socket backstop of
		// server.socketReadDeadline.
		IdleTimeout:    2*cfg.relayKeepalive + 5*time.Second,
		MaxHeaderBytes: 8 * 1024,
		// ReadTimeout and WriteTimeout are deliberately unset: both would put a
		// deadline on the hijacked WebSocket connections, which the relay sets
		// per message instead.
	}

	go srv.reapLoop(ctx)
	go srv.keepaliveLoop(ctx)

	errCh := make(chan error, 1)
	go func() {
		if !cfg.requireTLSHeader {
			// Section 5.1.1: without this the relay accepts cleartext, which is a
			// development convenience and never a deployment posture.
			logger.Warn("tls_header_not_required",
				"note", "accepting cleartext HTTP; set REQUIRE_TLS_HEADER=true behind a TLS-terminating proxy")
		}
		if cfg.requireTLSHeader && len(cfg.trustedProxies) == 0 {
			// §5.1.1 and §5.6: with no proxy named, no forwarded assertion is believed, so a
			// deployment that expects a TLS-terminating proxy in front of it will refuse every
			// request until TRUSTED_PROXIES names that proxy. Saying so at startup is what keeps
			// a correct refusal from being read as a broken client.
			logger.Warn("no_trusted_proxies_named",
				"note", "REQUIRE_TLS_HEADER=true with TRUSTED_PROXIES empty: X-Forwarded-Proto and X-Forwarded-For are ignored; name the proxy in TRUSTED_PROXIES")
		}
		logger.Info("relay_starting", "version", version, "addr", cfg.listenAddr,
			"require_tls_header", cfg.requireTLSHeader, "trusted_proxies", len(cfg.trustedProxies),
			"relay_keepalive_seconds", int64(cfg.relayKeepalive/time.Second),
			"max_session_ttl_seconds", maxSessionTTLSeconds, "e2e_frame_cap", e2eFrameCap)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("relay_shutting_down")
		srv.store.closeAll("relay_shutdown", closeGoingAway)
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownDrain)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("shutdown_incomplete", "reason", err.Error())
			return httpServer.Close()
		}
		logger.Info("relay_stopped")
		return nil
	}
}

// runHealthCheck is used by the container HEALTHCHECK. It is not part of the relay
// runtime: it performs one local HTTP GET and reports the result.
func runHealthCheck(url string) int {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: unexpected status %d\n", resp.StatusCode)
		return 1
	}
	var body struct {
		Status string `json:"status"`
	}
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&body); err != nil || body.Status != "ok" {
		fmt.Fprintln(os.Stderr, "healthcheck: malformed health response")
		return 1
	}
	fmt.Println("healthy")
	return 0
}
