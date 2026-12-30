#!/usr/bin/env bash
# Does the Go runtime close a connection that no live variable refers to?
#
# Why this probe exists. Four red repetitions of the relay test suite (task9-64, task9-66) all begin
# the same way in the relay's own log: session_created, auth_ok for the extension, then peer_closed for
# the extension 1.2-2.7 ms later, while the session is still open - the relay reads that as a peer that
# went away and closes the session with 1001, which is what the test then trips over. In each of those
# tests the client connection it dialed as the extension is never used again after the auth step, so
# the connection object is unreachable from the test's own point of view. This probe asks the runtime,
# in the pinned image and with no relay involved, whether an unreachable connection gets closed.
#
# Three runs, and each one is a check that can fail:
#   drop       - the client connection is left unreferenced, then GC is forced. If the runtime closes
#                it, the server's blocked read comes back with an error.
#   keepalive  - the same program with runtime.KeepAlive on the connection. If this also came back
#                dead, the probe would be measuring something other than reachability.
#   explicit   - the client closes the connection itself. This is the positive control: it shows the
#                server-side read really can report a peer that left, so an error in run 1 is evidence
#                about the connection and not about the probe.
#
# Nothing here is a gate. The Go source is written into a scratch directory and never enters relay/.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
SCRATCH="${HOME}/.cache/pockpass-gcprobe"
IMAGE="$(grep -oE 'golang:1\.25\.14-bookworm@sha256:[0-9a-f]{64}' "$HERE/run-b11-hunt.sh" | head -1)"
[ -n "$IMAGE" ] || { echo "could not read the pinned golang digest from run-b11-hunt.sh" >&2; exit 2; }
CNAME='pockpass-gcprobe'

echo "# gc-closes-unreachable-conn probe, started $(date -u +%FT%TZ)"
echo "# commit this probe text lives in: $(cd "$ROOT" && git rev-parse --short HEAD)"

rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
# `go run .` needs a module: the first run of this probe printed "go.mod file not found" and the
# harness below reported it as a failure instead of calling the three runs a measurement.
printf 'module gcprobe\n\ngo 1.25\n' > "$SCRATCH/go.mod"
cat > "$SCRATCH/main.go" <<'GO'
package main

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// The question is asked at the net.Conn layer, which is the layer the Go runtime would act on:
// a websocket.Conn that becomes unreachable takes the TCP connection it holds with it.
func main() {
	mode := "drop"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Println("PROBE_BROKEN: listen:", err)
		os.Exit(3)
	}
	defer ln.Close()

	observed := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			observed <- "accept error: " + err.Error()
			return
		}
		defer c.Close()
		buf := make([]byte, 1)
		// This read blocks until the peer sends a byte or the connection dies. Nothing else in the
		// program touches it, so whatever it returns is a statement about the connection's state.
		n, err := c.Read(buf)
		if err != nil {
			observed <- "read error: " + err.Error()
			return
		}
		observed <- fmt.Sprintf("read %d byte: %q", n, buf[:n])
	}()

	// The client side. `held` lives in main's scope and is only assigned by the keepalive control, so
	// the drop run has nothing referring to the connection once the function below returns - which is
	// the shape a test helper has when a test stops using a peer it dialed.
	var held net.Conn
	func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			fmt.Println("PROBE_BROKEN: dial:", err)
			os.Exit(3)
		}
		switch mode {
		case "keepalive":
			// The first version of this control called runtime.KeepAlive here and the connection died
			// anyway: KeepAlive only extends liveness to the point it is called from, and this function
			// returns a moment later. The live reference has to be one that outlives the GC loop below.
			held = c
		case "explicit":
			if err := c.Close(); err != nil {
				fmt.Println("PROBE_BROKEN: close:", err)
				os.Exit(3)
			}
		default:
			_ = c // referenced once, then the function returns and nothing holds it
		}
	}()

	for i := 0; i < 8; i++ {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
	}

	var verdict string
	select {
	case msg := <-observed:
		if strings.HasPrefix(msg, "read error") {
			verdict = "closed-without-a-close-call"
		} else {
			verdict = "peer-still-there:" + msg
		}
	case <-time.After(2 * time.Second):
		verdict = "read-still-blocked"
	}
	fmt.Printf("mode=%s go=%s outcome=%s\n", mode, runtime.Version(), verdict)
	runtime.KeepAlive(held) // the control's reference must still be live when the verdict is taken
}
GO

if docker ps -a --format '{{.Names}}' | grep -qx "$CNAME"; then
  echo "a container named $CNAME already exists; refusing to share it" >&2
  exit 2
fi

rc=0
run() {
  local mode="$1" expect="$2" label="$3"
  local out
  out="$(docker run --rm --name "$CNAME" -v "$SCRATCH:/work" -v pockpass-gocache:/root/.cache/go \
    -w /work -e GOCACHE=/root/.cache/go/build "$IMAGE" sh -c "go run . $mode" 2>&1)"
  printf "%s\n" "$out" | sed "s/^/  /"
  if printf "%s\n" "$out" | grep -q "outcome=$expect"; then
    echo "  $label: as expected (outcome=$expect)"
  else
    echo "  $label: NOT AS EXPECTED (wanted outcome=$expect)"
    rc=1
  fi
}

echo
echo "## 1. the measurement: an unreferenced client connection, forced GC"
run drop closed-without-a-close-call GC_CLOSES_UNREACHABLE_CONN
echo
echo "## 2. control: the same program, reference kept alive"
run keepalive read-still-blocked REFERENCE_KEPT_HELD_THE_CONNECTION
echo
echo "## 3. control: the client closes the connection itself"
run explicit closed-without-a-close-call EXPLICIT_CLOSE_OBSERVED_BY_SERVER

CONTAINERS_LEFT="$(docker ps -a --format '{{.Names}}' | grep -cx "$CNAME" || true)"
echo "container $CNAME still present after the probe: $CONTAINERS_LEFT"

if [ "$rc" = 0 ]; then
  echo "GC_CONN_PROBE_RC=0 (the controls behaved as expected, so run 1's outcome is a measurement)"
else
  echo "GC_CONN_PROBE_RC=1 (a control misbehaved: run 1 measures nothing until that is fixed)"
fi
exit "$rc"
