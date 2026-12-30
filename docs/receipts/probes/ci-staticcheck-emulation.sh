#!/usr/bin/env bash
# Arm-controlled reproduction of the `gofmt, go vet, staticcheck` job.
#
# Why a copy: this machine runs Docker rootless, so a mounted checkout always appears to the
# container as owned by the container user, and git never complains. GitHub runners run Docker as
# root against a checkout owned by the runner account, and git then refuses the repository. The
# copy below is chowned to uid 1001 and the gate then runs as uid 0 inside the same container,
# which is the ownership mismatch a runner has.
set -u
WORK=${1:?usage: ci-staticcheck-emulation.sh <checkout> <repo-dir-inside-container> <safe-directory-or-NONE> <logfile>}
REPO=${2:?}
SAFE=${3:?}
LOG=${4:?}
GO_IMAGE='golang:1.25.14-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437'
STATICCHECK='honnef.co/go/tools/cmd/staticcheck@v0.7.0'

EXTRA=()
if [ "$SAFE" != "NONE" ]; then
  # Git reads GIT_CONFIG_KEY_n/GIT_CONFIG_VALUE_n only when GIT_CONFIG_COUNT says how many pairs
  # there are; without the count the pair is ignored (measured: the treated arm stayed red until
  # GIT_CONFIG_COUNT=1 was added).
  EXTRA=(-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0="$REPO")
fi

docker run --rm -v "$WORK:/work:ro" -v pockpass-go-cache:/root/.cache/go -w /work \
  -e GOCACHE=/root/.cache/go/build -e GOMODCACHE=/root/.cache/go/mod \
  -e GOFLAGS=-mod=vendor -e STATICCHECK="$STATICCHECK" -e REPO="$REPO" "${EXTRA[@]}" \
  "$GO_IMAGE" bash -c '
    set -eo pipefail
    cp -a /work "$REPO"
    chown -R 1001:1001 "$REPO"
    cd "$REPO/relay"
    echo "process: $(id -u):$(id -g)   checkout owner: $(stat -c %u "$REPO")"
    echo "GIT_CONFIG_KEY_0=${GIT_CONFIG_KEY_0:-unset} GIT_CONFIG_VALUE_0=${GIT_CONFIG_VALUE_0:-unset}"
    echo "--- git rev-parse --is-inside-work-tree"
    git rev-parse --is-inside-work-tree || echo "GIT_REFUSED exit=$?"
    echo "--- go version"
    go version
    if ! gofmt -l $(ls *.go) > /tmp/gofmt.out 2>/tmp/gofmt.err; then
      echo "GOFMT_CRASHED"
      cat /tmp/gofmt.err
      exit 1
    fi
    if [ -s /tmp/gofmt.out ]; then
      echo "GOFMT_DIRTY"
      cat /tmp/gofmt.out
      exit 1
    fi
    echo GOFMT_CLEAN
    go vet ./...
    echo "GO_VET_OK"
    env GOFLAGS="" GOMODCACHE=/root/.cache/go/mod go install "${STATICCHECK}"
    export PATH="$PATH:/root/go/bin"
    staticcheck -version
    staticcheck ./...
    echo STATICCHECK_CLEAN
  ' > "$LOG" 2>&1
echo "STATICCHECK_EMULATION exit=$? safe=${SAFE}" >> "$LOG"
