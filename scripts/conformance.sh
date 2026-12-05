#!/usr/bin/env bash
# Official MCP conformance suite against the Streamable HTTP transport.
#
# Starts the real `bridge-mcp serve-http` on a loopback port and runs
# `@modelcontextprotocol/conformance` against it, for the one protocol revision
# this server speaks. The failures that are expected are listed, each with its
# reason, in tests/conformance-baseline.yml: a failure that is not listed fails
# the run, and so does a listed one that passes.
#
# One script for `make conformance` and for the `conformance-http` CI job, so
# the two cannot drift apart.
#
# Usage:  scripts/conformance.sh [path/to/bridge-mcp]
#         (default binary: target/debug/bridge-mcp, built with `--features http`)
# Env:    CONFORMANCE_PORT  loopback port to serve on (default 39417); nothing
#                           may be listening on it
#         CONFORMANCE_OUT   where the suite writes its results, npm and the
#                           server their logs (default: a new temporary
#                           directory)
# Needs:  node with npm, curl, and network access to the npm registry.
set -euo pipefail

# The suite and every package under it are pinned by
# tests/conformance-suite/package-lock.json: `npm ci` installs exactly that
# tree and checks each tarball against the hash recorded there, and install
# scripts are disabled. The suite's options were read from the pinned version
# (`server --help`): `--url`, `--requirements <revision>`,
# `--expected-failures <file>`, `--output-dir`. It has no authentication
# option, hence a loopback server without OAuth.
#
# To upgrade the suite: change its version in
# tests/conformance-suite/package.json, regenerate the lock with
#   (cd tests/conformance-suite &&
#     npm install --package-lock-only --ignore-scripts --before <date>)
# where <date> is two weeks back (the current lock was resolved with
# `--before 2026-11-12`), then re-read the options above and the baseline.
#
# `SUPPORTED_PROTOCOL_VERSIONS` in src/mcp/protocol.rs has this single entry.
REVISION="2026-07-28"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${1:-${root}/target/debug/bridge-mcp}"
port="${CONFORMANCE_PORT:-39417}"
baseline="${root}/tests/conformance-baseline.yml"
suite="${root}/tests/conformance-suite"
url="http://127.0.0.1:${port}/mcp"

fail() {
  echo "conformance: $*" >&2
  exit 1
}

for tool in node npm curl awk; do
  command -v "$tool" >/dev/null 2>&1 || fail "${tool} is not installed"
done
[[ -x "$bin" ]] || fail "no executable at ${bin} (build it: cargo build --locked --features http)"
bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")"

# Every entry of the baseline must be justified. The suite's format has no
# field for a reason, so it is carried by two comment lines in the block (a run
# of lines with no blank line) that precedes the entry: `# reason:` and
# `# link:`.
awk '
  /^[[:space:]]*$/ { reason = 0; link = 0; next }
  /^[[:space:]]*#[[:space:]]*reason:[[:space:]]*[^[:space:]]/ { reason = 1; next }
  /^[[:space:]]*#[[:space:]]*link:[[:space:]]*[^[:space:]]/ { link = 1; next }
  /^[[:space:]]*#/ { next }
  /^[[:space:]]*-[[:space:]]/ {
    entries++
    if (!reason || !link) {
      printf "tests/conformance-baseline.yml:%d: entry without a reason or a link: %s\n", NR, $0
      bad = 1
    }
  }
  END {
    printf "conformance: %d baseline entr%s, each justified\n", entries, (entries == 1 ? "y" : "ies")
    exit bad
  }
' "$baseline" || fail "tests/conformance-baseline.yml has unjustified entries"

# The port must be free: the suite talks to whatever answers on it, and a
# server left over from an interrupted run would be tested in place of the
# binary given here. curl exits 7 when the connection is refused; anything
# else means something is listening.
probe=0
curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${port}/health" || probe=$?
[[ "$probe" -eq 7 ]] ||
  fail "something already listens on 127.0.0.1:${port}; stop it or set CONFORMANCE_PORT"

work=""
out=""
server_pid=""
# shellcheck disable=SC2329 # invoked by the EXIT trap below
cleanup() {
  status=$?
  # A second signal must not cut the cleanup short.
  trap '' INT TERM
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ "$status" -ne 0 && -n "$out" && -f "${out}/server.log" ]]; then
    echo "--- server log (last 40 lines) ---" >&2
    tail -n 40 "${out}/server.log" >&2
  fi
  if [[ -n "$work" ]]; then
    # The results stay when the caller asked for them (they are outside the
    # work directory) and when the run failed; the rest is scratch.
    if [[ -n "${CONFORMANCE_OUT:-}" || "$status" -eq 0 ]]; then
      rm -rf "${work:?}"
    else
      rm -rf "${work:?}/home" "${work:?}/suite" "${work:?}/config.yaml"
      echo "conformance: results kept in ${out}" >&2
    fi
  fi
  exit "$status"
}
# An interrupted run is a failed run: without these, bash runs the EXIT trap
# with a status of 0 and the results of the interrupted run are deleted.
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

work="$(mktemp -d)"
out="${CONFORMANCE_OUT:-${work}/results}"
mkdir -p "$out" "${work}/home" "${work}/suite"
out="$(cd "$out" && pwd)"
install -m 600 "${root}/tests/conformance-config.yaml" "${work}/config.yaml"
cp "${suite}/package.json" "${suite}/package-lock.json" "${work}/suite/"

# npm and the suite are third-party code, and they get an empty environment:
# a PATH, a HOME of their own, and the caller's proxy and CA settings if it
# has any. Not the caller's HOME, SSH agent or tokens. This is hygiene, not a
# sandbox (the process still runs as the same user); what it may run is fixed
# by the lockfile.
node_env=("PATH=${PATH}" "HOME=${work}/home")
for name in HTTPS_PROXY HTTP_PROXY NO_PROXY https_proxy http_proxy no_proxy \
  NODE_EXTRA_CA_CERTS SSL_CERT_FILE; do
  if [[ -n "${!name:-}" ]]; then
    node_env+=("${name}=${!name}")
  fi
done

# Installed before the server starts, in a directory with its own
# package.json: npm resolves nothing from this repository or from a parent of
# the temporary directory.
if ! (cd "${work}/suite" &&
  env -i "${node_env[@]}" npm ci --ignore-scripts --no-audit --no-fund) \
  >"${out}/npm-ci.log" 2>&1; then
  tail -n 20 "${out}/npm-ci.log" >&2
  fail "npm ci failed for tests/conformance-suite (log: ${out}/npm-ci.log)"
fi

# The server under test sees nothing of the account that runs it: its own
# empty HOME (no `~/.ssh`, no real history or cache directory) and no SSH
# agent. The one host of its config is unreachable by construction; this makes
# sure nothing else is within reach either.
env -u SSH_AUTH_SOCK \
  HOME="${work}/home" \
  XDG_CONFIG_HOME="${work}/home/.config" \
  XDG_DATA_HOME="${work}/home/.local/share" \
  XDG_STATE_HOME="${work}/home/.local/state" \
  XDG_CACHE_HOME="${work}/home/.cache" \
  "$bin" -c "${work}/config.yaml" serve-http --bind "127.0.0.1:${port}" \
  >"${out}/server.log" 2>&1 &
server_pid=$!

ready=""
for _ in $(seq 1 120); do
  kill -0 "$server_pid" 2>/dev/null || fail "the server stopped before it listened"
  if curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/health"; then
    ready=1
    break
  fi
  sleep 0.5
done
[[ -n "$ready" ]] || fail "the server does not answer on http://127.0.0.1:${port}/health"

cd "${work}/suite"
suite_status=0
env -i "${node_env[@]}" node node_modules/.bin/conformance server \
  --url "$url" \
  --requirements "$REVISION" \
  --expected-failures "$baseline" \
  --output-dir "${out}/${REVISION}" || suite_status=$?

# The suite talked to whatever answered on the port. That it was the server
# started here rests on the port having been free beforehand and on that
# server still running now: one that could not bind the port has exited.
kill -0 "$server_pid" 2>/dev/null ||
  fail "the server under test stopped during the run; the result above is void"
exit "$suite_status"
