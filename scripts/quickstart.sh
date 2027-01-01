#!/usr/bin/env bash
# PLEASE quickstart: prerequisites, build, test, demo, and MCP client setup.
#
# Usage:
#   ./scripts/quickstart.sh [--release] [--install-clients] [--yolo] [--yes]
#
#   --release          Build optimized binaries and point client configs at them.
#   --install-clients  Run `please setup` to install binaries to ~/.local/bin
#                      and register please-mcp with detected AI clients
#                      (muse, claude, codex). Without it, the script only
#                      prints the setup command so you can review it first.
#   --yolo             Forwarded to `please setup`: write PLEASE_YOLO=1 into
#                      client registrations for clients that gate everything
#                      themselves. Only with --install-clients.
#   --yes              Answer yes to the Rust toolchain install prompt.
#
# Safe to re-run: builds are incremental, the demo lives in /tmp, and setup
# converges client registrations instead of duplicating them.
set -euo pipefail

RELEASE=0
INSTALL_CLIENTS=0
YOLO=0
ASSUME_YES=0

usage() {
    sed -n '2,12p' "$0"
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --release) RELEASE=1 ;;
        --install-clients) INSTALL_CLIENTS=1 ;;
        --yolo) YOLO=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        -h|--help) usage 0 ;;
        *) echo "unknown flag: $1 (see --help)" >&2; exit 1 ;;
    esac
    shift
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$RELEASE" -eq 1 ]; then
    PROFILE="release"
    CARGO_FLAGS="--release"
else
    PROFILE="debug"
    CARGO_FLAGS=""
fi
PLEASE_BIN="$ROOT/target/$PROFILE/please"
MCP_BIN="$ROOT/target/$PROFILE/please-mcp"

section() {
    printf '\n=== %s ===\n' "$1"
}

need_on_path() {
    command -v "$1" >/dev/null 2>&1
}

# 1. Rust toolchain ---------------------------------------------------------
section "1/5 prerequisites"
if ! need_on_path cargo; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
        export PATH="$HOME/.cargo/bin:$PATH"
        echo "found cargo in ~/.cargo/bin"
    else
        echo "Rust is required: https://rustup.rs" >&2
        answer="n"
        if [ "$ASSUME_YES" -eq 1 ]; then
            answer="y"
        else
            printf "install Rust via rustup now? [y/N] " >&2
            read -r answer || true
        fi
        case "$answer" in
            y|Y|yes|YES)
                curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
                    | sh -s -- -y --profile minimal
                export PATH="$HOME/.cargo/bin:$PATH"
                ;;
            *)
                echo "aborted: install Rust, then re-run this script" >&2
                exit 1
                ;;
        esac
    fi
fi
echo "cargo: $(cargo --version)"
echo "rustc: $(rustc --version)"

# 2. Build ------------------------------------------------------------------
section "2/5 build"
# shellcheck disable=SC2086
cargo build --workspace $CARGO_FLAGS 2>&1 | tail -2

# 3. Test -------------------------------------------------------------------
section "3/5 test"
TEST_LOG="$(mktemp)"
# shellcheck disable=SC2086
if ! cargo test --workspace $CARGO_FLAGS >"$TEST_LOG" 2>&1; then
    tail -30 "$TEST_LOG"
    rm -f "$TEST_LOG"
    exit 1
fi
SUITES="$(grep -c "test result: ok" "$TEST_LOG")"
PASSED="$(grep -oE "[0-9]+ passed" "$TEST_LOG" | awk '{s+=$1} END {print s+0}')"
rm -f "$TEST_LOG"
echo "$SUITES suites green, $PASSED tests passed"

# 4. Demo -------------------------------------------------------------------
section "4/5 demo"
DEMO_DIR="/tmp/please-quickstart/my-project"
DEMO_DB="/tmp/please-quickstart/audit.db"
rm -rf /tmp/please-quickstart
"$PLEASE_BIN" --audit-db "$DEMO_DB" fs mkdir "$DEMO_DIR" --approve
"$PLEASE_BIN" --audit-db "$DEMO_DB" fs write "$DEMO_DIR/README.md" "# my project" --approve
"$PLEASE_BIN" --audit-db "$DEMO_DB" fs read "$DEMO_DIR/README.md"
"$PLEASE_BIN" --audit-db "$DEMO_DB" terminal exec echo "hello from PLEASE" --approve
echo ""
echo "--- operations ---"
"$PLEASE_BIN" --audit-db "$DEMO_DB" operations list

# 5. MCP clients -------------------------------------------------------------
section "5/5 MCP clients"
echo "One command installs the binaries to ~/.local/bin and registers"
echo "please-mcp with every detected client (muse, claude, codex):"
echo "  $PLEASE_BIN setup --dry-run   # preview"
echo "  $PLEASE_BIN setup               # apply (add --yolo for YOLO clients)"
echo "Re-check health anytime with 'please doctor'."
echo ""

if [ "$INSTALL_CLIENTS" -eq 1 ]; then
    echo "--- registering with detected clients ---"
    if [ "$YOLO" -eq 1 ]; then
        "$PLEASE_BIN" setup --yolo
    else
        "$PLEASE_BIN" setup
    fi
fi

section "done"
echo "binaries: $PLEASE_BIN, $MCP_BIN"
echo "demo project: $DEMO_DIR (safe to delete)"
