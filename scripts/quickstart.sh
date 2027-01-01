#!/usr/bin/env bash
# PLEASE quickstart: prerequisites, build, test, demo, and MCP client setup.
#
# Usage:
#   ./scripts/quickstart.sh [--release] [--install-clients] [--yes]
#
#   --release          Build optimized binaries and point client configs at them.
#   --install-clients  Register please-mcp with detected AI clients
#                      (muse, claude, codex). Without it, the script only
#                      prints the commands so you can review them first.
#   --yes              Answer yes to the Rust toolchain install prompt.
#
# Safe to re-run: builds are incremental, the demo lives in /tmp, and client
# registration skips servers that already exist.
set -euo pipefail

RELEASE=0
INSTALL_CLIENTS=0
ASSUME_YES=0

usage() {
    sed -n '2,12p' "$0"
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --release) RELEASE=1 ;;
        --install-clients) INSTALL_CLIENTS=1 ;;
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
echo ""
echo "--- operations ---"
"$PLEASE_BIN" --audit-db "$DEMO_DB" operations list

# 5. MCP clients -------------------------------------------------------------
section "5/5 MCP clients"
echo "server binary: $MCP_BIN"
echo ""
echo "Muse:"
echo "  muse mcp add please --user -- \"$MCP_BIN\""
echo ""
echo "Claude Code:"
echo "  claude mcp add --scope user please -- \"$MCP_BIN\""
echo ""
echo "Codex (~/.codex/config.toml):"
echo "  [mcp_servers.please]"
echo "  command = \"$MCP_BIN\""
echo ""

if [ "$INSTALL_CLIENTS" -eq 1 ]; then
    echo "--- registering with detected clients ---"
    if need_on_path muse; then
        if muse mcp get please >/dev/null 2>&1; then
            echo "muse: already registered, skipped"
        elif muse mcp add please --user -- "$MCP_BIN"; then
            echo "muse: registered"
        else
            echo "muse: registration failed, use the command above" >&2
        fi
    else
        echo "muse: CLI not found, skipped"
    fi
    if need_on_path claude; then
        if claude mcp get please >/dev/null 2>&1; then
            echo "claude: already registered, skipped"
        elif claude mcp add --scope user please -- "$MCP_BIN"; then
            echo "claude: registered"
        else
            echo "claude: registration failed, use the command above" >&2
        fi
    else
        echo "claude: CLI not found, skipped"
    fi
    CODEX_CONFIG="$HOME/.codex/config.toml"
    if grep -q '^\[mcp_servers\.please\]' "$CODEX_CONFIG" 2>/dev/null; then
        echo "codex: already registered, skipped"
    else
        mkdir -p "$(dirname "$CODEX_CONFIG")"
        printf '\n[mcp_servers.please]\ncommand = "%s"\n' "$MCP_BIN" >> "$CODEX_CONFIG"
        echo "codex: registered in $CODEX_CONFIG"
    fi
fi

section "done"
echo "binaries: $PLEASE_BIN, $MCP_BIN"
echo "demo project: $DEMO_DIR (safe to delete)"
