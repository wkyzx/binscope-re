#!/usr/bin/env bash
# Installs the binscope-re Universal Binary Analysis Agent Skill into supported local AI host directories.
# Performs preflight checks and read-only Python dependency diagnostics without modifying global PATH.

set -euo pipefail

SKILL_NAME="binscope-re"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TARGET="all"
SCOPE="user"
MODE="copy"

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --target <claude|antigravity|cursor|codex|agents|all>  Target platform (default: all)
  --scope  <user|project>                                Install scope (default: user)
  --mode   <copy|symlink>                                Install mode (default: copy)
  -h, --help                                             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            TARGET="${2:-}"
            shift 2
            ;;
        --scope)
            SCOPE="${2:-}"
            shift 2
            ;;
        --mode)
            MODE="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$TARGET" in
    claude|antigravity|cursor|codex|agents|all) ;;
    *)
        echo "[ERROR] Invalid --target value: $TARGET" >&2
        exit 2
        ;;
esac

case "$SCOPE" in
    user|project) ;;
    *)
        echo "[ERROR] Invalid --scope value: $SCOPE" >&2
        exit 2
        ;;
esac

case "$MODE" in
    copy|symlink) ;;
    *)
        echo "[ERROR] Invalid --mode value: $MODE" >&2
        exit 2
        ;;
esac

preflight_check() {
    local missing=()
    for rel in SKILL.md references scripts assets adapters; do
        if [[ ! -e "$SCRIPT_DIR/$rel" ]]; then
            missing+=("$rel")
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo "[ERROR] Preflight failed. Missing required paths: ${missing[*]}" >&2
        exit 1
    fi
    echo "[OK] Preflight verified ($SCRIPT_DIR)"
}

resolve_dest() {
    local platform="$1"
    local base_dir
    if [[ "$SCOPE" == "user" ]]; then
        base_dir="$HOME"
    else
        base_dir="$(pwd)"
    fi

    case "$platform" in
        claude)
            echo "$base_dir/.claude/skills/$SKILL_NAME"
            ;;
        antigravity)
            if [[ "$SCOPE" == "user" ]]; then
                echo "$base_dir/.gemini/config/skills/$SKILL_NAME"
            else
                echo "$base_dir/.agents/skills/$SKILL_NAME"
            fi
            ;;
        codex)
            echo "$base_dir/.codex/skills/$SKILL_NAME"
            ;;
        agents)
            echo "$base_dir/.agents/skills/$SKILL_NAME"
            ;;
        cursor)
            echo "$base_dir/.cursor/rules/binscope-re.mdc"
            ;;
    esac
}

install_skill_bundle() {
    local dest="$1"
    mkdir -p "$(dirname "$dest")"
    rm -rf "$dest"

    if [[ "$MODE" == "symlink" ]]; then
        ln -s "$SCRIPT_DIR" "$dest"
        echo "[LINK] $dest -> $SCRIPT_DIR"
        return
    fi

    mkdir -p "$dest"
    for item in SKILL.md README.md LICENSE references scripts assets adapters; do
        if [[ -e "$SCRIPT_DIR/$item" ]]; then
            cp -R "$SCRIPT_DIR/$item" "$dest/$item"
        fi
    done
    echo "[COPY] $dest"
}

install_cursor_rule() {
    local dest="$1"
    local src="$SCRIPT_DIR/adapters/cursor-rules.mdc"
    if [[ ! -f "$src" ]]; then
        echo "[WARN] Cursor adapter missing at $src; skipping." >&2
        return
    fi
    mkdir -p "$(dirname "$dest")"
    rm -f "$dest"
    if [[ "$MODE" == "symlink" ]]; then
        ln -s "$src" "$dest"
        echo "[LINK] $dest -> $src"
    else
        cp "$src" "$dest"
        echo "[COPY] $dest"
    fi
}

check_python_env() {
    echo ""
    echo "Runtime & Optional Dependency Diagnostics (read-only; PATH unchanged):"
    local py_bin=""
    if command -v python3 >/dev/null 2>&1; then
        py_bin="python3"
    elif command -v python >/dev/null 2>&1; then
        py_bin="python"
    fi

    if [[ -z "$py_bin" ]]; then
        echo "[WARN] Python 3.9+ not found on PATH. Core scripts require Python 3.9+."
        return
    fi

    echo "  Python: $($py_bin --version 2>&1)"
    "$py_bin" - <<'PYEOF'
import importlib.util
for mod in ("z3", "frida", "pefile", "capstone"):
    state = "installed" if importlib.util.find_spec(mod) is not None else "optional (not installed)"
    print(f"  {mod:<10}: {state}")
PYEOF
}

preflight_check

if [[ "$TARGET" == "all" ]]; then
    TARGETS=(claude antigravity codex agents cursor)
else
    TARGETS=("$TARGET")
fi

for t in "${TARGETS[@]}"; do
    dest="$(resolve_dest "$t")"
    if [[ "$t" == "cursor" ]]; then
        install_cursor_rule "$dest"
    else
        install_skill_bundle "$dest"
    fi
done

check_python_env

echo ""
echo "Installation complete (${#TARGETS[@]} target(s))."
