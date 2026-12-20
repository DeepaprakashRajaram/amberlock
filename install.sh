#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${AMBERLOCK_REPO_URL:-https://github.com/DeepaprakashRajaram/amberlock.git}"
INSTALL_HOME="${AMBERLOCK_HOME:-$HOME/.amberlock}"
BIN_DIR="${HOME}/.local/bin"

echo "=== AmberLock Installer (Linux / macOS) ==="

# Detect whether invoked from inside a local AmberLock clone
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/pyproject.toml" ]]; then
  INSTALL_SRC="$SCRIPT_DIR"
  echo "[INFO] Installing from local repo: $INSTALL_SRC"
else
  INSTALL_SRC="git+$REPO_URL"
  echo "[INFO] Installing from GitHub: $INSTALL_SRC"
fi

if command -v uv >/dev/null 2>&1; then
  echo "[INFO] Using uv tool install (isolated environment)..."
  uv tool install --force "$INSTALL_SRC"
  AMBERLOCK_BIN="$(command -v amberlock || echo "$BIN_DIR/amberlock")"
else
  if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "[ERROR] Python 3.11+ (or uv) is required. Install uv: https://docs.astral.sh/uv/" >&2
    exit 1
  fi

  VENV_DIR="$INSTALL_HOME/venv"
  echo "[INFO] Creating isolated virtualenv at $VENV_DIR..."
  mkdir -p "$INSTALL_HOME" "$BIN_DIR"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --upgrade pip >/dev/null
  "$VENV_DIR/bin/python" -m pip install "$INSTALL_SRC"
  ln -sf "$VENV_DIR/bin/amberlock" "$BIN_DIR/amberlock"
  AMBERLOCK_BIN="$BIN_DIR/amberlock"
fi

echo ""
echo "[OK] Installed AmberLock: $AMBERLOCK_BIN"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "[TIP] Add $BIN_DIR to PATH: export PATH=\"\$HOME/.local/bin:\$PATH\""
fi

echo ""
if [[ -x "$AMBERLOCK_BIN" ]]; then
  "$AMBERLOCK_BIN" doctor || true
fi

echo ""
echo "=== Connect Your AI Harness ==="
echo "  Claude Code:  claude mcp add amberlock -- amberlock stdio"
echo "  Codex CLI:    codex mcp add amberlock -- amberlock stdio"
echo "  Antigravity:  amberlock config --client antigravity   (~/.gemini/config/mcp_config.json)"
echo "  Cursor:       amberlock config --client cursor        (~/.cursor/mcp.json)"
echo "  VS Code:      amberlock config --client vscode        (.vscode/mcp.json)"
echo "  Wrap Any MCP: amberlock wrap -- npx -y @modelcontextprotocol/server-filesystem ."
echo "  All Snippets: amberlock config --client all"
echo "  Instant Demo: amberlock demo"
