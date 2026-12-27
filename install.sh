#!/usr/bin/env bash
# VOID SENTINEL — One-Command Installer for Linux / Kali / Ubuntu / macOS
# Automatically handles PEP 668 (externally-managed-environment) using a local .venv
# and installs a ready-to-run launcher at ~/.local/bin/void-sentinel.
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$APP_DIR/.venv"
BIN_DIR="$HOME/.local/bin"
LAUNCHER="$BIN_DIR/void-sentinel"
WITH_WATCH=0

if [ "${1:-}" = "--with-watch" ]; then
  WITH_WATCH=1
fi

echo ""
echo "=== VOID SENTINEL Installer (Linux / Kali / Ubuntu) ==="
echo ""

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is not installed. Install Python 3.9+ and re-run: bash install.sh"
  exit 1
fi

PY_OK="$(python3 -c 'import sys; print(int(sys.version_info >= (3, 9)))')"
if [ "$PY_OK" != "1" ]; then
  echo "[ERROR] Python 3.9+ is required. Found: $(python3 --version)"
  exit 1
fi

echo "[1/3] Setting up isolated environment (.venv) — avoids PEP 668 errors..."
if [ ! -x "$VENV_DIR/bin/python" ]; then
  if ! python3 -m venv "$VENV_DIR" 2>/dev/null; then
    echo ""
    echo "[WARN] python3-venv is not installed on this system."
    if python3 -c "import yaml" >/dev/null 2>&1; then
      echo "[OK] Good news: PyYAML is already available!"
      echo "     You can run VOID SENTINEL directly without installing:"
      echo "       python3 -m voidsentinel check"
      echo "       python3 -m voidsentinel test"
      exit 0
    fi
    echo "Run this once, then re-run 'bash install.sh':"
    echo "  sudo apt update && sudo apt install -y python3-venv python3-yaml"
    exit 1
  fi
fi

echo "[2/3] Installing VOID SENTINEL inside .venv..."
"$VENV_DIR/bin/pip" install --quiet --upgrade pip >/dev/null 2>&1 || true
if [ "$WITH_WATCH" -eq 1 ]; then
  echo "      (including optional TUI & Live Watch: textual, psutil, scapy)"
  "$VENV_DIR/bin/pip" install --quiet -e "${APP_DIR}[watch]"
else
  "$VENV_DIR/bin/pip" install --quiet -e "$APP_DIR"
fi

echo "[3/3] Creating global launcher: $LAUNCHER"
mkdir -p "$BIN_DIR"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
exec "$VENV_DIR/bin/void-sentinel" "\$@"
EOF
chmod +x "$LAUNCHER"

echo ""
echo "=========================================================="
echo "  VOID SENTINEL installed successfully!"
echo "=========================================================="
"$LAUNCHER" check || true

case ":$PATH:" in
  *":$BIN_DIR:"*)
    echo ""
    echo "Run anytime from ANY folder:"
    echo "  void-sentinel          # Interactive menu"
    echo "  void-sentinel test     # Safe preview (nothing runs)"
    echo "  void-sentinel scan     # Quick authorized check + report"
    echo "  void-sentinel learn    # Beginner guide"
    ;;
  *)
    echo ""
    echo "[NOTE] Add ~/.local/bin to your PATH so 'void-sentinel' works anywhere:"
    echo "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
    echo "  (For Zsh on Kali: replace .bashrc with .zshrc)"
    echo ""
    echo "Or run right now with:"
    echo "  $LAUNCHER test"
    ;;
esac
echo ""
