#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="$HOME/.local/share/goofish"
mkdir -p "$DATA_DIR"

if ! ss -tln | grep -q ":8780 "; then
  nohup setsid "$HOME/.local/bin/goofish" serve \
    --host 127.0.0.1 \
    --port 8780 \
    --public-url https://goofish.winstern.uk:2096 \
    > "$DATA_DIR/server.log" 2>&1 < /dev/null &
  sleep 1
fi

if [ ! -f "$DATA_DIR/frpc-goofish.toml" ] && [ -f /opt/frp/frpc.toml ]; then
  python3 - <<'PY'
from pathlib import Path
src = Path("/opt/frp/frpc.toml").read_text(encoding="utf-8")
header_lines = []
for line in src.splitlines():
    if line.strip().startswith("[[proxies]]"):
        break
    header_lines.append(line)
cfg = "\n".join(header_lines).strip() + """

[[proxies]]
name = "goofish-mcp"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8780
remotePort = 14099
"""
dst = Path.home() / ".local/share/goofish/frpc-goofish.toml"
dst.write_text(cfg, encoding="utf-8")
dst.chmod(0o600)
PY
fi

if ! ps -ef | grep -v grep | grep -q "frpc-goofish.toml"; then
  nohup setsid /opt/frp/frpc -c "$DATA_DIR/frpc-goofish.toml" \
    > "$DATA_DIR/frpc.log" 2>&1 < /dev/null &
  sleep 2
fi

echo "=== Local /health ==="
curl -sS http://127.0.0.1:8780/health
echo ""
echo "=== frpc.log ==="
tail -n 20 "$DATA_DIR/frpc.log" 2>/dev/null || true
