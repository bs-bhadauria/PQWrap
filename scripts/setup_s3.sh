#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$HOME/.local/bin"
URL=$(curl -s https://api.github.com/repos/seaweedfs/seaweedfs/releases/latest \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(next(a["browser_download_url"] for a in d.get("assets",[]) if "linux_amd64" in a["name"] and a["name"].endswith(".tar.gz") and "full" not in a["name"]))')
echo "Downloading $URL"
curl -fSL -o /tmp/weed.tar.gz "$URL"
tar -xzf /tmp/weed.tar.gz -C "$HOME/.local/bin"
chmod +x "$HOME/.local/bin/weed"
rm -f /tmp/weed.tar.gz
"$HOME/.local/bin/weed" version
