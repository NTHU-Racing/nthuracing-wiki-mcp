#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_PATH="$REPO_DIR/server.mjs"
KEY_FILE="$HOME/.ssh/outline-api-key.txt"

mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"

if [[ ! -f "$KEY_FILE" ]]; then
  echo "請先登入 https://wiki.nthuracing.tw -> 設定 -> API Keys 建立個人 API Key"
  read -r -p "請貼上你的 Outline API Key (ol_api_...): " RAW_KEY
  printf "%s" "$(echo "$RAW_KEY" | tr -d '\r\n ')" > "$KEY_FILE"
  chmod 600 "$KEY_FILE"
  echo "已安全儲存 API Key 至 $KEY_FILE (權限 600)"
else
  echo "已偵測到既有 API Key 檔案：$KEY_FILE"
fi

cat <<EOF

=== MCP 設定片段（Zero-Config v3.1，僅需 1 個變數！） ===
{
  "mcpServers": {
    "nthu_wiki": {
      "command": "node",
      "args": ["$SERVER_PATH"],
      "env": {
        "OUTLINE_API_KEY_FILE": "$KEY_FILE"
      }
    }
  }
}

安裝完成後，打開 AI 對它說：「幫我呼叫 wiki_init_personal_space 初始化我的個人空間」即可一鍵開通！
EOF
