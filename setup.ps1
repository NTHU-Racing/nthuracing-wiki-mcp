$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServerPath = Join-Path $RepoDir "server.mjs"
$SshDir = Join-Path $env:USERPROFILE ".ssh"
$KeyFile = Join-Path $SshDir "outline-api-key.txt"

if (-not (Test-Path $SshDir)) { New-Item -ItemType Directory -Path $SshDir | Out-Null }

if (-not (Test-Path $KeyFile)) {
  Write-Host "請先登入 https://wiki.nthuracing.tw -> 設定 -> API Keys 建立個人 API Key" -ForegroundColor Cyan
  $rawKey = Read-Host "請貼上你的 Outline API Key (ol_api_...)"
  [System.IO.File]::WriteAllText($KeyFile, $rawKey.Trim(), [System.Text.Encoding]::ASCII)
  icacls $KeyFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
  Write-Host "已安全儲存 API Key 至 $KeyFile（僅本人帳號可讀寫）" -ForegroundColor Green
} else {
  Write-Host "已偵測到既有 API Key 檔案：$KeyFile" -ForegroundColor Green
}

Write-Host "`n=== MCP 設定片段（Zero-Config v3.1，僅需 1 個變數！） ===" -ForegroundColor Yellow
$escapedServer = $ServerPath.Replace("\", "\\")
$escapedKey = $KeyFile.Replace("\", "\\")
Write-Output @"
{
  "mcpServers": {
    "nthu_wiki": {
      "command": "node",
      "args": ["$escapedServer"],
      "env": {
        "OUTLINE_API_KEY_FILE": "$escapedKey"
      }
    }
  }
}
"@
Write-Host "`n安裝完成後，打開 AI 對它說：「幫我呼叫 wiki_init_personal_space 初始化我的個人空間」即可一鍵開通！" -ForegroundColor Cyan
