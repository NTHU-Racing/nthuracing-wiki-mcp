# NTHU Racing Wiki MCP Server (`nthu-wiki-mcp` v3.0.0)

零外部套件依賴、零 UUID 設定的本機 MCP Server，讓 **Antigravity / Codex / Claude** 統一安全讀寫 [NTHU Racing Wiki](https://wiki.nthuracing.tw)（無須 VPN，外網 HTTPS 直連）。

## 新隊員最快安裝方式（直接貼給自己的 AI 做）

👉 直接打開 [ONBOARDING_PROMPT.md](./ONBOARDING_PROMPT.md)，複製裡面的固定 Prompt 貼給你的 AI（Antigravity / Codex / Claude），AI 會自動幫你完成存 Key、註冊 MCP、加規則與開通個人私密空間！

## v3.0.0 核心特性

1. **Zero-Config 自動探索（只需 1 個環境變數）**：只需設定 `OUTLINE_API_KEY_FILE`，啟動後自動對應 `Agent Sync`、5 個分類資料夾、回饋板與個人 `Private - <名字>`（新人可用 `wiki_init_personal_space` 一鍵建立）。
2. **公私分流搜尋（不誤觸 Taint Lock）**：`wiki_search` 支援 `scope: "public" | "private" | "all"`，預設 `"public"` 會在回傳前過濾掉私密筆記，不再因為查車隊資料掃到私密草稿就被鎖死發文。
3. **看板 Mutex 寫入鎖＋狀態同步＋自動歸檔**：平行寫入不衝突、更新文件時就地同步 `00_Blackboard` / `00_Private_Index` 狀態；公開文件設為 `status: "closed"` 時自動移至 `04_Archive`。
4. **增量追加與樂觀鎖**：新增 `wiki_append_to_doc` 支援指定章節追加，所有更新工具皆支援 `expectedRevision` 防止蓋掉他人剛做的修改。
5. **長文件先看大綱再讀章節**：`wiki_read_document` 預設超過 `4000` 字先回傳前 20 行摘要＋完整標題大綱，再用 `section` 精準拉取單一章節，大幅省 Token。
6. **四道安全護欄 + 外網逾時保護**：`<untrusted_wiki_data>` 包裝與隱藏字元清除、`[TAINT LOCK]`、`[DLP GUARDRAIL]`、`[LEGACY DOC GUARDRAIL]`、`10 秒 timeout` 友善連線錯誤提示。
7. **零隱私風險使用統計與回饋**：本機 `usage-stats.json` 僅記純數字呼叫次數（不記內容或查詢詞），支援 `wiki_report_feedback` 一鍵回報好處／痛點到公開回饋板。

## 最小設定範例（Antigravity / Claude）

```json
{
  "mcpServers": {
    "nthu_wiki": {
      "command": "node",
      "args": ["<你的路徑>/nthu-wiki-mcp/server.mjs"],
      "env": {
        "OUTLINE_API_KEY_FILE": "<你的路徑>/.ssh/outline-api-key.txt"
      }
    }
  }
}
```
