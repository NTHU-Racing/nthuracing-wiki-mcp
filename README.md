# NTHU Racing Wiki MCP (`nthu-wiki-mcp` v3.2)

零外部套件依賴、支援 **雲端滾動式組別演進（`_Schema_Registry`）**、**個人跨模型第二大腦** 與 **完整 MCP Primitives（Tools / Annotations / Resources / Prompts）** 的本機 MCP Server（支援 Antigravity / Codex / Claude Code / Claude Desktop，相容 Windows / Ubuntu / macOS，外網 HTTPS 直連免 VPN）。

## 隊員 30 秒快速安裝（Zero-Config）

👉 **最簡單方式**：直接把 [ONBOARDING_PROMPT.md](./ONBOARDING_PROMPT.md) 裡的固定 Prompt 複製貼給你的 AI（Antigravity / Codex / Claude），AI 會自動完成安裝！

或手動執行：
1. 確認電腦已安裝 Node.js 18+（`node -v`）。
2. 執行安裝腳本設定個人 API Key（不會寫進任何設定檔或 Git）：
   - **Windows (PowerShell)**：`.\setup.ps1`
   - **Linux / macOS**：`bash ./setup.sh`
3. 將腳本輸出的 JSON 片段貼入你的 AI 工具設定檔（只需 `OUTLINE_API_KEY_FILE` **1 個變數**！若只要純查詢可加 `"OUTLINE_READ_ONLY": "true"`）。
4. 首次連線對 AI 說：**「幫我呼叫 `wiki_init_personal_space` 初始化我的個人空間」**，系統會自動建立只有你本人看得到的 `Private - <Name>` 與 4 個個人分類資料夾。
5. （推薦）將 [RULES_SNIPPET.md](./RULES_SNIPPET.md) 的 3 條規則貼進全域規則檔，讓 AI 遇到車隊或個人筆記問題時 100% 自動查詢。

---

## v3.2 新增功能（對標市面上最佳實踐）

- **MCP Tool Annotations（`readOnlyHint` / `destructiveHint` / `idempotentHint`）**：讓 Antigravity / Claude / Codex 自動放行 11 個唯讀工具、對 7 個寫入工具自動跳確認框。
- **跨模型協作閉環（3 個新唯讀工具）**：
  - `wiki_list_comments`：讀取任何文件的留言討論串（包在 `<untrusted_wiki_data>`）。
  - `wiki_get_backlinks`：查詢有哪些文件反向連結到目標規格書／SOP（預設過濾私密區不誤鎖）。
  - `wiki_list_revisions`：查詢文件近期修訂歷史（作者、標題、時間）。
- **賽季有效期與取代標記（借鏡 Zep Temporal Validity）**：`wiki_publish_doc` / `wiki_publish_handoff` 支援 `season`（如 `2025-26`）與 `superseded_by`；`wiki_read_document` 讀到已被取代的舊文件會自動回傳 `deprecationNotice` 引導改讀新版。
- **MCP Resources & Prompts**：
  - Resources：`outline://blackboard`、`outline://policy`、`outline://schema-registry` 與動態模板 `outline://document/{id}`。
  - Prompts：內建 `handoff_summary`、`meeting_minutes`、`sop_converter` 三個標準化車隊工作流模板。
- **一鍵唯讀模式（`OUTLINE_READ_ONLY=true`）**：開啟後自動隱藏所有寫入工具並於執行層攔截 `[READ-ONLY MODE]`，適合只想查資料的隊員或新人。

---

## v3.1 核心基礎特色

- **雲端滾動式組別架構（`_Schema_Registry`）**：
  - 初期內建主力特化專區：`10_Admin`（行政）、`20_Driverless`（無人車，含單一事實介面表）、`30_VD`（車動，含單一事實整車參數表）、`40_Engineering_General`（其他組孵化區）、`50_Meetings`、`99_Archive`。
  - 未來任何組別要獨立升級或調整結構，管理員只需修改 Wiki 上的 `_Schema_Registry` 頁面，全隊 40 人免改電腦設定自動熱更新。
- **防誤觸 Taint Lock 與四層安全防護**：
  - `wiki_search` 預設 `scope="public"`，查車隊資料自動過濾私密區，**絕不誤鎖公開發文**；讀過 `Private` 後才啟動單向 `[TAINT LOCK]` 阻斷私密外洩。
  - 內建 `<untrusted_wiki_data>` 不可信資料隔離、DLP 機密掃描、`[LEGACY DOC GUARDRAIL]` 原文件鎖與 `[SCHEMA GUARDRAIL]` 註冊表鎖。
- **防衝突與省 Token**：
  - 支援 `wiki_append_section` 增量追加、`expectedRevision` 樂觀鎖、`mode="outline"|"section"` 長文分段讀取、`status="closed"` 自動歸檔與看板狀態就地同步。
- **圖書管理員巡檢**：管理員可隨時呼叫 `wiki_audit_health` 自動找出該晉升的新專區、超過 60 天未更新文件與重複標題。
