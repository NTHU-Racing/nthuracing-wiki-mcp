# NTHU Racing Wiki MCP (`nthu-wiki-mcp` v3.1)

零外部套件依賴、支援 **雲端滾動式組別演進（`_Schema_Registry`）** 與 **個人跨模型第二大腦** 的本機 MCP Server（支援 Antigravity / Codex / Claude Code / Claude Desktop，相容 Windows / Ubuntu / macOS）。

## 隊員 30 秒快速安裝（Zero-Config）

1. 確認電腦已安裝 Node.js 18+（`node -v`）。
2. 執行安裝腳本設定個人 API Key（不會寫進任何設定檔或 Git）：
   - **Windows (PowerShell)**：`.\setup.ps1`
   - **Linux / macOS**：`bash ./setup.sh`
3. 將腳本輸出的 JSON 片段貼入你的 AI 工具設定檔（只需 `OUTLINE_API_KEY_FILE` **1 個變數**！）。
4. 首次連線對 AI 說：**「幫我呼叫 `wiki_init_personal_space` 初始化我的個人空間」**，系統會自動建立只有你本人看得到的 `Private - <Name>` 與 4 個個人分類資料夾。
5. （推薦）將 [RULES_SNIPPET.md](./RULES_SNIPPET.md) 的 3 條規則貼進全域規則檔，讓 AI 遇到車隊或個人筆記問題時 100% 自動查詢。

---

## v3.1 核心特色

- **雲端滾動式組別架構（`_Schema_Registry`）**：
  - 初期內建主力特化專區：`10_Admin`（行政）、`20_Driverless`（無人車，含單一事實介面表）、`30_VD`（車動，含單一事實整車參數表）、`40_Engineering_General`（其他組孵化區）、`50_Meetings`、`99_Archive`。
  - 未來任何組別要獨立升級或調整結構，管理員只需修改 Wiki 上的 `_Schema_Registry` 頁面，全隊 40 人免改電腦設定自動熱更新。
- **防誤觸 Taint Lock 與四層安全防護**：
  - `wiki_search` 預設 `scope="public"`，查車隊資料自動過濾私密區，**絕不誤鎖公開發文**；讀過 `Private` 後才啟動單向 `[TAINT LOCK]` 阻斷私密外洩。
  - 內建 `<untrusted_wiki_data>` 不可信資料隔離、DLP 機密掃描、`[LEGACY DOC GUARDRAIL]` 原文件鎖與 `[SCHEMA GUARDRAIL]` 註冊表鎖。
- **防衝突與省 Token**：
  - 支援 `wiki_append_section` 增量追加、`expectedRevision` 樂觀鎖、`mode="outline"|"section"` 長文分段讀取、`status="closed"` 自動歸檔與看板狀態就地同步。
- **圖書管理員巡檢**：管理員可隨時呼叫 `wiki_audit_health` 自動找出該晉升的新專區、超過 60 天未更新文件與重複標題。
