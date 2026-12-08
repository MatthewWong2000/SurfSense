---
name: surfsense-multiuser
description: 嚴格遵循 SurfSense 根目錄、surfsense_local/AGENTS.md、ADR 0072/0074/0075 與既有 CI／Pre-commit 規範，在不破壞 Electron 桌面端與 Docker 安全邊界下，為 surfsense_local 實作多使用者驗證、RBAC、沙盒隔離及 ADFS／Microsoft Entra ID 雙 OIDC 擴充架構。
---

# SurfSense V2 多使用者改造規範（零猜測乾淨版）

## 1. 先讀碟、禁臆測與內建 Skill 協作
開始任何規劃或改碼前，**必須先親自讀取硬碟上的實際程式碼與文件**，不得臆測欄位型別、路由前綴或既有函式簽章：
- 規範文件：根目錄 `AGENTS.md`、`surfsense_local/AGENTS.md`（嚴禁修改上游 `AGENTS.md`，且不碰觸 `www/`）
- 關鍵 ADR：`docs/adr/0004`、`0072`、`0074`、`0075`
- 架構文件：`docs/architecture/` 下所有涉及功能的真實文件（動到哪個模組就先讀哪一份，並在行為改變時同步更新）
- 內建 Skills（位於 `.agents/skills/`）：
  - 新行為與修補：搭配 `tdd`（公開介面先寫失敗測試）與 `codebase-design`
  - Python 後端：搭配 `fastapi`
  - `surfsense_local/frontend/`：依序載入 `frontend-workflow` → `shadcn`，介面文字一律走 `translate`

## 2. 已核實的專案結構、打包與資料庫鐵律
- **垂直切分與套件白名單**：新增後端功能一律採 Vertical Slice 放在 `surfsense_local/backend/modules/<feature>/`（前端放 `surfsense_local/frontend/src/features/<feature>/`），一檔一職責。嚴禁於 `surfsense_local/backend/` 頂層新建非白名單資料夾（`pyproject.toml` 僅打包 `api`、`worker`、`modules`、`shared`、`alembic`），嚴禁新增 `utils`/`helpers`/`common`/`misc`/`shared` 雜物資料夾或 `controllers/services/models` 技術分層；嚴禁於 `surfsense_local/sidecars/` 引入 `electron`；嚴禁順手重構無關舊碼。
- **沿用 `shared/db.py` 與 Event Loop 守門員**：後端為同步 SQLAlchemy（`sqlite+pysqlite`），`shared/db.py` 已內建 WAL、`PRAGMA foreign_keys = ON`、`sqlite_vec`、`NAMING_CONVENTION`、`UtcDateTime`、`text_enum()` 與 `is_locked()`——直接沿用，勿重複實作。`_begin()` 以 `BEGIN IMMEDIATE` 開啟交易並禁止在 `asyncio` event loop 上直接開啟交易（否則拋 `RuntimeError`）；所有認證、Session 查詢、RBAC 與寫入皆須遵守 `api/dependencies.py` 的 `transact` 交易邊界，嚴禁持鎖等待外部 I/O、模型推論或 SSE 串流。
- **Model 與遷移**：新 Model 須註冊於 `shared/db.py` 的 `import_models()`；所有資料表變更皆透過 `surfsense_local/backend/alembic/` 建立冪等遷移，外鍵型別須先讀取目標 Model 檔案對齊。

## 3. 已核實的測試、Lint 與 Pre-commit 硬門檻
- **Python**：`tests/` 下每個測試函式皆須附簡短 Docstring（Ruff `D103`），禁 `print()`（`T20`），且須明確標記 `@pytest.mark.unit`、`@pytest.mark.integration` 或 `@pytest.mark.image`（`--strict-markers`）。通過 `uv run ruff check .` 與 `pre-commit run bandit-desktop --all-files`。
- **機密掃描（`detect-secrets`）**：所有非測試檔與自訂設定範本（如 `*.example.json`）嚴禁寫入高熵假金鑰字串（改用空字串或 `${ENV_VAR}` 佔位符），絕不提交 `.env` 或真實憑證。
- **前端**：僅在容器／多使用者模式執行的測試分支須標記 `describe(..., { tags: ["docker"] }, ...)`，並通過 `pnpm test`、`pnpm test:docker`、`eslint`、`pnpm --dir surfsense_local/frontend translations:extract`、`translations:verify`（全語系補齊且佔位符一致）與 `node scripts/check_translations.mjs`。
- **Headless／Sidecars／文件／Git**：動到 `headless/` 或 `sidecars/` 時，須通過 `headless` 與 `electron` 的 `pnpm test` 與 `pnpm typecheck`。動到文件或檔案搬移時須通過 `python scripts/check_docs.py`。未經明確要求不得自行 `git commit`、`git push` 或開 PR；提交訊息須符合 Conventional Commits（`commitizen`）。

## 4. Docker 開關（ADR 0075）與既有機制不變量（ADR 0074）
- 多使用者模式須由明確開關控制；關閉時 100% 維持 Electron 桌面端與既有單一密碼 Docker 行為。
- 後端以 `get_settings().in_container()` 判斷容器環境；前端以 `IN_CONTAINER`（`frontend/src/app/in-container.ts`）包裝成語意化功能函式，Electron 專屬能力檢查 `window.surfsense?.…`；嚴禁直接比對 `VITE_SURFSENSE_RUNTIME`，API 不得回報「是否為 Docker」給前端。
- `docker/surfsense/caddy/routes.caddy` 會對 `/api/*` 執行 `uri strip_prefix /api`；新增路由須先確認 `api/main.py` 現有慣例，避免重複前綴。
- 必須完整保留既有安全不變量：Caddy 封鎖瀏覽器存取 `/api/internal/*`（403）、`SURFSENSE_ALLOWED_HOSTS` 防 DNS Rebinding（403）、登入／登出拒絕跨站 `Origin`、以及密碼錯誤速率限制（429 + `Retry-After`）。

## 5. 產品與資安硬需求（本地帳密優先＋雙 OIDC 預留）
- **預設拒絕與防 IDOR**：所有受保護的 API 與 SSE 端點須於後端強制驗證登入身分與 Workspace 權限（於資料庫查詢層級反查所有權），未授權統一回傳 `403` 或 `404`，嚴禁僅靠前端隱藏 UI。
- **身分模型解耦**：
  - `users.id` 一律採不可變內部 UUID 為主鍵，所有新關聯表皆指向 `users.id`（禁以 `username`/`email` 作外鍵）。
  - `users.username` 與 `users.email` 強制去空白轉小寫正規化並設唯一索引（對齊 AD `sAMAccountName` 與 UPN／機構信箱）；`users.password_hash` 設為 Nullable，本地密碼雜湊優先使用 Python 標準庫 `hashlib.scrypt`。
  - 建立 1 對多的 `user_identities(id, user_id, provider, provider_subject, created_at)` 並對 `(provider, provider_subject)` 設唯一索引，供同一使用者同時綁定本地帳號、ADFS（`sub`/`objectGUID`）與 Microsoft Entra ID（`"{tid}:{oid}"`）。
  - `users.is_breakglass_admin` 保護本地緊急管理員不被未來 SSO 同步覆寫或降級，且關閉一般帳密登入（`AUTH_LOCAL_ENABLED=false`）時仍保留緊急登入通道。
- **統一內部 Session 與多 Provider 介面**：所有業務 API、RBAC 與 SSE 僅認同一套內部 `HttpOnly` Session Cookie；為支援未來 ADFS／Entra ID 跨站頂層跳轉回調，多使用者 Session 與 OIDC 暫存 Cookie 採 **`SameSite=Lax`**（並搭 `state`、PKCE 與 `Origin` 檢查）。存取設定介面採多 Provider 清單結構（`local_enabled` 與 `oidc_providers` 陣列），嚴禁寫死單一 SSO 變數。
- **OIDC 安全防線（階段五）**：強制 PKCE（S256）、一次性 `state`/`nonce`、非對稱演算法白名單（拒收 `none`）與 `iss`/`aud`/`exp`/`nbf` 驗證；Entra ID 強制 `tid` 白名單、預設封鎖 `#EXT#` 外部訪客、優先採 App Roles（`roles`）且遇群組超量採 Fail-Closed；停用帳號（`is_active=false`）一律拒發 Session；ADFS 內部 CA 僅限為該 Provider 獨立指定 `ca_bundle_path` 或透過 `SSL_CERT_FILE` 載入，嚴禁 `verify=False`；登入導向 `next` 僅允許站內相對路徑。
- **全執行面沙盒與 SSRF**：所有程式碼執行與串流面（實際盤點 `sidecars/`、`modules/agent/`、`modules/events/`、`worker/` 內腳本執行器）須隔離跨租戶事件、檔案路徑（`Path.resolve()` + `is_relative_to()`，禁無驗證 `StaticFiles`）與環境密鑰；Studio 互動 HTML 預覽須置於嚴格沙盒 `iframe`（`sandbox="allow-scripts"`，嚴禁同時加入 `allow-same-origin`）；登出時中止所有 SSE 並清空前端快取；對外擷取一律沿用並擴充既有 `modules/egress/` 防護（涵蓋所有 HTTP 客戶端與 Redirect），模型供應商端點與 API Key 僅限 `admin` 存取。

## 6. 溝通與產出規範
- 程式碼、識別字與簡短註解維持英文；禁止寫長篇 docstring。
- 所有 Implementation Plan Artifact、Walkthrough Artifact 與對開發者的說明一律使用繁體中文，並附上引用的真實檔案路徑。