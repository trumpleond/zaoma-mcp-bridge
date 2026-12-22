# ZaoMa MCP Bridge

<p align="center">
  <strong>通用、独立、高颜值的本地项目与终端远程 MCP 桌面桥接客户端（Rust + 原生 WebView2 + OAuth 2.1 + 内置 frpc + SSH/终端 + 屏幕截图）</strong>
</p>

无需复制粘贴代码或反复贴报错日志！通过自建 `frps + Caddy` 域名隧道与 **OAuth 2.1 + PKCE** 安全鉴权，让 **Gemini / Claude / ChatGPT / Cursor** 等任意支持远程 MCP 的 AI 客户端直接连接你本地的 Windows 电脑：既能受沙箱控制地读写项目代码，也能通过可开关的 **类 SSH 终端、后台进程日志、远程 OpenSSH、屏幕截图视觉审查、剪贴板与本机系统检查** 实现全链路自动化调试。

---

## 核心特性

- **通用定位与原生桌面体验**
  - 纯 Rust 编写，单文件便携运行（约 `4.4 MB`），低内存占用。
  - 原生 Windows WebView2 + iOS / macOS Settings 风格界面，统一精致字号与间距，支持**浅色 / 深色模式**即时切换。
  - 支持关闭最小化到系统托盘、托盘左键一键唤起、定时自动停服与到期提醒。
- **开箱即用的 OAuth 2.1 安全鉴权**
  - 完整支持 **OAuth 2.1 + PKCE (`S256`)**、Protected Resource Metadata (`/.well-known/oauth-protected-resource`) 与动态客户端注册 **DCR (`/register`)**。
  - 同时兼容 Gemini 网页端、Claude Custom Connector（自动 DCR 或手动 `CLIENT_ID / CLIENT_SECRET`）及其他标准 MCP 客户端。
  - Token 本地持久化保存，热切换绑定项目目录后无需在网页端重新授权。
- **实时终端 + Windows 多编码兼容**
  - 内置 **「实时终端」** 栏目：macOS/iTerm2 风格实时回显远端 AI 执行的每一条本地 Shell / 远程 SSH / 后台进程 / 构建质检命令与返回值，也支持直接在客户端输入命令测试。
  - 全面兼容中文 Windows 编码问题：PowerShell 自动以 UTF-16LE `-EncodedCommand` 注入 UTF-8 (`chcp 65001`、`PYTHONUTF8=1`)，并内置 `MultiByteToWideChar` 自动兜底解码 GBK / ANSI 输出，彻底告别中文路径或终端输出乱码。
- **纵深安全加固（v1.3.0 重点强化）**
  - **本地桌面弹窗审批（默认开启）**：触发 `run_shell_command`、`ssh_exec`、删改/重命名、Git Commit 等高危操作时，请求会先挂起并把桌面窗弹至前台显示具体命令与目标，点击「允许本次执行」后才放行（支持 3 档审批策略）。
  - **登录防爆破 & 一键锁死新授权**：连续 5 次输入错误 `LOGIN_PASSWORD` 自动锁定 OAuth 登录 15 分钟；配对好 Gemini / Claude 后可打开「锁定新客户端授权与注册」，并支持「一键吊销全部外部授权」。
  - **隧道加密 & 密钥隔离**：`frpc` 强制启用 `transport.tls.enable = true` 与 `transport.useEncryption = true` 全链路加密；即使放宽目录限制也始终拦截读写 `.ssh/` 私钥、`zaoma-mcp-data` 及技能 `config.json` 密钥文件，并拦截灾难性磁盘清零命令。
- **分层安全开关 & 本地技能调度**
  - 支持 **25 个 MCP 工具** 逐个启用/禁用，并提供「全部开启 / 代码安全 / 仅只读」快捷预设。
  - 新增 **「本地技能」** 面板：自动扫描本机 `.gemini/config/skills`、`.agents/skills`、`.codex/skills` 中的 `SKILL.md`，支持一键开关任意技能，远端 AI 可通过 `list_local_skills` + `read_local_skill` 按需加载并结合终端执行（自动屏蔽读取 `config.json` 等密钥文件）。
  - 凭据面板新增 **「直连 API Token」**（支持一键复制与重置），方便 Muse / CLI / 脚本客户端免 OAuth 弹窗直接通过 `Authorization: Bearer <token>` 接入。
  - 新增 **「放宽目录访问限制」** 与 **「允许读写隐藏文件」** 开关。
- **内置 frpc 隧道管理**
  - 自动探测同级 `frps\frpc.exe` 并以后台无黑框方式静默托管，随仓附带服务端 `frps + Caddy` Docker Compose 模板。

---

## 内置 25 个 MCP 工具

| 类别 | 工具名称 | 功能说明 |
| :--- | :--- | :--- |
| **只读探索** | `list_project_files` | 列出目录树与文件大小（放宽目录开关开启后支持绝对路径） |
| **只读探索** | `search_project_files` | 全文关键词 / 正则表达式检索文本文件 |
| **只读探索** | `read_project_file` | 按行号或字符偏移读取单个文件 |
| **只读探索** | `read_project_files` | 批量读取多个文件，减少往返次数 |
| **只读探索** | `get_git_diff` | 查看工作区与暂存区 Git Diff |
| **只读探索** | `git_history` | 查看最近 Git 提交历史 |
| **协作写入** | `write_task_note` | 写入或更新 `GEMINI_TASK.md` 协作备忘 |
| **代码写入** | `patch_project_file` | 局部精确替换代码片段（保留原有换行符） |
| **代码写入** | `write_project_file` | 新建或覆写文本文件 |
| **质量检查** | `run_build_check` | 运行固定构建/质检脚本（Node / Cargo / Python 语法检查） |
| **终端/SSH** | `run_shell_command` | 执行本地 PowerShell / CMD 命令（类 SSH 终端，支持自定义 cwd 与超时） |
| **终端/SSH** | `manage_background_process` | 启动、查看列表、读取实时日志、停止后台长期运行进程 |
| **终端/SSH** | `ssh_exec` | 通过本机 OpenSSH 直连远程 Linux / VPS 执行命令（支持密钥与可选密码） |
| **系统/截图** | `capture_screen` | 截取主屏幕或指定窗口标题 PNG，直传图片给 AI 视觉审查并生成预览链接 |
| **系统能力** | `get_system_info` | 查看 OS、CPU/内存、磁盘容量、高占用进程与监听端口 |
| **系统能力** | `clipboard_rw` | 读取或写入 Windows 系统剪贴板文本 |
| **系统能力** | `http_request` | 从本机发起 HTTP GET/POST/PUT/DELETE 调试请求（测 localhost/内网 API） |
| **高危操作** | `rename_project_file` | 重命名或移动文件 |
| **高危操作** | `delete_project_file` | 删除单个文件 |
| **高危操作** | `git_commit` | 执行 `git add -A` 与 `git commit` |
| **文件互通** | `create_download_link` | 生成限时下载链接 |
| **文件互通** | `create_upload_link` | 生成一次性本地上传链接 |
| **文件互通** | `create_preview_link` | 生成 HTML / 图片 / 文本限时在线预览链接 |
| **本地技能** | `list_local_skills` | 列出本机已启用的本地 `SKILL.md` 技能目录清单 |
| **本地技能** | `read_local_skill` | 读取指定技能 `SKILL.md` 使用说明与脚本路径（自动屏蔽敏感密钥文件） |

---

## 原理架构

```text
Gemini / Claude / ChatGPT Web (远程 MCP 客户端)
        │  HTTPS + OAuth 2.1 Bearer Token (Streamable HTTP: POST /mcp)
        ▼
Cloudflare DNS / CDN (mcp.yourdomain.com)
        │
        ▼
自有 VPS: Caddy (443 自动 HTTPS 证书) ──► 127.0.0.1:18787
        │
        ▼
自有 VPS: frps (7000 端口加密隧道)
        │
        ▼
本地电脑: frps\frpc.exe (由桌面端自动托管启动) ──► 127.0.0.1:8787
        │
        ▼
本地电脑: zaoma-mcp-bridge.exe (OAuth 2.1 鉴权 + 23 个工具 + 实时终端回显)
        │
        ├─► 本地绑定项目目录 / 放宽后全盘路径
        ├─► 本地 Shell / 后台服务 / 屏幕截图 / 剪贴板
        └─► 远程 Linux / VPS (via OpenSSH)
```

---

## 快速上手

### 1. 服务端部署（VPS + 域名）

1. 将域名（如 `mcp.yourdomain.com`）解析到公网服务器 IP。
2. 编辑 `frps/frps.toml` 中的 `auth.token` 与面板密码，启动 `frps`：
   ```bash
   docker compose -f frps-compose.yaml up -d
   ```
3. 编辑 `frps/Caddyfile` 中的域名（反向代理至 `127.0.0.1:18787`），启动 `caddy`：
   ```bash
   docker compose -f caddy-compose.yaml up -d
   ```
4. 服务器防火墙放行 `80/tcp`、`443/tcp` 和 `7000/tcp`。

### 2. 本地客户端配置

1. 前往 [Releases](../../releases) 下载 `zaoma-mcp-bridge-v1.3.0-windows-x86_64.zip` 并解压到独立目录（例如 `D:\soft\zaoma-mcp-bridge\`）：
   ```text
   D:\soft\zaoma-mcp-bridge\
   ├── zaoma-mcp-bridge.exe
   └── frps\
       └── frpc.exe
   ```
2. 运行 `zaoma-mcp-bridge.exe`：
   - 在 **「概览与连接」** 选择或直接输入绑定项目目录并点击 **「应用」**。
   - 在 **「frpc 内网穿透」** 配置服务器 IP、端口 `7000`、`auth_token` 与公网域名 `https://mcp.yourdomain.com`。
   - 点击 **「启动全部服务」**，等待状态卡片显示 **「运行中」** 与 **「已连接」**。

### 3. 连接 AI 网页端

- **Gemini 网页端**：新增自定义 MCP 服务器，填写 `https://mcp.yourdomain.com/mcp`，授权页输入桌面端中的 `LOGIN_PASSWORD`。
- **Claude 网页端**：Settings → Connectors → **Add custom connector** 填写 `https://mcp.yourdomain.com/mcp`，`Sign-in method` 选择 `OAuth`，`OAuth client` 选择 `Automatic registration (DCR)`（或 `Your own OAuth client` 填入 `CLIENT_ID` / `CLIENT_SECRET`），点击 `Add` 后输入 `LOGIN_PASSWORD` 授权。

---

## 本地编译

环境要求：Windows 10/11 + Rust 工具链（MSVC）

```bash
cargo test
cargo build --release
```

产物位于 `target\release\zaoma-mcp-bridge.exe`。

---

## 开源协议

MIT License
