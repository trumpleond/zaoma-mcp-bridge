# Gemini MCP Desktop

<p align="center">
  <strong>独立、轻量、高颜值的本地项目远程 MCP 桥接桌面客户端（Rust + 原生 WebView2 + OAuth 2.1 + 内置 frpc）</strong>
</p>

无需复制粘贴代码！通过自建 `frps + Caddy` 域名隧道与 **OAuth 2.1 + PKCE** 安全鉴权，让 **Gemini 网页端 / Claude / ChatGPT** 等任意支持远程 MCP 的 AI 客户端直接读写、搜索、重构、构建检查你本地 Windows 项目目录中的代码与文件。

---

## 核心特性

- **原生桌面与系统托盘体验**
  - 纯 Rust 编写，单文件便携运行（约 `4.3 MB`），内存占用低。
  - 原生 Windows WebView2 + iOS / macOS Settings 风格界面，支持**浅色 / 深色模式**即时切换。
  - 支持关闭自动最小化到系统托盘、托盘左键一键唤起面板、定时自动停服与到期提醒。
- **开箱即用的 OAuth 2.1 安全鉴权**
  - 完整支持 **OAuth 2.1 + PKCE (`S256`)**、Protected Resource Metadata (`/.well-known/oauth-protected-resource`) 与动态客户端注册 **DCR (`/register`)**。
  - 同时兼容 Gemini 网页端、Claude Custom Connector（自动 DCR 或手动 `CLIENT_ID / CLIENT_SECRET`）及其他标准 MCP 客户端。
  - 首次启动自动生成独立高强度随机凭据，Token 持久化本地存储，切换绑定目录后无需重新授权。
- **内置 frpc 隧道管理**
  - 自动探测同级 `frps\frpc.exe` 并以后台无黑框方式托管运行，支持断线状态监测与独立启停。
  - 随仓附带服务端 Docker Compose 配置模板（`frps` + `Caddy` 自动 HTTPS）。
- **目录沙箱与 16 个实用工具**
  - 严格限制路径在当前绑定项目根目录内，拦截路径穿越（`../`）、符号链接逃逸和 `.env` 等隐藏敏感文件写入。
  - 支持在桌面端细粒度启用 / 禁用任意工具与写入保护策略。

---

## 内置 16 个 MCP 工具

| 类别 | 工具名称 | 功能说明 |
| :--- | :--- | :--- |
| **只读探索** | `list_project_files` | 列出绑定项目目录树与文件大小 |
| **只读探索** | `search_project_files` | 全文关键词 / 正则表达式检索代码 |
| **只读探索** | `read_project_file` | 按行号读取单个文件内容 |
| **只读探索** | `read_project_files` | 批量读取多个文件，减少往返次数 |
| **只读探索** | `get_git_diff` | 查看工作区或暂存区 Git Diff |
| **只读探索** | `git_history` | 查看最近 Git 提交记录 |
| **任务协作** | `write_task_note` | 写入或更新 `GEMINI_TASK.md` 协作记录 |
| **代码写入** | `patch_project_file` | 局部精确替换代码片段（保留原换行格式） |
| **代码写入** | `write_project_file` | 新建文件或覆写小文件 |
| **高危操作** | `rename_project_file` | 重命名或移动项目内文件 |
| **高危操作** | `delete_project_file` | 删除单个项目内文件（可在面板关闭） |
| **高危操作** | `git_commit` | 执行 `git add` 与 `git commit` |
| **质量检查** | `run_build_check` | 运行固定质检检查（Node / Cargo / Python 语法检查等） |
| **文件互通** | `create_download_link` | 生成限时（一次性）文件下载链接 |
| **文件互通** | `create_upload_link` | 生成限时本地文件上传页面链接 |
| **文件互通** | `create_preview_link` | 生成 HTML / 图片 / 文本限时网页预览链接 |

---

## 原理架构

```text
Gemini / Claude Web (远程 MCP 客户端)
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
本地电脑: gemini-mcp-desktop.exe (OAuth 2.1 鉴权 + 路径沙箱 + 16 个工具)
        │
        ▼
当前绑定的本地项目目录
```

---

## 快速上手

### 1. 服务端部署（VPS + 域名）

将你的域名（如 `mcp.yourdomain.com`）解析到拥有公网 IP 的服务器，然后在服务器上使用仓库 `frps/` 目录中的模板启动 **frps** 与 **Caddy**：

1. 修改 `frps/frps.toml` 中的 `auth.token` 与面板密码，启动 `frps`：
   ```bash
   docker compose -f frps-compose.yaml up -d
   ```
2. 修改 `frps/Caddyfile` 中的域名为你的域名（反向代理至 `127.0.0.1:18787`），启动 `caddy`：
   ```bash
   docker compose -f caddy-compose.yaml up -d
   ```
3. 确保服务器防火墙放行 `80/tcp`、`443/tcp`（Caddy HTTPS）和 `7000/tcp`（frps 隧道端口）。

### 2. 本地客户端配置

1. 前往 [Releases](../../releases) 下载 `gemini-mcp-desktop-windows-x86_64.zip` 并解压到任意独立目录（例如 `D:\soft\gemini-mcp\`），目录结构如下：
   ```text
   D:\soft\gemini-mcp\
   ├── gemini-mcp-desktop.exe
   └── frps\
       └── frpc.exe
   ```
2. 双击运行 `gemini-mcp-desktop.exe`：
   - 在 **「概览与连接」** 中点击 **「选择 / 切换」** 绑定你的本地代码项目目录。
   - 在 **「frpc 内网穿透」** 中填入你的服务器 IP、端口（默认 `7000`）、`auth_token`，以及公网地址（如 `https://mcp.yourdomain.com`）并保存。
   - 点击左下角 **「启动全部服务」**，看到状态卡片显示 **「运行中」** 与 **「已连接」** 即可。

### 3. 连接 AI 网页端

- **Gemini 网页端**：
  1. 打开设置 → 关联应用 / 自定义 MCP 服务器，填入 `https://mcp.yourdomain.com/mcp`。
  2. 点击关联后会跳转到桌面端生成的 OAuth 授权页，输入软件面板中显示的 **登录密码（`LOGIN_PASSWORD`）** 即可完成绑定。
- **Claude 网页端**：
  1. 在 Settings → Connectors → **Add custom connector** 填入 `https://mcp.yourdomain.com/mcp`。
  2. **Sign-in method** 选择 `OAuth`，**OAuth client** 选择 `Automatic registration (DCR)`（或选择 `Your own OAuth client` 并填入桌面端里的 `CLIENT_ID` / `CLIENT_SECRET`）。
  3. 点击 **Add** 并输入 `LOGIN_PASSWORD` 完成授权。

---

## 数据存储与隐私

- 所有配置、OAuth 凭据、已注册客户端与授权 Token 全部保存在程序同级 `gemini-mcp-data\` 目录（若目录只读则回退至 `%APPDATA%\GeminiMcpDesktop`）：
  - `config.json`：服务端口、绑定目录、安全工具开关与 frpc 配置
  - `credentials.json`：首次启动自动随机生成的 `client_id`、`client_secret`、`login_password`
  - `registered-clients.json` & `tokens.json`：DCR 注册信息与 OAuth 令牌
- 不依赖任何外部账号云端同步或第三方中转服务器，完全自部署、数据本地可控。

---

## 本地编译

环境要求：Windows 10/11 + Rust 工具链（MSVC）

```bash
cargo test --locked
cargo build --release --locked
```

编译产物位于 `target\release\gemini-mcp-desktop.exe`，脚本 [build.rs](build.rs) 会在构建时自动生成多分辨率应用图标并嵌入可执行文件。

---

## 开源协议

MIT License
