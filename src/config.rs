use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const ALL_TOOLS: &[(&str, &str, &str)] = &[
    ("list_project_files", "列出目录树", "只读"),
    ("search_project_files", "全文/正则搜索", "只读"),
    ("read_project_file", "读取单个文件", "只读"),
    ("read_project_files", "批量读取文件", "只读"),
    ("get_git_diff", "查看 Git Diff", "只读"),
    ("git_history", "查看 Git 提交历史", "只读"),
    ("write_task_note", "写入 GEMINI_TASK.md", "协作"),
    ("patch_project_file", "局部精确改代码", "写入"),
    ("write_project_file", "新建/小文件覆写", "写入"),
    ("run_build_check", "运行固定质检脚本", "质检"),
    ("run_shell_command", "执行本地终端命令 (类 SSH)", "终端"),
    ("manage_background_process", "后台进程与日志管理", "终端"),
    ("ssh_exec", "远程 SSH 执行 Linux 命令", "终端"),
    ("get_system_info", "系统信息 / 进程 / 端口检查", "系统"),
    ("clipboard_rw", "读写 Windows 系统剪贴板", "系统"),
    ("capture_screen", "截取桌面屏幕并返回预览", "系统"),
    ("http_request", "本地 / 内网 HTTP 调试请求", "系统"),
    ("rename_project_file", "重命名/移动文件", "高危"),
    ("delete_project_file", "删除单个文件", "高危"),
    ("git_commit", "执行 Git Commit", "高危"),
    ("create_download_link", "生成限时下载链接", "互通"),
    ("create_upload_link", "生成一次性上传链接", "互通"),
    ("create_preview_link", "生成限时预览链接", "互通"),
    ("list_local_skills", "列出本机已安装的本地技能", "技能"),
    ("read_local_skill", "读取指定技能 SKILL.md 与脚本路径", "技能"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FrpcConfig {
    pub enabled: bool,
    pub auto_start_with_mcp: bool,
    pub frpc_path: String,
    pub server_addr: String,
    pub server_port: u16,
    pub auth_token: String,
    pub proxy_name: String,
    pub remote_port: u16,
}

impl Default for FrpcConfig {
    fn default() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(dir) = exe_dir {
            candidates.push(dir.join("frps").join("frpc.exe"));
            candidates.push(dir.join("frpc.exe"));
        }
        candidates.push(PathBuf::from(r"C:\frp\frpc.exe"));

        let default_frpc = candidates
            .into_iter()
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| r"frps\frpc.exe".to_string());
        Self {
            enabled: true,
            auto_start_with_mcp: true,
            frpc_path: default_frpc,
            server_addr: "your-server-ip".to_string(),
            server_port: 7000,
            auth_token: "change-me-frps-token".to_string(),
            proxy_name: "zaoma-mcp-bridge".to_string(),
            remote_port: 18787,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub port: u16,
    pub public_url: String,
    pub project_dir: String,
    pub auto_stop_minutes: u32,
    pub remind_minutes: u32,
    pub minimize_to_tray_on_close: bool,
    pub allow_all_non_hidden_text_files: bool,
    pub relax_directory_limits: bool,
    pub allow_hidden_files: bool,
    pub approval_mode: String,
    pub lock_new_authorizations: bool,
    pub disable_destructive_annotations: bool,
    pub writable_prefixes: Vec<String>,
    pub writable_extensions: Vec<String>,
    pub disabled_tools: HashSet<String>,
    pub skill_dirs: Vec<String>,
    pub disabled_skills: HashSet<String>,
    pub frpc: FrpcConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            port: 8787,
            public_url: "https://mcp.example.com".to_string(),
            project_dir: String::new(),
            auto_stop_minutes: 60,
            remind_minutes: 120,
            minimize_to_tray_on_close: true,
            allow_all_non_hidden_text_files: true,
            relax_directory_limits: false,
            allow_hidden_files: false,
            approval_mode: "high_risk".to_string(),
            lock_new_authorizations: false,
            disable_destructive_annotations: false,
            writable_prefixes: vec![
                "src/", "app/", "lib/", "scripts/", "docs/", "tests/", "test/",
                "public/", "components/", "pages/", "utils/", "server/", "client/", "api/",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            writable_extensions: vec![
                ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
                ".py", ".css", ".scss", ".less", ".html", ".htm",
                ".json", ".jsonc", ".yaml", ".yml", ".toml",
                ".md", ".txt", ".sql", ".cs", ".go", ".rs",
                ".vue", ".svelte", ".xml", ".csv", ".svg",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            disabled_tools: HashSet::new(),
            skill_dirs: Vec::new(),
            disabled_skills: HashSet::new(),
            frpc: FrpcConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credentials {
    pub client_id: String,
    pub client_secret: String,
    pub login_password: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_id_issued_at: i64,
    pub redirect_uris: Vec<String>,
    pub client_name: String,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRecord {
    pub client_id: String,
    pub scope: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenStore {
    pub access_tokens: HashMap<String, TokenRecord>,
    pub refresh_tokens: HashMap<String, TokenRecord>,
}

pub fn resolve_data_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let candidate = exe_dir.join("zaoma-mcp-data");
    let legacy_candidate = exe_dir.join("gemini-mcp-data");
    if !candidate.exists() && legacy_candidate.is_dir() {
        let _ = fs::rename(&legacy_candidate, &candidate);
    }
    if candidate.is_dir() || fs::create_dir_all(&candidate).is_ok() {
        return candidate;
    }

    if let Ok(appdata) = std::env::var("APPDATA") {
        let fallback = PathBuf::from(appdata).join("ZaoMaMcpBridge");
        let _ = fs::create_dir_all(&fallback);
        return fallback;
    }
    PathBuf::from("zaoma-mcp-data")
}

pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target.parent().ok_or_else(|| "Invalid target parent".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    let rand_suffix = random_hex(8);
    let tmp = parent.join(format!(".tmp-{}-{rand_suffix}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write temp failed: {e}"))?;
    if target.exists() {
        // Windows rename does not always overwrite atomically in older FS; remove/replace safely
        if let Err(e) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(target);
            if let Err(e2) = fs::rename(&tmp, target) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("rename failed: {e} / {e2}"));
            }
        }
    } else if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename failed: {e}"));
    }
    Ok(())
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_base64url(num_bytes: usize) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn load_or_init_config(data_dir: &Path) -> AppConfig {
    let cfg_path = data_dir.join("config.json");
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(cfg) = serde_json::from_str::<AppConfig>(&raw) {
            return cfg;
        }
    }
    let cfg = AppConfig::default();
    let _ = save_config(data_dir, &cfg);
    cfg
}

pub fn save_config(data_dir: &Path, cfg: &AppConfig) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    atomic_write_bytes(&data_dir.join("config.json"), raw.as_bytes())
}

pub fn migrate_legacy_files_if_needed(data_dir: &Path) {
    let legacy_dir = Path::new(r"C:\gemini-local-mcp");
    if !legacy_dir.is_dir() {
        return;
    }
    for name in ["credentials.json", "registered-clients.json", "tokens.json"] {
        let dst = data_dir.join(name);
        let src = legacy_dir.join(name);
        if !dst.exists() && src.is_file() {
            let _ = fs::copy(&src, &dst);
        }
    }
}

pub fn load_or_create_credentials(data_dir: &Path) -> Credentials {
    let path = data_dir.join("credentials.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(creds) = serde_json::from_str::<Credentials>(&raw) {
            if !creds.client_id.is_empty() && !creds.client_secret.is_empty() && !creds.login_password.is_empty() {
                return creds;
            }
        }
    }
    let creds = Credentials {
        client_id: format!("mcp_{}", random_hex(12)),
        client_secret: random_base64url(24),
        login_password: random_base64url(12),
        created_at: Utc::now().to_rfc3339(),
    };
    if let Ok(raw) = serde_json::to_string_pretty(&creds) {
        let _ = atomic_write_bytes(&path, raw.as_bytes());
    }
    creds
}

pub fn load_registered_clients(data_dir: &Path) -> HashMap<String, RegisteredClient> {
    let path = data_dir.join("registered-clients.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_registered_clients(data_dir: &Path, clients: &HashMap<String, RegisteredClient>) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(clients).map_err(|e| e.to_string())?;
    atomic_write_bytes(&data_dir.join("registered-clients.json"), raw.as_bytes())
}

pub fn load_token_store(data_dir: &Path) -> TokenStore {
    let path = data_dir.join("tokens.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_token_store(data_dir: &Path, store: &TokenStore) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(store).map_err(|e| e.to_string())?;
    atomic_write_bytes(&data_dir.join("tokens.json"), raw.as_bytes())
}
