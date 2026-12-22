use crate::config::{
    load_or_create_credentials, load_or_init_config, load_token_store, migrate_legacy_files_if_needed,
    save_config, save_token_store, AppConfig, Credentials, TokenStore, ALL_TOOLS,
};
use crate::frpc_mgr::{FrpcManager, TunnelStatus};
use crate::mcp_server::{McpServerController, McpStatus};
use crate::sandbox::validate_project_directory;
use crate::tools::PendingApprovalQueue;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{WebView, WebViewBuilder};

const UI_HTML: &str = include_str!("ui.html");

#[derive(Debug)]
pub enum AppEvent {
    Tray(TrayIconEvent),
    Menu(MenuEvent),
    Ipc(String),
    ApprovalNeeded,
    Tick,
}

#[derive(Debug, Deserialize)]
struct IpcMessage {
    action: String,
    #[serde(default)]
    config: Option<AppConfig>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    allow: Option<bool>,
}

struct AppController {
    data_dir: PathBuf,
    shared_cfg: Arc<RwLock<AppConfig>>,
    shared_tokens: Arc<Mutex<TokenStore>>,
    approvals: PendingApprovalQueue,
    approval_notify_fn: Arc<dyn Fn() + Send + Sync>,
    credentials: Credentials,
    mcp: McpServerController,
    frpc: FrpcManager,
    logs: Arc<Mutex<VecDeque<String>>>,
    term_logs: Arc<Mutex<VecDeque<String>>>,
    term_fn: Arc<dyn Fn(&str) + Send + Sync>,
    discovered_skills: Vec<crate::skills::SkillSummary>,
    api_token: String,

    auto_stop_deadline: Option<Instant>,
    next_remind_at: Option<Instant>,
    toast_msg: Option<(String, bool)>,
    toast_seq: u64,
    last_tray_color: Option<(u8, u8, u8)>,
    window_visible: bool,
}

impl AppController {
    fn new(data_dir: PathBuf, proxy: EventLoopProxy<AppEvent>) -> Self {
        migrate_legacy_files_if_needed(&data_dir);
        let mut cfg = load_or_init_config(&data_dir);
        if crate::skills::init_default_skill_dirs_if_empty(&mut cfg) {
            let _ = save_config(&data_dir, &cfg);
        }
        let credentials = load_or_create_credentials(&data_dir);
        let shared_tokens = Arc::new(Mutex::new(load_token_store(&data_dir)));
        let api_token = ensure_api_token(&data_dir, &shared_tokens, false);
        let approvals: PendingApprovalQueue = Arc::new(Mutex::new(VecDeque::new()));
        let discovered_skills = crate::skills::discover_local_skills(&cfg);
        let shared_cfg = Arc::new(RwLock::new(cfg.clone()));
        let logs: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(250)));
        let term_logs: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::with_capacity(120)));

        let logs_ref = Arc::clone(&logs);
        let proxy_log = proxy.clone();
        let log_fn: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |msg: &str| {
            let now = chrono::Local::now().format("%H:%M:%S");
            {
                let mut q = logs_ref.lock().unwrap();
                q.push_back(format!("[{now}] {msg}"));
                while q.len() > 250 {
                    q.pop_front();
                }
            }
            let _ = proxy_log.send_event(AppEvent::Tick);
        });

        let term_ref = Arc::clone(&term_logs);
        let proxy_term = proxy.clone();
        let term_fn: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |block: &str| {
            {
                let mut q = term_ref.lock().unwrap();
                q.push_back(block.to_string());
                while q.len() > 120 {
                    q.pop_front();
                }
            }
            let _ = proxy_term.send_event(AppEvent::Tick);
        });

        let proxy_appr = proxy;
        let approval_notify_fn: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let _ = proxy_appr.send_event(AppEvent::ApprovalNeeded);
        });

        let mcp = McpServerController::new(Arc::clone(&log_fn)).expect("Tokio runtime init failed");
        let frpc = FrpcManager::new(log_fn);

        let mut ctrl = Self {
            data_dir,
            shared_cfg,
            shared_tokens,
            approvals,
            approval_notify_fn,
            credentials,
            mcp,
            frpc,
            logs,
            term_logs,
            term_fn,
            discovered_skills,
            api_token,
            auto_stop_deadline: None,
            next_remind_at: None,
            toast_msg: None,
            toast_seq: 0,
            last_tray_color: None,
            window_visible: true,
        };

        if !cfg.project_dir.trim().is_empty() {
            ctrl.start_all();
        } else {
            ctrl.push_log("[系统] 请先选择一个本地项目文件夹，然后点击「启动全部服务」。");
        }
        ctrl
    }

    fn push_log(&self, msg: &str) {
        let now = chrono::Local::now().format("%H:%M:%S");
        let mut q = self.logs.lock().unwrap();
        q.push_back(format!("[{now}] {msg}"));
        while q.len() > 250 {
            q.pop_front();
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast_seq += 1;
        self.toast_msg = Some((msg.into(), is_err));
    }

    fn persist_config(&mut self, cfg: AppConfig) {
        *self.shared_cfg.write().unwrap() = cfg.clone();
        if let Err(e) = save_config(&self.data_dir, &cfg) {
            self.set_toast(format!("保存配置失败：{e}"), true);
        }
    }

    fn reset_timers(&mut self) {
        let cfg = self.shared_cfg.read().unwrap().clone();
        let now = Instant::now();
        self.auto_stop_deadline = if cfg.auto_stop_minutes > 0 {
            Some(now + Duration::from_secs(cfg.auto_stop_minutes as u64 * 60))
        } else {
            None
        };
        self.next_remind_at = if cfg.remind_minutes > 0 {
            Some(now + Duration::from_secs(cfg.remind_minutes as u64 * 60))
        } else {
            None
        };
    }

    fn start_all(&mut self) {
        let cfg = self.shared_cfg.read().unwrap().clone();
        match self.mcp.start(
            self.data_dir.clone(),
            Arc::clone(&self.shared_cfg),
            Arc::clone(&self.shared_tokens),
            Arc::clone(&self.approvals),
            Arc::clone(&self.term_fn),
            Arc::clone(&self.approval_notify_fn),
        ) {
            Ok(()) => {
                self.reset_timers();
                if cfg.frpc.enabled && cfg.frpc.auto_start_with_mcp {
                    if let Err(e) = self.frpc.start(&cfg.frpc, cfg.port, &self.data_dir) {
                        self.set_toast(e, true);
                        return;
                    }
                }
                self.set_toast("MCP 与隧道服务已启动", false);
            }
            Err(e) => {
                self.set_toast(e, true);
            }
        }
    }

    fn stop_all(&mut self) {
        self.mcp.stop();
        self.frpc.stop();
        self.auto_stop_deadline = None;
        self.next_remind_at = None;
        self.set_toast("全部服务已停止", false);
    }

    fn pick_project_folder(&mut self) {
        let current = self.shared_cfg.read().unwrap().project_dir.clone();
        let mut dlg = rfd::FileDialog::new().set_title("选择要绑定给 MCP 的本地项目目录");
        if !current.is_empty() {
            let p = PathBuf::from(&current);
            if p.is_dir() {
                dlg = dlg.set_directory(p);
            }
        }
        if let Some(folder) = dlg.pick_folder() {
            let dir_str = folder.to_string_lossy().to_string();
            self.apply_project_dir(&dir_str);
        }
    }

    fn apply_project_dir(&mut self, dir_str: &str) {
        let relax = self.shared_cfg.read().unwrap().relax_directory_limits;
        match validate_project_directory(dir_str, &self.data_dir, relax) {
            Ok(canon) => {
                let mut cfg = self.shared_cfg.read().unwrap().clone();
                cfg.project_dir = canon.to_string_lossy().to_string();
                self.persist_config(cfg);
                if matches!(self.mcp.get_status(), McpStatus::Running) {
                    if let Err(e) = self.mcp.start(
                        self.data_dir.clone(),
                        Arc::clone(&self.shared_cfg),
                        Arc::clone(&self.shared_tokens),
                        Arc::clone(&self.approvals),
                        Arc::clone(&self.term_fn),
                        Arc::clone(&self.approval_notify_fn),
                    ) {
                        self.set_toast(e, true);
                    } else {
                        self.set_toast("已切换项目目录并热重启 MCP", false);
                    }
                } else {
                    self.set_toast("已选定项目目录", false);
                }
            }
            Err(reason) => {
                self.set_toast(reason, true);
            }
        }
    }

    fn pick_frpc_exe(&mut self) {
        if let Some(file) = rfd::FileDialog::new()
            .set_title("选择 frpc.exe")
            .add_filter("Executable", &["exe"])
            .pick_file()
        {
            let mut cfg = self.shared_cfg.read().unwrap().clone();
            cfg.frpc.frpc_path = file.to_string_lossy().to_string();
            self.persist_config(cfg);
            self.set_toast("已更新 frpc.exe 路径", false);
        }
    }

    fn copy_text(&mut self, text: &str, label: &str) {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if cb.set_text(text.to_string()).is_ok() {
                if !label.is_empty() {
                    self.set_toast(format!("已复制 {label}"), false);
                }
                return;
            }
        }
        self.set_toast("复制失败", true);
    }

    fn check_timers_and_tray(&mut self, tray: Option<&TrayIcon>) {
        let now = Instant::now();
        if matches!(self.mcp.get_status(), McpStatus::Running) {
            if let Some(dl) = self.auto_stop_deadline {
                if now >= dl {
                    self.push_log("[定时] 已达到自动停服时长，正在关闭服务...");
                    self.stop_all();
                }
            }
            if let Some(remind_at) = self.next_remind_at {
                if now >= remind_at {
                    let cfg = self.shared_cfg.read().unwrap().clone();
                    self.push_log(&format!("[提醒] MCP 仍在运行，当前目录：{}", cfg.project_dir));
                    self.next_remind_at = Some(now + Duration::from_secs(cfg.remind_minutes as u64 * 60));
                }
            }
        }

        let frpc_enabled = self.shared_cfg.read().unwrap().frpc.enabled;
        let rgb = match (&self.mcp.get_status(), &self.frpc.get_status(), frpc_enabled) {
            (McpStatus::Error(_), _, _) | (_, TunnelStatus::Error(_), true) => (239, 68, 68),
            (McpStatus::Running, TunnelStatus::Connected, true)
            | (McpStatus::Running, _, false) => (16, 185, 129),
            (McpStatus::Starting, _, _) | (McpStatus::Running, TunnelStatus::Starting, true) => (245, 158, 11),
            _ => (142, 142, 147),
        };
        if self.last_tray_color != Some(rgb) {
            self.last_tray_color = Some(rgb);
            if let Some(t) = tray {
                let _ = t.set_icon(Some(make_tray_icon(rgb)));
            }
        }
    }

    fn build_snapshot(&self) -> Value {
        let cfg = self.shared_cfg.read().unwrap().clone();
        let mcp_st = self.mcp.get_status();
        let frp_st = self.frpc.get_status();

        let (mcp_running, mcp_label, mcp_dot) = match &mcp_st {
            McpStatus::Running => (true, "运行中", "green"),
            McpStatus::Starting => (false, "启动中", "orange"),
            McpStatus::Error(_) => (false, "异常", "red"),
            McpStatus::Stopped => (false, "已停止", ""),
        };

        let (frpc_label, frpc_dot) = if !cfg.frpc.enabled {
            ("已禁用", "")
        } else {
            match &frp_st {
                TunnelStatus::Connected => ("已连接", "green"),
                TunnelStatus::Starting => ("连接中", "orange"),
                TunnelStatus::Error(_) => ("异常", "red"),
                TunnelStatus::Stopped => ("已停止", ""),
            }
        };

        let countdown_text = if cfg.auto_stop_minutes == 0 {
            "关闭".to_string()
        } else if mcp_running {
            if let Some(dl) = self.auto_stop_deadline {
                let secs = dl.saturating_duration_since(Instant::now()).as_secs();
                format!("{:02}:{:02}", secs / 60, secs % 60)
            } else {
                format!("{}m", cfg.auto_stop_minutes)
            }
        } else {
            format!("{}m", cfg.auto_stop_minutes)
        };

        let enabled_count = ALL_TOOLS
            .iter()
            .filter(|(name, _, _)| !cfg.disabled_tools.contains(*name))
            .count();

        let tools_meta: Vec<Value> = ALL_TOOLS
            .iter()
            .map(|(name, desc, cat)| json!({ "name": name, "desc": desc, "cat": cat }))
            .collect();

        let logs_text = {
            let q = self.logs.lock().unwrap();
            q.iter().cloned().collect::<Vec<_>>().join("\n")
        };

        let term_text = {
            let q = self.term_logs.lock().unwrap();
            q.iter().cloned().collect::<Vec<_>>().join("\n")
        };

        let (toast_msg, toast_err) = self
            .toast_msg
            .as_ref()
            .map(|(m, e)| (m.clone(), *e))
            .unwrap_or_default();

        let skills_meta: Vec<Value> = self
            .discovered_skills
            .iter()
            .map(|s| {
                json!({
                    "name": s.name,
                    "description": s.description,
                    "skillDir": s.skill_dir,
                    "sourceRoot": s.source_root,
                    "scriptCount": s.script_count,
                    "enabled": !cfg.disabled_skills.contains(&s.name),
                })
            })
            .collect();
        let enabled_skills_count = self
            .discovered_skills
            .iter()
            .filter(|s| !cfg.disabled_skills.contains(&s.name))
            .count();

        let now_ms = crate::oauth::now_ms();
        let active_tokens_count = {
            let st = self.shared_tokens.lock().unwrap();
            st.access_tokens.values().filter(|r| r.expires_at > now_ms).count()
        };
        let pending_approvals: Vec<Value> = {
            let q = self.approvals.lock().unwrap();
            q.iter()
                .map(|(info, _)| {
                    let rem_ms = (info.created_at_ms + info.timeout_ms - now_ms).max(0);
                    json!({
                        "id": info.id,
                        "toolName": info.tool_name,
                        "toolDesc": info.tool_desc,
                        "summary": info.summary,
                        "remainingSecs": (rem_ms + 999) / 1000,
                    })
                })
                .collect()
        };

        json!({
            "config": cfg,
            "credentials": self.credentials,
            "apiToken": self.api_token,
            "activeTokensCount": active_tokens_count,
            "pendingApprovals": pending_approvals,
            "mcpUrl": format!("{}/mcp", cfg.public_url.trim_end_matches('/')),
            "mcpRunning": mcp_running,
            "mcpStatusLabel": mcp_label,
            "mcpDot": mcp_dot,
            "frpcStatusLabel": frpc_label,
            "frpcDot": frpc_dot,
            "countdownText": countdown_text,
            "enabledToolsCount": enabled_count,
            "allTools": tools_meta,
            "skillsList": skills_meta,
            "enabledSkillsCount": enabled_skills_count,
            "logsText": logs_text,
            "termText": term_text,
            "toastMsg": toast_msg,
            "toastErr": toast_err,
            "toastSeq": self.toast_seq,
        })
    }

    fn push_state(&self, webview: &WebView) {
        if !self.window_visible {
            return;
        }
        let snap = self.build_snapshot();
        if let Ok(json_str) = serde_json::to_string(&snap) {
            let _ = webview.evaluate_script(&format!(
                "window.__onRustState && window.__onRustState({json_str});"
            ));
        }
    }
}

pub fn run_app(data_dir: PathBuf) {
    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title("ZaoMa MCP Bridge")
        .with_window_icon(make_window_icon())
        .with_inner_size(LogicalSize::new(960.0, 670.0))
        .with_min_inner_size(LogicalSize::new(800.0, 560.0))
        .build(&event_loop)
        .expect("Failed to create window");

    let proxy_proto = proxy.clone();
    let proxy_ipc = proxy.clone();
    let webview = WebViewBuilder::new()
        .with_custom_protocol("app".into(), move |_webview_id, req| {
            let path = req.uri().path();
            if req.method() == "POST" && path == "/api" {
                if let Ok(body_str) = String::from_utf8(req.body().clone()) {
                    let _ = proxy_proto.send_event(AppEvent::Ipc(body_str));
                }
                return wry::http::Response::builder()
                    .status(200)
                    .header("Content-Type", "application/json; charset=utf-8")
                    .header("Cache-Control", "no-store")
                    .body(std::borrow::Cow::Borrowed(br#"{"ok":true}"#.as_slice()))
                    .unwrap();
            }
            wry::http::Response::builder()
                .status(200)
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Cache-Control", "no-store")
                .body(std::borrow::Cow::Borrowed(UI_HTML.as_bytes()))
                .unwrap()
        })
        .with_url("app://localhost/")
        .with_ipc_handler(move |req| {
            let _ = proxy_ipc.send_event(AppEvent::Ipc(req.body().clone()));
        })
        .build(&window)
        .expect("Failed to create WebView2");

    let tray = build_tray(&proxy);
    let mut ctrl = AppController::new(data_dir, proxy.clone());
    let proxy_cmd = proxy.clone();

    // 1s background timer thread
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        if proxy.send_event(AppEvent::Tick).is_err() {
            break;
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::UserEvent(AppEvent::Tray(ev)) => {
                if matches!(
                    ev,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        ..
                    } | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    }
                ) {
                    show_window(&window, &mut ctrl, &webview);
                }
            }
            Event::UserEvent(AppEvent::Menu(ev)) => {
                match ev.id.0.as_str() {
                    "show" => show_window(&window, &mut ctrl, &webview),
                    "switch" => {
                        show_window(&window, &mut ctrl, &webview);
                        ctrl.pick_project_folder();
                        ctrl.push_state(&webview);
                    }
                    "start" => {
                        ctrl.start_all();
                        ctrl.push_state(&webview);
                    }
                    "stop" => {
                        ctrl.stop_all();
                        ctrl.push_state(&webview);
                    }
                    "copy_url" => {
                        let url = format!("{}/mcp", ctrl.shared_cfg.read().unwrap().public_url.trim_end_matches('/'));
                        ctrl.copy_text(&url, "MCP 网址");
                        ctrl.push_state(&webview);
                    }
                    "copy_pwd" => {
                        let pwd = ctrl.credentials.login_password.clone();
                        ctrl.copy_text(&pwd, "登录密码");
                        ctrl.push_state(&webview);
                    }
                    "quit" => {
                        ctrl.stop_all();
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                }
            }
            Event::UserEvent(AppEvent::Ipc(raw)) => {
                if let Ok(msg) = serde_json::from_str::<IpcMessage>(&raw) {
                    match msg.action.as_str() {
                        "init" => ctrl.push_state(&webview),
                        "start_all" => {
                            ctrl.start_all();
                            ctrl.push_state(&webview);
                        }
                        "stop_all" => {
                            ctrl.stop_all();
                            ctrl.push_state(&webview);
                        }
                        "pick_project" => {
                            ctrl.pick_project_folder();
                            ctrl.push_state(&webview);
                        }
                        "set_project_dir" => {
                            if let Some(p) = msg.path {
                                ctrl.apply_project_dir(&p);
                            }
                            ctrl.push_state(&webview);
                        }
                        "pick_frpc" => {
                            ctrl.pick_frpc_exe();
                            ctrl.push_state(&webview);
                        }
                        "save_config" => {
                            if let Some(cfg) = msg.config {
                                ctrl.persist_config(cfg);
                                ctrl.reset_timers();
                                ctrl.set_toast("配置已保存", false);
                            }
                            ctrl.push_state(&webview);
                        }
                        "save_and_restart_tunnel" => {
                            if let Some(cfg) = msg.config {
                                let port = cfg.port;
                                let frpc_cfg = cfg.frpc.clone();
                                ctrl.persist_config(cfg);
                                if let Err(e) = ctrl.frpc.start(&frpc_cfg, port, &ctrl.data_dir) {
                                    ctrl.set_toast(e, true);
                                } else {
                                    ctrl.set_toast("隧道配置已保存并重启", false);
                                }
                            }
                            ctrl.push_state(&webview);
                        }
                        "stop_frpc" => {
                            ctrl.frpc.stop();
                            ctrl.set_toast("frpc 隧道已停止", false);
                            ctrl.push_state(&webview);
                        }
                        "toggle_tool" => {
                            if let (Some(name), Some(enabled)) = (msg.name, msg.enabled) {
                                let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                                if enabled {
                                    cfg.disabled_tools.remove(&name);
                                } else {
                                    cfg.disabled_tools.insert(name);
                                }
                                ctrl.persist_config(cfg);
                            }
                            ctrl.push_state(&webview);
                        }
                        "set_tools_preset" => {
                            let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                            match msg.preset.as_deref() {
                                Some("all") => cfg.disabled_tools.clear(),
                                Some("safe") => {
                                    for (name, _, cat) in ALL_TOOLS {
                                        if matches!(*cat, "终端" | "高危" | "系统") {
                                            cfg.disabled_tools.insert((*name).to_string());
                                        } else {
                                            cfg.disabled_tools.remove(*name);
                                        }
                                    }
                                }
                                Some("readonly") => {
                                    for (name, _, cat) in ALL_TOOLS {
                                        if *cat != "只读" {
                                            cfg.disabled_tools.insert((*name).to_string());
                                        } else {
                                            cfg.disabled_tools.remove(*name);
                                        }
                                    }
                                }
                                _ => {}
                            }
                            ctrl.persist_config(cfg);
                            ctrl.set_toast("工具权限已更新", false);
                            ctrl.push_state(&webview);
                        }
                        "clear_term" => {
                            ctrl.term_logs.lock().unwrap().clear();
                            ctrl.push_state(&webview);
                        }
                        "regen_api_token" => {
                            ctrl.api_token = ensure_api_token(&ctrl.data_dir, &ctrl.shared_tokens, true);
                            ctrl.set_toast("已重新生成直连 API Token（立即生效）", false);
                            ctrl.push_state(&webview);
                        }
                        "revoke_all_tokens" => {
                            {
                                let mut st = ctrl.shared_tokens.lock().unwrap();
                                st.access_tokens.clear();
                                st.refresh_tokens.clear();
                                let _ = save_token_store(&ctrl.data_dir, &st);
                            }
                            ctrl.api_token.clear();
                            ctrl.push_log("[安全] 已一键吊销全部外部客户端授权 Token，远端连接已失效！");
                            ctrl.set_toast("已吊销全部外部授权 Token", false);
                            ctrl.push_state(&webview);
                        }
                        "approve_action" => {
                            if let (Some(id), Some(allow)) = (msg.id, msg.allow) {
                                let found = {
                                    let mut q = ctrl.approvals.lock().unwrap();
                                    if let Some(pos) = q.iter().position(|(info, _)| info.id == id) {
                                        q.remove(pos)
                                    } else {
                                        None
                                    }
                                };
                                if let Some((_info, tx)) = found {
                                    let _ = tx.send(allow);
                                }
                            }
                            ctrl.push_state(&webview);
                        }
                        "apply_recommended_safe" => {
                            let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                            cfg.relax_directory_limits = false;
                            cfg.allow_hidden_files = false;
                            cfg.approval_mode = "high_risk".to_string();
                            for (name, _, cat) in ALL_TOOLS {
                                if matches!(*cat, "终端" | "高危" | "系统") {
                                    cfg.disabled_tools.insert((*name).to_string());
                                } else {
                                    cfg.disabled_tools.remove(*name);
                                }
                            }
                            ctrl.persist_config(cfg);
                            ctrl.set_toast("已切换为推荐安全模式（锁定目录 + 关闭终端/SSH）", false);
                            ctrl.push_state(&webview);
                        }
                        "refresh_skills" => {
                            let cfg = ctrl.shared_cfg.read().unwrap().clone();
                            ctrl.discovered_skills = crate::skills::discover_local_skills(&cfg);
                            ctrl.set_toast(format!("已刷新 {} 个本地技能", ctrl.discovered_skills.len()), false);
                            ctrl.push_state(&webview);
                        }
                        "toggle_skill" => {
                            if let (Some(name), Some(enabled)) = (msg.name, msg.enabled) {
                                let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                                if enabled {
                                    cfg.disabled_skills.remove(&name);
                                } else {
                                    cfg.disabled_skills.insert(name);
                                }
                                ctrl.persist_config(cfg);
                            }
                            ctrl.push_state(&webview);
                        }
                        "set_skills_preset" => {
                            let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                            match msg.preset.as_deref() {
                                Some("all") => cfg.disabled_skills.clear(),
                                Some("none") => {
                                    for s in &ctrl.discovered_skills {
                                        cfg.disabled_skills.insert(s.name.clone());
                                    }
                                }
                                _ => {}
                            }
                            ctrl.persist_config(cfg);
                            ctrl.set_toast("本地技能权限已更新", false);
                            ctrl.push_state(&webview);
                        }
                        "add_skill_dir" => {
                            if let Some(p) = msg.path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                                if std::path::Path::new(&p).is_dir() {
                                    let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                                    if !cfg.skill_dirs.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                        cfg.skill_dirs.push(p);
                                        ctrl.persist_config(cfg.clone());
                                    }
                                    ctrl.discovered_skills = crate::skills::discover_local_skills(&cfg);
                                    ctrl.set_toast("已添加技能扫描目录", false);
                                } else {
                                    ctrl.set_toast("目录不存在", true);
                                }
                            }
                            ctrl.push_state(&webview);
                        }
                        "remove_skill_dir" => {
                            if let Some(p) = msg.path {
                                let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                                cfg.skill_dirs.retain(|x| !x.eq_ignore_ascii_case(&p));
                                ctrl.persist_config(cfg.clone());
                                ctrl.discovered_skills = crate::skills::discover_local_skills(&cfg);
                                ctrl.set_toast("已移除技能扫描目录", false);
                            }
                            ctrl.push_state(&webview);
                        }
                        "pick_skill_dir" => {
                            if let Some(folder) = rfd::FileDialog::new().set_title("选择本地技能扫描目录").pick_folder() {
                                let p = folder.to_string_lossy().to_string();
                                let mut cfg = ctrl.shared_cfg.read().unwrap().clone();
                                if !cfg.skill_dirs.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                    cfg.skill_dirs.push(p);
                                    ctrl.persist_config(cfg.clone());
                                }
                                ctrl.discovered_skills = crate::skills::discover_local_skills(&cfg);
                                ctrl.set_toast("已添加技能扫描目录", false);
                            }
                            ctrl.push_state(&webview);
                        }
                        "run_term_cmd" => {
                            if let Some(cmd_text) = msg.command.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                                let shell = msg.shell.unwrap_or_else(|| "powershell".into());
                                let proj = ctrl.shared_cfg.read().unwrap().project_dir.clone();
                                let cwd = if !proj.is_empty() && std::path::Path::new(&proj).is_dir() {
                                    PathBuf::from(proj)
                                } else {
                                    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
                                };
                                let term_fn = Arc::clone(&ctrl.term_fn);
                                let px = proxy_cmd.clone();
                                std::thread::spawn(move || {
                                    let started = Instant::now();
                                    let res = crate::tools::execute_shell_sync(
                                        &shell,
                                        &cmd_text,
                                        &cwd,
                                        Duration::from_secs(30),
                                    );
                                    let ms = started.elapsed().as_millis();
                                    let ts = chrono::Local::now().format("%H:%M:%S");
                                    let block = match res {
                                        Ok((code, _, out, err)) => {
                                            let mut s = format!("[{ts}] [本地调试:{shell}] {}\n$ {cmd_text}\n[exit: {code} | {ms} ms]\n", cwd.display());
                                            if !out.trim().is_empty() {
                                                s.push_str(out.trim_end());
                                                s.push('\n');
                                            }
                                            if !err.trim().is_empty() {
                                                s.push_str("[stderr]\n");
                                                s.push_str(err.trim_end());
                                                s.push('\n');
                                            }
                                            s.push_str("────────────────────────────────────────");
                                            s
                                        }
                                        Err(e) => format!("[{ts}] [本地调试:{shell}] 失败: {e}\n────────────────────────────────────────"),
                                    };
                                    term_fn(&block);
                                    let _ = px.send_event(AppEvent::Tick);
                                });
                            }
                        }
                        "copy" => {
                            if let Some(t) = msg.text {
                                ctrl.copy_text(&t, "");
                            }
                        }
                        "clear_logs" => {
                            ctrl.logs.lock().unwrap().clear();
                            ctrl.push_state(&webview);
                        }
                        "hide_to_tray" => {
                            ctrl.window_visible = false;
                            window.set_visible(false);
                        }
                        _ => {}
                    }
                }
            }
            Event::UserEvent(AppEvent::ApprovalNeeded) => {
                show_window(&window, &mut ctrl, &webview);
            }
            Event::UserEvent(AppEvent::Tick) => {
                ctrl.check_timers_and_tray(tray.as_ref());
                ctrl.push_state(&webview);
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let min_to_tray = ctrl.shared_cfg.read().unwrap().minimize_to_tray_on_close;
                if min_to_tray {
                    ctrl.window_visible = false;
                    window.set_visible(false);
                } else {
                    ctrl.stop_all();
                    *control_flow = ControlFlow::Exit;
                }
            }
            _ => {}
        }
    });
}

fn show_window(window: &Window, ctrl: &mut AppController, webview: &WebView) {
    ctrl.window_visible = true;
    window.set_visible(true);
    window.set_minimized(false);
    window.set_focus();
    ctrl.push_state(webview);
}

fn build_tray(proxy: &EventLoopProxy<AppEvent>) -> Option<TrayIcon> {
    let menu = Menu::new();
    let _ = menu.append(&MenuItem::with_id("show", "打开控制面板", true, None));
    let _ = menu.append(&MenuItem::with_id("switch", "切换项目目录...", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("start", "启动 / 重启全部服务", true, None));
    let _ = menu.append(&MenuItem::with_id("stop", "停止全部服务", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("copy_url", "复制 MCP 网址", true, None));
    let _ = menu.append(&MenuItem::with_id("copy_pwd", "复制登录密码", true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("quit", "退出程序", true, None));

    let p1 = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |ev| {
        let _ = p1.send_event(AppEvent::Tray(ev));
    }));

    let p2 = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |ev| {
        let _ = p2.send_event(AppEvent::Menu(ev));
    })));

    TrayIconBuilder::new()
        .with_tooltip("ZaoMa MCP Bridge")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_icon(make_tray_icon((142, 142, 147)))
        .build()
        .ok()
}

fn dist_to_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len2 = dx * dx + dy * dy;
    let t = if len2 > 0.0 {
        (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let proj_x = ax + t * dx;
    let proj_y = ay + t * dy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

fn render_squircle_rgba(size: u32, status_dot: Option<(u8, u8, u8)>) -> Vec<u8> {
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let half = s * 0.5;
    let radius = s * 0.44;

    for y in 0..size {
        for x in 0..size {
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..3 {
                for sx in 0..3 {
                    let px = x as f32 + (sx as f32 + 0.5) / 3.0;
                    let py = y as f32 + (sy as f32 + 0.5) / 3.0;

                    let nx = ((px - half) / radius).abs();
                    let ny = ((py - half) / radius).abs();
                    let sq = nx.powf(4.6) + ny.powf(4.6);

                    let mut painted = false;
                    let mut r = 0.0f32;
                    let mut g = 0.0f32;
                    let mut b = 0.0f32;

                    if sq <= 1.0 {
                        painted = true;
                        let u = px / s;
                        let v = py / s;
                        let t = (u * 0.55 + v * 0.45).clamp(0.0, 1.0);
                        r = 37.0 * (1.0 - t) + 14.0 * t;
                        g = 99.0 * (1.0 - t) + 165.0 * t;
                        b = 235.0 * (1.0 - t) + 233.0 * t;

                        if v < 0.48 {
                            let sheen = (1.0 - v / 0.48) * 0.14;
                            r += (255.0 - r) * sheen;
                            g += (255.0 - g) * sheen;
                            b += (255.0 - b) * sheen;
                        }

                        let cx = (px - half) / s;
                        let cy = (py - half) / s;
                        let d_l = ((cx + 0.17).powi(2) + (cy - 0.07).powi(2)).sqrt();
                        let d_t = (cx.powi(2) + (cy + 0.15).powi(2)).sqrt();
                        let d_r = ((cx - 0.17).powi(2) + (cy - 0.07).powi(2)).sqrt();
                        let seg1 = dist_to_seg(cx, cy, -0.17, 0.07, 0.0, -0.15);
                        let seg2 = dist_to_seg(cx, cy, 0.0, -0.15, 0.17, 0.07);
                        let seg3 = dist_to_seg(cx, cy, -0.17, 0.07, 0.17, 0.07);
                        if d_l <= 0.068 || d_t <= 0.074 || d_r <= 0.068 || seg1 <= 0.028 || seg2 <= 0.028 || seg3 <= 0.024 {
                            r = 255.0;
                            g = 255.0;
                            b = 255.0;
                        }
                    }

                    if let Some((dr, dg, db)) = status_dot {
                        let d_dot = ((px - s * 0.78).powi(2) + (py - s * 0.78).powi(2)).sqrt();
                        if d_dot <= s * 0.18 {
                            painted = true;
                            if d_dot <= s * 0.13 {
                                r = dr as f32;
                                g = dg as f32;
                                b = db as f32;
                            } else {
                                r = 255.0;
                                g = 255.0;
                                b = 255.0;
                            }
                        }
                    }

                    if painted {
                        acc_r += r;
                        acc_g += g;
                        acc_b += b;
                        acc_a += 255.0;
                    }
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            let n = 9.0f32;
            rgba[idx] = (acc_r / n).round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = (acc_g / n).round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = (acc_b / n).round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (acc_a / n).round().clamp(0.0, 255.0) as u8;
        }
    }
    rgba
}

fn make_window_icon() -> Option<tao::window::Icon> {
    let size = 64u32;
    let rgba = render_squircle_rgba(size, None);
    tao::window::Icon::from_rgba(rgba, size, size).ok()
}

fn make_tray_icon(dot_rgb: (u8, u8, u8)) -> Icon {
    let size = 32u32;
    let rgba = render_squircle_rgba(size, Some(dot_rgb));
    Icon::from_rgba(rgba, size, size).expect("tray icon rgba")
}

fn ensure_api_token(data_dir: &PathBuf, shared_tokens: &Arc<Mutex<TokenStore>>, regenerate: bool) -> String {
    let mut store = shared_tokens.lock().unwrap();
    let now = crate::oauth::now_ms();
    if regenerate {
        store.access_tokens.retain(|_, rec| rec.client_id != "direct_api_token");
    } else if let Some((tok, _)) = store
        .access_tokens
        .iter()
        .find(|(_, rec)| rec.client_id == "direct_api_token" && rec.expires_at > now)
    {
        return tok.clone();
    }

    let tok = format!("zaoma_pat_{}", crate::config::random_base64url(24));
    store.access_tokens.insert(
        tok.clone(),
        crate::config::TokenRecord {
            client_id: "direct_api_token".to_string(),
            scope: "mcp:tools".to_string(),
            created_at: now,
            expires_at: now + crate::oauth::ACCESS_TOKEN_TTL_MS,
        },
    );
    let _ = crate::config::save_token_store(data_dir, &store);
    tok
}
