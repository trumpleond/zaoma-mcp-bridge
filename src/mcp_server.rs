use crate::config::{
    load_or_create_credentials, load_registered_clients, AppConfig, TokenStore,
};
use crate::oauth::{
    authorization_server_metadata, authorize_get, authorize_post, protected_resource_metadata,
    register_client, token_endpoint, OAuthState,
};
use crate::sandbox::validate_project_directory;
use crate::tools::{
    handle_download, handle_preview, handle_upload_get, handle_upload_post, PendingApprovalQueue,
    ToolEngine,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpStatus {
    Stopped,
    Starting,
    Running,
    Error(String),
}

struct CombinedState {
    oauth: Arc<OAuthState>,
    tools: Arc<ToolEngine>,
}

pub struct McpServerController {
    pub status: Arc<Mutex<McpStatus>>,
    shutdown_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    runtime: tokio::runtime::Runtime,
    log_fn: Arc<dyn Fn(&str) + Send + Sync>,
}

impl McpServerController {
    pub fn new(log_fn: Arc<dyn Fn(&str) + Send + Sync>) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to create Tokio runtime: {e}"))?;
        Ok(Self {
            status: Arc::new(Mutex::new(McpStatus::Stopped)),
            shutdown_tx: Arc::new(Mutex::new(None)),
            runtime,
            log_fn,
        })
    }

    pub fn get_status(&self) -> McpStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
            (self.log_fn)("[MCP] 服务已停止");
        }
        *self.status.lock().unwrap() = McpStatus::Stopped;
    }

    pub fn start(
        &self,
        data_dir: PathBuf,
        shared_cfg: Arc<RwLock<AppConfig>>,
        token_store: Arc<Mutex<TokenStore>>,
        approvals: PendingApprovalQueue,
        term_fn: Arc<dyn Fn(&str) + Send + Sync>,
        approval_notify_fn: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), String> {
        self.stop();
        let cfg = shared_cfg.read().unwrap().clone();
        let root_canon = validate_project_directory(&cfg.project_dir, &data_dir, cfg.relax_directory_limits)?;
        let public_base_url = cfg.public_url.trim().trim_end_matches('/').to_string();
        let port = cfg.port;

        *self.status.lock().unwrap() = McpStatus::Starting;

        let credentials = load_or_create_credentials(&data_dir);
        let reg_clients = load_registered_clients(&data_dir);

        let oauth = Arc::new(OAuthState {
            data_dir: data_dir.clone(),
            public_base_url: public_base_url.clone(),
            project_dir: root_canon.to_string_lossy().to_string(),
            config: Arc::clone(&shared_cfg),
            credentials,
            registered_clients: Mutex::new(reg_clients),
            token_store,
            auth_codes: Mutex::new(Default::default()),
            failed_login: Mutex::new((0, 0)),
            log_fn: Arc::clone(&self.log_fn),
        });

        let tools = Arc::new(ToolEngine::new(
            root_canon.clone(),
            public_base_url.clone(),
            Arc::clone(&shared_cfg),
            approvals,
            Arc::clone(&self.log_fn),
            term_fn,
            approval_notify_fn,
        ));

        let combined = Arc::new(CombinedState { oauth: Arc::clone(&oauth), tools: Arc::clone(&tools) });

        let app = Router::new()
            .route("/.well-known/oauth-protected-resource", get(protected_resource_metadata))
            .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_metadata))
            .route("/.well-known/oauth-authorization-server", get(authorization_server_metadata))
            .route("/.well-known/openid-configuration", get(authorization_server_metadata))
            .route("/register", post(register_client))
            .route("/oauth/authorize", get(authorize_get).post(authorize_post))
            .route("/oauth/token", post(token_endpoint))
            .with_state(oauth)
            .merge(
                Router::new()
                    .route("/mcp-download/{token}", get(handle_download))
                    .route("/pv/{token}", get(handle_preview))
                    .route("/ul/{token}", get(handle_upload_get).post(handle_upload_post))
                    .with_state(tools),
            )
            .merge(
                Router::new()
                    .route("/mcp", get(mcp_get_405).post(mcp_post).options(mcp_options))
                    .with_state(combined),
            );

        let addr = format!("127.0.0.1:{port}");
        let listener = self
            .runtime
            .block_on(async { tokio::net::TcpListener::bind(&addr).await })
            .map_err(|e| {
                let msg = format!("端口 {port} 绑定失败：{e}");
                *self.status.lock().unwrap() = McpStatus::Error(msg.clone());
                msg
            })?;

        let (tx, rx) = oneshot::channel::<()>();
        *self.shutdown_tx.lock().unwrap() = Some(tx);
        *self.status.lock().unwrap() = McpStatus::Running;
        (self.log_fn)(&format!(
            "[MCP] 已启动 http://{addr}/mcp (公网：{public_base_url}/mcp，目录：{})",
            root_canon.display()
        ));

        let status_ref = Arc::clone(&self.status);
        let log_ref = Arc::clone(&self.log_fn);
        self.runtime.spawn(async move {
            let res = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
            if let Err(e) = res {
                let msg = format!("MCP 服务异常退出：{e}");
                *status_ref.lock().unwrap() = McpStatus::Error(msg.clone());
                (log_ref)(&msg);
            }
        });

        Ok(())
    }
}

impl Drop for McpServerController {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn mcp_options() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version"),
    );
    (StatusCode::NO_CONTENT, headers).into_response()
}

async fn mcp_get_405() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ALLOW, HeaderValue::from_static("POST"));
    (
        StatusCode::METHOD_NOT_ALLOWED,
        headers,
        Json(json!({ "error": "method_not_allowed", "message": "Use POST /mcp" })),
    )
        .into_response()
}

async fn mcp_post(
    State(st): State<Arc<CombinedState>>,
    headers: HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if method != Method::POST {
        return mcp_get_405().await;
    }

    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    if !st.oauth.verify_bearer(auth) {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            st.oauth.public_base_url
        )) {
            h.insert(header::WWW_AUTHENTICATE, v);
        }
        return (
            StatusCode::UNAUTHORIZED,
            h,
            Json(json!({ "error": "unauthorized", "message": "Valid Bearer token required" })),
        )
            .into_response();
    }

    let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": "Parse error" }, "id": null })),
        )
            .into_response();
    };

    if let Some(arr) = msg.as_array() {
        let tools = Arc::clone(&st.tools);
        let arr_owned = arr.clone();
        let responses = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for item in &arr_owned {
                if let Some(resp) = handle_jsonrpc_message(&tools, item) {
                    out.push(resp);
                }
            }
            out
        })
        .await
        .unwrap_or_default();
        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return Json(Value::Array(responses)).into_response();
    }

    let tools = Arc::clone(&st.tools);
    let resp_opt = tokio::task::spawn_blocking(move || handle_jsonrpc_message(&tools, &msg))
        .await
        .ok()
        .flatten();
    match resp_opt {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

fn handle_jsonrpc_message(tools: &ToolEngine, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications have no id
    if id.is_none() {
        return None;
    }

    let req_id = id.unwrap();
    let result = match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            Ok(json!({
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": { "listChanged": true }
                },
                "serverInfo": {
                    "name": "gemini-mcp-desktop",
                    "version": "1.0.0"
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools.list_tool_definitions() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            if name.is_empty() {
                Err((-32602, "Missing tool name".to_string()))
            } else {
                Ok(tools.call_tool(name, &args))
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": req_id, "result": res }),
        Err((code, message)) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": code, "message": message }
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use std::fs;

    #[test]
    fn mcp_tools_sandbox_and_patch_work() {
        let base = std::env::temp_dir().join(format!("gemini_mcp_test_{}", std::process::id()));
        let proj = base.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("dy.py"), "print('a')\r\n").unwrap();

        let mut base_cfg = AppConfig::default();
        base_cfg.approval_mode = "off".to_string();
        let cfg = Arc::new(RwLock::new(base_cfg));
        let logger: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(|_| {});
        let noop: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let engine = ToolEngine::new(
            crate::sandbox::strip_win_prefix(&fs::canonicalize(&proj).unwrap()),
            "https://mcp.example.com".into(),
            cfg.clone(),
            Arc::new(Mutex::new(Default::default())),
            logger.clone(),
            logger,
            noop,
        );
        let list = engine.list_tool_definitions();
        assert_eq!(list.len(), 25);

        // Traversal blocked
        let trav = engine.call_tool("read_project_file", &json!({ "filePath": "../secret.txt" }));
        assert_eq!(trav.get("isError").and_then(Value::as_bool), Some(true));

        // Hidden file write blocked
        let env_w = engine.call_tool("write_project_file", &json!({ "filePath": ".env", "content": "X=1" }));
        assert_eq!(env_w.get("isError").and_then(Value::as_bool), Some(true));

        // Root .py patch works and preserves CRLF
        let patch = engine.call_tool(
            "patch_project_file",
            &json!({ "filePath": "dy.py", "edits": [{ "oldText": "a", "newText": "b" }] }),
        );
        assert_ne!(patch.get("isError").and_then(Value::as_bool), Some(true));
        let updated = fs::read_to_string(proj.join("dy.py")).unwrap();
        assert_eq!(updated, "print('b')\r\n");

        // Disable tool works dynamically
        cfg.write().unwrap().disabled_tools.insert("delete_project_file".into());
        assert_eq!(engine.list_tool_definitions().len(), 24);
        let del = engine.call_tool("delete_project_file", &json!({ "filePath": "dy.py" }));
        assert_eq!(del.get("isError").and_then(Value::as_bool), Some(true));

        let _ = fs::remove_dir_all(&base);
    }
}
