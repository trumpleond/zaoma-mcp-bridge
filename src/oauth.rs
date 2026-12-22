use crate::config::{
    random_base64url, random_hex, save_registered_clients, save_token_store, AppConfig,
    Credentials, RegisteredClient, TokenRecord, TokenStore,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const ACCESS_TOKEN_TTL_MS: i64 = 365 * 24 * 60 * 60 * 1000;
pub const REFRESH_TOKEN_TTL_MS: i64 = 730 * 24 * 60 * 60 * 1000;
pub const AUTH_CODE_TTL_MS: i64 = 5 * 60 * 1000;
pub const LOGIN_FORM_TTL_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormPayload {
    pub client_id: String,
    pub client_label: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub state: String,
    pub scope: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuthCodeEntry {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub expires_at: i64,
}

pub struct OAuthState {
    pub data_dir: PathBuf,
    pub public_base_url: String,
    pub project_dir: String,
    pub config: Arc<RwLock<AppConfig>>,
    pub credentials: Credentials,
    pub registered_clients: Mutex<HashMap<String, RegisteredClient>>,
    pub token_store: Arc<Mutex<TokenStore>>,
    pub auth_codes: Mutex<HashMap<String, AuthCodeEntry>>,
    pub failed_login: Mutex<(u32, i64)>,
    pub log_fn: Arc<dyn Fn(&str) + Send + Sync>,
}

impl OAuthState {
    pub fn log(&self, msg: &str) {
        (self.log_fn)(msg);
    }

    pub fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(h) = auth_header else { return false };
        let Some(token) = h.strip_prefix("Bearer ").map(str::trim) else {
            return false;
        };
        if token.is_empty() {
            return false;
        }
        let now = now_ms();
        let mut store = self.token_store.lock().unwrap();
        if !store.access_tokens.contains_key(token) {
            let disk = crate::config::load_token_store(&self.data_dir);
            if disk.access_tokens.contains_key(token) {
                *store = disk;
            }
        }
        if let Some(rec) = store.access_tokens.get(token) {
            if rec.expires_at > now {
                return true;
            }
            store.access_tokens.remove(token);
            let _ = save_token_store(&self.data_dir, &store);
        }
        false
    }

    fn find_client(&self, client_id: &str) -> Option<(String, Option<String>, Option<Vec<String>>, bool)> {
        if client_id == self.credentials.client_id {
            return Some((
                self.credentials.client_id.clone(),
                Some(self.credentials.client_secret.clone()),
                None,
                true,
            ));
        }
        let clients = self.registered_clients.lock().unwrap();
        clients.get(client_id).map(|c| {
            (
                c.client_name.clone(),
                c.client_secret.clone(),
                Some(c.redirect_uris.clone()),
                false,
            )
        })
    }

    fn sign_form_token(&self, payload: &FormPayload) -> Result<String, String> {
        let raw = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        let data = URL_SAFE_NO_PAD.encode(raw);
        let mut mac = HmacSha256::new_from_slice(self.credentials.client_secret.as_bytes())
            .map_err(|e| e.to_string())?;
        mac.update(data.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{data}.{sig}"))
    }

    fn verify_form_token(&self, token: &str) -> Option<FormPayload> {
        let (data, sig) = token.split_once('.')?;
        let mut mac = HmacSha256::new_from_slice(self.credentials.client_secret.as_bytes()).ok()?;
        mac.update(data.as_bytes());
        let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        if !safe_equal(sig, &expected) {
            return None;
        }
        let decoded = URL_SAFE_NO_PAD.decode(data).ok()?;
        let payload: FormPayload = serde_json::from_slice(&decoded).ok()?;
        if payload.expires_at <= now_ms() {
            return None;
        }
        Some(payload)
    }
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn safe_equal(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_redirect_uri(uri_str: &str) -> bool {
    let Ok(u) = Url::parse(uri_str) else {
        return false;
    };
    if u.scheme() == "https" {
        return true;
    }
    u.scheme() == "http" && matches!(u.host_str(), Some("localhost") | Some("127.0.0.1"))
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_login_html(nonce: &str, client_label: &str, project_dir: &str, error_msg: &str) -> String {
    let err_html = if error_msg.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="err">{}</div>"#, escape_html(error_msg))
    };
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ZaoMa MCP Bridge 授权登录</title>
<style>
  body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#090d16; color:#e5e7eb; font-family:system-ui,-apple-system,Segoe UI,sans-serif; padding:20px; box-sizing:border-box; }}
  .card {{ width:100%; max-width:410px; background:#111827; border:1px solid #1f2937; border-radius:16px; padding:28px; box-shadow:0 20px 50px rgba(0,0,0,.55); }}
  .badge {{ display:inline-block; font-size:12px; color:#60a5fa; background:rgba(59,130,246,.12); border:1px solid rgba(59,130,246,.28); padding:3px 10px; border-radius:999px; margin-bottom:12px; }}
  h1 {{ margin:0 0 8px; font-size:20px; font-weight:600; color:#f9fafb; }}
  .meta {{ font-size:13px; color:#9ca3af; margin-bottom:18px; line-height:1.6; word-break:break-all; }}
  label {{ display:block; font-size:13px; color:#d1d5db; margin-bottom:6px; }}
  input[type=password] {{ width:100%; padding:11px 12px; border-radius:10px; border:1px solid #374151; background:#0b1120; color:#f9fafb; font-size:14px; box-sizing:border-box; outline:none; }}
  input[type=password]:focus {{ border-color:#3b82f6; }}
  .err {{ margin-top:10px; color:#f87171; font-size:13px; }}
  button {{ margin-top:16px; width:100%; padding:11px; border:0; border-radius:10px; background:#2563eb; color:#fff; font-size:15px; font-weight:600; cursor:pointer; }}
  button:hover {{ background:#1d4ed8; }}
</style>
</head>
<body>
<div class="card">
  <span class="badge">OAuth 2.1 · PKCE</span>
  <h1>授权连接到本地项目</h1>
  <div class="meta">
    客户端：{}<br/>
    当前绑定目录：<code>{}</code>
  </div>
  <form method="POST" action="/oauth/authorize">
    <input type="hidden" name="nonce" value="{}" />
    <label for="pwd">输入 LOGIN_PASSWORD</label>
    <input id="pwd" name="password" type="password" autocomplete="current-password" required autofocus />
    {}
    <button type="submit">确认授权</button>
  </form>
</div>
</body>
</html>"#,
        escape_html(client_label),
        escape_html(project_dir),
        escape_html(nonce),
        err_html
    )
}

pub async fn protected_resource_metadata(State(st): State<Arc<OAuthState>>) -> Json<Value> {
    Json(json!({
        "resource": format!("{}/mcp", st.public_base_url),
        "authorization_servers": [st.public_base_url],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:tools"],
    }))
}

pub async fn authorization_server_metadata(State(st): State<Arc<OAuthState>>) -> Json<Value> {
    Json(json!({
        "issuer": st.public_base_url,
        "authorization_endpoint": format!("{}/oauth/authorize", st.public_base_url),
        "token_endpoint": format!("{}/oauth/token", st.public_base_url),
        "registration_endpoint": format!("{}/register", st.public_base_url),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
        "scopes_supported": ["mcp:tools"],
    }))
}

pub async fn register_client(State(st): State<Arc<OAuthState>>, body: Bytes) -> Response {
    if st.config.read().unwrap().lock_new_authorizations {
        st.log("[安全] 已拒绝新的客户端注册请求（已锁定新授权）");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "registration_locked", "error_description": "Client registration is locked by desktop owner" })),
        )
            .into_response();
    }
    let Ok(val) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_client_metadata", "error_description": "Invalid JSON body" })),
        )
            .into_response();
    };
    let redirect_uris: Vec<String> = val
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() || !redirect_uris.iter().all(|u| is_valid_redirect_uri(u)) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uris must be a non-empty array of valid https or localhost URLs"
            })),
        )
            .into_response();
    }

    let auth_method = val
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("client_secret_post")
        .to_string();
    let client_name = val
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("MCP Client")
        .to_string();
    let client_id = format!("dyn_{}", random_hex(12));
    let client_secret = if auth_method != "none" {
        Some(random_base64url(24))
    } else {
        None
    };

    let record = RegisteredClient {
        client_id: client_id.clone(),
        client_id_issued_at: now_ms() / 1000,
        redirect_uris,
        client_name: client_name.clone(),
        token_endpoint_auth_method: auth_method,
        grant_types: vec!["authorization_code".to_string(), "refresh_token".to_string()],
        response_types: vec!["code".to_string()],
        client_secret,
        client_secret_expires_at: if val.get("token_endpoint_auth_method").and_then(|v| v.as_str()) == Some("none") {
            None
        } else {
            Some(0)
        },
    };

    {
        let mut clients = st.registered_clients.lock().unwrap();
        clients.insert(client_id.clone(), record.clone());
        let _ = save_registered_clients(&st.data_dir, &clients);
    }
    st.log(&format!("OAuth 动态注册客户端：{client_name} ({client_id})"));
    (StatusCode::CREATED, Json(record)).into_response()
}

pub async fn authorize_get(
    State(st): State<Arc<OAuthState>>,
    axum::extract::RawQuery(raw_q): axum::extract::RawQuery,
) -> Response {
    if st.config.read().unwrap().lock_new_authorizations {
        return (StatusCode::FORBIDDEN, "New OAuth authorizations are locked by desktop owner.").into_response();
    }
    let params: HashMap<String, String> = url::form_urlencoded::parse(raw_q.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    let response_type = params.get("response_type").map(String::as_str).unwrap_or("");
    let code_challenge = params.get("code_challenge").map(String::as_str).unwrap_or("");
    let code_challenge_method = params.get("code_challenge_method").map(String::as_str).unwrap_or("");
    let state = params.get("state").cloned().unwrap_or_default();
    let scope = params
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "mcp:tools".to_string());

    let Some((client_label, client_secret, allowed_redirects, is_static)) = st.find_client(client_id) else {
        return (StatusCode::BAD_REQUEST, "Unknown client_id").into_response();
    };
    if !is_valid_redirect_uri(redirect_uri) {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    }
    if !is_static {
        if let Some(list) = allowed_redirects {
            if !list.iter().any(|u| u == redirect_uri) {
                return (StatusCode::BAD_REQUEST, "redirect_uri mismatch for registered client").into_response();
            }
        }
    }
    if response_type != "code" {
        return (StatusCode::BAD_REQUEST, "Unsupported response_type (expected code)").into_response();
    }
    if !code_challenge.is_empty() && code_challenge_method != "S256" {
        return (StatusCode::BAD_REQUEST, "Unsupported code_challenge_method (expected S256)").into_response();
    }
    if code_challenge.is_empty() && client_secret.is_none() {
        return (StatusCode::BAD_REQUEST, "PKCE S256 code_challenge is required for public clients").into_response();
    }

    let payload = FormPayload {
        client_id: client_id.to_string(),
        client_label: client_label.clone(),
        redirect_uri: redirect_uri.to_string(),
        code_challenge: code_challenge.to_string(),
        state,
        scope,
        expires_at: now_ms() + LOGIN_FORM_TTL_MS,
    };

    let Ok(nonce) = st.sign_form_token(&payload) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign form token").into_response();
    };

    let html = render_login_html(&nonce, &client_label, &st.project_dir, "");
    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn authorize_post(State(st): State<Arc<OAuthState>>, body: Bytes) -> Response {
    if st.config.read().unwrap().lock_new_authorizations {
        return (StatusCode::FORBIDDEN, "New OAuth authorizations are locked by desktop owner.").into_response();
    }
    {
        let now = now_ms();
        let locked_until = st.failed_login.lock().unwrap().1;
        if locked_until > now {
            let mins = ((locked_until - now) / 60_000).max(1);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!("连续密码错误次数过多，授权登录已临时锁定，请约 {mins} 分钟后再试。"),
            )
                .into_response();
        }
    }
    let params: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let nonce = params.get("nonce").map(String::as_str).unwrap_or("");
    let password = params.get("password").map(String::as_str).unwrap_or("");

    let Some(form) = st.verify_form_token(nonce) else {
        return (
            StatusCode::BAD_REQUEST,
            "Authorization session expired. Please restart connection from Gemini.",
        )
            .into_response();
    };

    if !safe_equal(password, &st.credentials.login_password) {
        let locked_now = {
            let mut fl = st.failed_login.lock().unwrap();
            fl.0 += 1;
            if fl.0 >= 5 {
                fl.0 = 0;
                fl.1 = now_ms() + 15 * 60 * 1000;
                true
            } else {
                false
            }
        };
        if locked_now {
            st.log("[安全警报] 连续 5 次 LOGIN_PASSWORD 错误，已锁定 OAuth 登录 15 分钟！");
        } else {
            st.log("OAuth 授权失败：LOGIN_PASSWORD 错误");
        }
        let html = render_login_html(
            nonce,
            &form.client_label,
            &st.project_dir,
            if locked_now {
                "密码错误次数过多，OAuth 登录已锁定 15 分钟。"
            } else {
                "密码不正确，请核对主窗口中的 LOGIN_PASSWORD。"
            },
        );
        let mut resp = (StatusCode::UNAUTHORIZED, Html(html)).into_response();
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http:"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    *st.failed_login.lock().unwrap() = (0, 0);

    let code = random_base64url(24);
    {
        let mut codes = st.auth_codes.lock().unwrap();
        let now = now_ms();
        codes.retain(|_, v| v.expires_at > now);
        codes.insert(
            code.clone(),
            AuthCodeEntry {
                client_id: form.client_id.clone(),
                redirect_uri: form.redirect_uri.clone(),
                code_challenge: form.code_challenge.clone(),
                scope: form.scope.clone(),
                expires_at: now + AUTH_CODE_TTL_MS,
            },
        );
    }

    let Ok(mut target) = Url::parse(&form.redirect_uri) else {
        return (StatusCode::BAD_REQUEST, "Invalid redirect_uri").into_response();
    };
    {
        let mut qp = target.query_pairs_mut();
        qp.append_pair("code", &code);
        if !form.state.is_empty() {
            qp.append_pair("state", &form.state);
        }
    }

    st.log(&format!("OAuth 登录授权成功（{}），已跳转回 Gemini", form.client_label));
    Redirect::to(target.as_str()).into_response()
}

pub async fn token_endpoint(
    State(st): State<Arc<OAuthState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut params: HashMap<String, String> = if ct.contains("application/json") {
        serde_json::from_slice::<HashMap<String, Value>>(&body)
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| {
                let s = match v {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                (k, s)
            })
            .collect()
    } else {
        url::form_urlencoded::parse(&body).into_owned().collect()
    };

    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(b64) = auth.strip_prefix("Basic ") {
            if let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                if let Ok(decoded) = String::from_utf8(decoded_bytes) {
                    if let Some((cid, csec)) = decoded.split_once(':') {
                        params.insert("client_id".into(), url::form_urlencoded::parse(cid.as_bytes()).map(|(k, _)| k.into_owned()).next().unwrap_or_else(|| cid.to_string()));
                        params.insert("client_secret".into(), csec.to_string());
                    }
                }
            }
        }
    }

    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let client_secret = params.get("client_secret").cloned().unwrap_or_default();

    let Some((_, expected_secret, _, _)) = st.find_client(&client_id) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client", "error_description": "Unknown client" })),
        )
            .into_response();
    };
    if let Some(exp_sec) = expected_secret {
        if !safe_equal(&client_secret, &exp_sec) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid_client", "error_description": "Invalid client_secret" })),
            )
                .into_response();
        }
    }

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    if grant_type == "authorization_code" {
        let code = params.get("code").map(String::as_str).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
        let code_verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");

        let entry = {
            let mut codes = st.auth_codes.lock().unwrap();
            let now = now_ms();
            codes.retain(|_, v| v.expires_at > now);
            codes.remove(code)
        };

        let Some(entry) = entry else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant", "error_description": "Invalid or expired code" })),
            )
                .into_response();
        };
        if entry.client_id != client_id || entry.redirect_uri != redirect_uri {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant", "error_description": "Client or redirect_uri mismatch" })),
            )
                .into_response();
        }
        if !entry.code_challenge.is_empty() {
            let expected_ch = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
            if code_verifier.is_empty() || !safe_equal(&expected_ch, &entry.code_challenge) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant", "error_description": "PKCE verification failed" })),
                )
                    .into_response();
            }
        }

        let access_token = random_base64url(32);
        let refresh_token = random_base64url(32);
        let now = now_ms();
        {
            let mut store = st.token_store.lock().unwrap();
            store.access_tokens.retain(|_, v| v.expires_at > now);
            store.refresh_tokens.retain(|_, v| v.expires_at > now);
            store.access_tokens.insert(
                access_token.clone(),
                TokenRecord {
                    client_id: client_id.clone(),
                    scope: entry.scope.clone(),
                    created_at: now,
                    expires_at: now + ACCESS_TOKEN_TTL_MS,
                },
            );
            store.refresh_tokens.insert(
                refresh_token.clone(),
                TokenRecord {
                    client_id,
                    scope: entry.scope.clone(),
                    created_at: now,
                    expires_at: now + REFRESH_TOKEN_TTL_MS,
                },
            );
            let _ = save_token_store(&st.data_dir, &store);
        }
        st.log("已签发 365 天持久化 Access Token");
        return Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_MS / 1000,
            "refresh_token": refresh_token,
            "scope": entry.scope,
        }))
        .into_response();
    }

    if grant_type == "refresh_token" {
        let old_refresh = params.get("refresh_token").map(String::as_str).unwrap_or("");
        let now = now_ms();
        let mut store = st.token_store.lock().unwrap();
        store.access_tokens.retain(|_, v| v.expires_at > now);
        store.refresh_tokens.retain(|_, v| v.expires_at > now);
        let Some(old_entry) = store.refresh_tokens.remove(old_refresh) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant", "error_description": "Invalid or expired refresh_token" })),
            )
                .into_response();
        };
        if old_entry.client_id != client_id {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant", "error_description": "Client mismatch" })),
            )
                .into_response();
        }
        let access_token = random_base64url(32);
        let refresh_token = random_base64url(32);
        store.access_tokens.insert(
            access_token.clone(),
            TokenRecord {
                client_id: client_id.clone(),
                scope: old_entry.scope.clone(),
                created_at: now,
                expires_at: now + ACCESS_TOKEN_TTL_MS,
            },
        );
        store.refresh_tokens.insert(
            refresh_token.clone(),
            TokenRecord {
                client_id,
                scope: old_entry.scope.clone(),
                created_at: now,
                expires_at: now + REFRESH_TOKEN_TTL_MS,
            },
        );
        let _ = save_token_store(&st.data_dir, &store);
        return Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_MS / 1000,
            "refresh_token": refresh_token,
            "scope": old_entry.scope,
        }))
        .into_response();
    }

    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "unsupported_grant_type" })),
    )
        .into_response()
}
