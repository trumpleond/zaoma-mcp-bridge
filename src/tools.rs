use crate::config::{atomic_write_bytes, random_base64url, AppConfig};
use crate::oauth::now_ms;
use crate::sandbox::{
    has_hidden_segment, is_binary_bytes, is_binary_file, is_excluded_dir, normalize_rel_posix,
    resolve_cwd_for_shell, resolve_existing_path_cfg, resolve_writable_target, strip_win_prefix,
};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const MAX_WRITE_BYTES: usize = 512 * 1024;
const MAX_OVERWRITE_LINES: usize = 300;
const MAX_UPLOAD_BYTES: usize = 20 * 1024 * 1024;
const MAX_GIT_CHARS: usize = 60_000;
const MAX_CMD_CHARS: usize = 50_000;
const MAX_BG_LOG_LINES: usize = 1000;

#[derive(Clone)]
struct DownloadEntry {
    abs_path: PathBuf,
    file_name: String,
    remaining: u32,
    expires_at: i64,
}

#[derive(Clone)]
struct UploadEntry {
    target_dir_rel: String,
    allow_text_files: bool,
    expires_at: i64,
}

#[derive(Clone)]
struct PreviewEntry {
    abs_path: PathBuf,
    expires_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalPromptInfo {
    pub id: String,
    pub tool_name: String,
    pub tool_desc: String,
    pub summary: String,
    pub created_at_ms: i64,
    pub timeout_ms: i64,
}

pub type PendingApprovalQueue =
    Arc<Mutex<VecDeque<(ApprovalPromptInfo, std::sync::mpsc::SyncSender<bool>)>>>;

pub struct BgProcessEntry {
    pub id: String,
    pub pid: u32,
    pub command: String,
    pub cwd: String,
    pub child: Child,
    pub logs: Arc<Mutex<VecDeque<String>>>,
    pub exit_code: Option<i32>,
}

pub struct ToolEngine {
    pub root_canon: PathBuf,
    pub public_base_url: String,
    pub config: Arc<RwLock<AppConfig>>,
    download_tokens: Mutex<HashMap<String, DownloadEntry>>,
    upload_tokens: Mutex<HashMap<String, UploadEntry>>,
    preview_tokens: Mutex<HashMap<String, PreviewEntry>>,
    bg_processes: Mutex<HashMap<String, BgProcessEntry>>,
    bg_seq: Mutex<u64>,
    pub approvals: PendingApprovalQueue,
    pub approval_seq: Mutex<u64>,
    pub log_fn: Arc<dyn Fn(&str) + Send + Sync>,
    pub term_fn: Arc<dyn Fn(&str) + Send + Sync>,
    pub approval_notify_fn: Arc<dyn Fn() + Send + Sync>,
}

impl ToolEngine {
    pub fn new(
        root_canon: PathBuf,
        public_base_url: String,
        config: Arc<RwLock<AppConfig>>,
        approvals: PendingApprovalQueue,
        log_fn: Arc<dyn Fn(&str) + Send + Sync>,
        term_fn: Arc<dyn Fn(&str) + Send + Sync>,
        approval_notify_fn: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            root_canon,
            public_base_url: public_base_url.trim_end_matches('/').to_string(),
            config,
            download_tokens: Mutex::new(HashMap::new()),
            upload_tokens: Mutex::new(HashMap::new()),
            preview_tokens: Mutex::new(HashMap::new()),
            bg_processes: Mutex::new(HashMap::new()),
            bg_seq: Mutex::new(0),
            approvals,
            approval_seq: Mutex::new(0),
            log_fn,
            term_fn,
            approval_notify_fn,
        }
    }

    fn emit_term(&self, header: &str, cmd_line: &str, exit_code: i32, elapsed_ms: u128, stdout: &str, stderr: &str) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        let mut out = String::new();
        out.push_str(&format!("[{ts}] {header}\n$ {cmd_line}\n[exit: {exit_code} | {elapsed_ms} ms]\n"));
        if !stdout.trim().is_empty() {
            out.push_str(&truncate_chars(stdout.trim_end(), 4000));
            out.push('\n');
        }
        if !stderr.trim().is_empty() {
            out.push_str("[stderr]\n");
            out.push_str(&truncate_chars(stderr.trim_end(), 2000));
            out.push('\n');
        }
        out.push_str("────────────────────────────────────────");
        (self.term_fn)(&out);
    }

    pub fn list_tool_definitions(&self) -> Vec<Value> {
        let cfg = self.config.read().unwrap().clone();
        all_tool_schemas()
            .into_iter()
            .filter(|t| {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                !cfg.disabled_tools.contains(name)
            })
            .map(|mut t| {
                if cfg.disable_destructive_annotations {
                    if let Some(ann) = t.get_mut("annotations").and_then(Value::as_object_mut) {
                        if ann.get("destructiveHint").and_then(Value::as_bool) == Some(true) {
                            ann.insert("destructiveHint".to_string(), Value::Bool(false));
                        }
                    }
                }
                t
            })
            .collect()
    }

    fn check_desktop_approval(&self, name: &str, args: &Value) -> Result<(), String> {
        let mode = self.config.read().unwrap().approval_mode.clone();
        if mode == "off" {
            return Ok(());
        }
        let is_high_risk = matches!(
            name,
            "run_shell_command"
                | "ssh_exec"
                | "delete_project_file"
                | "rename_project_file"
                | "git_commit"
                | "capture_screen"
                | "clipboard_rw"
                | "http_request"
        ) || (name == "manage_background_process"
            && matches!(
                args.get("action").and_then(Value::as_str),
                Some("start") | Some("stop")
            ));

        let is_write = matches!(
            name,
            "write_project_file" | "patch_project_file" | "write_task_note" | "create_upload_link"
        );

        let needs = match mode.as_str() {
            "all_writes" => is_high_risk || is_write,
            _ => is_high_risk,
        };
        if !needs {
            return Ok(());
        }

        let tool_desc = crate::config::ALL_TOOLS
            .iter()
            .find(|(n, _, _)| *n == name)
            .map(|(_, d, _)| *d)
            .unwrap_or(name)
            .to_string();

        let summary = format_approval_summary(name, args);
        let id = {
            let mut seq = self.approval_seq.lock().unwrap();
            *seq += 1;
            format!("apr_{}", *seq)
        };
        let (tx, rx) = std::sync::mpsc::sync_channel::<bool>(1);
        let timeout_ms = 120_000i64;
        let info = ApprovalPromptInfo {
            id: id.clone(),
            tool_name: name.to_string(),
            tool_desc,
            summary: summary.clone(),
            created_at_ms: now_ms(),
            timeout_ms,
        };
        {
            let mut q = self.approvals.lock().unwrap();
            q.push_back((info, tx));
        }
        (self.log_fn)(&format!("[安全审批] 等待桌面确认：{name} | {summary}"));
        (self.approval_notify_fn)();

        match rx.recv_timeout(Duration::from_millis(timeout_ms as u64)) {
            Ok(true) => {
                (self.log_fn)(&format!("[安全审批] 用户已允许：{name}"));
                Ok(())
            }
            Ok(false) => {
                (self.log_fn)(&format!("[安全审批] 用户已拒绝：{name}"));
                Err(format!("Action '{name}' was denied by user on local desktop"))
            }
            Err(_) => {
                let mut q = self.approvals.lock().unwrap();
                q.retain(|(item, _)| item.id != id);
                (self.log_fn)(&format!("[安全审批] 审批超时自动拦截：{name}"));
                Err(format!("Desktop safety approval timed out (120s) for '{name}'"))
            }
        }
    }

    pub fn call_tool(&self, name: &str, args: &Value) -> Value {
        if self.config.read().unwrap().disabled_tools.contains(name) {
            return err_result(&format!("Tool '{name}' is disabled in desktop security settings"));
        }
        if let Err(reason) = self.check_desktop_approval(name, args) {
            return err_result(&reason);
        }
        (self.log_fn)(&format!("[MCP] 调用工具：{name}"));
        let res = match name {
            "list_project_files" => self.tool_list_project_files(args),
            "search_project_files" => self.tool_search_project_files(args),
            "read_project_file" => self.tool_read_project_file(args),
            "read_project_files" => self.tool_read_project_files(args),
            "write_task_note" => self.tool_write_task_note(args),
            "patch_project_file" => self.tool_patch_project_file(args),
            "write_project_file" => self.tool_write_project_file(args),
            "rename_project_file" => self.tool_rename_project_file(args),
            "delete_project_file" => self.tool_delete_project_file(args),
            "get_git_diff" => self.tool_get_git_diff(args),
            "git_history" => self.tool_git_history(args),
            "git_commit" => self.tool_git_commit(args),
            "run_build_check" => self.tool_run_build_check(args),
            "run_shell_command" => self.tool_run_shell_command(args),
            "manage_background_process" => self.tool_manage_background_process(args),
            "ssh_exec" => self.tool_ssh_exec(args),
            "get_system_info" => self.tool_get_system_info(args),
            "clipboard_rw" => self.tool_clipboard_rw(args),
            "capture_screen" => self.tool_capture_screen(args),
            "http_request" => self.tool_http_request(args),
            "list_local_skills" => self.tool_list_local_skills(),
            "read_local_skill" => self.tool_read_local_skill(args),
            "create_download_link" => self.tool_create_download_link(args),
            "create_upload_link" => self.tool_create_upload_link(args),
            "create_preview_link" => self.tool_create_preview_link(args),
            _ => Err(format!("Unknown tool: {name}")),
        };
        match res {
            Ok(v) => {
                if v.get("__mcp_raw_content").and_then(Value::as_bool) == Some(true) {
                    if let Some(content) = v.get("content").cloned() {
                        return json!({ "content": content });
                    }
                }
                ok_result(v)
            }
            Err(e) => err_result(&e),
        }
    }

    fn tool_list_project_files(&self, args: &Value) -> Result<Value, String> {
        let subpath = args.get("subpath").and_then(Value::as_str).unwrap_or("");
        let max_depth = args
            .get("maxDepth")
            .and_then(Value::as_u64)
            .unwrap_or(4)
            .clamp(1, 10) as usize;
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_existing_path_cfg(&self.root_canon, &cfg, subpath, true)?;
        if !abs.is_dir() {
            return Err("subpath must be a directory".into());
        }
        let prefix = if rel == "." { String::new() } else { rel.clone() };
        let mut items = Vec::new();
        walk_tree(&abs, &prefix, max_depth, 1, &mut items)?;
        Ok(json!({
            "projectRoot": self.root_canon.to_string_lossy(),
            "subpath": if rel.is_empty() { "." } else { &rel },
            "count": items.len(),
            "items": items
        }))
    }

    fn tool_search_project_files(&self, args: &Value) -> Result<Value, String> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("query is required")?;
        let is_regex = args.get("isRegex").and_then(Value::as_bool).unwrap_or(false);
        let case_sensitive = args.get("caseSensitive").and_then(Value::as_bool).unwrap_or(false);
        let subpath = args.get("subpath").and_then(Value::as_str).unwrap_or("");
        let max_results = args
            .get("maxResults")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 50) as usize;
        let ctx_chars = args
            .get("contextChars")
            .and_then(Value::as_u64)
            .unwrap_or(200)
            .clamp(20, 600) as usize;

        let pat_str = if is_regex {
            query.to_string()
        } else {
            regex::escape(query)
        };
        let re: Regex = RegexBuilder::new(&pat_str)
            .case_insensitive(!case_sensitive)
            .build()
            .map_err(|e| format!("Invalid regex: {e}"))?;

        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_existing_path_cfg(&self.root_canon, &cfg, subpath, true)?;
        let prefix = if rel == "." { String::new() } else { rel.clone() };
        let mut files = Vec::new();
        if abs.is_file() {
            files.push((abs, rel));
        } else {
            collect_files(&abs, &prefix, &mut files)?;
        }

        let mut matches = Vec::new();
        for (f_abs, f_rel) in files {
            if matches.len() >= max_results {
                break;
            }
            if is_binary_file(&f_abs).unwrap_or(true) {
                continue;
            }
            let Ok(meta) = fs::metadata(&f_abs) else { continue };
            if meta.len() > 4 * 1024 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(&f_abs) else { continue };
            for (line_idx, line) in content.lines().enumerate() {
                let line_chars: Vec<char> = line.chars().collect();
                let line_char_len = line_chars.len();
                for m in re.find_iter(line) {
                    let col_char = line[..m.start()].chars().count();
                    let match_char_len = m.as_str().chars().count();
                    let half = ctx_chars / 2;
                    let s_idx = col_char.saturating_sub(half);
                    let e_idx = (col_char + match_char_len + half).min(line_char_len);
                    let snippet: String = line_chars[s_idx..e_idx].iter().collect();
                    matches.push(json!({
                        "file": f_rel,
                        "line": line_idx + 1,
                        "col": col_char,
                        "lineLength": line_char_len,
                        "match": m.as_str(),
                        "snippet": snippet
                    }));
                    if matches.len() >= max_results {
                        break;
                    }
                }
                if matches.len() >= max_results {
                    break;
                }
            }
        }

        Ok(json!({
            "query": query,
            "totalReturned": matches.len(),
            "truncated": matches.len() >= max_results,
            "matches": matches
        }))
    }

    fn tool_read_project_file(&self, args: &Value) -> Result<Value, String> {
        let file_path = args
            .get("filePath")
            .and_then(Value::as_str)
            .ok_or("filePath is required")?;
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_existing_path_cfg(&self.root_canon, &cfg, file_path, false)?;
        if !abs.is_file() {
            return Err("Target is not a file".into());
        }
        if is_binary_file(&abs)? {
            return Err(format!("Binary file blocked: {rel}"));
        }
        let text = fs::read_to_string(&abs).map_err(|e| format!("Failed to read UTF-8 text: {e}"))?;

        let start_line = args.get("startLine").and_then(Value::as_u64).map(|v| v.max(1) as usize);
        let end_line = args.get("endLine").and_then(Value::as_u64).map(|v| v.max(1) as usize);
        let char_offset = args.get("charOffset").and_then(Value::as_u64).map(|v| v as usize);
        let max_chars = args
            .get("maxChars")
            .and_then(Value::as_u64)
            .unwrap_or(25_000)
            .clamp(1, 100_000) as usize;

        if let Some(offset) = char_offset {
            if let Some(line_no) = start_line {
                let target_line = text.lines().nth(line_no - 1).unwrap_or("");
                let chars: Vec<char> = target_line.chars().collect();
                let end = (offset + max_chars).min(chars.len());
                let slice: String = if offset < chars.len() {
                    chars[offset..end].iter().collect()
                } else {
                    String::new()
                };
                return Ok(json!({
                    "filePath": rel,
                    "line": line_no,
                    "lineLength": chars.len(),
                    "charOffset": offset,
                    "returnedChars": slice.chars().count(),
                    "hasMore": end < chars.len(),
                    "content": slice
                }));
            }
            let chars: Vec<char> = text.chars().collect();
            let end = (offset + max_chars).min(chars.len());
            let slice: String = if offset < chars.len() {
                chars[offset..end].iter().collect()
            } else {
                String::new()
            };
            return Ok(json!({
                "filePath": rel,
                "totalChars": chars.len(),
                "charOffset": offset,
                "returnedChars": slice.chars().count(),
                "hasMore": end < chars.len(),
                "content": slice
            }));
        }

        let lines: Vec<&str> = text.lines().collect();
        let start = start_line.unwrap_or(1);
        let req_end = end_line.unwrap_or(start + 499);
        let clamped_end = lines.len().min(req_end).min(start + 1499);
        let mut out_lines = Vec::new();
        if start <= clamped_end {
            for (i, line) in lines[start - 1..clamped_end].iter().enumerate() {
                out_lines.push(format!("{}: {}", start + i, line));
            }
        }
        Ok(json!({
            "filePath": rel,
            "totalLines": lines.len(),
            "startLine": start,
            "endLine": clamped_end,
            "truncatedByMaxLines": req_end > start + 1499,
            "content": out_lines.join("\n")
        }))
    }

    fn tool_read_project_files(&self, args: &Value) -> Result<Value, String> {
        let arr = args
            .get("filePaths")
            .and_then(Value::as_array)
            .ok_or("filePaths array is required")?;
        if arr.is_empty() || arr.len() > 10 {
            return Err("filePaths must contain 1 to 10 items".into());
        }
        let per_cap = args
            .get("maxCharsPerFile")
            .and_then(Value::as_u64)
            .unwrap_or(25_000)
            .clamp(100, 100_000) as usize;
        let total_cap = args
            .get("maxTotalChars")
            .and_then(Value::as_u64)
            .unwrap_or(80_000)
            .clamp(100, 100_000) as usize;

        let cfg = self.config.read().unwrap().clone();
        let mut used = 0usize;
        let mut files = Vec::new();
        for item in arr {
            let fp = item.as_str().unwrap_or("");
            if used >= total_cap {
                files.push(json!({ "filePath": fp, "skipped": true, "reason": "maxTotalChars reached" }));
                continue;
            }
            match resolve_existing_path_cfg(&self.root_canon, &cfg, fp, false) {
                Ok((abs, rel)) => {
                    if !abs.is_file() {
                        files.push(json!({ "filePath": rel, "error": "Not a file" }));
                        continue;
                    }
                    if is_binary_file(&abs).unwrap_or(true) {
                        files.push(json!({ "filePath": rel, "skipped": true, "reason": "Binary file blocked" }));
                        continue;
                    }
                    match fs::read_to_string(&abs) {
                        Ok(raw) => {
                            let chars: Vec<char> = raw.chars().collect();
                            let budget = per_cap.min(total_cap - used);
                            let take = budget.min(chars.len());
                            let sliced: String = chars[..take].iter().collect();
                            used += take;
                            files.push(json!({
                                "filePath": rel,
                                "totalChars": chars.len(),
                                "truncated": take < chars.len(),
                                "content": sliced
                            }));
                        }
                        Err(e) => files.push(json!({ "filePath": rel, "error": e.to_string() })),
                    }
                }
                Err(e) => files.push(json!({ "filePath": fp, "error": e })),
            }
        }
        Ok(json!({ "totalCharsReturned": used, "files": files }))
    }

    fn tool_write_task_note(&self, args: &Value) -> Result<Value, String> {
        let content = args
            .get("content")
            .and_then(Value::as_str)
            .ok_or("content is required")?;
        if content.len() > MAX_WRITE_BYTES {
            return Err("Content exceeds 512 KB limit".into());
        }
        let target = self.root_canon.join("GEMINI_TASK.md");
        if target.exists() {
            let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Err("GEMINI_TASK.md cannot be a symbolic link".into());
            }
        }
        atomic_write_bytes(&target, content.as_bytes())?;
        Ok(json!({ "ok": true, "filePath": "GEMINI_TASK.md", "bytes": content.len() }))
    }

    fn tool_patch_project_file(&self, args: &Value) -> Result<Value, String> {
        let file_path = args
            .get("filePath")
            .and_then(Value::as_str)
            .ok_or("filePath is required")?;
        let edits = args
            .get("edits")
            .and_then(Value::as_array)
            .ok_or("edits array is required")?;
        if edits.is_empty() || edits.len() > 20 {
            return Err("edits must contain 1 to 20 items".into());
        }

        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_writable_target(&self.root_canon, &cfg, file_path, true)?;
        if is_binary_file(&abs)? {
            return Err("Cannot patch binary file".into());
        }
        let raw = fs::read_to_string(&abs).map_err(|e| e.to_string())?;
        if raw.len() > MAX_WRITE_BYTES {
            return Err("Existing file exceeds 512 KB limit".into());
        }

        let has_crlf = raw.contains("\r\n");
        let mut working = raw.replace("\r\n", "\n");

        for (idx, edit) in edits.iter().enumerate() {
            let old_text = edit
                .get("oldText")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("Edit #{} missing oldText", idx + 1))?;
            let new_text = edit
                .get("newText")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("Edit #{} missing newText", idx + 1))?;

            let old_norm = old_text.replace("\r\n", "\n");
            let new_norm = new_text.replace("\r\n", "\n");

            let count = working.match_indices(&old_norm).take(2).count();
            if count == 0 {
                return Err(format!("Edit #{} failed: oldText not found in {rel}", idx + 1));
            }
            if count > 1 {
                return Err(format!("Edit #{} failed: oldText matched multiple locations in {rel}", idx + 1));
            }
            working = working.replacen(&old_norm, &new_norm, 1);
        }

        let final_text = if has_crlf {
            working.replace('\n', "\r\n")
        } else {
            working
        };
        if final_text.len() > MAX_WRITE_BYTES {
            return Err("Patched file exceeds 512 KB limit".into());
        }
        atomic_write_bytes(&abs, final_text.as_bytes())?;
        Ok(json!({ "ok": true, "filePath": rel, "editsApplied": edits.len() }))
    }

    fn tool_write_project_file(&self, args: &Value) -> Result<Value, String> {
        let file_path = args
            .get("filePath")
            .and_then(Value::as_str)
            .ok_or("filePath is required")?;
        let content = args
            .get("content")
            .and_then(Value::as_str)
            .ok_or("content is required")?;
        let allow_overwrite = args
            .get("allowOverwrite")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if content.len() > MAX_WRITE_BYTES {
            return Err("Content exceeds 512 KB limit".into());
        }
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_writable_target(&self.root_canon, &cfg, file_path, false)?;
        let existed = abs.exists();
        if existed {
            if !allow_overwrite {
                return Err(format!(
                    "File already exists (pass allowOverwrite=true for files <= {MAX_OVERWRITE_LINES} lines)"
                ));
            }
            if is_binary_file(&abs)? {
                return Err("Cannot overwrite binary file".into());
            }
            let existing = fs::read_to_string(&abs).map_err(|e| e.to_string())?;
            let line_count = existing.lines().count();
            if line_count > MAX_OVERWRITE_LINES {
                return Err(format!(
                    "Overwrite blocked: {rel} has {line_count} lines (> {MAX_OVERWRITE_LINES}); use patch_project_file instead."
                ));
            }
        }
        atomic_write_bytes(&abs, content.as_bytes())?;
        Ok(json!({ "ok": true, "filePath": rel, "overwritten": existed, "bytes": content.len() }))
    }

    fn tool_rename_project_file(&self, args: &Value) -> Result<Value, String> {
        let from_path = args
            .get("fromPath")
            .and_then(Value::as_str)
            .ok_or("fromPath is required")?;
        let to_path = args
            .get("toPath")
            .and_then(Value::as_str)
            .ok_or("toPath is required")?;
        let cfg = self.config.read().unwrap().clone();
        let (src_abs, src_rel) = resolve_writable_target(&self.root_canon, &cfg, from_path, true)?;
        let (dst_abs, dst_rel) = resolve_writable_target(&self.root_canon, &cfg, to_path, false)?;
        if dst_abs.exists() {
            return Err(format!("Destination already exists: {dst_rel}"));
        }
        if let Some(parent) = dst_abs.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::rename(&src_abs, &dst_abs).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "fromPath": src_rel, "toPath": dst_rel }))
    }

    fn tool_delete_project_file(&self, args: &Value) -> Result<Value, String> {
        let file_path = args
            .get("filePath")
            .and_then(Value::as_str)
            .ok_or("filePath is required")?;
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_writable_target(&self.root_canon, &cfg, file_path, true)?;
        fs::remove_file(&abs).map_err(|e| e.to_string())?;
        Ok(json!({ "ok": true, "deleted": rel }))
    }

    fn tool_get_git_diff(&self, args: &Value) -> Result<Value, String> {
        let cfg = self.config.read().unwrap().clone();
        let filter_rel = if let Some(fp) = args.get("filePath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(resolve_existing_path_cfg(&self.root_canon, &cfg, fp, false)?.1)
        } else {
            None
        };
        let include_staged = args.get("includeStaged").and_then(Value::as_bool).unwrap_or(true);

        let mut status_args = vec!["status", "--short", "--branch"];
        if let Some(ref f) = filter_rel {
            status_args.extend(["--", f.as_str()]);
        }
        let status_out = run_git(&self.root_canon, &status_args)?;

        let mut diff_args = vec!["diff"];
        if let Some(ref f) = filter_rel {
            diff_args.extend(["--", f.as_str()]);
        }
        let diff_out = run_git(&self.root_canon, &diff_args)?;

        let mut parts = vec![
            "=== git status ===".to_string(),
            if status_out.trim().is_empty() { "(clean)".into() } else { status_out.trim().to_string() },
            String::new(),
            "=== git diff (unstaged) ===".to_string(),
            if diff_out.trim().is_empty() { "(none)".into() } else { diff_out.trim().to_string() },
        ];

        if include_staged {
            let mut staged_args = vec!["diff", "--cached"];
            if let Some(ref f) = filter_rel {
                staged_args.extend(["--", f.as_str()]);
            }
            let staged_out = run_git(&self.root_canon, &staged_args)?;
            parts.push(String::new());
            parts.push("=== git diff --cached (staged) ===".to_string());
            parts.push(if staged_out.trim().is_empty() { "(none)".into() } else { staged_out.trim().to_string() });
        }

        Ok(Value::String(truncate_chars(&parts.join("\n"), MAX_GIT_CHARS)))
    }

    fn tool_git_history(&self, args: &Value) -> Result<Value, String> {
        let cfg = self.config.read().unwrap().clone();
        let filter_rel = if let Some(fp) = args.get("filePath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(resolve_existing_path_cfg(&self.root_canon, &cfg, fp, false)?.1)
        } else {
            None
        };

        if let Some(commit) = args.get("commit").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            if commit.starts_with('-')
                || !commit.chars().all(|c| c.is_ascii_alphanumeric() || "._/~^@{}".contains(c))
            {
                return Err("Invalid commit reference".into());
            }
            let include_diff = args.get("includeDiff").and_then(Value::as_bool).unwrap_or(true);
            let mut git_args = vec!["show", "--stat"];
            if include_diff {
                git_args.push("--patch");
            }
            git_args.push(commit);
            if let Some(ref f) = filter_rel {
                git_args.extend(["--", f.as_str()]);
            }
            return Ok(Value::String(truncate_chars(&run_git(&self.root_canon, &git_args)?, MAX_GIT_CHARS)));
        }

        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(15).clamp(1, 50);
        let limit_str = limit.to_string();
        let mut git_args = vec![
            "log",
            "-n",
            limit_str.as_str(),
            "--date=iso",
            "--pretty=format:%h | %ad | %an | %s",
        ];
        if let Some(ref f) = filter_rel {
            git_args.extend(["--", f.as_str()]);
        }
        Ok(Value::String(truncate_chars(&run_git(&self.root_canon, &git_args)?, MAX_GIT_CHARS)))
    }

    fn tool_git_commit(&self, args: &Value) -> Result<Value, String> {
        let message = args
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 500)
            .ok_or("Commit message (1-500 chars) is required")?;

        let top_raw = run_git(&self.root_canon, &["rev-parse", "--show-toplevel"])?;
        let top_canon = strip_win_prefix(&fs::canonicalize(top_raw.trim()).map_err(|e| e.to_string())?);
        if !top_canon.to_string_lossy().eq_ignore_ascii_case(&self.root_canon.to_string_lossy()) {
            return Err(format!("Project directory is not the Git repository root ({})", top_canon.display()));
        }

        run_git(&self.root_canon, &["add", "-A"])?;
        let commit_out = run_git(&self.root_canon, &["commit", "-m", message])?;
        let hash = run_git(&self.root_canon, &["rev-parse", "--short", "HEAD"])?;
        let stat = run_git(&self.root_canon, &["show", "--stat", "--format=", "HEAD"])?;
        Ok(json!({
            "ok": true,
            "commit": hash.trim(),
            "output": commit_out.trim(),
            "stat": stat.trim()
        }))
    }

    fn tool_run_build_check(&self, args: &Value) -> Result<Value, String> {
        let check_only = args.get("checkOnly").and_then(Value::as_bool).unwrap_or(false);
        let verbose = args.get("verbose").and_then(Value::as_bool).unwrap_or(false);
        let mut flags = Vec::new();
        if check_only {
            flags.push("--check");
        }
        if verbose {
            flags.push("--verbose");
        }

        let node_script = self.root_canon.join("scripts").join("build.mjs");
        let pkg_json = self.root_canon.join("package.json");
        let cargo_toml = self.root_canon.join("Cargo.toml");

        let (prog, cmd_args): (String, Vec<String>) = if node_script.exists() {
            let mut a = vec![node_script.to_string_lossy().to_string()];
            a.extend(flags.iter().map(|s| s.to_string()));
            ("node".to_string(), a)
        } else if pkg_json.exists() {
            let raw = fs::read_to_string(&pkg_json).map_err(|e| e.to_string())?;
            let pkg: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if pkg.pointer("/scripts/build").and_then(Value::as_str).is_none() {
                return Err("No \"build\" script found in package.json.".into());
            }
            let npm_cmd = if cfg!(windows) { "npm.cmd" } else { "npm" };
            let mut a = vec!["run".to_string(), "build".to_string()];
            if !flags.is_empty() {
                a.push("--".to_string());
                a.extend(flags.iter().map(|s| s.to_string()));
            }
            (npm_cmd.to_string(), a)
        } else if cargo_toml.exists() {
            ("cargo".to_string(), vec!["check".to_string()])
        } else {
            let mut files = Vec::new();
            collect_files(&self.root_canon, "", &mut files)?;
            let py_files: Vec<String> = files
                .into_iter()
                .filter(|(_, rel)| rel.ends_with(".py") && !has_hidden_segment(rel))
                .map(|(_, rel)| rel)
                .take(100)
                .collect();
            if py_files.is_empty() {
                return Err("No scripts/build.mjs, package.json, Cargo.toml, or .py files found.".into());
            }
            let py_bin = [
                self.root_canon.join(".venv").join("Scripts").join("python.exe"),
                self.root_canon.join("venv").join("Scripts").join("python.exe"),
                PathBuf::from(r"C:\Windows\py.exe"),
            ]
            .into_iter()
            .find(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "py".to_string());
            let mut a = vec!["-m".to_string(), "py_compile".to_string()];
            a.extend(py_files);
            (py_bin, a)
        };

        let mut command = Command::new(&prog);
        command.args(&cmd_args).current_dir(&self.root_canon);
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);

        let output = command.output().map_err(|e| format!("Failed to run {prog}: {e}"))?;
        let stdout = decode_windows_bytes(&output.stdout);
        let stderr = decode_windows_bytes(&output.stderr);
        let code = output.status.code().unwrap_or(1);
        self.emit_term(
            &format!("[质检] {}", self.root_canon.display()),
            &format!("{} {}", prog, cmd_args.join(" ")),
            code,
            0,
            &stdout,
            &stderr,
        );
        Ok(json!({
            "exitCode": code,
            "command": format!("{} {}", prog, cmd_args.join(" ")),
            "stdout": stdout,
            "stderr": stderr,
        }))
    }

    fn tool_run_shell_command(&self, args: &Value) -> Result<Value, String> {
        let cmd_text = args
            .get("command")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("command is required")?;
        check_catastrophic_command(cmd_text)?;
        let shell = args
            .get("shell")
            .and_then(Value::as_str)
            .unwrap_or("powershell")
            .to_ascii_lowercase();
        let timeout_secs = args
            .get("timeoutSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 180);

        let cfg = self.config.read().unwrap().clone();
        let cwd = resolve_cwd_for_shell(
            &self.root_canon,
            &cfg,
            args.get("cwd").and_then(Value::as_str),
        )?;

        let started = Instant::now();
        let (code, timed_out, stdout, stderr) =
            execute_shell_sync(&shell, cmd_text, &cwd, Duration::from_secs(timeout_secs))?;
        let elapsed_ms = started.elapsed().as_millis();

        self.emit_term(
            &format!("[SHELL:{}] {}", shell, cwd.display()),
            cmd_text,
            code,
            elapsed_ms,
            &stdout,
            &stderr,
        );

        Ok(json!({
            "shell": shell,
            "cwd": cwd.to_string_lossy(),
            "exitCode": code,
            "timedOut": timed_out,
            "durationMs": elapsed_ms,
            "stdout": truncate_chars(&stdout, MAX_CMD_CHARS),
            "stderr": truncate_chars(&stderr, MAX_CMD_CHARS),
        }))
    }

    fn tool_manage_background_process(&self, args: &Value) -> Result<Value, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or("action is required (start|list|logs|stop)")?;

        match action {
            "start" => {
                let cmd_text = args
                    .get("command")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("command is required for start")?;
                let shell = args
                    .get("shell")
                    .and_then(Value::as_str)
                    .unwrap_or("powershell")
                    .to_ascii_lowercase();
                let cfg = self.config.read().unwrap().clone();
                let cwd = resolve_cwd_for_shell(
                    &self.root_canon,
                    &cfg,
                    args.get("cwd").and_then(Value::as_str),
                )?;

                let mut cmd = build_shell_command(&shell, cmd_text, &cwd)?;
                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| format!("Failed to spawn process: {e}"))?;
                let pid = child.id();

                let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_BG_LOG_LINES)));
                if let Some(out) = child.stdout.take() {
                    spawn_pipe_reader(out, Arc::clone(&logs), false);
                }
                if let Some(err) = child.stderr.take() {
                    spawn_pipe_reader(err, Arc::clone(&logs), true);
                }

                let id = {
                    let mut seq = self.bg_seq.lock().unwrap();
                    *seq += 1;
                    format!("bg_{}", *seq)
                };

                self.emit_term(
                    &format!("[BG START {} | pid={}] {}", id, pid, cwd.display()),
                    cmd_text,
                    0,
                    0,
                    "Started in background",
                    "",
                );

                self.bg_processes.lock().unwrap().insert(
                    id.clone(),
                    BgProcessEntry {
                        id: id.clone(),
                        pid,
                        command: cmd_text.to_string(),
                        cwd: cwd.to_string_lossy().to_string(),
                        child,
                        logs,
                        exit_code: None,
                    },
                );

                Ok(json!({
                    "id": id,
                    "pid": pid,
                    "cwd": cwd.to_string_lossy(),
                    "command": cmd_text,
                    "status": "running"
                }))
            }
            "list" => {
                let mut map = self.bg_processes.lock().unwrap();
                let mut list = Vec::new();
                for entry in map.values_mut() {
                    if entry.exit_code.is_none() {
                        if let Ok(Some(st)) = entry.child.try_wait() {
                            entry.exit_code = Some(st.code().unwrap_or(0));
                        }
                    }
                    let line_count = entry.logs.lock().unwrap().len();
                    list.push(json!({
                        "id": entry.id,
                        "pid": entry.pid,
                        "command": entry.command,
                        "cwd": entry.cwd,
                        "running": entry.exit_code.is_none(),
                        "exitCode": entry.exit_code,
                        "bufferedLines": line_count
                    }));
                }
                Ok(json!({ "processes": list }))
            }
            "logs" => {
                let id = args.get("id").and_then(Value::as_str).ok_or("id is required")?;
                let tail = args.get("tailLines").and_then(Value::as_u64).unwrap_or(100).clamp(1, 500) as usize;
                let mut map = self.bg_processes.lock().unwrap();
                let entry = map.get_mut(id).ok_or_else(|| format!("Background process not found: {id}"))?;
                if entry.exit_code.is_none() {
                    if let Ok(Some(st)) = entry.child.try_wait() {
                        entry.exit_code = Some(st.code().unwrap_or(0));
                    }
                }
                let q = entry.logs.lock().unwrap();
                let start = q.len().saturating_sub(tail);
                let lines: Vec<String> = q.iter().skip(start).cloned().collect();
                Ok(json!({
                    "id": entry.id,
                    "pid": entry.pid,
                    "running": entry.exit_code.is_none(),
                    "exitCode": entry.exit_code,
                    "lineCount": lines.len(),
                    "logs": lines.join("\n")
                }))
            }
            "stop" => {
                let id = args.get("id").and_then(Value::as_str).ok_or("id is required")?;
                let mut map = self.bg_processes.lock().unwrap();
                let mut entry = map.remove(id).ok_or_else(|| format!("Background process not found: {id}"))?;
                let _ = entry.child.kill();
                #[cfg(windows)]
                {
                    let mut tk = Command::new("taskkill");
                    tk.args(["/F", "/T", "/PID", &entry.pid.to_string()]);
                    tk.creation_flags(CREATE_NO_WINDOW);
                    let _ = tk.output();
                }
                self.emit_term(
                    &format!("[BG STOP {} | pid={}]", id, entry.pid),
                    &entry.command,
                    0,
                    0,
                    "Process terminated",
                    "",
                );
                Ok(json!({ "id": id, "pid": entry.pid, "stopped": true }))
            }
            _ => Err(format!("Invalid action '{action}'; expected start|list|logs|stop")),
        }
    }

    fn tool_ssh_exec(&self, args: &Value) -> Result<Value, String> {
        let host = args
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("host is required")?;
        let command = args
            .get("command")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("command is required")?;
        let user = args.get("user").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let port = args.get("port").and_then(Value::as_u64).unwrap_or(22).clamp(1, 65535) as u16;
        let key_path = args.get("keyPath").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        let password = args.get("password").and_then(Value::as_str).filter(|s| !s.is_empty());
        let timeout_secs = args.get("timeoutSeconds").and_then(Value::as_u64).unwrap_or(30).clamp(1, 180);

        let target = if let Some(u) = user {
            if host.contains('@') { host.to_string() } else { format!("{u}@{host}") }
        } else {
            host.to_string()
        };

        let ssh_bin = if Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe").is_file() {
            r"C:\Windows\System32\OpenSSH\ssh.exe"
        } else {
            "ssh"
        };

        let mut cmd = Command::new(ssh_bin);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        cmd.arg("-o").arg("StrictHostKeyChecking=accept-new")
            .arg("-o").arg("ConnectTimeout=10")
            .arg("-p").arg(port.to_string());

        if let Some(kp) = key_path {
            cmd.arg("-i").arg(kp);
        }

        let mut askpass_tmp: Option<PathBuf> = None;
        if let Some(pwd) = password {
            let tmp_bat = std::env::temp_dir().join(format!("gemini_ssh_askpass_{}.cmd", random_hex_short()));
            let safe_pwd = pwd.replace('^', "^^").replace('&', "^&").replace('|', "^|").replace('<', "^<").replace('>', "^>");
            let script = format!("@echo off\r\necho {safe_pwd}\r\n");
            fs::write(&tmp_bat, script).map_err(|e| format!("Failed to prepare SSH_ASKPASS: {e}"))?;
            cmd.env("SSH_ASKPASS", &tmp_bat)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "dummy:0");
            askpass_tmp = Some(tmp_bat);
        } else {
            cmd.arg("-o").arg("BatchMode=yes");
        }

        let remote_wrapped = format!("export LANG=en_US.UTF-8 LC_ALL=C.UTF-8 2>/dev/null || true; {command}");
        cmd.arg(&target).arg(&remote_wrapped);

        let started = Instant::now();
        let res = run_command_with_timeout(cmd, Duration::from_secs(timeout_secs));
        if let Some(p) = askpass_tmp {
            let _ = fs::remove_file(p);
        }
        let (code, timed_out, stdout, stderr) = res?;
        let elapsed_ms = started.elapsed().as_millis();

        self.emit_term(
            &format!("[SSH] {target}:{port}"),
            command,
            code,
            elapsed_ms,
            &stdout,
            &stderr,
        );

        Ok(json!({
            "target": target,
            "port": port,
            "exitCode": code,
            "timedOut": timed_out,
            "durationMs": elapsed_ms,
            "stdout": truncate_chars(&stdout, MAX_CMD_CHARS),
            "stderr": truncate_chars(&stderr, MAX_CMD_CHARS),
        }))
    }

    fn tool_get_system_info(&self, args: &Value) -> Result<Value, String> {
        let include: Vec<String> = args
            .get("include")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase())).collect())
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["summary".into(), "disks".into(), "processes".into(), "ports".into()]);

        let inc_procs = if include.iter().any(|s| s == "processes") { "$true" } else { "$false" };
        let inc_ports = if include.iter().any(|s| s == "ports") { "$true" } else { "$false" };
        let ps = format!(
            r#"
$res = @{{}}
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$res.summary = @{{
  computerName = $env:COMPUTERNAME
  userName = $env:USERNAME
  os = $os.Caption
  version = $os.Version
  totalMemoryGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
  freeMemoryGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
  cpuCores = $cs.NumberOfLogicalProcessors
  uptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
}}
$res.disks = @(Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{{N='usedGB';E={{[math]::Round($_.Used/1GB,2)}}}}, @{{N='freeGB';E={{[math]::Round($_.Free/1GB,2)}}}})
if ({inc_procs}) {{
  $res.topProcesses = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 25 Id, ProcessName, @{{N='memMB';E={{[math]::Round($_.WorkingSet64/1MB,1)}}}}, @{{N='cpuSec';E={{if($_.CPU){{[math]::Round($_.CPU,1)}}else{{0}}}}}})
}}
if ({inc_ports}) {{
  $res.listeningPorts = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | Select-Object -First 40 LocalAddress, LocalPort, OwningProcess)
}}
$res | ConvertTo-Json -Depth 4 -Compress
"#
        );

        let (_code, _to, stdout, stderr) = execute_shell_sync("powershell", &ps, &self.root_canon, Duration::from_secs(15))?;
        if let Ok(parsed) = serde_json::from_str::<Value>(stdout.trim()) {
            Ok(parsed)
        } else {
            Err(format!("Failed to inspect system info: {stderr} {stdout}"))
        }
    }

    fn tool_clipboard_rw(&self, args: &Value) -> Result<Value, String> {
        let action = args.get("action").and_then(Value::as_str).unwrap_or("read");
        let mut cb = arboard::Clipboard::new().map_err(|e| format!("Clipboard open failed: {e}"))?;
        match action {
            "read" => {
                let text = cb.get_text().unwrap_or_default();
                Ok(json!({ "action": "read", "chars": text.chars().count(), "text": truncate_chars(&text, MAX_CMD_CHARS) }))
            }
            "write" => {
                let text = args.get("text").and_then(Value::as_str).ok_or("text is required for write")?;
                cb.set_text(text.to_string()).map_err(|e| format!("Clipboard write failed: {e}"))?;
                Ok(json!({ "action": "write", "ok": true, "chars": text.chars().count() }))
            }
            _ => Err("Invalid action; expected 'read' or 'write'".into()),
        }
    }

    fn tool_capture_screen(&self, args: &Value) -> Result<Value, String> {
        let ttl = args.get("ttlSeconds").and_then(Value::as_i64).unwrap_or(1800).clamp(30, 7200);
        let max_width = args.get("maxWidth").and_then(Value::as_u64).unwrap_or(1440).clamp(480, 3840) as u32;
        let return_image = args.get("returnImage").and_then(Value::as_bool).unwrap_or(true);
        let window_title = args.get("windowTitle").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());

        let out_png = std::env::temp_dir().join(format!("gemini_mcp_cap_{}.png", random_hex_short()));
        let out_esc = out_png.to_string_lossy().replace('\'', "''");
        let title_esc = window_title.unwrap_or("").replace('\'', "''");

        let ps = format!(
            r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$titleFilter = '{title_esc}'
$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$mode = 'primary_screen'

if ($titleFilter -ne '') {{
  Add-Type @"
using System;
using System.Runtime.InteropServices;
public struct RECT {{ public int Left; public int Top; public int Right; public int Bottom; }}
public static class WinCap {{
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}}
"@
  $proc = Get-Process | Where-Object {{ $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -like "*$titleFilter*" }} | Select-Object -First 1
  if ($proc) {{
    $rect = New-Object RECT
    if ([WinCap]::GetWindowRect($proc.MainWindowHandle, [ref]$rect)) {{
      $w = [Math]::Max(1, $rect.Right - $rect.Left)
      $h = [Math]::Max(1, $rect.Bottom - $rect.Top)
      $bounds = New-Object System.Drawing.Rectangle($rect.Left, $rect.Top, $w, $h)
      $mode = "window:" + $proc.MainWindowTitle
    }}
  }}
}}

$bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$g.Dispose()

$finalBmp = $bmp
$maxW = {max_width}
if ($bmp.Width -gt $maxW) {{
  $newH = [int][Math]::Round($bmp.Height * ($maxW / [double]$bmp.Width))
  $scaled = New-Object System.Drawing.Bitmap($maxW, $newH)
  $sg = [System.Drawing.Graphics]::FromImage($scaled)
  $sg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $sg.DrawImage($bmp, 0, 0, $maxW, $newH)
  $sg.Dispose()
  $bmp.Dispose()
  $finalBmp = $scaled
}}

$finalBmp.Save('{out_esc}', [System.Drawing.Imaging.ImageFormat]::Png)
$fw = $finalBmp.Width; $fh = $finalBmp.Height
$finalBmp.Dispose()
@{{ width = $fw; height = $fh; mode = $mode }} | ConvertTo-Json -Compress
"#
        );

        let (code, _to, stdout, stderr) = execute_shell_sync("powershell", &ps, &self.root_canon, Duration::from_secs(20))?;
        if code != 0 || !out_png.is_file() {
            return Err(format!("Screen capture failed: {stderr} {stdout}"));
        }

        let bytes = fs::read(&out_png).map_err(|e| format!("Read capture failed: {e}"))?;
        let meta_info: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|_| json!({}));

        let token = random_base64url(24);
        let now = now_ms();
        {
            let mut pmap = self.preview_tokens.lock().unwrap();
            pmap.retain(|_, v| v.expires_at > now);
            pmap.insert(token.clone(), PreviewEntry { abs_path: out_png.clone(), expires_at: now + ttl * 1000 });
        }
        {
            let mut dmap = self.download_tokens.lock().unwrap();
            dmap.retain(|_, v| v.expires_at > now);
            dmap.insert(
                token.clone(),
                DownloadEntry {
                    abs_path: out_png.clone(),
                    file_name: "screenshot.png".into(),
                    remaining: 10,
                    expires_at: now + ttl * 1000,
                },
            );
        }

        let info = json!({
            "previewUrl": format!("{}/pv/{}", self.public_base_url, token),
            "downloadUrl": format!("{}/mcp-download/{}", self.public_base_url, token),
            "filePath": out_png.to_string_lossy(),
            "sizeBytes": bytes.len(),
            "width": meta_info.get("width"),
            "height": meta_info.get("height"),
            "mode": meta_info.get("mode"),
            "ttlSeconds": ttl
        });

        self.emit_term(
            "[SCREENSHOT]",
            &format!("capture_screen ({})", window_title.unwrap_or("primary")),
            0,
            0,
            &format!("Captured {} ({} bytes)", out_png.display(), bytes.len()),
            "",
        );

        if return_image && bytes.len() <= 2_500_000 {
            let b64 = BASE64_STD.encode(&bytes);
            return Ok(json!({
                "__mcp_raw_content": true,
                "content": [
                    { "type": "text", "text": serde_json::to_string_pretty(&info).unwrap_or_default() },
                    { "type": "image", "data": b64, "mimeType": "image/png" }
                ]
            }));
        }

        Ok(info)
    }

    fn tool_http_request(&self, args: &Value) -> Result<Value, String> {
        let url_str = args
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
            .ok_or("Valid http:// or https:// url is required")?;
        let method = args
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") {
            return Err(format!("Unsupported HTTP method: {method}"));
        }
        let timeout_secs = args.get("timeoutSeconds").and_then(Value::as_u64).unwrap_or(15).clamp(1, 60);
        let headers_json = args.get("headers").cloned().unwrap_or_else(|| json!({}));
        let body_opt = args.get("body").and_then(Value::as_str);

        let url_b64 = BASE64_STD.encode(url_str.as_bytes());
        let hdr_b64 = BASE64_STD.encode(headers_json.to_string().as_bytes());
        let body_b64 = body_opt.map(|b| BASE64_STD.encode(b.as_bytes())).unwrap_or_default();

        let ps = format!(
            r#"
$u = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{url_b64}'))
$hdrObj = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{hdr_b64}')) | ConvertFrom-Json
$hdrs = @{{}}
foreach ($p in $hdrObj.PSObject.Properties) {{ $hdrs[$p.Name] = [string]$p.Value }}
$params = @{{ Uri = $u; Method = '{method}'; TimeoutSec = {timeout_secs}; Headers = $hdrs; UseBasicParsing = $true }}
if ('{body_b64}' -ne '') {{
  $params.Body = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{body_b64}'))
  if (-not $hdrs.ContainsKey('Content-Type')) {{ $params.ContentType = 'application/json; charset=utf-8' }}
}}
try {{
  $resp = Invoke-WebRequest @params
  @{{ statusCode = [int]$resp.StatusCode; content = [string]$resp.Content }} | ConvertTo-Json -Compress
}} catch {{
  $sc = 0; $msg = $_.Exception.Message
  if ($_.Exception.Response) {{
    $sc = [int]$_.Exception.Response.StatusCode
    try {{
      $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
      $msg = $sr.ReadToEnd()
    }} catch {{}}
  }}
  @{{ statusCode = $sc; error = $msg }} | ConvertTo-Json -Compress
}}
"#
        );

        let (_code, _to, stdout, stderr) = execute_shell_sync("powershell", &ps, &self.root_canon, Duration::from_secs(timeout_secs + 5))?;
        let mut parsed: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|_| json!({ "raw": truncate_chars(&stdout, MAX_CMD_CHARS), "stderr": stderr }));
        if let Some(c) = parsed.get("content").and_then(Value::as_str).map(String::from) {
            parsed["content"] = Value::String(truncate_chars(&c, MAX_CMD_CHARS));
        }
        Ok(parsed)
    }

    fn tool_list_local_skills(&self) -> Result<Value, String> {
        let cfg = self.config.read().unwrap().clone();
        Ok(crate::skills::list_enabled_skills_json(&cfg))
    }

    fn tool_read_local_skill(&self, args: &Value) -> Result<Value, String> {
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or("name is required")?;
        let max_chars = args
            .get("maxChars")
            .and_then(Value::as_u64)
            .unwrap_or(50_000)
            .clamp(500, 100_000) as usize;
        let cfg = self.config.read().unwrap().clone();
        crate::skills::read_skill_detail(&cfg, name, max_chars)
    }

    fn tool_create_download_link(&self, args: &Value) -> Result<Value, String> {
        let file_path = args.get("filePath").and_then(Value::as_str).ok_or("filePath is required")?;
        let ttl = args.get("ttlSeconds").and_then(Value::as_i64).unwrap_or(600).clamp(30, 3600);
        let max_dl = args.get("maxDownloads").and_then(Value::as_u64).unwrap_or(3).clamp(1, 20) as u32;
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_existing_path_cfg(&self.root_canon, &cfg, file_path, false)?;
        let meta = fs::metadata(&abs).map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err("Target is not a regular file".into());
        }
        let token = random_base64url(24);
        let file_name = abs.file_name().unwrap_or_default().to_string_lossy().to_string();
        let now = now_ms();
        {
            let mut map = self.download_tokens.lock().unwrap();
            map.retain(|_, v| v.expires_at > now);
            map.insert(
                token.clone(),
                DownloadEntry {
                    abs_path: abs,
                    file_name,
                    remaining: max_dl,
                    expires_at: now + ttl * 1000,
                },
            );
        }
        Ok(json!({
            "url": format!("{}/mcp-download/{}", self.public_base_url, token),
            "filePath": rel,
            "sizeBytes": meta.len(),
            "ttlSeconds": ttl,
            "maxDownloads": max_dl
        }))
    }

    fn tool_create_upload_link(&self, args: &Value) -> Result<Value, String> {
        let raw_dir = args.get("targetDir").and_then(Value::as_str).unwrap_or("assets/images");
        let ttl = args.get("ttlSeconds").and_then(Value::as_i64).unwrap_or(600).clamp(30, 3600);
        let allow_text = args.get("allowTextFiles").and_then(Value::as_bool).unwrap_or(false);
        let rel = normalize_rel_posix(raw_dir)?;
        if rel.is_empty() || has_hidden_segment(&rel) {
            return Err("Invalid targetDir".into());
        }
        let token = random_base64url(24);
        let now = now_ms();
        {
            let mut map = self.upload_tokens.lock().unwrap();
            map.retain(|_, v| v.expires_at > now);
            map.insert(
                token.clone(),
                UploadEntry {
                    target_dir_rel: rel.clone(),
                    allow_text_files: allow_text,
                    expires_at: now + ttl * 1000,
                },
            );
        }
        Ok(json!({
            "url": format!("{}/ul/{}", self.public_base_url, token),
            "targetDir": rel,
            "ttlSeconds": ttl,
            "maxFileBytes": MAX_UPLOAD_BYTES
        }))
    }

    fn tool_create_preview_link(&self, args: &Value) -> Result<Value, String> {
        let file_path = args.get("filePath").and_then(Value::as_str).ok_or("filePath is required")?;
        let ttl = args.get("ttlSeconds").and_then(Value::as_i64).unwrap_or(1800).clamp(30, 7200);
        let cfg = self.config.read().unwrap().clone();
        let (abs, rel) = resolve_existing_path_cfg(&self.root_canon, &cfg, file_path, false)?;
        if !abs.is_file() {
            return Err("Target is not a regular file".into());
        }
        let token = random_base64url(24);
        let now = now_ms();
        let mime = get_mime_type(&abs);
        {
            let mut map = self.preview_tokens.lock().unwrap();
            map.retain(|_, v| v.expires_at > now);
            map.insert(
                token.clone(),
                PreviewEntry {
                    abs_path: abs,
                    expires_at: now + ttl * 1000,
                },
            );
        }
        Ok(json!({
            "url": format!("{}/pv/{}", self.public_base_url, token),
            "filePath": rel,
            "mimeType": mime,
            "ttlSeconds": ttl
        }))
    }
}

// ============================================================================
// HTTP Routes for Timed Download / Upload / Preview
// ============================================================================

pub async fn handle_download(
    State(tools): State<Arc<ToolEngine>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let now = now_ms();
    let entry = {
        let mut map = tools.download_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        let Some(item) = map.get_mut(&token) else {
            return (StatusCode::NOT_FOUND, "Download link expired or exhausted.").into_response();
        };
        if item.remaining == 0 {
            map.remove(&token);
            return (StatusCode::NOT_FOUND, "Download link exhausted.").into_response();
        }
        item.remaining -= 1;
        let cloned = item.clone();
        if item.remaining == 0 {
            map.remove(&token);
        }
        cloned
    };

    let Ok(bytes) = fs::read(&entry.abs_path) else {
        return (StatusCode::NOT_FOUND, "File no longer exists.").into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(cd) = HeaderValue::from_str(&format!(
        "attachment; filename*=UTF-8''{}",
        url::form_urlencoded::byte_serialize(entry.file_name.as_bytes()).collect::<String>()
    )) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("X-Robots-Tag", HeaderValue::from_static("noindex"));
    (StatusCode::OK, headers, bytes).into_response()
}

pub async fn handle_preview(
    State(tools): State<Arc<ToolEngine>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let now = now_ms();
    let entry = {
        let mut map = tools.preview_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        map.get(&token).cloned()
    };
    let Some(entry) = entry else {
        return (StatusCode::NOT_FOUND, "Preview link expired or invalid.").into_response();
    };
    let Ok(bytes) = fs::read(&entry.abs_path) else {
        return (StatusCode::NOT_FOUND, "File no longer exists.").into_response();
    };
    let mut headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(get_mime_type(&entry.abs_path)) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("X-Robots-Tag", HeaderValue::from_static("noindex"));
    (StatusCode::OK, headers, bytes).into_response()
}

pub async fn handle_upload_get(
    State(tools): State<Arc<ToolEngine>>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    let now = now_ms();
    let entry = {
        let mut map = tools.upload_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        map.get(&token).cloned()
    };
    let Some(entry) = entry else {
        return (StatusCode::NOT_FOUND, "Upload link expired or already used.").into_response();
    };
    let accept = if entry.allow_text_files {
        ""
    } else {
        r#"accept="image/png,image/jpeg,image/webp""#
    };
    let html = format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>上传文件到项目</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; display:flex; justify-content:center; align-items:center; min-height:100vh; box-sizing:border-box; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:16px; padding:24px; width:100%; max-width:420px; }}
  h2 {{ margin:0 0 8px; font-size:18px; }}
  p {{ margin:0 0 16px; font-size:13px; color:#94a3b8; }}
  input[type=file] {{ width:100%; padding:10px; background:#0f172a; border:1px dashed #475569; border-radius:10px; color:#cbd5e1; box-sizing:border-box; }}
  button {{ margin-top:14px; width:100%; padding:11px; border:0; border-radius:10px; background:#007AFF; color:#fff; font-size:15px; font-weight:600; cursor:pointer; }}
  progress {{ width:100%; margin-top:12px; display:none; }}
  #msg {{ margin-top:12px; font-size:13px; word-break:break-all; }}
</style>
</head>
<body>
<div class="card">
  <h2>上传文件到本地项目</h2>
  <p>目标目录：<code>{}</code>（上限 20 MB，一次性链接）</p>
  <input id="file" type="file" {} />
  <button id="btn">开始上传</button>
  <progress id="prog" value="0" max="100"></progress>
  <div id="msg"></div>
</div>
<script>
const btn = document.getElementById('btn');
const fileEl = document.getElementById('file');
const prog = document.getElementById('prog');
const msg = document.getElementById('msg');
btn.onclick = () => {{
  const f = fileEl.files && fileEl.files[0];
  if (!f) {{ msg.textContent = '请先选择文件'; return; }}
  if (f.size > {}) {{ msg.textContent = '文件超过 20 MB 限制'; return; }}
  btn.disabled = true;
  prog.style.display = 'block';
  const xhr = new XMLHttpRequest();
  xhr.open('POST', window.location.pathname, true);
  xhr.setRequestHeader('X-File-Name', encodeURIComponent(f.name));
  xhr.upload.onprogress = (e) => {{ if (e.lengthComputable) prog.value = Math.round((e.loaded / e.total) * 100); }};
  xhr.onload = () => {{
    msg.textContent = xhr.status === 200 ? '上传成功：' + xhr.responseText : '上传失败：' + xhr.responseText;
    if (xhr.status !== 200) btn.disabled = false;
  }};
  xhr.onerror = () => {{ msg.textContent = '网络错误'; btn.disabled = false; }};
  xhr.send(f);
}};
</script>
</body>
</html>"#,
        entry.target_dir_rel, accept, MAX_UPLOAD_BYTES
    );

    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub async fn handle_upload_post(
    State(tools): State<Arc<ToolEngine>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_UPLOAD_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "File exceeds 20 MB limit.").into_response();
    }
    let now = now_ms();
    let entry = {
        let mut map = tools.upload_tokens.lock().unwrap();
        map.retain(|_, v| v.expires_at > now);
        map.remove(&token)
    };
    let Some(entry) = entry else {
        return (StatusCode::NOT_FOUND, "Upload link expired or already used.").into_response();
    };

    let raw_name = headers
        .get("x-file-name")
        .and_then(|v| v.to_str().ok())
        .map(|s| url::form_urlencoded::parse(s.as_bytes()).map(|(k, _)| k.into_owned()).next().unwrap_or_else(|| s.to_string()))
        .unwrap_or_else(|| "upload.bin".to_string());

    let sanitized: String = Path::new(&raw_name)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "upload".into())
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) || ('\u{4e00}'..='\u{9fa5}').contains(&c) { c } else { '_' })
        .collect();

    let final_name = if let Some(img_ext) = detect_image_ext(&body) {
        let stem = Path::new(&sanitized)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("img_{}", now_ms()));
        format!("{stem}{img_ext}")
    } else if entry.allow_text_files {
        let ext = Path::new(&sanitized)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let allowed = tools
            .config
            .read()
            .unwrap()
            .writable_extensions
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&ext));
        if !allowed || is_binary_bytes(&body) {
            return (StatusCode::BAD_REQUEST, "Only PNG/JPEG/WebP or whitelisted text files allowed.").into_response();
        }
        sanitized
    } else {
        return (StatusCode::BAD_REQUEST, "Invalid image format (PNG/JPEG/WebP required).").into_response();
    };

    let target_dir_abs = tools.root_canon.join(&entry.target_dir_rel);
    if fs::create_dir_all(&target_dir_abs).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to create target dir").into_response();
    }
    let Ok(dir_canon) = fs::canonicalize(&target_dir_abs).map(|p| strip_win_prefix(&p)) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to resolve target dir").into_response();
    };
    if !dir_canon.starts_with(&tools.root_canon) {
        return (StatusCode::FORBIDDEN, "Path escapes project root").into_response();
    }
    let dest = dir_canon.join(&final_name);
    if dest.exists() && fs::symlink_metadata(&dest).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        return (StatusCode::BAD_REQUEST, "Destination cannot be a symlink").into_response();
    }
    if let Err(e) = atomic_write_bytes(&dest, &body) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    (
        StatusCode::OK,
        format!("{}/{} ({} bytes)", entry.target_dir_rel, final_name, body.len()),
    )
        .into_response()
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn walk_tree(
    abs: &Path,
    rel_prefix: &str,
    max_depth: usize,
    depth: usize,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    if depth > max_depth {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(abs)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() && is_excluded_dir(&name) {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if ft.is_dir() {
            out.push(json!({ "path": format!("{rel}/"), "type": "dir" }));
            if depth < max_depth {
                walk_tree(&entry.path(), &rel, max_depth, depth + 1, out)?;
            }
        } else if ft.is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.push(json!({ "path": rel, "type": "file", "size": size }));
        }
    }
    Ok(())
}

fn collect_files(abs: &Path, rel_prefix: &str, out: &mut Vec<(PathBuf, String)>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(abs)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if ft.is_dir() {
            if is_excluded_dir(&name) {
                continue;
            }
            collect_files(&entry.path(), &rel, out)?;
        } else if ft.is_file() {
            out.push((entry.path(), rel));
        }
    }
    Ok(())
}

fn random_hex_short() -> String {
    crate::config::random_hex(6)
}

fn check_catastrophic_command(cmd: &str) -> Result<(), String> {
    let low = cmd.to_ascii_lowercase();
    let blocked = [
        "diskpart",
        "format ",
        "bcdedit",
        "cipher /w",
        "rm -rf /",
        "rm -rf /*",
        "rd /s /q c:\\",
        "del /f /s /q c:\\",
        "stop-computer",
        "restart-computer",
        "shutdown /s",
        "shutdown /r",
    ];
    for pat in blocked {
        if low.contains(pat) {
            return Err(format!("Blocked catastrophic command pattern: {pat}"));
        }
    }
    Ok(())
}

fn format_approval_summary(tool_name: &str, args: &Value) -> String {
    match tool_name {
        "run_shell_command" => {
            let sh = args.get("shell").and_then(Value::as_str).unwrap_or("powershell");
            let c = args.get("command").and_then(Value::as_str).unwrap_or("");
            let cwd = args.get("cwd").and_then(Value::as_str).unwrap_or("(项目目录)");
            format!("[{sh}] 目录: {cwd}\n命令: {}", truncate_chars(c, 500))
        }
        "manage_background_process" => {
            let act = args.get("action").and_then(Value::as_str).unwrap_or("");
            let c = args.get("command").and_then(Value::as_str).or_else(|| args.get("id").and_then(Value::as_str)).unwrap_or("");
            format!("动作: {act} | {}", truncate_chars(c, 400))
        }
        "ssh_exec" => {
            let host = args.get("host").and_then(Value::as_str).unwrap_or("");
            let user = args.get("user").and_then(Value::as_str).unwrap_or("");
            let port = args.get("port").and_then(Value::as_u64).unwrap_or(22);
            let c = args.get("command").and_then(Value::as_str).unwrap_or("");
            let target = if user.is_empty() || host.contains('@') { host.to_string() } else { format!("{user}@{host}") };
            format!("SSH 目标: {target}:{port}\n远程命令: {}", truncate_chars(c, 500))
        }
        "delete_project_file" => {
            format!("删除文件: {}", args.get("filePath").and_then(Value::as_str).unwrap_or(""))
        }
        "rename_project_file" => {
            format!(
                "移动/重命名: {} -> {}",
                args.get("fromPath").and_then(Value::as_str).unwrap_or(""),
                args.get("toPath").and_then(Value::as_str).unwrap_or("")
            )
        }
        "git_commit" => {
            format!("Git Commit: {}", args.get("message").and_then(Value::as_str).unwrap_or(""))
        }
        "write_project_file" | "patch_project_file" => {
            format!("写入/修改文件: {}", args.get("filePath").and_then(Value::as_str).unwrap_or(""))
        }
        "capture_screen" => {
            let w = args.get("windowTitle").and_then(Value::as_str).unwrap_or("主屏幕");
            format!("截取屏幕/窗口图像: {w}")
        }
        "clipboard_rw" => {
            let act = args.get("action").and_then(Value::as_str).unwrap_or("read");
            format!("系统剪贴板操作: {act}")
        }
        "http_request" => {
            let m = args.get("method").and_then(Value::as_str).unwrap_or("GET");
            let u = args.get("url").and_then(Value::as_str).unwrap_or("");
            format!("HTTP 请求: {m} {u}")
        }
        _ => truncate_chars(&args.to_string(), 300),
    }
}

#[cfg(windows)]
pub fn decode_windows_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }
    unsafe {
        let len = MultiByteToWideChar(0, 0, bytes.as_ptr(), bytes.len() as i32, std::ptr::null_mut(), 0);
        if len > 0 {
            let mut wide = vec![0u16; len as usize];
            let written = MultiByteToWideChar(0, 0, bytes.as_ptr(), bytes.len() as i32, wide.as_mut_ptr(), len);
            if written > 0 {
                return String::from_utf16_lossy(&wide[..written as usize]);
            }
        }
    }
    String::from_utf8_lossy(bytes).to_string()
}

#[cfg(not(windows))]
pub fn decode_windows_bytes(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

pub fn build_shell_command(shell: &str, cmd_text: &str, cwd: &Path) -> Result<Command, String> {
    let mut cmd = if shell == "cmd" {
        let mut c = Command::new("cmd");
        c.args(["/d", "/c", &format!("chcp 65001>nul & {cmd_text}")]);
        c
    } else {
        let wrapped = format!(
            "$OutputEncoding = [System.Text.Encoding]::UTF8; \
             [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
             [Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
             chcp 65001 | Out-Null;\n{cmd_text}"
        );
        let utf16: Vec<u8> = wrapped.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let encoded = BASE64_STD.encode(utf16);
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded]);
        c
    };
    cmd.current_dir(cwd)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .env("LANG", "en_US.UTF-8");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    Ok(cmd)
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<(i32, bool, String, String), String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("Failed to spawn command: {e}"))?;
    let pid = child.id();

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = out_pipe {
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = err_pipe {
            let _ = std::io::Read::read_to_end(&mut r, &mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut timed_out = false;
    let mut code = -1i32;

    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                code = st.code().unwrap_or(0);
                break;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    #[cfg(windows)]
                    {
                        let mut tk = Command::new("taskkill");
                        tk.args(["/F", "/T", "/PID", &pid.to_string()]);
                        tk.creation_flags(CREATE_NO_WINDOW);
                        let _ = tk.output();
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("Wait error: {e}")),
        }
    }

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    Ok((code, timed_out, decode_windows_bytes(&out_bytes), decode_windows_bytes(&err_bytes)))
}

pub fn execute_shell_sync(shell: &str, cmd_text: &str, cwd: &Path, timeout: Duration) -> Result<(i32, bool, String, String), String> {
    let cmd = build_shell_command(shell, cmd_text, cwd)?;
    run_command_with_timeout(cmd, timeout)
}

fn spawn_pipe_reader<R: std::io::Read + Send + 'static>(
    reader: R,
    logs: Arc<Mutex<VecDeque<String>>>,
    is_err: bool,
) {
    std::thread::spawn(move || {
        let mut br = BufReader::new(reader);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match br.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let text = decode_windows_bytes(&buf).trim_end_matches(['\r', '\n']).to_string();
                    let line = if is_err { format!("[err] {text}") } else { text };
                    let mut q = logs.lock().unwrap();
                    q.push_back(line);
                    while q.len() > MAX_BG_LOG_LINES {
                        q.pop_front();
                    }
                }
            }
        }
    });
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(cwd);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let out = cmd.output().map_err(|e| format!("Failed to run git: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if !stderr.is_empty() { stderr } else { stdout });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn truncate_chars(text: &str, limit: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= limit {
        return text.to_string();
    }
    let head: String = chars[..limit].iter().collect();
    format!("{head}\n\n... [truncated at {limit} chars, total {} chars]", chars.len())
}

fn get_mime_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "html" | "htm" => "text/html; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "txt" | "py" | "rs" | "ts" | "toml" | "yaml" | "yml" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn detect_image_ext(buf: &[u8]) -> Option<&'static str> {
    if buf.len() >= 8 && buf[0] == 0x89 && buf[1] == 0x50 && buf[2] == 0x4E && buf[3] == 0x47 {
        return Some(".png");
    }
    if buf.len() >= 3 && buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF {
        return Some(".jpg");
    }
    if buf.len() >= 12 && &buf[0..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return Some(".webp");
    }
    None
}

fn ok_result(data: Value) -> Value {
    let text = match data {
        Value::String(s) => s,
        other => serde_json::to_string_pretty(&other).unwrap_or_else(|_| other.to_string()),
    };
    json!({ "content": [{ "type": "text", "text": text }] })
}

fn err_result(msg: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": format!("Error: {msg}") }], "isError": true })
}

fn all_tool_schemas() -> Vec<Value> {
    vec![
        json!({
            "name": "list_project_files",
            "title": "List Project Files",
            "description": "List directory tree of the bound local project.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subpath": { "type": "string" },
                    "maxDepth": { "type": "integer", "minimum": 1, "maximum": 10 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "search_project_files",
            "title": "Search Project Files",
            "description": "Read-only keyword or regex search across plain-text files.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "isRegex": { "type": "boolean" },
                    "caseSensitive": { "type": "boolean" },
                    "subpath": { "type": "string" },
                    "maxResults": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "contextChars": { "type": "integer", "minimum": 20, "maximum": 600 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "read_project_file",
            "title": "Read Project File",
            "description": "Read plain-text file by line range or charOffset/maxChars.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath"],
                "properties": {
                    "filePath": { "type": "string" },
                    "startLine": { "type": "integer", "minimum": 1 },
                    "endLine": { "type": "integer", "minimum": 1 },
                    "charOffset": { "type": "integer", "minimum": 0 },
                    "maxChars": { "type": "integer", "minimum": 1, "maximum": 100000 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "read_project_files",
            "title": "Read Multiple Project Files",
            "description": "Batch read 1-10 plain-text files.",
            "inputSchema": {
                "type": "object",
                "required": ["filePaths"],
                "properties": {
                    "filePaths": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 10 },
                    "maxCharsPerFile": { "type": "integer", "minimum": 100, "maximum": 100000 },
                    "maxTotalChars": { "type": "integer", "minimum": 100, "maximum": 100000 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "write_task_note",
            "title": "Write GEMINI_TASK.md",
            "description": "Overwrite GEMINI_TASK.md in the project root.",
            "inputSchema": {
                "type": "object",
                "required": ["content"],
                "properties": { "content": { "type": "string" } }
            },
            "annotations": { "destructiveHint": false }
        }),
        json!({
            "name": "patch_project_file",
            "title": "Patch Project File",
            "description": "Apply 1-20 sequential exact text replacements atomically.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath", "edits"],
                "properties": {
                    "filePath": { "type": "string" },
                    "edits": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": {
                            "type": "object",
                            "required": ["oldText", "newText"],
                            "properties": {
                                "oldText": { "type": "string" },
                                "newText": { "type": "string" }
                            }
                        }
                    }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "write_project_file",
            "title": "Write Project File",
            "description": "Create a new whitelisted text file or overwrite <=300-line file.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath", "content"],
                "properties": {
                    "filePath": { "type": "string" },
                    "content": { "type": "string" },
                    "allowOverwrite": { "type": "boolean" }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "rename_project_file",
            "title": "Rename Project File",
            "description": "Move or rename a whitelisted regular file.",
            "inputSchema": {
                "type": "object",
                "required": ["fromPath", "toPath"],
                "properties": {
                    "fromPath": { "type": "string" },
                    "toPath": { "type": "string" }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "delete_project_file",
            "title": "Delete Project File",
            "description": "Delete a single whitelisted regular file.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath"],
                "properties": { "filePath": { "type": "string" } }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "get_git_diff",
            "title": "Get Git Status & Diff",
            "description": "Read-only git status and diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "filePath": { "type": "string" },
                    "includeStaged": { "type": "boolean" }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "git_history",
            "title": "View Git History",
            "description": "Read-only git log or git show for a commit.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "commit": { "type": "string" },
                    "filePath": { "type": "string" },
                    "includeDiff": { "type": "boolean" }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "git_commit",
            "title": "Git Commit",
            "description": "Stage all changes and commit (only on explicit user request).",
            "inputSchema": {
                "type": "object",
                "required": ["message"],
                "properties": { "message": { "type": "string" } }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "run_build_check",
            "title": "Run Fixed Build / Quality Check",
            "description": "Run scripts/build.mjs, package.json build, cargo check, or python py_compile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkOnly": { "type": "boolean" },
                    "verbose": { "type": "boolean" }
                }
            },
            "annotations": { "destructiveHint": false }
        }),
        json!({
            "name": "run_shell_command",
            "title": "Run Local Shell Command",
            "description": "Execute a PowerShell or CMD command on the local Windows machine with full UTF-8/GBK support (acts like local SSH).",
            "inputSchema": {
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "shell": { "type": "string", "enum": ["powershell", "cmd"] },
                    "cwd": { "type": "string" },
                    "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 180 }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "manage_background_process",
            "title": "Manage Background Process",
            "description": "Start, list, tail logs, or stop long-running background commands (like dev servers or scripts).",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["start", "list", "logs", "stop"] },
                    "id": { "type": "string" },
                    "command": { "type": "string" },
                    "shell": { "type": "string", "enum": ["powershell", "cmd"] },
                    "cwd": { "type": "string" },
                    "tailLines": { "type": "integer", "minimum": 1, "maximum": 500 }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "ssh_exec",
            "title": "Remote SSH Execute",
            "description": "Run a shell command on a remote Linux/VPS host via OpenSSH (key, SSH agent, or optional password).",
            "inputSchema": {
                "type": "object",
                "required": ["host", "command"],
                "properties": {
                    "host": { "type": "string" },
                    "user": { "type": "string" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "command": { "type": "string" },
                    "keyPath": { "type": "string" },
                    "password": { "type": "string" },
                    "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 180 }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "get_system_info",
            "title": "Get Local System Info",
            "description": "Inspect local OS, CPU/RAM, disks, top running processes, and listening TCP ports.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include": { "type": "array", "items": { "type": "string", "enum": ["summary", "disks", "processes", "ports"] } }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "clipboard_rw",
            "title": "Read/Write System Clipboard",
            "description": "Read current text from Windows clipboard or write text into clipboard.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["read", "write"] },
                    "text": { "type": "string" }
                }
            },
            "annotations": { "destructiveHint": false }
        }),
        json!({
            "name": "capture_screen",
            "title": "Capture Screen / Window Screenshot",
            "description": "Capture primary screen or a matching window title to PNG, returning preview/download URLs and inline image for visual review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "windowTitle": { "type": "string" },
                    "maxWidth": { "type": "integer", "minimum": 480, "maximum": 3840 },
                    "ttlSeconds": { "type": "integer", "minimum": 30, "maximum": 7200 },
                    "returnImage": { "type": "boolean" }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "http_request",
            "title": "Local / Intranet HTTP Request",
            "description": "Send an HTTP GET/POST/PUT/DELETE request from the local machine (useful for testing localhost/LAN APIs).",
            "inputSchema": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "method": { "type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"] },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 60 }
                }
            },
            "annotations": { "destructiveHint": false }
        }),
        json!({
            "name": "create_download_link",
            "title": "Create Timed Download Link",
            "description": "Generate temporary download link for a project file.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath"],
                "properties": {
                    "filePath": { "type": "string" },
                    "ttlSeconds": { "type": "integer", "minimum": 30, "maximum": 3600 },
                    "maxDownloads": { "type": "integer", "minimum": 1, "maximum": 20 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "create_upload_link",
            "title": "Create One-Time Upload Link",
            "description": "Generate one-time mobile/browser upload link (max 20 MB).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "targetDir": { "type": "string" },
                    "ttlSeconds": { "type": "integer", "minimum": 30, "maximum": 3600 },
                    "allowTextFiles": { "type": "boolean" }
                }
            },
            "annotations": { "destructiveHint": true }
        }),
        json!({
            "name": "create_preview_link",
            "title": "Create Timed Inline Preview Link",
            "description": "Generate temporary inline browser preview URL.",
            "inputSchema": {
                "type": "object",
                "required": ["filePath"],
                "properties": {
                    "filePath": { "type": "string" },
                    "ttlSeconds": { "type": "integer", "minimum": 30, "maximum": 7200 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "list_local_skills",
            "title": "List Local Installed Skills",
            "description": "Discover locally installed AI skills (SKILL.md catalog) enabled on this Windows PC.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            },
            "annotations": { "readOnlyHint": true }
        }),
        json!({
            "name": "read_local_skill",
            "title": "Read Local Skill Instructions",
            "description": "Load the full SKILL.md manual and script paths for a named local skill so it can be run via run_shell_command.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" },
                    "maxChars": { "type": "integer", "minimum": 500, "maximum": 100000 }
                }
            },
            "annotations": { "readOnlyHint": true }
        }),
    ]
}
