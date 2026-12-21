use crate::config::{atomic_write_bytes, random_base64url, AppConfig};
use crate::oauth::now_ms;
use crate::sandbox::{
    has_hidden_segment, is_binary_bytes, is_binary_file, is_excluded_dir, normalize_rel_posix,
    resolve_existing_path, resolve_writable_target, strip_win_prefix,
};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use regex::{Regex, RegexBuilder};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const MAX_WRITE_BYTES: usize = 512 * 1024;
const MAX_OVERWRITE_LINES: usize = 300;
const MAX_UPLOAD_BYTES: usize = 20 * 1024 * 1024;
const MAX_GIT_CHARS: usize = 60_000;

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

pub struct ToolEngine {
    pub root_canon: PathBuf,
    pub public_base_url: String,
    pub config: Arc<RwLock<AppConfig>>,
    download_tokens: Mutex<HashMap<String, DownloadEntry>>,
    upload_tokens: Mutex<HashMap<String, UploadEntry>>,
    preview_tokens: Mutex<HashMap<String, PreviewEntry>>,
    pub log_fn: Arc<dyn Fn(&str) + Send + Sync>,
}

impl ToolEngine {
    pub fn new(
        root_canon: PathBuf,
        public_base_url: String,
        config: Arc<RwLock<AppConfig>>,
        log_fn: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Self {
        Self {
            root_canon,
            public_base_url: public_base_url.trim_end_matches('/').to_string(),
            config,
            download_tokens: Mutex::new(HashMap::new()),
            upload_tokens: Mutex::new(HashMap::new()),
            preview_tokens: Mutex::new(HashMap::new()),
            log_fn,
        }
    }

    pub fn list_tool_definitions(&self) -> Vec<Value> {
        let disabled = &self.config.read().unwrap().disabled_tools;
        all_tool_schemas()
            .into_iter()
            .filter(|t| {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                !disabled.contains(name)
            })
            .collect()
    }

    pub fn call_tool(&self, name: &str, args: &Value) -> Value {
        if self.config.read().unwrap().disabled_tools.contains(name) {
            return err_result(&format!("Tool '{name}' is disabled in desktop security settings"));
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
            "create_download_link" => self.tool_create_download_link(args),
            "create_upload_link" => self.tool_create_upload_link(args),
            "create_preview_link" => self.tool_create_preview_link(args),
            _ => Err(format!("Unknown tool: {name}")),
        };
        match res {
            Ok(v) => ok_result(v),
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
        let (abs, rel) = resolve_existing_path(&self.root_canon, subpath, true)?;
        if !abs.is_dir() {
            return Err("subpath must be a directory".into());
        }
        let mut items = Vec::new();
        walk_tree(&abs, &rel, max_depth, 1, &mut items)?;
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

        let (abs, rel) = resolve_existing_path(&self.root_canon, subpath, true)?;
        let mut files = Vec::new();
        if abs.is_file() {
            files.push((abs, rel));
        } else {
            collect_files(&abs, &rel, &mut files)?;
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
        let (abs, rel) = resolve_existing_path(&self.root_canon, file_path, false)?;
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

        let mut used = 0usize;
        let mut files = Vec::new();
        for item in arr {
            let fp = item.as_str().unwrap_or("");
            if used >= total_cap {
                files.push(json!({ "filePath": fp, "skipped": true, "reason": "maxTotalChars reached" }));
                continue;
            }
            match resolve_existing_path(&self.root_canon, fp, false) {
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
        let filter_rel = if let Some(fp) = args.get("filePath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(resolve_existing_path(&self.root_canon, fp, false)?.1)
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
        let filter_rel = if let Some(fp) = args.get("filePath").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            Some(resolve_existing_path(&self.root_canon, fp, false)?.1)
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
        Ok(json!({
            "exitCode": output.status.code().unwrap_or(1),
            "command": format!("{} {}", prog, cmd_args.join(" ")),
            "stdout": String::from_utf8_lossy(&output.stdout),
            "stderr": String::from_utf8_lossy(&output.stderr),
        }))
    }

    fn tool_create_download_link(&self, args: &Value) -> Result<Value, String> {
        let file_path = args.get("filePath").and_then(Value::as_str).ok_or("filePath is required")?;
        let ttl = args.get("ttlSeconds").and_then(Value::as_i64).unwrap_or(600).clamp(30, 3600);
        let max_dl = args.get("maxDownloads").and_then(Value::as_u64).unwrap_or(3).clamp(1, 20) as u32;
        let (abs, rel) = resolve_existing_path(&self.root_canon, file_path, false)?;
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
        let (abs, rel) = resolve_existing_path(&self.root_canon, file_path, false)?;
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
    ]
}
