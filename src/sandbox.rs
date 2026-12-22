use crate::config::AppConfig;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub const EXCLUDED_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "gemini-local-mcp",
    "gemini-mcp-data",
    "assets",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
];

pub const BINARY_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".pdb",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac",
    ".sqlite", ".db", ".pyc", ".class", ".jar", ".wasm",
];

pub fn is_excluded_dir(name: &str) -> bool {
    EXCLUDED_DIRS.iter().any(|&d| d.eq_ignore_ascii_case(name))
}

pub fn normalize_rel_posix(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed == "." {
        return Ok(String::new());
    }
    let p = Path::new(&trimmed);
    if p.is_absolute() || trimmed.starts_with('/') || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':') {
        return Err("Absolute paths are not allowed".to_string());
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_string_lossy().to_string();
                if !s.is_empty() {
                    parts.push(s);
                }
            }
            Component::CurDir => {}
            Component::ParentDir => return Err("Path traversal (..) is not allowed".to_string()),
            Component::RootDir | Component::Prefix(_) => return Err("Absolute paths are not allowed".to_string()),
        }
    }
    Ok(parts.join("/"))
}

pub fn has_hidden_segment(rel_posix: &str) -> bool {
    rel_posix
        .split('/')
        .any(|seg| !seg.is_empty() && seg.starts_with('.'))
}

pub fn is_binary_bytes(buf: &[u8]) -> bool {
    let sample_len = buf.len().min(4096);
    if sample_len == 0 {
        return false;
    }
    let mut suspicious = 0usize;
    for &b in &buf[..sample_len] {
        if b == 0 {
            return true;
        }
        if b < 7 || (b > 14 && b < 32) {
            suspicious += 1;
        }
    }
    (suspicious as f64) / (sample_len as f64) > 0.15
}

pub fn is_binary_file(abs_path: &Path) -> Result<bool, String> {
    if let Some(ext) = abs_path.extension().and_then(|e| e.to_str()) {
        let dotted = format!(".{}", ext.to_ascii_lowercase());
        if BINARY_EXTENSIONS.iter().any(|&b| b == dotted) {
            return Ok(true);
        }
    }
    let mut file = fs::File::open(abs_path).map_err(|e| format!("Failed to open file: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = file.read(&mut buf).map_err(|e| format!("Failed to read file: {e}"))?;
    Ok(is_binary_bytes(&buf[..n]))
}

pub fn strip_win_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

pub fn validate_project_directory(dir_str: &str, data_dir: &Path, relax_limits: bool) -> Result<PathBuf, String> {
    let trimmed = dir_str.trim();
    if trimmed.is_empty() {
        return Err("目录路径为空".to_string());
    }
    let raw = Path::new(trimmed);
    if !raw.exists() || !raw.is_dir() {
        return Err(format!("目录不存在或不是文件夹：{trimmed}"));
    }
    let meta = fs::symlink_metadata(raw).map_err(|e| format!("无法读取目录属性：{e}"))?;
    if meta.file_type().is_symlink() {
        return Err("禁止选择符号链接作为项目目录".to_string());
    }
    let canon = strip_win_prefix(&fs::canonicalize(raw).map_err(|e| format!("路径解析失败：{e}"))?);
    let canon_str = canon.to_string_lossy().trim_end_matches(['\\', '/']).to_string();

    // Always protect MCP's own credentials/tokens directory
    let data_canon = strip_win_prefix(&fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf()));
    let c_low = canon_str.to_ascii_lowercase();
    let d_low = data_canon.to_string_lossy().trim_end_matches(['\\', '/']).to_ascii_lowercase();
    if c_low == d_low || c_low.starts_with(&(d_low.clone() + "\\")) {
        return Err("禁止直接选择程序凭据数据目录（gemini-mcp-data）".to_string());
    }

    if relax_limits {
        return Ok(canon);
    }

    // Reject drive roots (e.g. C:, D:)
    if canon_str.len() <= 3 && canon_str.ends_with(':') {
        return Err("禁止选择磁盘根目录（可在「安全与工具权限」开启放宽目录限制）".to_string());
    }

    if d_low.starts_with(&(c_low.clone() + "\\")) {
        return Err("禁止选择包含程序数据目录的上级目录（防泄露凭据和 Token）".to_string());
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let e_canon = strip_win_prefix(&fs::canonicalize(exe_dir).unwrap_or_else(|_| exe_dir.to_path_buf()));
            let e_low = e_canon.to_string_lossy().trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if c_low == e_low || d_low.starts_with(&(c_low.clone() + "\\")) {
                return Err("禁止选择包含 MCP 数据目录的上级目录".to_string());
            }
        }
    }

    // Reject system directories and user profile root
    for env_key in ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE"] {
        if let Ok(val) = std::env::var(env_key) {
            let v_low = val.trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if c_low == v_low {
                return Err(format!("禁止直接选择系统目录或用户主目录（可开启放宽目录限制）：{val}"));
            }
            if (env_key == "SystemRoot" || env_key == "WINDIR" || env_key.starts_with("ProgramFiles"))
                && c_low.starts_with(&(v_low + "\\"))
            {
                return Err("禁止选择 Windows 系统或程序安装目录（可开启放宽目录限制）".to_string());
            }
        }
    }

    Ok(canon)
}

fn assert_inside_root(root_canon: &Path, target_canon: &Path) -> Result<(), String> {
    if target_canon.starts_with(root_canon) {
        Ok(())
    } else {
        Err("Access denied: path escapes project root".to_string())
    }
}

pub fn resolve_existing_path(root_canon: &Path, rel_input: &str, allow_root: bool) -> Result<(PathBuf, String), String> {
    let rel = normalize_rel_posix(rel_input)?;
    if rel.is_empty() {
        if !allow_root {
            return Err("Invalid relative file path".to_string());
        }
        return Ok((root_canon.to_path_buf(), String::new()));
    }
    let mut walk = root_canon.to_path_buf();
    for seg in rel.split('/') {
        walk = walk.join(seg);
        let meta = fs::symlink_metadata(&walk).map_err(|_| format!("Path not found: {rel}"))?;
        if meta.file_type().is_symlink() {
            return Err("Symbolic links are not allowed".to_string());
        }
    }
    let target_canon = strip_win_prefix(&fs::canonicalize(&walk).map_err(|e| format!("Invalid path: {e}"))?);
    assert_inside_root(root_canon, &target_canon)?;
    Ok((target_canon, rel))
}

pub fn is_protected_secret_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if norm.contains("/zaoma-mcp-data/") || norm.ends_with("/zaoma-mcp-data")
        || norm.contains("/gemini-mcp-data/") || norm.ends_with("/gemini-mcp-data")
        || norm.contains("/.ssh/") || norm.ends_with("/.ssh")
    {
        return true;
    }
    let fname = path.file_name().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if (norm.contains("/.gemini/config/skills/") || norm.contains("/.agents/skills/") || norm.contains("/.codex/skills/"))
        && matches!(fname.as_str(), "config.json" | "credentials.json" | "tokens.json" | ".env" | "secrets.json")
    {
        return true;
    }
    false
}

pub fn is_git_internal_segment(path_str: &str) -> bool {
    path_str
        .replace('\\', "/")
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".git"))
}

pub fn resolve_existing_path_cfg(
    root_canon: &Path,
    cfg: &AppConfig,
    raw_input: &str,
    allow_root: bool,
) -> Result<(PathBuf, String), String> {
    if !cfg.relax_directory_limits {
        return resolve_existing_path(root_canon, raw_input, allow_root);
    }
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed == "." {
        if !allow_root {
            return Err("Invalid file path".to_string());
        }
        return Ok((root_canon.to_path_buf(), ".".to_string()));
    }
    let raw_p = Path::new(trimmed);
    let candidate = if raw_p.is_absolute() {
        raw_p.to_path_buf()
    } else {
        root_canon.join(raw_p)
    };
    if !candidate.exists() {
        return Err(format!("Path not found: {trimmed}"));
    }
    let canon = strip_win_prefix(&fs::canonicalize(&candidate).map_err(|e| format!("Invalid path: {e}"))?);
    if is_protected_secret_path(&canon) {
        return Err("Access denied: protected credentials/SSH/data path cannot be read or modified via file tools".to_string());
    }
    let disp = if let Ok(rel) = canon.strip_prefix(root_canon) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if s.is_empty() { ".".to_string() } else { s }
    } else {
        canon.to_string_lossy().to_string()
    };
    Ok((canon, disp))
}

pub fn resolve_cwd_for_shell(
    root_canon: &Path,
    cfg: &AppConfig,
    cwd_opt: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(raw) = cwd_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(root_canon.to_path_buf());
    };
    let (abs, _) = resolve_existing_path_cfg(root_canon, cfg, raw, true)?;
    if !abs.is_dir() {
        return Err(format!("Working directory is not a folder: {raw}"));
    }
    Ok(abs)
}

pub fn resolve_writable_target(
    root_canon: &Path,
    cfg: &AppConfig,
    rel_input: &str,
    must_exist: bool,
) -> Result<(PathBuf, String), String> {
    if cfg.relax_directory_limits {
        let trimmed = rel_input.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Err("Invalid target file path".to_string());
        }
        if is_git_internal_segment(trimmed) {
            return Err("Writing inside .git directory is blocked".to_string());
        }
        let raw_p = Path::new(trimmed);
        let candidate = if raw_p.is_absolute() {
            raw_p.to_path_buf()
        } else {
            root_canon.join(raw_p)
        };
        if is_protected_secret_path(&candidate) {
            return Err("Access denied: protected credentials/SSH/data path cannot be modified".to_string());
        }
        if !cfg.allow_hidden_files {
            if let Some(fname) = candidate.file_name().and_then(|s| s.to_str()) {
                if fname.starts_with('.') {
                    return Err("Hidden files (starting with .) require allow_hidden_files enabled".to_string());
                }
            }
        }
        if candidate.exists() {
            let meta = fs::symlink_metadata(&candidate).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Err("Symbolic links are not allowed in target path".to_string());
            }
            if meta.is_dir() {
                return Err("Target path is a directory".to_string());
            }
        } else if must_exist {
            return Err(format!("File does not exist: {trimmed}"));
        }
        let disp = candidate.to_string_lossy().to_string();
        return Ok((candidate, disp));
    }

    let rel = normalize_rel_posix(rel_input)?;
    if rel.is_empty() {
        return Err("Invalid target file path".to_string());
    }
    if is_git_internal_segment(&rel) {
        return Err("Writing inside .git directory is blocked".to_string());
    }
    if !cfg.allow_hidden_files && has_hidden_segment(&rel) {
        return Err("Hidden files or directories (starting with .) are not writable".to_string());
    }
    if rel.split('/').any(is_excluded_dir) {
        return Err(format!("Write denied: \"{rel}\" is inside an excluded directory"));
    }

    let ext = Path::new(&rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    if !cfg.writable_extensions.iter().any(|allowed| allowed.eq_ignore_ascii_case(&ext)) {
        return Err(format!(
            "Write denied: extension \"{}\" is not in writable_extensions",
            if ext.is_empty() { "(none)" } else { &ext }
        ));
    }

    if !cfg.allow_all_non_hidden_text_files {
        let in_prefix = cfg.writable_prefixes.iter().any(|p| rel.starts_with(p));
        if !in_prefix {
            return Err(format!("Write denied: \"{rel}\" is outside writable_prefixes"));
        }
    }

    let segments: Vec<&str> = rel.split('/').collect();
    let mut walk = root_canon.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        walk = walk.join(seg);
        if walk.exists() {
            let meta = fs::symlink_metadata(&walk).map_err(|e| e.to_string())?;
            if meta.file_type().is_symlink() {
                return Err("Symbolic links are not allowed in target path".to_string());
            }
            if idx == segments.len() - 1 && meta.is_dir() {
                return Err("Target path is a directory".to_string());
            }
            let c = strip_win_prefix(&fs::canonicalize(&walk).map_err(|e| e.to_string())?);
            assert_inside_root(root_canon, &c)?;
        } else if must_exist && idx == segments.len() - 1 {
            return Err(format!("File does not exist: {rel}"));
        }
    }

    Ok((walk, rel))
}
