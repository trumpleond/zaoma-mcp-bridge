use crate::config::AppConfig;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillSummary {
    pub name: String,
    pub description: String,
    pub skill_dir: String,
    pub source_root: String,
    pub script_count: usize,
}

pub fn default_skill_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE") {
        let h = PathBuf::from(home);
        for rel in [
            r".gemini\config\skills",
            r".agents\skills",
            r".codex\skills",
        ] {
            let p = h.join(rel);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }
    roots
}

pub fn effective_skill_roots(cfg: &AppConfig) -> Vec<PathBuf> {
    if !cfg.skill_dirs.is_empty() {
        return cfg
            .skill_dirs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .collect();
    }
    default_skill_roots()
}

pub fn init_default_skill_dirs_if_empty(cfg: &mut AppConfig) -> bool {
    if !cfg.skill_dirs.is_empty() {
        return false;
    }
    let defaults: Vec<String> = default_skill_roots()
        .into_iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    if defaults.is_empty() {
        return false;
    }
    cfg.skill_dirs = defaults;
    true
}

fn parse_skill_frontmatter(raw: &str, fallback_name: &str) -> (String, String) {
    let normalized = raw.replace("\r\n", "\n");
    let mut name = fallback_name.to_string();
    let mut description = String::new();

    if let Some(rest) = normalized.strip_prefix("---\n") {
        if let Some(end_idx) = rest.find("\n---") {
            let fm = &rest[..end_idx];
            let lines: Vec<&str> = fm.lines().collect();
            let mut i = 0usize;
            while i < lines.len() {
                let line = lines[i];
                let trimmed = line.trim();
                if let Some(v) = trimmed.strip_prefix("name:") {
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if !val.is_empty() {
                        name = val.to_string();
                    }
                } else if let Some(v) = trimmed.strip_prefix("description:") {
                    let rest_v = v.trim();
                    if rest_v == ">" || rest_v == ">-" || rest_v == "|" || rest_v == "|-" {
                        let mut parts = Vec::new();
                        let mut j = i + 1;
                        while j < lines.len() {
                            let nxt = lines[j];
                            if nxt.starts_with(' ') || nxt.starts_with('\t') {
                                let t = nxt.trim();
                                if !t.is_empty() {
                                    parts.push(t);
                                }
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        description = parts.join(" ");
                        i = j;
                        continue;
                    } else {
                        description = rest_v.trim_matches('"').trim_matches('\'').to_string();
                    }
                }
                i += 1;
            }
        }
    }

    if description.is_empty() {
        for line in normalized.lines() {
            let t = line.trim();
            if t.is_empty() || t == "---" || t.starts_with('#') {
                continue;
            }
            description = t.chars().take(240).collect();
            break;
        }
    }

    (name, description)
}

fn is_sensitive_skill_file(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "config.json" | "credentials.json" | "tokens.json" | ".env" | ".env.local" | "secrets.json"
    ) || low.ends_with(".key")
        || low.ends_with(".pem")
        || low.ends_with(".pfx")
}

fn collect_skill_subfiles(dir: &Path, rel_prefix: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut items: Vec<_> = entries.filter_map(Result::ok).collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with('.') || fname == "__pycache__" || fname == "node_modules" {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            fname.clone()
        } else {
            format!("{rel_prefix}/{fname}")
        };
        if ft.is_dir() {
            collect_skill_subfiles(&entry.path(), &rel, out);
        } else if ft.is_file() && !is_sensitive_skill_file(&fname) {
            out.push(rel);
        }
    }
}

pub fn discover_local_skills(cfg: &AppConfig) -> Vec<SkillSummary> {
    let roots = effective_skill_roots(cfg);
    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else { continue };
        let mut dirs: Vec<_> = entries.filter_map(Result::ok).collect();
        dirs.sort_by_key(|e| e.file_name());
        let root_str = root.to_string_lossy().to_string();

        for entry in dirs {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let dir_path = entry.path();
            let skill_md = dir_path.join("SKILL.md");
            if !skill_md.is_file() {
                continue;
            }
            let folder_name = entry.file_name().to_string_lossy().to_string();
            let Ok(raw) = fs::read_to_string(&skill_md) else { continue };
            let (name, description) = parse_skill_frontmatter(&raw, &folder_name);
            let key = name.to_ascii_lowercase();
            if !seen.insert(key) {
                continue;
            }

            let mut scripts = Vec::new();
            let scripts_dir = dir_path.join("scripts");
            if scripts_dir.is_dir() {
                collect_skill_subfiles(&scripts_dir, "scripts", &mut scripts);
            }

            results.push(SkillSummary {
                name,
                description,
                skill_dir: dir_path.to_string_lossy().to_string(),
                source_root: root_str.clone(),
                script_count: scripts.len(),
            });
        }
    }

    results.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    results
}

pub fn list_enabled_skills_json(cfg: &AppConfig) -> Value {
    let all = discover_local_skills(cfg);
    let enabled: Vec<SkillSummary> = all
        .into_iter()
        .filter(|s| !cfg.disabled_skills.contains(&s.name))
        .collect();
    json!({
        "count": enabled.len(),
        "skills": enabled,
        "hint": "Call read_local_skill with a skill's name to load its SKILL.md instructions and script paths, then use run_shell_command to execute it."
    })
}

pub fn read_skill_detail(cfg: &AppConfig, req_name: &str, max_chars: usize) -> Result<Value, String> {
    let trimmed = req_name.trim();
    if trimmed.is_empty() {
        return Err("name is required".into());
    }
    let all = discover_local_skills(cfg);
    let found = all
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(trimmed))
        .ok_or_else(|| format!("Local skill not found: {trimmed}"))?;

    if cfg.disabled_skills.contains(&found.name) {
        return Err(format!("Local skill '{}' is disabled in desktop settings", found.name));
    }

    let skill_dir = PathBuf::from(&found.skill_dir);
    let skill_md_path = skill_dir.join("SKILL.md");
    let raw = fs::read_to_string(&skill_md_path)
        .map_err(|e| format!("Failed to read SKILL.md: {e}"))?;
    let chars: Vec<char> = raw.chars().collect();
    let truncated = chars.len() > max_chars;
    let content: String = chars.into_iter().take(max_chars).collect();

    let mut files = Vec::new();
    collect_skill_subfiles(&skill_dir, "", &mut files);

    Ok(json!({
        "name": found.name,
        "description": found.description,
        "skillDir": found.skill_dir,
        "skillMdPath": skill_md_path.to_string_lossy(),
        "files": files,
        "truncated": truncated,
        "content": content
    }))
}
