use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process;

use stackcaliper_guard::{
    compute_risk_summary, finding_points, findings_to_json, findings_to_markdown, findings_to_sarif,
    sanitize_log_field, scan_repository, SCRIPT_VERSION,
};

const MAX_SUMMARY_READ_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
const OS_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")))]
const OS_O_NOFOLLOW: i32 = 0o100000;
#[cfg(any(
    all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")),
    target_os = "solaris",
    target_os = "illumos",
))]
const OS_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(unix, not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "m68k")),
    all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64", target_arch = "sparc", target_arch = "sparc64")),
    target_os = "solaris",
    target_os = "illumos",
))))]
const OS_O_NOFOLLOW: i32 = 0o400000;

fn is_bidi_char(code: u32) -> bool {
    matches!(code, 0x200E | 0x200F | 0x061C | 0x202A..=0x202E | 0x2066..=0x2069)
}

fn escape_gha_property(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            _ if code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code) => {
                for b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn escape_gha_data(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            _ if code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code) => {
                for b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

fn clean_gh_output_value(val: &str) -> String {
    val.chars()
        .filter(|c| !matches!(*c, '\r' | '\n' | '\0'))
        .collect()
}

fn write_stdout_line(line: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.write_all(b"\n");
}

fn write_stderr_error(msg: &str) {
    let mut err = io::stderr().lock();
    let safe = sanitize_log_field(msg);
    let _ = err.write_all(b"[ERROR] ");
    let _ = err.write_all(safe.as_bytes());
    let _ = err.write_all(b"\n");
}

fn open_nofollow_opts(opts: &mut fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(OS_O_NOFOLLOW);
    }
}

fn is_single_link(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink() <= 1
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn ensure_parent_dirs_nofollow(md_path: &Path) -> io::Result<PathBuf> {
    if md_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Parent traversal '..' forbidden in --summary-markdown path",
        ));
    }
    let parent = match md_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = md_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing filename in --summary-markdown path"))?;
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut existing = parent;
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            missing.push(name.to_os_string());
        } else {
            break;
        }
        match existing.parent() {
            Some(p) if !p.as_os_str().is_empty() => existing = p,
            _ => {
                existing = Path::new(".");
                break;
            }
        }
    }
    let mut cur = fs::canonicalize(existing)?;
    for name in missing.into_iter().rev() {
        cur.push(name);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Refusing to follow symbolic link for --summary-markdown: {}",
                            sanitize_log_field(&cur.to_string_lossy())
                        ),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "Non-directory ancestor in --summary-markdown path: {}",
                            sanitize_log_field(&cur.to_string_lossy())
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(err) => return Err(err),
        }
    }
    Ok(cur.join(file_name))
}

fn write_summary_markdown_safe(md_path: &Path, md: &str) -> io::Result<()> {
    let raw = md_path.to_string_lossy();
    if raw.chars().any(|c| {
        let code = c as u32;
        code < 0x20 || (0x7F..=0x9F).contains(&code) || is_bidi_char(code)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid control character in --summary-markdown path",
        ));
    }
    let target_path = ensure_parent_dirs_nofollow(md_path)?;
    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Refusing to follow symbolic link for --summary-markdown: {}",
                    sanitize_log_field(&raw)
                ),
            ));
        }
        if meta.file_type().is_file() && is_single_link(&meta) && meta.len() <= MAX_SUMMARY_READ_BYTES && meta.len() == md.len() as u64 {
            let mut ropts = fs::OpenOptions::new();
            ropts.read(true);
            open_nofollow_opts(&mut ropts);
            if let Ok(mut rfh) = ropts.open(&target_path) {
                if let Ok(rmeta) = rfh.metadata() {
                    if rmeta.file_type().is_file() && is_single_link(&rmeta) {
                        let mut existing = String::new();
                        if Read::by_ref(&mut rfh).take(MAX_SUMMARY_READ_BYTES + 1).read_to_string(&mut existing).is_ok()
                            && existing == md
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true);
    open_nofollow_opts(&mut opts);
    let mut fh = opts.open(&target_path)?;
    let fmeta = fh.metadata()?;
    if !fmeta.file_type().is_file() || !is_single_link(&fmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to write --summary-markdown to non-regular or hardlinked file",
        ));
    }
    fh.set_len(0)?;
    fh.write_all(md.as_bytes())
}

fn append_github_output_safe(gh_out: &str, payload: &str) {
    let trimmed = gh_out.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0') || is_bidi_char(c as u32)) {
        return;
    }
    let gh_path = Path::new(trimmed);
    if let Ok(meta) = fs::symlink_metadata(gh_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() || !is_single_link(&meta) {
            return;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    open_nofollow_opts(&mut opts);
    if let Ok(mut fh) = opts.open(gh_path) {
        if let Ok(fmeta) = fh.metadata() {
            if fmeta.file_type().is_file() && is_single_link(&fmeta) {
                let _ = fh.write_all(payload.as_bytes());
            }
        }
    }
}

fn print_help() {
    write_stdout_line(&format!(
        "stackcaliper-guard {SCRIPT_VERSION}\nUsage: stackcaliper-guard <target-path> [--format text|json|sarif] [--strict] [--summary-markdown <path>] [--version]"
    ));
}

fn main() {
    let raw_args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let args: Vec<String> = raw_args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut target: Option<PathBuf> = None;
    let mut format = String::from("text");
    let mut summary_md: Option<PathBuf> = None;
    let mut strict = false;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < args.len() {
        let cur = args[i].as_str();
        if !end_of_opts {
            if cur == "-h" || cur == "--help" {
                print_help();
                return;
            }
            if cur == "-V" || cur == "--version" {
                write_stdout_line(&format!("stackcaliper-guard {SCRIPT_VERSION}"));
                return;
            }
            if cur == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            match cur {
                "--strict" => {
                    strict = true;
                    i += 1;
                    continue;
                }
                "--format" => {
                    i += 1;
                    if i >= args.len() {
                        write_stderr_error("--format requires one of: text, json, sarif");
                        process::exit(2);
                    }
                    format = args[i].clone();
                    i += 1;
                    continue;
                }
                val if val.starts_with("--format=") => {
                    format = val.trim_start_matches("--format=").to_string();
                    i += 1;
                    continue;
                }
                "--summary-markdown" => {
                    i += 1;
                    if i >= args.len() {
                        write_stderr_error("--summary-markdown requires a file path");
                        process::exit(2);
                    }
                    summary_md = Some(PathBuf::from(&args[i]));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--summary-markdown=") => {
                    summary_md = Some(PathBuf::from(val.trim_start_matches("--summary-markdown=")));
                    i += 1;
                    continue;
                }
                val if val.starts_with('-') => {
                    write_stderr_error(&format!("Unknown flag: {val}"));
                    process::exit(2);
                }
                _ => {}
            }
        }
        if target.is_none() {
            target = Some(PathBuf::from(&raw_args[i]));
        } else {
            write_stderr_error(&format!("Unexpected positional argument: {cur}"));
            process::exit(2);
        }
        i += 1;
    }

    if !matches!(format.as_str(), "text" | "json" | "sarif") {
        write_stderr_error(&format!(
            "Invalid format '{format}'. Expected text, json, or sarif."
        ));
        process::exit(2);
    }

    let target_path = target.unwrap_or_else(|| PathBuf::from("."));
    let findings = match scan_repository(&target_path) {
        Ok(list) => list,
        Err(err) => {
            write_stderr_error(&err.to_string());
            process::exit(2);
        }
    };

    if let Some(md_path) = summary_md {
        let md = findings_to_markdown(&findings);
        if let Err(err) = write_summary_markdown_safe(&md_path, &md) {
            write_stderr_error(&format!(
                "Failed writing Markdown summary to {}: {err}",
                md_path.to_string_lossy()
            ));
            process::exit(2);
        }
    }

    let summary = compute_risk_summary(&findings);
    if let Ok(gh_out) = env::var("GITHUB_OUTPUT") {
        let gh_payload = format!(
            "count={}\nrisk_score={}\nraw_risk_score={}\nrisk_grade={}\nremediation_sla={}\nactive_rules_checked={}\n",
            summary.count,
            summary.risk_score,
            summary.raw_score,
            clean_gh_output_value(summary.risk_grade),
            clean_gh_output_value(summary.remediation_sla),
            summary.active_rules_checked
        );
        append_github_output_safe(&gh_out, &gh_payload);
    }
    match format.as_str() {
        "sarif" => write_stdout_line(&findings_to_sarif(&findings)),
        "json" => write_stdout_line(&findings_to_json(&findings)),
        _ => {
            let in_gha = env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true");
            let use_color = std::io::stdout().is_terminal()
                || in_gha
                || env::var("FORCE_COLOR").ok().as_deref() == Some("1");
            let (c_red, c_yel, c_grn, c_rst) = if use_color {
                ("\x1b[31;1m", "\x1b[33;1m", "\x1b[32;1m", "\x1b[0m")
            } else {
                ("", "", "", "")
            };
            if findings.is_empty() {
                write_stdout_line(&format!(
                    "{c_grn}[PASS]{c_rst} StackCaliper Guard checked {} rules and found 0 issues. Risk Score: {}/100 (Raw: {}, Grade {}) | SLA: {}",
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.remediation_sla
                ));
            } else {
                for f in &findings {
                    let pts = finding_points(&f.level);
                    let col = if f.level == "error" { c_red } else { c_yel };
                    let sev_lbl = sanitize_log_field(&f.level.to_ascii_uppercase());
                    let fp_safe = sanitize_log_field(&f.file_path);
                    let rid_safe = sanitize_log_field(&f.rule_id);
                    let msg_safe = sanitize_log_field(&f.message);
                    let fix_safe = sanitize_log_field(&f.remediation);
                    write_stdout_line(&format!(
                        "{col}[{sev_lbl} +{pts}pts]{c_rst} {fp_safe}:{} ({rid_safe}) {msg_safe} | Fix: {fix_safe}",
                        f.line
                    ));
                    if in_gha {
                        let kind = if f.level == "error" { "error" } else { "warning" };
                        let gha_file = escape_gha_property(&f.file_path);
                        let gha_title = escape_gha_property(&format!("{} (+{}pts)", f.rule_id, pts));
                        let gha_data = escape_gha_data(&format!("{} | Fix: {}", f.message, f.remediation));
                        write_stdout_line(&format!(
                            "::{kind} file={gha_file},line={},title={gha_title}::{gha_data}",
                            f.line.max(1)
                        ));
                    }
                }
                let s_col = if summary.error_count > 0 { c_red } else { c_yel };
                write_stdout_line(&format!(
                    "{s_col}Summary:{c_rst} {} findings across {} rules | Risk Score: {}/100 (Raw: {}, Grade {}) | Formula: {} | Remediation SLA: {}",
                    summary.count,
                    summary.active_rules_checked,
                    summary.risk_score,
                    summary.raw_score,
                    summary.risk_grade,
                    summary.formula,
                    summary.remediation_sla
                ));
            }
        }
    }

    if strict && !findings.is_empty() {
        process::exit(1);
    }
}
