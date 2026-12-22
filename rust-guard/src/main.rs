#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{self, Command, Stdio};

use stackcaliper_guard::{
    compute_risk_summary_with_live_rules, finding_points, findings_to_json_with_live_rules,
    findings_to_markdown_with_live_rules, findings_to_sarif_with_live_rules, sanitize_log_field,
    parse_iso8601_utc_unix_secs, scan_repository_with_live_rules,
    verify_and_parse_live_rules_json_with_policy, LiveOverlayRule, LIVE_GUARD_MAX_AGE_SECS,
    LIVE_GUARD_MAX_BYTES, MLDSA87_PK_BYTES, SCRIPT_VERSION,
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
    let mut prev_ch = '\0';
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            '#' if prev_ch == '#' => out.push_str("%23"),
            _ if code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code) => {
                for b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            _ => out.push(ch),
        }
        prev_ch = ch;
    }
    out
}

fn escape_gha_data(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut utf8_buf = [0u8; 4];
    let mut prev_ch = '\0';
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            '#' if prev_ch == '#' => out.push_str("%23"),
            ':' if prev_ch == ':' => out.push_str("%3A"),
            _ if code < 0x20 || (0x7F..=0x9F).contains(&code) || code == 0x2028 || code == 0x2029 || is_bidi_char(code) => {
                for b in ch.encode_utf8(&mut utf8_buf).as_bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            _ => out.push(ch),
        }
        prev_ch = ch;
    }
    out
}

fn clean_gh_output_value(val: &str) -> String {
    val.chars()
        .filter(|c| {
            let code = *c as u32;
            code >= 0x20 && !(0x7F..=0x9F).contains(&code) && code != 0x2028 && code != 0x2029 && !is_bidi_char(code)
        })
        .collect()
}

fn is_allowed_fallback_status(s: &str) -> bool {
    if matches!(s, "disabled" | "fallback_404" | "fallback_legacy_sig_alg" | "fallback_pre_1_30_0" | "offline_fallback" | "curl_unavailable") {
        return true;
    }
    if let Some(rest) = s.strip_prefix("offline_http_") {
        return rest.len() == 3 && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn write_stdout_line(line: &str) {
    let mut out = io::stdout().lock();
    if let Err(err) = out.write_all(line.as_bytes()).and_then(|()| out.write_all(b"\n")) {
        write_stderr_error(&format!("Failed writing stdout: {err}"));
        process::exit(2);
    }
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

fn verify_existing_parents_nofollow(path: &Path, label: &str) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Parent traversal '..' forbidden in {label} path"),
                ));
            }
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "Refusing to follow symbolic link for {label}: {}",
                                    sanitize_log_field(&cur.to_string_lossy())
                                ),
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "Non-directory ancestor in {label} path: {}",
                                    sanitize_log_field(&cur.to_string_lossy())
                                ),
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(())
}

fn ensure_parent_dirs_nofollow(out_path: &Path, label: &str) -> io::Result<PathBuf> {
    if out_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Parent traversal '..' forbidden in {label} path"),
        ));
    }
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = out_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("Missing filename in {label} path")))?;
    verify_existing_parents_nofollow(parent, label)?;
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Parent traversal '..' forbidden in {label} path"),
                ));
            }
            Component::Normal(name) => {
                cur.push(name);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "Refusing to follow symbolic link for {label}: {}",
                                    sanitize_log_field(&cur.to_string_lossy())
                                ),
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "Non-directory ancestor in {label} path: {}",
                                    sanitize_log_field(&cur.to_string_lossy())
                                ),
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(cur.join(file_name))
}

fn write_output_file_safe(out_path: &Path, content: &str, label: &str) -> io::Result<()> {
    let raw = out_path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Non-UTF-8 characters forbidden in {label} path"),
        )
    })?;
    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Trailing directory separator forbidden in {label} path"),
        ));
    }
    if raw.chars().any(|c| {
        let code = c as u32;
        code < 0x20 || (0x7F..=0x9F).contains(&code) || is_bidi_char(code)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Invalid control character in {label} path"),
        ));
    }
    if out_path.components().any(|c| {
        matches!(c, Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(".git"))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing to write {label} inside .git metadata"),
        ));
    }
    let target_path = ensure_parent_dirs_nofollow(out_path, label)?;
    let existing_id: Option<(u64, u64)> = match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to follow symbolic link for {label}: {}",
                        sanitize_log_field(raw)
                    ),
                ));
            }
            if !meta.file_type().is_file() || !is_single_link(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Refusing to write {label} to non-regular or hardlinked file"),
                ));
            }
            #[cfg(unix)]
            let pre_id = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            #[cfg(not(unix))]
            let pre_id = (0u64, 0u64);
            if meta.len() <= MAX_SUMMARY_READ_BYTES && meta.len() == content.len() as u64 {
                let mut ropts = fs::OpenOptions::new();
                ropts.read(true);
                open_nofollow_opts(&mut ropts);
                if let Ok(mut rfh) = ropts.open(&target_path) {
                    if let Ok(rmeta) = rfh.metadata() {
                        #[cfg(unix)]
                        let rid_ok = {
                            use std::os::unix::fs::MetadataExt;
                            (rmeta.dev(), rmeta.ino()) == pre_id
                        };
                        #[cfg(not(unix))]
                        let rid_ok = true;
                        if rid_ok && rmeta.file_type().is_file() && is_single_link(&rmeta) {
                            let mut existing = String::new();
                            if Read::by_ref(&mut rfh)
                                .take(MAX_SUMMARY_READ_BYTES + 1)
                                .read_to_string(&mut existing)
                                .is_ok()
                                && existing == content
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            Some(pre_id)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let mut opts = fs::OpenOptions::new();
    if existing_id.is_some() {
        opts.write(true);
    } else {
        opts.write(true).create_new(true);
    }
    open_nofollow_opts(&mut opts);
    let mut fh = opts.open(&target_path)?;
    let fmeta = fh.metadata()?;
    if !fmeta.file_type().is_file() || !is_single_link(&fmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing to write {label} to non-regular or hardlinked file"),
        ));
    }
    #[cfg(unix)]
    if let Some(pre_id) = existing_id {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != pre_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Concurrent file replacement detected for {label}"),
            ));
        }
    }
    fh.set_len(0)?;
    fh.write_all(content.as_bytes())
}

fn append_github_output_safe(gh_out: &str, payload: &str) -> io::Result<()> {
    let trimmed = gh_out.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.ends_with('/') || trimmed.ends_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Trailing directory separator forbidden in GITHUB_OUTPUT path",
        ));
    }
    if trimmed.chars().any(|c| {
        let code = c as u32;
        code < 0x20 || (0x7F..=0x9F).contains(&code) || is_bidi_char(code)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid control character in GITHUB_OUTPUT path",
        ));
    }
    let gh_path = Path::new(trimmed);
    if gh_path.components().any(|c| {
        matches!(c, Component::Normal(s) if s.to_string_lossy().eq_ignore_ascii_case(".git"))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to append GITHUB_OUTPUT inside .git metadata",
        ));
    }
    if let Some(parent) = gh_path.parent() {
        if !parent.as_os_str().is_empty() {
            verify_existing_parents_nofollow(parent, "GITHUB_OUTPUT")?;
        }
    }
    let existing_id: Option<(u64, u64)> = match fs::symlink_metadata(gh_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() || !is_single_link(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Refusing to append GITHUB_OUTPUT to symlink, non-regular, or hardlinked target",
                ));
            }
            #[cfg(unix)]
            let pre_id = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            #[cfg(not(unix))]
            let pre_id = (0u64, 0u64);
            Some(pre_id)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let mut opts = fs::OpenOptions::new();
    if existing_id.is_some() {
        opts.append(true);
    } else {
        opts.create_new(true).append(true);
    }
    open_nofollow_opts(&mut opts);
    let mut fh = opts.open(gh_path)?;
    let fmeta = fh.metadata()?;
    if !fmeta.file_type().is_file() || !is_single_link(&fmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to append GITHUB_OUTPUT to non-regular or hardlinked target",
        ));
    }
    #[cfg(unix)]
    if let Some(pre_id) = existing_id {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != pre_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Concurrent file replacement detected for GITHUB_OUTPUT",
            ));
        }
    }
    fh.write_all(payload.as_bytes())
}

fn read_live_rules_file_safe(path: &Path) -> io::Result<Vec<u8>> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Parent traversal '..' forbidden in --live-rules-file path",
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            verify_existing_parents_nofollow(parent, "--live-rules-file")?;
        }
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || !is_single_link(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Refusing to read live rules from symlink, non-regular, or hardlinked file",
        ));
    }
    if meta.len() > LIVE_GUARD_MAX_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Live rules file exceeds 2 MiB ceiling",
        ));
    }
    #[cfg(unix)]
    let pre_id = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    open_nofollow_opts(&mut opts);
    let mut fh = opts.open(path)?;
    let fmeta = fh.metadata()?;
    if !fmeta.file_type().is_file() || !is_single_link(&fmeta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Live rules target changed to non-regular or hardlinked file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != pre_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Concurrent replacement detected on live rules file",
            ));
        }
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut fh).take(LIVE_GUARD_MAX_BYTES as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > LIVE_GUARD_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Live rules file exceeded 2 MiB during read",
        ));
    }
    Ok(buf)
}

fn fetch_live_rules_via_curl(url: &str, allow_loopback: bool) -> Result<(u16, Vec<u8>), String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
    {
        return Err("live_rules_bad_url".to_string());
    }
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| "live_rules_bad_url".to_string())?;
    let (host_port, path_part) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    };
    if path_part != "/api/v1/guard/live-rules" {
        return Err("live_rules_disallowed_url_path".to_string());
    }
    let (host_raw, port_opt) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((inner, tail)) = after_open.split_once(']') else {
            return Err("live_rules_bad_url".to_string());
        };
        if tail.is_empty() {
            (inner, None)
        } else if let Some(p_str) = tail.strip_prefix(':') {
            (inner, Some(p_str))
        } else {
            return Err("live_rules_disallowed_url_host".to_string());
        }
    } else if let Some((h, p_str)) = host_port.split_once(':') {
        if p_str.contains(':') {
            return Err("live_rules_bad_url".to_string());
        }
        (h, Some(p_str))
    } else {
        (host_port, None)
    };
    let host = host_raw.to_ascii_lowercase();
    let port_num: Option<u16> = match port_opt {
        None => None,
        Some(ps) if !ps.is_empty() && ps.bytes().all(|b| b.is_ascii_digit()) => {
            let p = ps.parse::<u16>().map_err(|_| "live_rules_bad_url".to_string())?;
            if p == 0 {
                return Err("live_rules_bad_url".to_string());
            }
            Some(p)
        }
        Some(_) => return Err("live_rules_bad_url".to_string()),
    };
    let is_loopback = scheme == "http"
        && allow_loopback
        && port_num.is_some()
        && matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    let is_allowed_https =
        scheme == "https" && host == "stackcaliper.ca" && matches!(port_num, None | Some(443));
    if !is_loopback && !is_allowed_https {
        return Err(format!("live_rules_disallowed_url:{host}"));
    }
    let curl_bin = ["/usr/bin/curl", "/bin/curl"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| "curl_unavailable".to_string())?;
    let mut cfg_stdin = String::new();
    cfg_stdin.push_str(&format!("user-agent = \"StackCaliperGuard/{SCRIPT_VERSION}\"\n"));
    cfg_stdin.push_str("header = \"Accept: application/json\"\n");
    cfg_stdin.push_str("header = \"Cache-Control: no-cache\"\n");
    let mut cmd = Command::new(curl_bin);
    cmd.args([
        "-q",
        "--globoff",
        "-sS",
        "--max-redirs", "0",
        "--connect-timeout", "2",
        "--max-time", "4",
        "--config", "-",
        "-w", "\n%{http_code}",
    ]);
    if is_allowed_https {
        cmd.args(["--proto", "=https", "--tlsv1.2"]);
    }
    cmd.arg("--").arg(trimmed)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|_| "curl_spawn_failed".to_string())?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(cfg_stdin.as_bytes());
    }
    let mut out = Vec::new();
    if let Some(sout) = child.stdout.take() {
        sout.take(LIVE_GUARD_MAX_BYTES as u64 + 64)
            .read_to_end(&mut out)
            .map_err(|_| "curl_read_failed".to_string())?;
    }
    let status = child.wait().map_err(|_| "curl_wait_failed".to_string())?;
    if !status.success() {
        return Err("offline_fallback".to_string());
    }
    let nl_pos = out.iter().rposition(|&b| b == b'\n').ok_or_else(|| "offline_fallback".to_string())?;
    let code_str = std::str::from_utf8(&out[nl_pos + 1..]).unwrap_or("").trim();
    let code = code_str.parse::<u16>().map_err(|_| "offline_fallback".to_string())?;
    out.truncate(nl_pos);
    Ok((code, out))
}

fn print_help() {
    write_stdout_line(&format!(
        "stackcaliper-guard {SCRIPT_VERSION}\nUsage: stackcaliper-guard <target-path> [--format text|json|sarif] [--strict] [--jobs <1..32>] [--live-sync|--no-live-sync] [--require-live-sync] [--live-rules-url <url>] [--live-rules-file <path>] [--require-live-signature] [--trusted-pubkey <hex5184>] [--max-live-age <60..86400>] [--min-poll-generation <n>] [--live-state-file <path>] [--summary-markdown <path>] [--write-json <path>] [--write-sarif <path>] [--write-text <path>] [--version]"
    ));
}

fn format_text_report(
    findings: &[stackcaliper_guard::GuardFinding],
    summary: &stackcaliper_guard::RiskSummary,
    use_color: bool,
    emit_gha: bool,
) -> String {
    let (c_red, c_yel, c_grn, c_rst) = if use_color {
        ("\x1b[31;1m", "\x1b[33;1m", "\x1b[32;1m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let mut lines = Vec::new();
    if findings.is_empty() {
        lines.push(format!(
            "{c_grn}[PASS]{c_rst} StackCaliper Guard checked {} rules and found 0 issues. Risk Score: {}/100 (Raw: {}, Grade {}) | SLA: {}",
            summary.active_rules_checked,
            summary.risk_score,
            summary.raw_score,
            summary.risk_grade,
            summary.remediation_sla
        ));
    } else {
        for f in findings {
            let pts = finding_points(&f.level);
            let col = if f.level == "error" { c_red } else { c_yel };
            let sev_lbl = sanitize_log_field(&f.level.to_ascii_uppercase());
            let fp_safe = sanitize_log_field(&f.file_path);
            let rid_safe = sanitize_log_field(&f.rule_id);
            let msg_safe = sanitize_log_field(&f.message);
            let fix_safe = sanitize_log_field(&f.remediation);
            lines.push(format!(
                "{col}[{sev_lbl} +{pts}pts]{c_rst} {fp_safe}:{} ({rid_safe}) {msg_safe} | Fix: {fix_safe}",
                f.line
            ));
            if emit_gha {
                let kind = if f.level == "error" { "error" } else { "warning" };
                let gha_file = escape_gha_property(&f.file_path);
                let gha_title = escape_gha_property(&format!("{} (+{}pts)", f.rule_id, pts));
                let gha_data = escape_gha_data(&format!("{} | Fix: {}", f.message, f.remediation));
                lines.push(format!(
                    "::{kind} file={gha_file},line={},title={gha_title}::{gha_data}",
                    f.line.max(1)
                ));
            }
        }
        let s_col = if summary.error_count > 0 { c_red } else { c_yel };
        lines.push(format!(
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
    let mut joined = lines.join("\n");
    joined.push('\n');
    joined
}

fn main() {
    let raw_args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let args: Vec<String> = raw_args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let mut target: Option<PathBuf> = None;
    let mut format = String::from("text");
    let mut summary_md: Option<PathBuf> = None;
    let mut write_json: Option<PathBuf> = None;
    let mut write_sarif: Option<PathBuf> = None;
    let mut write_text: Option<PathBuf> = None;
    let mut requested_jobs: Option<usize> = None;
    let mut strict = false;
    let mut live_sync = false;
    let mut no_live_sync = false;
    let mut require_live_sync = false;
    let mut require_live_sig = false;
    let mut live_rules_url = String::from("https://stackcaliper.ca/api/v1/guard/live-rules");
    let mut live_rules_file: Option<PathBuf> = None;
    let mut trusted_pubkeys: Vec<String> = Vec::new();
    let mut live_sync_status_override: Option<String> = None;
    let mut max_live_age: u64 = LIVE_GUARD_MAX_AGE_SECS;
    let mut min_poll_generation: u64 = 0;
    let mut live_state_file: Option<PathBuf> = None;
    let mut end_of_opts = false;

    let parse_utf8_out = |flag: &str, idx: usize| -> PathBuf {
        let Some(os_v) = raw_args.get(idx) else {
            write_stderr_error(&format!("{flag} requires a file path"));
            process::exit(2);
        };
        if os_v.to_str().is_none() {
            write_stderr_error(&format!("{flag} path must be valid UTF-8"));
            process::exit(2);
        }
        PathBuf::from(os_v)
    };
    let parse_jobs_val = |raw_j: &str| -> usize {
        match raw_j.trim().parse::<usize>() {
            Ok(n) if (1..=32).contains(&n) => n,
            _ => {
                write_stderr_error("--jobs requires an integer between 1 and 32");
                process::exit(2);
            }
        }
    };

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
                "--jobs" => {
                    i += 1;
                    if i >= args.len() {
                        write_stderr_error("--jobs requires an integer between 1 and 32");
                        process::exit(2);
                    }
                    requested_jobs = Some(parse_jobs_val(&args[i]));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--jobs=") => {
                    requested_jobs = Some(parse_jobs_val(val.trim_start_matches("--jobs=")));
                    i += 1;
                    continue;
                }
                "--summary-markdown" => {
                    i += 1;
                    summary_md = Some(parse_utf8_out("--summary-markdown", i));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--summary-markdown=") => {
                    if raw_args[i].to_str().is_none() {
                        write_stderr_error("--summary-markdown path must be valid UTF-8");
                        process::exit(2);
                    }
                    summary_md = Some(PathBuf::from(val.trim_start_matches("--summary-markdown=")));
                    i += 1;
                    continue;
                }
                "--write-json" => {
                    i += 1;
                    write_json = Some(parse_utf8_out("--write-json", i));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--write-json=") => {
                    if raw_args[i].to_str().is_none() {
                        write_stderr_error("--write-json path must be valid UTF-8");
                        process::exit(2);
                    }
                    write_json = Some(PathBuf::from(val.trim_start_matches("--write-json=")));
                    i += 1;
                    continue;
                }
                "--write-sarif" => {
                    i += 1;
                    write_sarif = Some(parse_utf8_out("--write-sarif", i));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--write-sarif=") => {
                    if raw_args[i].to_str().is_none() {
                        write_stderr_error("--write-sarif path must be valid UTF-8");
                        process::exit(2);
                    }
                    write_sarif = Some(PathBuf::from(val.trim_start_matches("--write-sarif=")));
                    i += 1;
                    continue;
                }
                "--write-text" => {
                    i += 1;
                    write_text = Some(parse_utf8_out("--write-text", i));
                    i += 1;
                    continue;
                }
                val if val.starts_with("--write-text=") => {
                    if raw_args[i].to_str().is_none() {
                        write_stderr_error("--write-text path must be valid UTF-8");
                        process::exit(2);
                    }
                    write_text = Some(PathBuf::from(val.trim_start_matches("--write-text=")));
                    i += 1;
                    continue;
                }
                "--live-sync" | "--sync-live" => {
                    live_sync = true;
                    i += 1;
                    continue;
                }
                "--no-live-sync" => {
                    no_live_sync = true;
                    i += 1;
                    continue;
                }
                "--require-live-sync" => {
                    require_live_sync = true;
                    i += 1;
                    continue;
                }
                "--require-live-signature" => {
                    require_live_sig = true;
                    i += 1;
                    continue;
                }
                "--live-rules-url" => {
                    i += 1;
                    if i >= args.len() {
                        write_stderr_error("--live-rules-url requires an HTTPS URL");
                        process::exit(2);
                    }
                    live_rules_url = args[i].clone();
                    i += 1;
                    continue;
                }
                "--live-rules-file" => {
                    i += 1;
                    live_rules_file = Some(parse_utf8_out("--live-rules-file", i));
                    i += 1;
                    continue;
                }
                "--trusted-pubkey" => {
                    i += 1;
                    if i >= args.len() || args[i].len() != MLDSA87_PK_BYTES * 2 || !args[i].bytes().all(|b| b.is_ascii_hexdigit()) {
                        write_stderr_error("--trusted-pubkey requires 5184 hex chars");
                        process::exit(2);
                    }
                    trusted_pubkeys.push(args[i].to_ascii_lowercase());
                    i += 1;
                    continue;
                }
                "--max-live-age" => {
                    i += 1;
                    let Some(s_age) = args.get(i) else {
                        write_stderr_error("--max-live-age requires an integer between 60 and 86400");
                        process::exit(2);
                    };
                    let Ok(v) = s_age.parse::<u64>() else {
                        write_stderr_error("--max-live-age requires an integer between 60 and 86400");
                        process::exit(2);
                    };
                    if !(60..=86_400).contains(&v) {
                        write_stderr_error("--max-live-age requires an integer between 60 and 86400");
                        process::exit(2);
                    }
                    max_live_age = v;
                    i += 1;
                    continue;
                }
                "--min-poll-generation" => {
                    i += 1;
                    let Some(s) = args.get(i) else {
                        write_stderr_error("--min-poll-generation requires a non-negative integer");
                        process::exit(2);
                    };
                    let Ok(v) = s.parse::<u64>() else {
                        write_stderr_error("--min-poll-generation requires a non-negative integer");
                        process::exit(2);
                    };
                    min_poll_generation = v;
                    i += 1;
                    continue;
                }
                "--live-state-file" => {
                    i += 1;
                    live_state_file = Some(parse_utf8_out("--live-state-file", i));
                    i += 1;
                    continue;
                }
                "--live-sync-status" => {
                    i += 1;
                    if i >= args.len() || !is_allowed_fallback_status(&args[i]) {
                        write_stderr_error("--live-sync-status only accepts non-verified fallback states");
                        process::exit(2);
                    }
                    live_sync_status_override = Some(args[i].clone());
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

    if live_sync && no_live_sync {
        write_stderr_error("--live-sync and --no-live-sync cannot be combined");
        process::exit(2);
    }
    if require_live_sync && no_live_sync {
        write_stderr_error("--require-live-sync cannot be combined with --no-live-sync");
        process::exit(2);
    }
    if no_live_sync && live_rules_file.is_some() {
        write_stderr_error("--no-live-sync cannot be combined with --live-rules-file");
        process::exit(2);
    }
    if live_sync && live_rules_file.is_some() {
        write_stderr_error("--live-sync and --live-rules-file are mutually exclusive");
        process::exit(2);
    }
    if require_live_sync && live_sync_status_override.is_some() && live_rules_file.is_none() {
        write_stderr_error("--require-live-sync failed: pre-fetched live sync was unavailable");
        process::exit(2);
    }
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut live_rules: Vec<LiveOverlayRule> = Vec::new();
    let mut live_sync_status = live_sync_status_override.unwrap_or_else(|| "disabled".to_string());
    let mut live_sync_verified = false;
    let wm_key = if let Some(ref p) = live_rules_file {
        format!("file:{}", p.to_string_lossy())
    } else {
        live_rules_url.clone()
    };
    let check_and_save_wm = |wm_path: &Option<PathBuf>, key: &str, gen: u64, polled_at: &str| -> Result<(), String> {
        let Some(p) = wm_path else { return Ok(()); };
        let polled_u = parse_iso8601_utc_unix_secs(polled_at).ok_or_else(|| "live_rules_bad_polled_at".to_string())?;
        let mut entries: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
        if p.exists() {
            let existing = read_live_rules_file_safe(p).map_err(|e| format!("watermark_read_failed:{e}"))?;
            let txt = std::str::from_utf8(&existing).map_err(|_| "watermark_bad_utf8".to_string())?;
            for ln in txt.lines() {
                let mut parts = ln.split('\t');
                if let (Some(k), Some(g), Some(t)) = (parts.next(), parts.next(), parts.next()) {
                    if let (Ok(gv), Ok(tv)) = (g.parse::<u64>(), t.parse::<u64>()) {
                        entries.insert(k.to_string(), (gv, tv));
                    }
                }
            }
        }
        if let Some(&(prev_g, prev_t)) = entries.get(key) {
            if gen < prev_g || polled_u < prev_t {
                return Err("live_rules_poll_generation_rollback".to_string());
            }
        }
        entries.insert(key.to_string(), (gen, polled_u));
        let mut out_s = String::new();
        for (k, (g, t)) in entries {
            out_s.push_str(&format!("{}\t{g}\t{t}\n", clean_gh_output_value(&k)));
        }
        write_output_file_safe(p, &out_s, "--live-state-file").map_err(|e| format!("watermark_write_failed:{e}"))
    };
    if let Some(lr_path) = live_rules_file {
        let raw_lr = match read_live_rules_file_safe(&lr_path) {
            Ok(b) => b,
            Err(err) => {
                write_stderr_error(&format!("Failed reading live rules file: {err}"));
                process::exit(2);
            }
        };
        match verify_and_parse_live_rules_json_with_policy(&raw_lr, &trusted_pubkeys, require_live_sig, now_unix_secs, max_live_age, min_poll_generation) {
            Ok((rules, meta)) => {
                if let Err(werr) = check_and_save_wm(&live_state_file, &wm_key, meta.poll_generation, &meta.polled_at) {
                    write_stderr_error(&format!("Live rules watermark rejected: {werr}"));
                    process::exit(2);
                }
                live_sync_status = meta.signature_status;
                live_rules = rules;
                live_sync_verified = true;
            }
            Err(err) => {
                write_stderr_error(&format!("Live rules verification failed: {err}"));
                process::exit(2);
            }
        }
    } else if (live_sync || require_live_sync) && !no_live_sync {
        match fetch_live_rules_via_curl(&live_rules_url, !trusted_pubkeys.is_empty()) {
            Ok((200, body_lr)) => {
                match verify_and_parse_live_rules_json_with_policy(&body_lr, &trusted_pubkeys, require_live_sig, now_unix_secs, max_live_age, min_poll_generation) {
                    Ok((rules, meta)) => {
                        if let Err(werr) = check_and_save_wm(&live_state_file, &wm_key, meta.poll_generation, &meta.polled_at) {
                            write_stderr_error(&format!("Live rules watermark rejected: {werr}"));
                            process::exit(2);
                        }
                        live_sync_status = meta.signature_status;
                        live_rules = rules;
                        live_sync_verified = true;
                    }
                    Err(err) if err == "live_rules_unsupported_legacy_signature_alg" && !require_live_sync && !require_live_sig => {
                        live_sync_status = "fallback_legacy_sig_alg".to_string();
                        let _ = writeln!(io::stderr(), "[WARN] Live rule sync returned legacy pre-PQ signature_alg; continuing with built-in/compiled rules.");
                    }
                    Err(err) => {
                        write_stderr_error(&format!("Live rules verification failed: {err}"));
                        process::exit(2);
                    }
                }
            }
            Ok((404, _)) => {
                live_sync_status = "fallback_404".to_string();
                let _ = writeln!(io::stderr(), "[WARN] Live rule sync returned HTTP 404; continuing with built-in/compiled rules.");
                if require_live_sync {
                    process::exit(2);
                }
            }
            Ok((code, _)) => {
                live_sync_status = format!("offline_http_{code}");
                let _ = writeln!(io::stderr(), "[WARN] Live rule sync returned HTTP {code}; continuing with built-in/compiled rules.");
                if require_live_sync {
                    process::exit(2);
                }
            }
            Err(err) if err == "offline_fallback" || err == "curl_unavailable" => {
                live_sync_status = err;
                let _ = writeln!(io::stderr(), "[WARN] Live rule sync unavailable ({live_sync_status}); continuing with built-in/compiled rules.");
                if require_live_sync {
                    process::exit(2);
                }
            }
            Err(err) => {
                write_stderr_error(&format!("Live rules fetch rejected: {err}"));
                process::exit(2);
            }
        }
    }
    if require_live_sync && !live_sync_verified {
        write_stderr_error("--require-live-sync requires verified live rules, but live rule sync did not succeed");
        process::exit(2);
    }

    let target_path = target.unwrap_or_else(|| PathBuf::from("."));
    let findings = match scan_repository_with_live_rules(&target_path, requested_jobs, &live_rules) {
        Ok(list) => list,
        Err(err) => {
            write_stderr_error(&err.to_string());
            process::exit(2);
        }
    };

    let summary = compute_risk_summary_with_live_rules(&findings, &live_rules);
    let mut cached_json: Option<String> = None;
    let mut cached_sarif: Option<String> = None;

    if let Some(md_path) = summary_md {
        let md = findings_to_markdown_with_live_rules(&findings, &live_rules);
        if let Err(err) = write_output_file_safe(&md_path, &md, "--summary-markdown") {
            write_stderr_error(&format!(
                "Failed writing Markdown summary to {}: {err}",
                md_path.to_string_lossy()
            ));
            process::exit(2);
        }
    }
    if let Some(j_path) = write_json {
        let mut js = cached_json.get_or_insert_with(|| findings_to_json_with_live_rules(&findings, &live_rules)).clone();
        js.push('\n');
        if let Err(err) = write_output_file_safe(&j_path, &js, "--write-json") {
            write_stderr_error(&format!("Failed writing JSON output to {}: {err}", j_path.to_string_lossy()));
            process::exit(2);
        }
    }
    if let Some(s_path) = write_sarif {
        let mut sf = cached_sarif.get_or_insert_with(|| findings_to_sarif_with_live_rules(&findings, &live_rules)).clone();
        sf.push('\n');
        if let Err(err) = write_output_file_safe(&s_path, &sf, "--write-sarif") {
            write_stderr_error(&format!("Failed writing SARIF output to {}: {err}", s_path.to_string_lossy()));
            process::exit(2);
        }
    }
    if let Some(t_path) = write_text {
        let txt = format_text_report(&findings, &summary, false, false);
        if let Err(err) = write_output_file_safe(&t_path, &txt, "--write-text") {
            write_stderr_error(&format!("Failed writing text output to {}: {err}", t_path.to_string_lossy()));
            process::exit(2);
        }
    }

    if let Ok(gh_out) = env::var("GITHUB_OUTPUT") {
        let gh_payload = format!(
            "count={}\nrisk_score={}\nraw_risk_score={}\nrisk_grade={}\nremediation_sla={}\nactive_rules_checked={}\nlive_sync_status={}\nlive_rules_loaded={}\n",
            summary.count,
            summary.risk_score,
            summary.raw_score,
            clean_gh_output_value(summary.risk_grade),
            clean_gh_output_value(summary.remediation_sla),
            summary.active_rules_checked,
            clean_gh_output_value(&live_sync_status),
            live_rules.len()
        );
        if let Err(err) = append_github_output_safe(&gh_out, &gh_payload) {
            write_stderr_error(&format!("Failed writing GITHUB_OUTPUT: {err}"));
            process::exit(2);
        }
    }
    match format.as_str() {
        "sarif" => write_stdout_line(cached_sarif.get_or_insert_with(|| findings_to_sarif_with_live_rules(&findings, &live_rules))),
        "json" => write_stdout_line(cached_json.get_or_insert_with(|| findings_to_json_with_live_rules(&findings, &live_rules))),
        _ => {
            let in_gha = env::var("GITHUB_ACTIONS").ok().as_deref() == Some("true");
            let use_color = std::io::stdout().is_terminal()
                || in_gha
                || env::var("FORCE_COLOR").ok().as_deref() == Some("1");
            let txt = format_text_report(&findings, &summary, use_color, in_gha);
            write_stdout_line(txt.trim_end_matches('\n'));
        }
    }

    if strict && !findings.is_empty() {
        process::exit(1);
    }
}
