use std::{
    env,
    net::{TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    time::Duration,
};

use crate::types::AppConfig;

pub const DEFAULT_TDL_NAMESPACE: &str = "default";
const PROXY_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTargets {
    pub namespace_dir: PathBuf,
    pub legacy_files: Vec<PathBuf>,
}

pub fn normalize_namespace(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        DEFAULT_TDL_NAMESPACE.to_string()
    } else {
        value.to_string()
    }
}

pub fn resolve_effective_proxy(config: &AppConfig) -> Option<String> {
    let configured = config.tdl_proxy.trim();
    if !configured.is_empty() {
        return Some(configured.to_string());
    }
    detect_reachable_system_proxy()
}

pub fn tdl_global_args(config: &AppConfig) -> Vec<String> {
    let proxy = resolve_effective_proxy(config);
    tdl_global_args_with_proxy(config, proxy.as_deref())
}

fn tdl_global_args_with_proxy(config: &AppConfig, proxy: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--ns".to_string(),
        normalize_namespace(&config.tdl_namespace),
    ];
    if !config.tdl_storage.trim().is_empty() {
        args.extend([
            "--storage".to_string(),
            config.tdl_storage.trim().to_string(),
        ]);
    }
    if let Some(proxy) = proxy.map(str::trim).filter(|value| !value.is_empty()) {
        args.extend(["--proxy".to_string(), proxy.to_string()]);
    }
    args
}

pub fn prepend_tdl_global_args(config: &AppConfig, args: Vec<String>) -> Vec<String> {
    let mut output = tdl_global_args(config);
    output.extend(args);
    output
}

pub fn add_missing_raw_global_args(config: &AppConfig, args: Vec<String>) -> Vec<String> {
    let proxy = resolve_effective_proxy(config);
    add_missing_raw_global_args_with_proxy(config, args, proxy.as_deref())
}

fn add_missing_raw_global_args_with_proxy(
    config: &AppConfig,
    mut args: Vec<String>,
    proxy: Option<&str>,
) -> Vec<String> {
    let has_namespace = has_flag_value(&args, "--ns") || has_flag_value(&args, "-n");
    let has_storage = has_flag_value(&args, "--storage");
    let has_proxy = has_flag_value(&args, "--proxy");

    let mut prefix = Vec::new();
    if !has_namespace {
        prefix.extend([
            "--ns".to_string(),
            normalize_namespace(&config.tdl_namespace),
        ]);
    }
    if !has_storage && !config.tdl_storage.trim().is_empty() {
        prefix.extend([
            "--storage".to_string(),
            config.tdl_storage.trim().to_string(),
        ]);
    }
    if !has_proxy {
        if let Some(proxy) = proxy.map(str::trim).filter(|value| !value.is_empty()) {
            prefix.extend(["--proxy".to_string(), proxy.to_string()]);
        }
    }
    prefix.append(&mut args);
    prefix
}

fn detect_reachable_system_proxy() -> Option<String> {
    let mut candidates = Vec::new();
    for key in ["TDL_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(value) = env::var(key) {
            if let Some(normalized) = normalize_proxy_url(&value) {
                candidates.push(normalized);
            }
        }
    }
    if let Some(system_proxy) = read_windows_system_proxy() {
        candidates.push(system_proxy);
    }

    let mut seen = std::collections::HashSet::new();
    for candidate in candidates {
        if seen.insert(candidate.clone()) && is_proxy_reachable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn normalize_proxy_url(raw: &str) -> Option<String> {
    let mut value = raw.trim().to_string();
    if value.is_empty() {
        return None;
    }

    // Handle Windows Registry format: "http=127.0.0.1:7890;https=127.0.0.1:7890"
    if value.contains('=') {
        let mut https_val = None;
        let mut http_val = None;
        let mut socks_val = None;
        for part in value.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            match k.trim().to_ascii_lowercase().as_str() {
                "https" => https_val = Some(v.to_string()),
                "http" => http_val = Some(v.to_string()),
                "socks" => socks_val = Some(format!("socks5://{v}")),
                _ => {}
            }
        }
        value = https_val.or(http_val).or(socks_val)?;
    }

    if !value.contains("://") {
        value = format!("http://{value}");
    }
    Some(value)
}

fn is_proxy_reachable(proxy_url: &str) -> bool {
    let Some(host_port) = extract_proxy_host_port(proxy_url) else {
        return false;
    };
    let Ok(addrs) = host_port.to_socket_addrs() else {
        return false;
    };
    for addr in addrs.take(2) {
        if TcpStream::connect_timeout(&addr, PROXY_PROBE_TIMEOUT).is_ok() {
            return true;
        }
    }
    false
}

fn extract_proxy_host_port(proxy_url: &str) -> Option<String> {
    let (scheme, rest) = proxy_url.split_once("://")?;
    let authority = rest.split('/').next()?.trim();
    let host_part = authority.rsplit('@').next()?.trim();
    if host_part.is_empty() {
        return None;
    }
    if host_part.contains(':') {
        Some(host_part.to_string())
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(format!("{host_part}:443"))
    } else {
        Some(format!("{host_part}:80"))
    }
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<String> {
    use std::ffi::c_void;

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            subkey: *const u16,
            options: u32,
            sam_desired: u32,
            result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut c_void,
            data_len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe {
        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) != 0 {
            return None;
        }

        let enable_name = to_wide("ProxyEnable");
        let mut val_type: u32 = 0;
        let mut enabled: u32 = 0;
        let mut enabled_len = std::mem::size_of::<u32>() as u32;
        let enable_ok = RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut enabled as *mut u32).cast::<c_void>(),
            &mut enabled_len,
        ) == 0;

        if !enable_ok || enabled != 1 {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let server_name = to_wide("ProxyServer");
        let mut buf_len: u32 = 0;
        if RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut buf_len,
        ) != 0
            || buf_len == 0
        {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u16; (buf_len as usize) / 2 + 1];
        let server_ok = RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut buf_len,
        ) == 0;
        let _ = RegCloseKey(hkey);

        if !server_ok {
            return None;
        }

        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let raw = String::from_utf16_lossy(&buf[..end]);
        normalize_proxy_url(&raw)
    }
}

#[cfg(not(windows))]
fn read_windows_system_proxy() -> Option<String> {
    None
}

pub fn session_targets(config: &AppConfig) -> Result<SessionTargets, String> {
    session_targets_with_home(config, default_home_dir()?)
}

fn default_home_dir() -> Result<PathBuf, String> {
    dirs::home_dir().ok_or_else(|| "无法定位用户目录，请手动检查 tdl 登录数据。".to_string())
}

fn session_targets_with_home(config: &AppConfig, home: PathBuf) -> Result<SessionTargets, String> {
    let namespace = normalize_namespace(&config.tdl_namespace);
    let storage = parse_storage(config.tdl_storage.trim());
    let storage_path = storage
        .path
        .unwrap_or_else(|| home.join(".tdl").join("data"));
    let namespace_dir = storage_path.join(&namespace);
    ensure_safe_namespace_target(&namespace_dir, &storage_path)?;

    let mut legacy_files = Vec::new();
    if config.tdl_storage.trim().is_empty() && namespace == DEFAULT_TDL_NAMESPACE {
        legacy_files.push(home.join(".tdl").join("data.kv"));
    }

    Ok(SessionTargets {
        namespace_dir,
        legacy_files,
    })
}

fn parse_storage(value: &str) -> ParsedStorage {
    let mut storage = ParsedStorage { path: None };
    for part in value.split(',') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("path") && !value.trim().is_empty() {
            storage.path = Some(PathBuf::from(value.trim()));
        }
    }
    storage
}

#[derive(Debug)]
struct ParsedStorage {
    path: Option<PathBuf>,
}

fn ensure_safe_namespace_target(target: &Path, storage_root: &Path) -> Result<(), String> {
    if target == storage_root || is_path_root(target) {
        return Err(format!(
            "tdl 登录数据路径不安全，拒绝清理: {}",
            target.display()
        ));
    }
    if target.file_name().is_none() {
        return Err(format!("tdl 登录数据路径不完整: {}", target.display()));
    }
    Ok(())
}

fn is_path_root(path: &Path) -> bool {
    path.parent().is_none() || path.parent().is_some_and(|parent| parent == path)
}

fn has_flag_value(args: &[String], flag: &str) -> bool {
    args.iter()
        .any(|arg| arg == flag || arg.starts_with(&format!("{flag}=")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(namespace: &str, storage: &str) -> AppConfig {
        AppConfig {
            last_directory: String::new(),
            limit: 4,
            threads: 4,
            pool: 8,
            tdl_override_path: None,
            language: "zh".into(),
            log_directory: String::new(),
            desktop_update_url: String::new(),
            tdl_namespace: namespace.into(),
            tdl_storage: storage.into(),
            tdl_proxy: String::new(),
        }
    }

    #[test]
    fn defaults_namespace() {
        assert_eq!(normalize_namespace("  "), DEFAULT_TDL_NAMESPACE);
    }

    #[test]
    fn builds_global_args() {
        assert_eq!(
            tdl_global_args_with_proxy(&config("work", "type=bolt,path=D:/tdl-data"), None),
            vec!["--ns", "work", "--storage", "type=bolt,path=D:/tdl-data"]
        );
        assert_eq!(
            tdl_global_args_with_proxy(
                &config("work", "type=bolt,path=D:/tdl-data"),
                Some("http://127.0.0.1:20800")
            ),
            vec![
                "--ns",
                "work",
                "--storage",
                "type=bolt,path=D:/tdl-data",
                "--proxy",
                "http://127.0.0.1:20800"
            ]
        );
    }

    #[test]
    fn normalizes_windows_proxy_formats() {
        assert_eq!(
            normalize_proxy_url("127.0.0.1:20800").as_deref(),
            Some("http://127.0.0.1:20800")
        );
        assert_eq!(
            normalize_proxy_url("http=127.0.0.1:7890;https=127.0.0.1:7891").as_deref(),
            Some("http://127.0.0.1:7891")
        );
        assert_eq!(
            normalize_proxy_url("socks=127.0.0.1:1080").as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
    }

    #[test]
    fn raw_args_do_not_duplicate_existing_flags() {
        let args = add_missing_raw_global_args_with_proxy(
            &config("work", "type=bolt,path=D:/tdl-data"),
            vec![
                "--ns".into(),
                "other".into(),
                "--storage=type=bolt,path=E:/tdl".into(),
                "download".into(),
            ],
            None,
        );
        assert_eq!(args[0], "--ns");
        assert_eq!(
            args.iter()
                .filter(|arg| arg.as_str() == "--storage=type=bolt,path=E:/tdl")
                .count(),
            1
        );
        assert!(!args
            .windows(2)
            .any(|items| items == ["--storage", "type=bolt,path=D:/tdl-data"]));
    }

    #[test]
    fn resolves_default_session_targets() {
        let targets =
            session_targets_with_home(&config("", ""), PathBuf::from("C:/Users/me")).unwrap();
        assert_eq!(
            targets.namespace_dir,
            PathBuf::from("C:/Users/me/.tdl/data/default")
        );
        assert_eq!(
            targets.legacy_files,
            vec![PathBuf::from("C:/Users/me/.tdl/data.kv")]
        );
    }

    #[test]
    fn resolves_custom_storage_target() {
        let targets = session_targets_with_home(
            &config("work", "type=bolt,path=D:/tdl-data"),
            PathBuf::from("C:/Users/me"),
        )
        .unwrap();
        assert_eq!(targets.namespace_dir, PathBuf::from("D:/tdl-data/work"));
        assert!(targets.legacy_files.is_empty());
    }
}
