use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::i18n::LanguagePref;

pub const DEFAULT_PORT: u16 = 8444;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterTarget {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl RouterTarget {
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn display_url(&self) -> String {
        let prefix = match self.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        format!("{prefix}://{}:{}", self.host, self.port)
    }

    /// Canonical persistence string: `host:port` for HTTPS (the default scheme),
    /// or `http://host:port` when plain HTTP was explicitly chosen.
    pub fn canonical_config_str(&self) -> String {
        match self.scheme {
            Scheme::Https => self.authority(),
            Scheme::Http => self.display_url(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    #[serde(default)]
    pub router: Option<String>,
    #[serde(default)]
    pub cert_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfig {
    #[serde(default)]
    pub router: Option<String>,
    #[serde(default)]
    pub cert_host: Option<String>,
    #[serde(default)]
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub language: LanguagePref,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    UserOverride,
    MachineDefault,
    AutoGateway,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveConfig {
    pub target: Option<RouterTarget>,
    pub target_source: TargetSource,
    pub pinned_sha256: Option<String>,
    pub language: LanguagePref,
    pub ignored_router: Option<String>,
}

/// Parses and normalizes a router address input (`host`, `host:port`,
/// `https://host[:port][/]`, or `http://host[:port][/]`). Rejects IPv6
/// literals, paths, whitespace/control chars, unsupported schemes, and
/// out-of-range ports.
pub fn parse_router_addr(input: &str) -> Result<RouterTarget, ConfigError> {
    if input.chars().any(|c| c.is_control()) {
        return Err(ConfigError("control characters in router address".into()));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ConfigError("empty router address".into()));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '[' || c == ']')
    {
        return Err(ConfigError("invalid characters in router address".into()));
    }

    let (scheme, rest) = if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        (Scheme::Https, &trimmed[8..])
    } else if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        (Scheme::Http, &trimmed[7..])
    } else if trimmed.contains("://") {
        return Err(ConfigError("unsupported URL scheme".into()));
    } else {
        (Scheme::Https, trimmed)
    };

    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(ConfigError("router address must not contain a path".into()));
    }

    // Multiple colons without brackets means an IPv6 literal (e.g. fe80::1).
    let colon_count = rest.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return Err(ConfigError("IPv6 addresses are not supported".into()));
    }

    let (host, port) = if let Some((h, p)) = rest.split_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| ConfigError("invalid port number".into()))?;
        if port == 0 {
            return Err(ConfigError("port must be between 1 and 65535".into()));
        }
        (h, port)
    } else {
        (rest, DEFAULT_PORT)
    };

    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ConfigError("invalid router host".into()));
    }

    Ok(RouterTarget {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn non_empty_trimmed(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn normalize_pin(opt: &Option<String>) -> Option<String> {
    let s = non_empty_trimmed(opt)?;
    let lower = s.to_ascii_lowercase();
    if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(lower)
    } else {
        None
    }
}

pub fn resolve_effective(
    machine: &MachineConfig,
    user: &UserConfig,
    auto_gateway: Option<Ipv4Addr>,
) -> EffectiveConfig {
    let mut ignored_router: Option<String> = None;

    let user_target = match non_empty_trimmed(&user.router) {
        Some(raw) => match parse_router_addr(raw) {
            Ok(t) => Some(t),
            Err(err) => {
                ignored_router = Some(format!("user router \"{raw}\": {err}"));
                None
            }
        },
        None => None,
    };

    let (target, target_source) = if let Some(t) = user_target {
        (Some(t), TargetSource::UserOverride)
    } else {
        let machine_target = match non_empty_trimmed(&machine.router) {
            Some(raw) => match parse_router_addr(raw) {
                Ok(t) => Some(t),
                Err(err) => {
                    if ignored_router.is_none() {
                        ignored_router = Some(format!("machine router \"{raw}\": {err}"));
                    }
                    None
                }
            },
            None => None,
        };

        if let Some(t) = machine_target {
            (Some(t), TargetSource::MachineDefault)
        } else if let Some(gw) = auto_gateway {
            (
                Some(RouterTarget {
                    scheme: Scheme::Https,
                    host: gw.to_string(),
                    port: DEFAULT_PORT,
                }),
                TargetSource::AutoGateway,
            )
        } else {
            (None, TargetSource::None)
        }
    };

    let pinned_sha256 = target.as_ref().and_then(|t| {
        let auth = t.authority();
        let user_pin_matches = non_empty_trimmed(&user.cert_host)
            .map(|h| h.eq_ignore_ascii_case(&auth))
            .unwrap_or(false);
        if user_pin_matches {
            if let Some(pin) = normalize_pin(&user.cert_sha256) {
                return Some(pin);
            }
        }
        let machine_matches = non_empty_trimmed(&machine.router)
            .and_then(|r| parse_router_addr(r).ok())
            .map(|mt| mt.authority().eq_ignore_ascii_case(&auth))
            .unwrap_or(false);
        if machine_matches {
            normalize_pin(&machine.cert_sha256)
        } else {
            None
        }
    });

    EffectiveConfig {
        target,
        target_source,
        pinned_sha256,
        language: user.language,
        ignored_router,
    }
}

pub fn load_machine_config(path: &Path) -> MachineConfig {
    let Ok(bytes) = fs::read(path) else {
        return MachineConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn load_user_config(path: &Path) -> UserConfig {
    let Ok(bytes) = fs::read(path) else {
        return UserConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_user_config_atomic(path: &Path, cfg: &UserConfig) -> io::Result<()> {
    let Some(dir) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "config path has no parent directory",
        ));
    };
    fs::create_dir_all(dir)?;

    let mut data = serde_json::to_vec_pretty(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    data.push(b'\n');

    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.json"),
        std::process::id()
    );
    let tmp_path = dir.join(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // std::fs::rename uses MoveFileExW(MOVEFILE_REPLACE_EXISTING) on Windows,
    // so never unlink the destination first (which risks losing config.json on
    // a transient AV/indexer lock). Retry briefly on PermissionDenied instead.
    let mut last_err = None;
    for attempt in 0..3 {
        match fs::rename(&tmp_path, path) {
            Ok(()) => return Ok(()),
            Err(err)
                if cfg!(windows)
                    && err.kind() == io::ErrorKind::PermissionDenied
                    && attempt < 2 =>
            {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }
    let _ = fs::remove_file(&tmp_path);
    Err(last_err.unwrap_or_else(|| io::Error::other("rename failed")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn parse_router_addr_normalizes_valid_inputs() {
        assert_eq!(
            parse_router_addr("192.168.50.1").unwrap(),
            RouterTarget {
                scheme: Scheme::Https,
                host: "192.168.50.1".into(),
                port: 8444,
            }
        );
        assert_eq!(
            parse_router_addr(" 192.168.50.1:9444 ").unwrap(),
            RouterTarget {
                scheme: Scheme::Https,
                host: "192.168.50.1".into(),
                port: 9444,
            }
        );
        assert_eq!(
            parse_router_addr("https://192.168.50.1:8444/").unwrap(),
            RouterTarget {
                scheme: Scheme::Https,
                host: "192.168.50.1".into(),
                port: 8444,
            }
        );
        assert_eq!(
            parse_router_addr("http://127.0.0.1:8444").unwrap(),
            RouterTarget {
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 8444,
            }
        );
        assert_eq!(
            parse_router_addr("router.local").unwrap(),
            RouterTarget {
                scheme: Scheme::Https,
                host: "router.local".into(),
                port: 8444,
            }
        );
        assert_eq!(
            parse_router_addr("HTTPS://192.168.50.1:8444/").unwrap(),
            RouterTarget {
                scheme: Scheme::Https,
                host: "192.168.50.1".into(),
                port: 8444,
            }
        );
        assert_eq!(
            parse_router_addr("HTTP://127.0.0.1:8444").unwrap(),
            RouterTarget {
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 8444,
            }
        );
    }

    #[test]
    fn parse_router_addr_rejects_invalid_and_ipv6() {
        for bad in [
            "",
            "   ",
            "[::1]:8444",
            "fe80::1",
            "192.168.1.1:0",
            "192.168.1.1:70000",
            "192.168.1.1:abc",
            "192.168.1.1\r\n",
            "ftp://192.168.1.1",
            "192.168.1.1/api/self",
            "https://",
            ":8444",
            "роутер",
            "aроутер",
        ] {
            assert!(
                parse_router_addr(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn resolve_effective_layering_and_pin_precedence() {
        let machine = MachineConfig {
            router: Some("192.168.1.1:8444".into()),
            cert_sha256: Some("aa".repeat(32)),
        };
        let gw = Some(Ipv4Addr::new(192, 168, 50, 1));

        // User override wins over machine and gateway; user pin applies only when cert_host matches.
        let user_override = UserConfig {
            router: Some("10.0.0.1:9444".into()),
            cert_host: Some("10.0.0.1:9444".into()),
            cert_sha256: Some("bb".repeat(32)),
            language: LanguagePref::Ru,
        };
        let eff = resolve_effective(&machine, &user_override, gw);
        assert_eq!(eff.target_source, TargetSource::UserOverride);
        assert_eq!(eff.target.as_ref().unwrap().authority(), "10.0.0.1:9444");
        assert_eq!(eff.pinned_sha256.as_deref(), Some("bb".repeat(32).as_str()));
        assert_eq!(eff.language, LanguagePref::Ru);

        // Empty user router falls back to machine default and inherits machine pin when user pin doesn't match.
        let user_empty = UserConfig {
            router: Some("".into()),
            cert_host: Some("10.0.0.1:9444".into()),
            cert_sha256: Some("bb".repeat(32)),
            language: LanguagePref::Auto,
        };
        let eff = resolve_effective(&machine, &user_empty, gw);
        assert_eq!(eff.target_source, TargetSource::MachineDefault);
        assert_eq!(eff.target.as_ref().unwrap().authority(), "192.168.1.1:8444");
        assert_eq!(eff.pinned_sha256.as_deref(), Some("aa".repeat(32).as_str()));

        // Empty machine and user falls back to auto gateway:8444.
        let eff = resolve_effective(&MachineConfig::default(), &UserConfig::default(), gw);
        assert_eq!(eff.target_source, TargetSource::AutoGateway);
        assert_eq!(
            eff.target.as_ref().unwrap().authority(),
            "192.168.50.1:8444"
        );
        assert_eq!(eff.pinned_sha256, None);
        assert_eq!(eff.ignored_router, None);
    }

    #[test]
    fn resolve_effective_falls_back_on_invalid_router_and_reports_ignored() {
        let gw = Some(Ipv4Addr::new(192, 168, 50, 1));

        // Invalid machine router with a gateway -> AutoGateway + ignored_router naming machine value.
        let bad_machine = MachineConfig {
            router: Some("ftp://bad-router".into()),
            cert_sha256: Some("aa".repeat(32)),
        };
        let eff = resolve_effective(&bad_machine, &UserConfig::default(), gw);
        assert_eq!(eff.target_source, TargetSource::AutoGateway);
        assert_eq!(
            eff.target.as_ref().unwrap().authority(),
            "192.168.50.1:8444"
        );
        assert_eq!(eff.pinned_sha256, None);
        let ignored = eff.ignored_router.as_deref().unwrap();
        assert!(
            ignored.starts_with("machine router \"ftp://bad-router\": "),
            "unexpected ignored_router: {ignored}"
        );

        // Invalid user router with valid machine router -> MachineDefault + ignored_router naming user value.
        let valid_machine = MachineConfig {
            router: Some("192.168.1.1:8444".into()),
            cert_sha256: Some("aa".repeat(32)),
        };
        let bad_user = UserConfig {
            router: Some("fe80::1".into()),
            ..UserConfig::default()
        };
        let eff = resolve_effective(&valid_machine, &bad_user, gw);
        assert_eq!(eff.target_source, TargetSource::MachineDefault);
        assert_eq!(eff.target.as_ref().unwrap().authority(), "192.168.1.1:8444");
        assert_eq!(eff.pinned_sha256.as_deref(), Some("aa".repeat(32).as_str()));
        let ignored = eff.ignored_router.as_deref().unwrap();
        assert!(
            ignored.starts_with("user router \"fe80::1\": "),
            "unexpected ignored_router: {ignored}"
        );

        // Invalid user router, invalid machine router, and no gateway -> no target + ignored_router naming user value.
        let eff = resolve_effective(&bad_machine, &bad_user, None);
        assert_eq!(eff.target, None);
        assert_eq!(eff.target_source, TargetSource::None);
        let ignored = eff.ignored_router.as_deref().unwrap();
        assert!(
            ignored.starts_with("user router \"fe80::1\": "),
            "unexpected ignored_router: {ignored}"
        );

        // Valid values -> ignored_router is None.
        let valid_user = UserConfig {
            router: Some("10.0.0.1:9444".into()),
            ..UserConfig::default()
        };
        let eff = resolve_effective(&valid_machine, &valid_user, gw);
        assert_eq!(eff.target_source, TargetSource::UserOverride);
        assert_eq!(eff.ignored_router, None);
    }

    #[test]
    fn save_user_config_atomic_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("VPN Director Tray").join("config.json");
        let cfg = UserConfig {
            router: Some("192.168.50.1:8444".into()),
            cert_host: Some("192.168.50.1:8444".into()),
            cert_sha256: Some("0123456789abcdef".repeat(4)),
            language: LanguagePref::En,
        };
        save_user_config_atomic(&path, &cfg).unwrap();

        // No stray temp files left behind.
        let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["config.json".to_string()]);
        assert_eq!(load_user_config(&path), cfg);

        // Corrupt JSON degrades to defaults without panicking.
        fs::write(&path, b"{not valid json").unwrap();
        assert_eq!(load_user_config(&path), UserConfig::default());
        assert_eq!(load_machine_config(&path), MachineConfig::default());
    }
}
