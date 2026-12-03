use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::i18n::Lang;

pub const MAX_LOG_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteCandidate {
    pub dest: Ipv4Addr,
    pub prefix_len: u8,
    pub next_hop: Ipv4Addr,
    pub effective_metric: u64,
    pub is_loopback: bool,
    pub is_up: bool,
}

/// Picks the best default IPv4 gateway from a table of routing candidates:
/// ignores non-`/0` routes, unspecified next hops, loopback interfaces, and
/// interfaces that are not operationally up; returns the remaining candidate
/// with the lowest effective metric.
pub fn select_best_gateway(routes: &[RouteCandidate]) -> Option<Ipv4Addr> {
    routes
        .iter()
        .filter(|r| {
            r.dest == Ipv4Addr::UNSPECIFIED
                && r.prefix_len == 0
                && r.next_hop != Ipv4Addr::UNSPECIFIED
                && !r.is_loopback
                && r.is_up
        })
        .min_by_key(|r| r.effective_metric)
        .map(|r| r.next_hop)
}

/// Maps a Windows UI language ID (`LANGID` / `LCID`) to our supported UI language.
/// Primary language ID `0x19` (`LANG_RUSSIAN`) maps to `Lang::Ru`; all other
/// languages default to `Lang::En`.
pub fn lang_from_win_lcid(lcid: u16) -> Lang {
    const PRIMARY_LANG_MASK: u16 = 0x03ff;
    const LANG_RUSSIAN: u16 = 0x19;
    if (lcid & PRIMARY_LANG_MASK) == LANG_RUSSIAN {
        Lang::Ru
    } else {
        Lang::En
    }
}

/// Selects the raw PNG/DIB payload of the icon image inside a standard `.ico`
/// container whose dimension best matches `desired_px` (preferring the smallest
/// entry `>= desired_px`, falling back to the largest available entry).
pub fn select_ico_entry(ico: &[u8], desired_px: u32) -> Option<&[u8]> {
    if ico.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let img_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || img_type != 1 || count == 0 {
        return None;
    }
    let dir_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if ico.len() < dir_end {
        return None;
    }

    let mut best_ge: Option<(u32, &[u8])> = None;
    let mut best_lt: Option<(u32, &[u8])> = None;

    for i in 0..count {
        let off = 6 + i * 16;
        let width = if ico[off] == 0 {
            256u32
        } else {
            ico[off] as u32
        };
        let bytes_in_res =
            u32::from_le_bytes([ico[off + 8], ico[off + 9], ico[off + 10], ico[off + 11]]) as usize;
        let image_offset =
            u32::from_le_bytes([ico[off + 12], ico[off + 13], ico[off + 14], ico[off + 15]])
                as usize;
        if bytes_in_res == 0 {
            continue;
        }
        let end = match image_offset.checked_add(bytes_in_res) {
            Some(end) if end <= ico.len() => end,
            _ => continue,
        };
        let payload = &ico[image_offset..end];
        if width >= desired_px {
            if best_ge.is_none_or(|(best_w, _)| width < best_w) {
                best_ge = Some((width, payload));
            }
        } else if best_lt.is_none_or(|(best_w, _)| width > best_w) {
            best_lt = Some((width, payload));
        }
    }

    best_ge.or(best_lt).map(|(_, payload)| payload)
}

#[derive(Debug, Clone)]
pub struct Logger {
    path: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
}

impl Logger {
    pub fn new(path: PathBuf) -> Self {
        Self::with_max_bytes(path, MAX_LOG_BYTES)
    }

    pub fn with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn log(&self, level: &str, msg: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let clean: String = msg
            .chars()
            .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
            .collect();
        let line = format!(
            "[{}.{:03}] {}: {}\n",
            ts.as_secs(),
            ts.subsec_millis(),
            level,
            clean
        );

        let cur_len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if cur_len > 0 && cur_len.saturating_add(line.len() as u64) > self.max_bytes {
            let mut old_name = self.path.as_os_str().to_os_string();
            old_name.push(".old");
            let old_path = PathBuf::from(old_name);
            let _ = fs::remove_file(&old_path);
            let _ = fs::rename(&self.path, &old_path);
        }

        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn select_best_gateway_picks_lowest_effective_metric() {
        let routes = vec![
            // Non-default route (/24) -> ignored
            RouteCandidate {
                dest: Ipv4Addr::new(192, 168, 50, 0),
                prefix_len: 24,
                next_hop: Ipv4Addr::new(192, 168, 50, 1),
                effective_metric: 1,
                is_loopback: false,
                is_up: true,
            },
            // Unspecified next hop (on-link) -> ignored
            RouteCandidate {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                next_hop: Ipv4Addr::UNSPECIFIED,
                effective_metric: 2,
                is_loopback: false,
                is_up: true,
            },
            // Loopback interface -> ignored
            RouteCandidate {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                next_hop: Ipv4Addr::new(127, 0, 0, 1),
                effective_metric: 3,
                is_loopback: true,
                is_up: true,
            },
            // Down interface -> ignored
            RouteCandidate {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                next_hop: Ipv4Addr::new(10, 0, 0, 1),
                effective_metric: 5,
                is_loopback: false,
                is_up: false,
            },
            // Secondary default route (higher metric)
            RouteCandidate {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                next_hop: Ipv4Addr::new(192, 168, 1, 1),
                effective_metric: 55,
                is_loopback: false,
                is_up: true,
            },
            // Primary default route (lowest metric)
            RouteCandidate {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                next_hop: Ipv4Addr::new(192, 168, 50, 1),
                effective_metric: 25,
                is_loopback: false,
                is_up: true,
            },
        ];

        assert_eq!(
            select_best_gateway(&routes),
            Some(Ipv4Addr::new(192, 168, 50, 1))
        );
        assert_eq!(select_best_gateway(&routes[..4]), None);
    }

    #[test]
    fn lang_from_win_lcid_maps_russian_and_other() {
        assert_eq!(lang_from_win_lcid(0x0419), Lang::Ru); // ru-RU
        assert_eq!(lang_from_win_lcid(0x0819), Lang::Ru); // ru-MD
        assert_eq!(lang_from_win_lcid(0x0409), Lang::En); // en-US
        assert_eq!(lang_from_win_lcid(0x0407), Lang::En); // de-DE
    }

    #[test]
    fn ico_assets_are_valid_multi_size_icos() {
        let assets: [(&str, &[u8]); 5] = [
            ("app.ico", include_bytes!("../assets/app.ico")),
            ("green.ico", include_bytes!("../assets/green.ico")),
            ("grey.ico", include_bytes!("../assets/grey.ico")),
            ("amber.ico", include_bytes!("../assets/amber.ico")),
            ("red.ico", include_bytes!("../assets/red.ico")),
        ];

        for (name, bytes) in assets {
            assert!(bytes.len() >= 6 + 3 * 16, "{name} too small");
            let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
            let img_type = u16::from_le_bytes([bytes[2], bytes[3]]);
            let count = u16::from_le_bytes([bytes[4], bytes[5]]);
            assert_eq!(reserved, 0, "{name} reserved != 0");
            assert_eq!(img_type, 1, "{name} type != 1");
            assert!(count >= 3, "{name} count = {count} < 3");

            let mut sizes = Vec::new();
            for i in 0..count as usize {
                let off = 6 + i * 16;
                let w = if bytes[off] == 0 {
                    256u32
                } else {
                    bytes[off] as u32
                };
                sizes.push(w);
            }
            for want in [16u32, 24, 32] {
                assert!(
                    sizes.contains(&want),
                    "{name} missing {want}px icon (has {sizes:?})"
                );
                let payload = select_ico_entry(bytes, want).expect("select_ico_entry");
                assert!(
                    payload.starts_with(b"\x89PNG\r\n\x1a\n"),
                    "{name} {want}px entry must be PNG"
                );
            }
        }
    }

    #[test]
    fn rotating_logger_caps_at_256kib() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tray.log");
        let logger = Logger::new(path.clone());
        let chunk = "x".repeat(4096);
        for _ in 0..80 {
            logger.log("INFO", &chunk);
        }
        let cur_len = fs::metadata(&path).unwrap().len();
        assert!(
            cur_len <= MAX_LOG_BYTES + 8192,
            "cur_len={cur_len} unbounded"
        );
        let old_path = dir.path().join("tray.log.old");
        assert!(old_path.exists(), "expected rotated tray.log.old");
        assert!(fs::metadata(&old_path).unwrap().len() <= MAX_LOG_BYTES + 8192);
    }
}
