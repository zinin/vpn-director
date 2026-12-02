#[cfg(target_os = "windows")]
fn parse_windows_version(clean: &str) -> Option<u64> {
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = u64::from(parts.next()?.parse::<u16>().ok()?);
    let minor = u64::from(parts.next()?.parse::<u16>().ok()?);
    let patch = u64::from(parts.next()?.parse::<u16>().ok()?);
    if parts.next().is_some() {
        return None;
    }
    Some((major << 48) | (minor << 32) | (patch << 16))
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-env-changed=APP_VERSION");

    #[cfg(target_os = "windows")]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            let mut res = winresource::WindowsResource::new();
            if std::path::Path::new("assets/app.ico").exists() {
                res.set_icon("assets/app.ico");
            }
            if let Ok(ver) = std::env::var("APP_VERSION") {
                let clean = ver.trim().trim_start_matches('v');
                if !clean.is_empty() {
                    res.set("ProductVersion", clean);
                    res.set("FileVersion", clean);
                    if let Some(v) = parse_windows_version(clean) {
                        res.set_version_info(winresource::VersionInfo::FILEVERSION, v);
                        res.set_version_info(winresource::VersionInfo::PRODUCTVERSION, v);
                    }
                }
            }
            res.set("ProductName", "VPN Director Tray");
            res.set("FileDescription", "VPN Director Windows Tray Client");
            if let Err(err) = res.compile() {
                panic!("failed to compile Windows resources: {err}");
            }
        }
    }
}
