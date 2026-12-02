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
