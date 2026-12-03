// System DPI awareness makes GetSystemMetrics(SM_CXSMICON) report the scaled
// small-icon size, so icons.rs picks the 24/32 px frames; Common Controls v6
// gives the dialog the current visual style.
#[cfg(target_os = "windows")]
const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="VPNDirector.Tray" version="1.0.0.0" processorArchitecture="*"/>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
    </windowsSettings>
  </application>
</assembly>
"#;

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
            res.set_manifest(MANIFEST);
            if let Err(err) = res.compile() {
                panic!("failed to compile Windows resources: {err}");
            }
        }
    }
}
