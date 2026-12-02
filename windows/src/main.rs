#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(not(windows))]
    {
        eprintln!("vpn-director-tray is a Windows system tray application.");
    }
}
