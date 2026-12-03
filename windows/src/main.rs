#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        vpn_director_tray::win::run();
    }
    #[cfg(not(windows))]
    {
        eprintln!("vpn-director-tray is a Windows system tray application.");
    }
}
