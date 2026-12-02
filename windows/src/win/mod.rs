pub mod dialogs;
pub mod icons;
pub mod locale;
pub mod net;
pub mod paths;
pub mod tray;

pub fn run() {
    tray::run();
}
