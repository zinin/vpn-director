use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::mem;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CheckMenuRadioItem, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetCursorPos, GetLastActivePopup, GetMessageW,
    GetWindowLongPtrW, KillTimer, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, TrackPopupMenuEx,
    TranslateMessage, GWLP_USERDATA, MF_BYCOMMAND, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MSG, PBT_APMRESUMEAUTOMATIC, TPM_BOTTOMALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_POWERBROADCAST,
    WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

use crate::i18n::{strings, LanguagePref};
use crate::platform::Logger;
use crate::state::{
    escape_menu_mnemonics, route_click_decision, AppState, MenuModel, RouteClickDecision,
};
use crate::win::dialogs::{
    confirm_cert_change, confirm_down_tunnel, show_error_box, show_router_address_dialog,
};
use crate::win::icons::TrayIcons;
use crate::win::locale::detect_os_lang;
use crate::win::net::{default_ipv4_gateway, RouteWatcher};
use crate::win::paths::{load_machine_config_registry, resolve_app_paths};
use crate::worker::{
    HttpBackend, WorkerCommand, WorkerConfig, WorkerEvent, WorkerHandle, DEFAULT_POLL_INTERVAL,
};

const TRAY_UID: u32 = 1;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_STATE_UPDATED: u32 = WM_APP + 2;
const WM_APP_NET_CHANGE: u32 = WM_APP + 3;
const WM_APP_MUTATION_ERROR: u32 = WM_APP + 4;

const TIMER_NET_DEBOUNCE: usize = 1;
const NET_DEBOUNCE_MS: u32 = 2000;
const STALE_MENU_POLL_AGE: Duration = Duration::from_secs(5);

const CMD_TOGGLE: u32 = 1001;
const CMD_TRUST_CERT: u32 = 1002;
const CMD_REFRESH: u32 = 1003;
const CMD_ROUTER_ADDR: u32 = 1004;
const CMD_EXIT: u32 = 1005;

const CMD_LANG_AUTO: u32 = 1100;
const CMD_LANG_RU: u32 = 1101;
const CMD_LANG_EN: u32 = 1102;

const CMD_ROUTE_BASE: u32 = 2000;
const MAX_MENU_ROUTES: usize = 64;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_tooltip(dst: &mut [u16; 128], text: &str) {
    dst.fill(0);
    for (slot, unit) in dst.iter_mut().take(127).zip(text.encode_utf16()) {
        *slot = unit;
    }
}

struct SingleInstanceMutex(HANDLE);

impl SingleInstanceMutex {
    fn acquire() -> Option<Self> {
        let name = to_wide("Local\\VPNDirectorTray");
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return None;
        }
        Some(Self(handle))
    }
}

impl Drop for SingleInstanceMutex {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct SendHwnd(isize);

impl SendHwnd {
    fn new(hwnd: HWND) -> Self {
        Self(hwnd as isize)
    }

    fn post(&self, alive: &AtomicBool, msg: u32) {
        if alive.load(Ordering::Acquire) {
            unsafe {
                PostMessageW(self.0 as HWND, msg, 0, 0);
            }
        }
    }
}

struct TrayApp {
    icons: TrayIcons,
    worker: RefCell<Option<WorkerHandle>>,
    route_watcher: RefCell<Option<RouteWatcher>>,
    taskbar_created_msg: u32,
    pending_errors: Arc<Mutex<VecDeque<String>>>,
    menu_open: Cell<bool>,
    dialog_open: Cell<bool>,
    alive: Arc<AtomicBool>,
    logger: Logger,
}

impl TrayApp {
    fn send_cmd(&self, cmd: WorkerCommand) {
        if let Some(worker) = self.worker.borrow().as_ref() {
            worker.send(cmd);
        }
    }

    fn snapshot(&self) -> Option<crate::worker::WorkerSnapshot> {
        self.worker.borrow().as_ref().map(WorkerHandle::snapshot)
    }
}

fn set_tray_icon(hwnd: HWND, icons: &TrayIcons, menu: &MenuModel, add: bool) {
    let mut nid: NOTIFYICONDATAW = unsafe { mem::zeroed() };
    nid.cbSize = mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = icons.get(menu.icon);
    copy_tooltip(&mut nid.szTip, &menu.tooltip);
    let action = if add { NIM_ADD } else { NIM_MODIFY };
    unsafe {
        let ok = Shell_NotifyIconW(action, &nid);
        // Recover from an Explorer login race where the initial NIM_ADD failed
        // after TaskbarCreated had already fired.
        if !add && ok == 0 {
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }
}

fn remove_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = unsafe { mem::zeroed() };
    nid.cbSize = mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    unsafe {
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

fn show_context_menu(hwnd: HWND, app: &TrayApp) {
    if app.menu_open.get() {
        return;
    }
    if app.dialog_open.get() {
        unsafe {
            let popup = GetLastActivePopup(hwnd);
            if !popup.is_null() {
                SetForegroundWindow(popup);
            }
        }
        return;
    }
    let Some(snap) = app.snapshot() else {
        return;
    };

    // Trigger a background poll if status is missing or older than 5 s.
    let stale = snap
        .last_updated
        .is_none_or(|t| t.elapsed() >= STALE_MENU_POLL_AGE);
    if stale && !snap.busy {
        app.send_cmd(WorkerCommand::Poll {
            force_refresh: false,
        });
    }

    let menu = &snap.menu;
    let s = strings(snap.lang);

    app.menu_open.set(true);
    let selected_cmd = unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            app.menu_open.set(false);
            return;
        }

        // Status header (disabled info row).
        let header_w = to_wide(&escape_menu_mnemonics(&menu.header));
        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, header_w.as_ptr());
        if let Some(ref detail) = menu.header_detail {
            let detail_w = to_wide(&escape_menu_mnemonics(detail));
            AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, detail_w.as_ptr());
        }

        // Primary VPN toggle.
        if let Some(ref label) = menu.toggle_label {
            AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
            let label_w = to_wide(label);
            let flags = MF_STRING | if menu.toggle_enabled { 0 } else { MF_GRAYED };
            AppendMenuW(hmenu, flags, CMD_TOGGLE as usize, label_w.as_ptr());
        }

        // Route list (radio items).
        let route_count = menu.routes.len().min(MAX_MENU_ROUTES);
        if route_count > 0 {
            AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
            let mut checked_cmd: Option<u32> = None;
            for (idx, item) in menu.routes.iter().take(route_count).enumerate() {
                let id = CMD_ROUTE_BASE + idx as u32;
                let item_w = to_wide(&escape_menu_mnemonics(&item.label));
                let flags = MF_STRING | if menu.routes_enabled { 0 } else { MF_GRAYED };
                AppendMenuW(hmenu, flags, id as usize, item_w.as_ptr());
                if item.checked {
                    checked_cmd = Some(id);
                }
            }
            if let Some(checked) = checked_cmd {
                CheckMenuRadioItem(
                    hmenu,
                    CMD_ROUTE_BASE,
                    CMD_ROUTE_BASE + (route_count as u32) - 1,
                    checked,
                    MF_BYCOMMAND,
                );
            }
        }

        // Trust new certificate action when a cert mismatch is active.
        if menu.show_trust_cert {
            AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
            let trust_w = to_wide(s.menu_trust_cert);
            AppendMenuW(hmenu, MF_STRING, CMD_TRUST_CERT as usize, trust_w.as_ptr());
        }

        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

        let busy_flag = if menu.busy { MF_GRAYED } else { 0 };
        let refresh_w = to_wide(s.menu_refresh);
        AppendMenuW(
            hmenu,
            MF_STRING | busy_flag,
            CMD_REFRESH as usize,
            refresh_w.as_ptr(),
        );

        let router_w = to_wide(s.menu_router_addr);
        AppendMenuW(
            hmenu,
            MF_STRING | busy_flag,
            CMD_ROUTER_ADDR as usize,
            router_w.as_ptr(),
        );

        // Language submenu.
        let lang_menu = CreatePopupMenu();
        if !lang_menu.is_null() {
            let auto_w = to_wide(s.menu_lang_auto);
            let ru_w = to_wide(s.menu_lang_ru);
            let en_w = to_wide(s.menu_lang_en);
            AppendMenuW(
                lang_menu,
                MF_STRING,
                CMD_LANG_AUTO as usize,
                auto_w.as_ptr(),
            );
            AppendMenuW(lang_menu, MF_STRING, CMD_LANG_RU as usize, ru_w.as_ptr());
            AppendMenuW(lang_menu, MF_STRING, CMD_LANG_EN as usize, en_w.as_ptr());
            let checked_lang = match snap.lang_pref {
                LanguagePref::Auto => CMD_LANG_AUTO,
                LanguagePref::Ru => CMD_LANG_RU,
                LanguagePref::En => CMD_LANG_EN,
            };
            CheckMenuRadioItem(
                lang_menu,
                CMD_LANG_AUTO,
                CMD_LANG_EN,
                checked_lang,
                MF_BYCOMMAND,
            );
            let lang_label_w = to_wide(s.menu_language);
            if AppendMenuW(hmenu, MF_POPUP, lang_menu as usize, lang_label_w.as_ptr()) == 0 {
                DestroyMenu(lang_menu);
            }
        }

        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

        let exit_w = to_wide(s.menu_exit);
        AppendMenuW(hmenu, MF_STRING, CMD_EXIT as usize, exit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenuEx(
            hmenu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            hwnd,
            ptr::null(),
        ) as u32;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(hmenu);
        cmd
    };
    app.menu_open.set(false);

    dispatch_menu_command(hwnd, app, &snap, selected_cmd);
    if app.alive.load(Ordering::Acquire) {
        drain_mutation_errors(hwnd, app);
    }
}

fn dispatch_menu_command(
    hwnd: HWND,
    app: &TrayApp,
    snap: &crate::worker::WorkerSnapshot,
    cmd: u32,
) {
    if cmd == 0 {
        return;
    }
    let s = strings(snap.lang);

    match cmd {
        CMD_TOGGLE => {
            if snap.menu.toggle_enabled {
                if snap.menu.toggle_action_is_pause {
                    app.send_cmd(WorkerCommand::Pause {
                        expected_authority: snap.state_authority.clone(),
                    });
                } else {
                    app.send_cmd(WorkerCommand::Resume {
                        expected_authority: snap.state_authority.clone(),
                    });
                }
            }
        }
        CMD_TRUST_CERT => {
            if let AppState::CertMismatch {
                ref host,
                ref mismatch,
            } = snap.state
            {
                app.dialog_open.set(true);
                let ok = confirm_cert_change(hwnd, host, &mismatch.expected, &mismatch.actual, s);
                app.dialog_open.set(false);
                if ok {
                    app.send_cmd(WorkerCommand::TrustCert {
                        host: host.clone(),
                        sha256: mismatch.actual.clone(),
                    });
                }
                drain_mutation_errors(hwnd, app);
            }
        }
        CMD_REFRESH => {
            app.send_cmd(WorkerCommand::Poll {
                force_refresh: true,
            });
        }
        CMD_ROUTER_ADDR => {
            app.dialog_open.set(true);
            let chosen = show_router_address_dialog(
                hwnd,
                &snap.user_router_override,
                &snap.default_router_display,
                s,
            );
            app.dialog_open.set(false);
            if let Some(addr) = chosen {
                app.send_cmd(WorkerCommand::SetRouterAddr(addr));
            }
            drain_mutation_errors(hwnd, app);
        }
        CMD_LANG_AUTO => app.send_cmd(WorkerCommand::SetLanguage(LanguagePref::Auto)),
        CMD_LANG_RU => app.send_cmd(WorkerCommand::SetLanguage(LanguagePref::Ru)),
        CMD_LANG_EN => app.send_cmd(WorkerCommand::SetLanguage(LanguagePref::En)),
        CMD_EXIT => unsafe {
            DestroyWindow(hwnd);
        },
        CMD_ROUTE_BASE.. => {
            let idx = (cmd - CMD_ROUTE_BASE) as usize;
            if let Some(route) = snap.menu.routes.get(idx) {
                match route_click_decision(&snap.state, &route.id) {
                    RouteClickDecision::NoOp => {}
                    RouteClickDecision::MoveNow(target) => {
                        app.send_cmd(WorkerCommand::SetRoute {
                            route: target,
                            expected_authority: snap.state_authority.clone(),
                        });
                    }
                    RouteClickDecision::ConfirmDownThenMove(target) => {
                        app.dialog_open.set(true);
                        let ok = confirm_down_tunnel(hwnd, &target, s);
                        app.dialog_open.set(false);
                        if ok {
                            app.send_cmd(WorkerCommand::SetRoute {
                                route: target,
                                expected_authority: snap.state_authority.clone(),
                            });
                        }
                        drain_mutation_errors(hwnd, app);
                    }
                }
            }
        }
        _ => {}
    }
}

fn drain_mutation_errors(hwnd: HWND, app: &TrayApp) {
    if app.dialog_open.get() || app.menu_open.get() {
        return;
    }
    loop {
        let next = app
            .pending_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front();
        let Some(err_msg) = next else {
            break;
        };
        let lang = app
            .snapshot()
            .map(|s| s.lang)
            .unwrap_or_else(detect_os_lang);
        app.dialog_open.set(true);
        show_error_box(hwnd, &err_msg, strings(lang));
        app.dialog_open.set(false);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayApp;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let app = &*ptr;

    if app.taskbar_created_msg != 0 && msg == app.taskbar_created_msg {
        if let Some(snap) = app.snapshot() {
            set_tray_icon(hwnd, &app.icons, &snap.menu, true);
        }
        return 0;
    }

    match msg {
        WM_APP_TRAY => {
            let event = (lparam & 0xFFFF) as u32;
            if event == WM_LBUTTONUP || event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                show_context_menu(hwnd, app);
            }
            0
        }
        WM_APP_STATE_UPDATED => {
            if let Some(snap) = app.snapshot() {
                set_tray_icon(hwnd, &app.icons, &snap.menu, false);
            }
            0
        }
        WM_APP_MUTATION_ERROR => {
            drain_mutation_errors(hwnd, app);
            0
        }
        WM_APP_NET_CHANGE => {
            SetTimer(hwnd, TIMER_NET_DEBOUNCE, NET_DEBOUNCE_MS, None);
            0
        }
        WM_TIMER => {
            if wparam == TIMER_NET_DEBOUNCE {
                KillTimer(hwnd, TIMER_NET_DEBOUNCE);
                app.send_cmd(WorkerCommand::Poll {
                    force_refresh: false,
                });
            }
            0
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMRESUMEAUTOMATIC as usize {
                app.logger.log("INFO", "system resumed from sleep; polling");
                app.send_cmd(WorkerCommand::Poll {
                    force_refresh: false,
                });
            }
            1
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            app.alive.store(false, Ordering::Release);
            KillTimer(hwnd, TIMER_NET_DEBOUNCE);
            remove_tray_icon(hwnd);
            app.route_watcher.borrow_mut().take();
            if let Some(worker) = app.worker.borrow_mut().take() {
                worker.shutdown();
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run() {
    let Some(_instance_mutex) = SingleInstanceMutex::acquire() else {
        return;
    };

    let paths = resolve_app_paths();
    let logger = Logger::new(paths.log_file.clone());
    logger.log("INFO", "VPN Director Tray starting");

    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let class_name = to_wide("VPNDirectorTrayWindow");
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: ptr::null_mut(),
        hCursor: ptr::null_mut(),
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: class_name.as_ptr(),
    };
    unsafe {
        RegisterClassW(&wc);
    }

    let title = to_wide("VPN Director");
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    if hwnd.is_null() {
        logger.log("ERROR", "CreateWindowExW failed");
        return;
    }

    let taskbar_msg_name = to_wide("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_msg_name.as_ptr()) };

    let alive = Arc::new(AtomicBool::new(true));
    let pending_errors = Arc::new(Mutex::new(VecDeque::new()));
    let send_hwnd = SendHwnd::new(hwnd);

    let worker_alive = Arc::clone(&alive);
    let worker_errors = Arc::clone(&pending_errors);
    let worker = WorkerHandle::spawn(
        Arc::new(HttpBackend),
        WorkerConfig {
            machine_config: Arc::new(load_machine_config_registry),
            user_config_path: paths.user_config,
            os_lang: detect_os_lang(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            logger: logger.clone(),
            gateway_fn: Arc::new(default_ipv4_gateway),
            on_event: Arc::new(move |ev| match ev {
                WorkerEvent::StateUpdated => {
                    send_hwnd.post(&worker_alive, WM_APP_STATE_UPDATED);
                }
                WorkerEvent::MutationError(msg) => {
                    worker_errors
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push_back(msg);
                    send_hwnd.post(&worker_alive, WM_APP_MUTATION_ERROR);
                }
            }),
        },
    );

    let net_alive = Arc::clone(&alive);
    let route_watcher = RouteWatcher::start(Box::new(move || {
        send_hwnd.post(&net_alive, WM_APP_NET_CHANGE);
    }));

    let icons = TrayIcons::load();
    let initial_snap = worker.snapshot();

    let app = Box::new(TrayApp {
        icons,
        worker: RefCell::new(Some(worker)),
        route_watcher: RefCell::new(route_watcher),
        taskbar_created_msg,
        pending_errors,
        menu_open: Cell::new(false),
        dialog_open: Cell::new(false),
        alive,
        logger,
    });
    let app_ptr = Box::into_raw(app);

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, app_ptr as isize);
        set_tray_icon(hwnd, &(*app_ptr).icons, &initial_snap.menu, true);

        let mut msg: MSG = mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        drop(Box::from_raw(app_ptr));
    }
}
