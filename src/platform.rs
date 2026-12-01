//! Обёртки над Windows API: системный трей, рамка окна, единственный экземпляр и Job Object.

#[cfg(windows)]
mod imp {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::mpsc::channel;
    use std::thread::JoinHandle;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW, SW_SHOWNORMAL};

    type Hwnd = *mut c_void;
    type Menu = *mut c_void;
    type WindowProc = Option<unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize>;

    #[repr(C)]
    struct Point { x: i32, y: i32 }

    #[repr(C)]
    struct Rect { left: i32, top: i32, right: i32, bottom: i32 }

    #[repr(C)]
    struct Message {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        point: Point,
        private: u32,
    }

    #[repr(C)]
    struct WindowClass {
        style: u32,
        wnd_proc: WindowProc,
        class_extra: i32,
        window_extra: i32,
        instance: Hwnd,
        icon: Hwnd,
        cursor: Hwnd,
        background: Hwnd,
        menu_name: *const u16,
        class_name: *const u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct NotifyIconData {
        cb_size: u32,
        hwnd: Hwnd,
        id: u32,
        flags: u32,
        callback_message: u32,
        icon: Hwnd,
        tip: [u16; 128],
        state: u32,
        state_mask: u32,
        info: [u16; 256],
        timeout_or_version: u32,
        info_title: [u16; 64],
        info_flags: u32,
        guid: Guid,
        balloon_icon: Hwnd,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(class: *const WindowClass) -> u16;
        fn CreateWindowExW(ex_style: u32, class_name: *const u16, window_name: *const u16, style: u32,
            x: i32, y: i32, width: i32, height: i32, parent: Hwnd, menu: Menu, instance: Hwnd, parameter: *const c_void) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, message: u32, w_param: usize, l_param: isize) -> isize;
        fn GetMessageW(message: *mut Message, hwnd: Hwnd, min: u32, max: u32) -> i32;
        fn TranslateMessage(message: *const Message) -> i32;
        fn DispatchMessageW(message: *const Message) -> isize;
        fn DestroyWindow(hwnd: Hwnd) -> i32;
        fn PostMessageW(hwnd: Hwnd, message: u32, w_param: usize, l_param: isize) -> i32;
        fn PostQuitMessage(exit_code: i32);
        fn ShowWindow(hwnd: Hwnd, command: i32) -> i32;
        fn SetForegroundWindow(hwnd: Hwnd) -> i32;
        fn GetActiveWindow() -> Hwnd;
        fn EnumWindows(callback: Option<unsafe extern "system" fn(Hwnd, isize) -> i32>, parameter: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, process_id: *mut u32) -> u32;
        fn GetWindowTextLengthW(hwnd: Hwnd) -> i32;
        fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, value: isize) -> isize;
        fn SetWindowPos(hwnd: Hwnd, insert_after: Hwnd, x: i32, y: i32, width: i32, height: i32, flags: u32) -> i32;
        fn CreatePopupMenu() -> Menu;
        fn AppendMenuW(menu: Menu, flags: u32, item: usize, text: *const u16) -> i32;
        fn TrackPopupMenu(menu: Menu, flags: u32, x: i32, y: i32, reserved: i32, hwnd: Hwnd, rect: *const Rect) -> u32;
        fn DestroyMenu(menu: Menu) -> i32;
        fn GetCursorPos(point: *mut Point) -> i32;
        fn LoadIconW(instance: Hwnd, name: *const u16) -> Hwnd;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(module_name: *const u16) -> Hwnd;
        fn GetCurrentProcessId() -> u32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *const NotifyIconData) -> i32;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(hwnd: Hwnd, attribute: u32, value: *const c_void, size: u32) -> i32;
    }

    const WM_CLOSE: u32 = 0x0010;
    const GWL_STYLE: i32 = -16;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_BORDER: isize = 0x0080_0000;
    const WS_DLGFRAME: isize = 0x0040_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const WM_DESTROY: u32 = 0x0002;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const NIM_ADD: u32 = 0;
    const NIM_DELETE: u32 = 2;
    const NIF_MESSAGE: u32 = 1;
    const NIF_ICON: u32 = 2;
    const NIF_TIP: u32 = 4;
    const MF_STRING: u32 = 0;
    const MF_SEPARATOR: u32 = 0x0800;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;
    const IDI_APPLICATION: usize = 32512;
    const DWM_ATTRIBUTE_BORDER_COLOR: u32 = 34;
    const DWM_ATTRIBUTE_CAPTION_COLOR: u32 = 35;
    const DWM_COLOR_NONE: u32 = 0xFFFF_FFFE;

    static TRAY_MAIN_WINDOW: AtomicIsize = AtomicIsize::new(0);
    static TRAY_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);

    pub fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn notify_data(hwnd: Hwnd) -> NotifyIconData {
        let mut data: NotifyIconData = unsafe { std::mem::zeroed() };
        data.cb_size = std::mem::size_of::<NotifyIconData>() as u32;
        data.hwnd = hwnd;
        data.id = 1;
        data
    }

    fn restore_main_window() {
        let hwnd = TRAY_MAIN_WINDOW.load(Ordering::Acquire) as Hwnd;
        if !hwnd.is_null() {
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
    }

    fn exit_from_tray() {
        TRAY_EXIT_REQUESTED.store(true, Ordering::Release);
        let hwnd = TRAY_MAIN_WINDOW.load(Ordering::Acquire) as Hwnd;
        if !hwnd.is_null() {
            unsafe {
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }

    unsafe fn show_tray_menu(hwnd: Hwnd) {
        let menu = unsafe { CreatePopupMenu() };
        if menu.is_null() {
            return;
        }
        let open_label = wide("Открыть VC");
        let exit_label = wide("Полностью закрыть");
        unsafe {
            AppendMenuW(menu, MF_STRING, 1, open_label.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, 2, exit_label.as_ptr());
        }
        let mut point = Point { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut point);
            SetForegroundWindow(hwnd);
        }
        let selected = unsafe {
            TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, point.x, point.y, 0, hwnd, std::ptr::null())
        };
        unsafe { DestroyMenu(menu); }
        match selected {
            1 => restore_main_window(),
            2 => exit_from_tray(),
            _ => {}
        }
    }

    unsafe extern "system" fn tray_window_proc(hwnd: Hwnd, message: u32, w_param: usize, l_param: isize) -> isize {
        match message {
            WM_TRAY_ICON => {
                match l_param as u32 {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => restore_main_window(),
                    WM_RBUTTONUP => unsafe { show_tray_menu(hwnd) },
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                unsafe { DestroyWindow(hwnd); }
                0
            }
            WM_DESTROY => {
                let data = notify_data(hwnd);
                unsafe {
                    Shell_NotifyIconW(NIM_DELETE, &data);
                    PostQuitMessage(0);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, message, w_param, l_param) },
        }
    }

    pub struct TrayController {
        hwnd: isize,
        thread: Option<JoinHandle<()>>,
    }

    impl TrayController {
        pub fn start() -> Result<Self, String> {
            let main = unsafe { GetActiveWindow() };
            if main.is_null() {
                return Err("Не удалось получить окно VC для системного трея".into());
            }
            TRAY_MAIN_WINDOW.store(main as isize, Ordering::Release);
            TRAY_EXIT_REQUESTED.store(false, Ordering::Release);

            let (ready_tx, ready_rx) = channel();
            let thread = std::thread::Builder::new().name("vc-system-tray".into()).spawn(move || {
                let class_name = wide("VC-VPNClient-TrayWindow");
                let window_title = wide("VC — VPNClient");
                let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
                let class = WindowClass {
                    style: 0,
                    wnd_proc: Some(tray_window_proc),
                    class_extra: 0,
                    window_extra: 0,
                    instance,
                    icon: std::ptr::null_mut(),
                    cursor: std::ptr::null_mut(),
                    background: std::ptr::null_mut(),
                    menu_name: std::ptr::null(),
                    class_name: class_name.as_ptr(),
                };
                unsafe {
                    if RegisterClassW(&class) == 0 && GetLastError() != 1410 {
                        let _ = ready_tx.send(Err("Не удалось зарегистрировать окно системного трея".to_string()));
                        return;
                    }
                    let hwnd = CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        window_title.as_ptr(),
                        0,
                        0, 0, 0, 0,
                        (-3isize) as Hwnd,
                        std::ptr::null_mut(),
                        instance,
                        std::ptr::null(),
                    );
                    if hwnd.is_null() {
                        let _ = ready_tx.send(Err("Не удалось создать окно системного трея".to_string()));
                        return;
                    }

                    let mut data = notify_data(hwnd);
                    data.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    data.callback_message = WM_TRAY_ICON;
                    data.icon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION as *const u16);
                    let tooltip = wide("VC — VPNClient");
                    let length = tooltip.len().min(data.tip.len());
                    data.tip[..length].copy_from_slice(&tooltip[..length]);
                    if Shell_NotifyIconW(NIM_ADD, &data) == 0 {
                        DestroyWindow(hwnd);
                        let _ = ready_tx.send(Err("Windows не смогла добавить значок VC в трей".to_string()));
                        return;
                    }

                    let _ = ready_tx.send(Ok(hwnd as isize));
                    let mut message: Message = std::mem::zeroed();
                    while GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) > 0 {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
            }).map_err(|error| format!("Не удалось запустить системный трей: {error}"))?;

            let hwnd = match ready_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(hwnd)) => hwnd,
                Ok(Err(error)) => {
                    let _ = thread.join();
                    TRAY_MAIN_WINDOW.store(0, Ordering::Release);
                    return Err(error);
                }
                Err(_) => {
                    TRAY_MAIN_WINDOW.store(0, Ordering::Release);
                    return Err("Системный трей не ответил при запуске".into());
                }
            };
            Ok(Self { hwnd, thread: Some(thread) })
        }
    }

    impl Drop for TrayController {
        fn drop(&mut self) {
            unsafe {
                PostMessageW(self.hwnd as Hwnd, WM_CLOSE, 0, 0);
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            TRAY_MAIN_WINDOW.store(0, Ordering::Release);
        }
    }

    pub fn tray_exit_requested() -> bool {
        TRAY_EXIT_REQUESTED.load(Ordering::Acquire)
    }

    struct ProcessWindowSearch {
        process_id: u32,
        handles: Vec<Hwnd>,
    }

    unsafe extern "system" fn collect_process_windows(hwnd: Hwnd, parameter: isize) -> i32 {
        let search = unsafe { &mut *(parameter as *mut ProcessWindowSearch) };
        let mut process_id = 0_u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut process_id); }
        if process_id == search.process_id && unsafe { GetWindowTextLengthW(hwnd) } > 0 {
            search.handles.push(hwnd);
        }
        1
    }

    fn current_process_windows() -> Vec<Hwnd> {
        let mut search = ProcessWindowSearch {
            process_id: unsafe { GetCurrentProcessId() },
            handles: Vec::new(),
        };
        unsafe {
            EnumWindows(
                Some(collect_process_windows),
                &mut search as *mut ProcessWindowSearch as isize,
            );
        }
        search.handles
    }

    /// Убирает системные стили рамки и цветовой акцент DWM у всех окон VC.
    /// GetActiveWindow здесь не подходит: egui может рисовать не в активном HWND.
    pub fn apply_custom_window_border() {
        for hwnd in current_process_windows() {
            unsafe {
                let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
                let clean_style = style & !(WS_CAPTION | WS_BORDER | WS_DLGFRAME);
                if clean_style != style {
                    SetWindowLongPtrW(hwnd, GWL_STYLE, clean_style);
                    SetWindowPos(
                        hwnd,
                        std::ptr::null_mut(),
                        0, 0, 0, 0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                    );
                }
                let color = DWM_COLOR_NONE;
                DwmSetWindowAttribute(
                    hwnd,
                    DWM_ATTRIBUTE_BORDER_COLOR,
                    &color as *const u32 as *const c_void,
                    std::mem::size_of::<u32>() as u32,
                );
                DwmSetWindowAttribute(
                    hwnd,
                    DWM_ATTRIBUTE_CAPTION_COLOR,
                    &color as *const u32 as *const c_void,
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }
    }

    /// Job Object, завершающий дочерние ядра вместе с приложением.
    pub struct Job(HANDLE);
    unsafe impl Send for Job {}

    impl Job {
        pub fn kill_on_close_for(process: std::os::windows::io::RawHandle) -> Option<Job> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    log::warn!("CreateJobObjectW не удался");
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 || AssignProcessToJobObject(job, process as HANDLE) == 0 {
                    log::warn!("Не удалось привязать xray к Job Object");
                    CloseHandle(job);
                    return None;
                }
                Some(Job(job))
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0); }
        }
    }

    pub struct InstanceGuard(HANDLE);

    impl Drop for InstanceGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0); }
        }
    }

    pub fn acquire_single_instance() -> Option<InstanceGuard> {
        let name = wide("Local\\VC-VPNClient-SingleInstance");
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if handle.is_null() {
                return Some(InstanceGuard(std::ptr::null_mut()));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return None;
            }
            Some(InstanceGuard(handle))
        }
    }

    pub fn is_elevated() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    pub fn restart_elevated(args: &str) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|error| error.to_string())?;
        let exe = wide(&exe.to_string_lossy());
        let verb = wide("runas");
        let params = wide(args);
        let result = unsafe {
            ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), params.as_ptr(), std::ptr::null(), SW_SHOWNORMAL)
        };
        if (result as isize) > 32 { Ok(()) } else { Err("Запуск от имени администратора отменён".into()) }
    }

    pub fn message_box(title: &str, text: &str) {
        let title = wide(title);
        let text = wide(text);
        unsafe {
            MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct InstanceGuard;
    pub struct TrayController;

    impl TrayController {
        pub fn start() -> Result<Self, String> {
            Err("Системный трей доступен только в Windows".into())
        }
    }

    pub fn tray_exit_requested() -> bool { false }
    pub fn apply_custom_window_border() {}
    pub fn acquire_single_instance() -> Option<InstanceGuard> { Some(InstanceGuard) }
    pub fn is_elevated() -> bool { false }
    pub fn restart_elevated(_args: &str) -> Result<(), String> { Err("Доступно только в Windows".into()) }
    pub fn message_box(title: &str, text: &str) { eprintln!("{title}: {text}"); }
}

pub use imp::*;

pub fn open_folder(path: &std::path::Path) {
    let _ = std::fs::create_dir_all(path);
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(path).spawn();
    if let Err(error) = result {
        log::warn!("Не удалось открыть папку {}: {error}", path.display());
    }
}

pub fn open_local_url(url: &str) {
    if !(url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")) {
        return;
    }
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(error) = result {
        log::warn!("Не удалось открыть локальную веб-панель: {error}");
    }
}

pub fn open_url(url: &str) {
    if !url.starts_with("https://") {
        return;
    }
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(error) = result {
        log::warn!("Не удалось открыть ссылку: {error}");
    }
}
