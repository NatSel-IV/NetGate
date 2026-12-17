//! Tray icon owned by the GUI thread. No secondary message loop.
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{cell::Cell, ptr::null};
use windows_sys::Win32::{
    Foundation::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};
const TRAY: u32 = WM_APP + 0x42e;
const ID: usize = 0x4e47;
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub struct Tray {
    icon: NOTIFYICONDATAW,
    created: u32,
    active: Cell<bool>,
    enabled: Cell<bool>,
    english: Cell<bool>,
}
impl Tray {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Option<Box<Self>> {
        let RawWindowHandle::Win32(raw) = cc.window_handle().ok()?.as_raw() else {
            return None;
        };
        unsafe {
            let hwnd = raw.hwnd.get() as HWND;
            let mut icon = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: ID as u32,
                uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
                uCallbackMessage: TRAY,
                hIcon: LoadIconW(GetModuleHandleW(null()), 1usize as *const u16),
                ..Default::default()
            };
            if icon.hIcon.is_null() {
                icon.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            }
            icon.szTip[..8].copy_from_slice(&wide("NetGate"));
            let app = Box::new(Self {
                icon,
                created: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
                active: Cell::new(false),
                enabled: Cell::new(true),
                english: Cell::new(false),
            });
            if SetWindowSubclass(hwnd, Some(proc), ID, app.as_ref() as *const _ as usize) == 0 {
                return None;
            }
            app.active.set(Shell_NotifyIconW(NIM_ADD, &app.icon) != 0);
            if !app.active.get() {
                return None;
            }
            Some(app)
        }
    }
    pub fn configure(&self, enabled: bool, english: bool) {
        self.enabled.set(enabled);
        self.english.set(english);
    }
    pub fn show(&self) {
        unsafe {
            ShowWindow(self.icon.hWnd, SW_SHOW);
            if IsIconic(self.icon.hWnd) != 0 {
                ShowWindow(self.icon.hWnd, SW_RESTORE);
            }
            SetForegroundWindow(self.icon.hWnd);
        }
    }
    pub fn hidden(&self) -> bool {
        unsafe { IsWindowVisible(self.icon.hWnd) == 0 }
    }
    pub fn hide(&self) {
        if self.active.get() {
            unsafe {
                ShowWindow(self.icon.hWnd, SW_HIDE);
            }
        }
    }
    unsafe fn menu(&self) {
        let h = self.icon.hWnd;
        let menu = CreatePopupMenu();
        if menu.is_null() {
            self.show();
            return;
        }
        let labels = if self.english.get() {
            ["Open NetGate", "Exit NetGate"]
        } else {
            ["打开 NetGate", "退出 NetGate"]
        };
        for (i, s) in labels.iter().enumerate() {
            AppendMenuW(menu, MF_STRING, i + 1, wide(s).as_ptr());
        }
        let mut pt = POINT::default();
        GetCursorPos(&mut pt);
        SetForegroundWindow(h);
        let id = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            h,
            null(),
        );
        DestroyMenu(menu);
        PostMessageW(h, WM_NULL, 0, 0);
        if id == 1 {
            self.show();
        }
        if id == 2 {
            self.show();
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            KillTimer(self.icon.hWnd, ID);
            RemoveWindowSubclass(self.icon.hWnd, Some(proc), ID);
            if self.active.get() {
                Shell_NotifyIconW(NIM_DELETE, &self.icon);
            }
        }
    }
}
// The box stays at a stable address and detaches the subclass before release.
unsafe extern "system" fn proc(
    h: HWND,
    m: u32,
    w: WPARAM,
    l: LPARAM,
    _: usize,
    data: usize,
) -> LRESULT {
    let tray = &*(data as *const Tray);
    if m == tray.created && m != 0 {
        tray.active.set(Shell_NotifyIconW(NIM_ADD, &tray.icon) != 0);
        if !tray.active.get() {
            tray.show();
        }
    }
    match m {
        // Windows does not normally dispatch paint events to hidden windows.
        // Wake the eframe event pump so deadlines and hotkeys still run.
        WM_SHOWWINDOW | WM_SIZE => {
            let hidden = if m == WM_SHOWWINDOW {
                w == 0
            } else {
                w as u32 == SIZE_MINIMIZED || tray.hidden()
            };
            if hidden {
                SetTimer(h, ID, 150, None);
            } else {
                KillTimer(h, ID);
            }
        }
        WM_TIMER if w == ID => {
            if tray.hidden() || IsIconic(h) != 0 {
                PostMessageW(h, WM_PAINT, 0, 0);
            } else {
                KillTimer(h, ID);
            }
            return 0;
        }
        WM_SYSCOMMAND
            if (w as u32 & 0xfff0) == SC_MINIMIZE && tray.active.get() && tray.enabled.get() =>
        {
            tray.hide();
            return 0;
        }
        TRAY if w == ID => {
            match l as u32 {
                WM_LBUTTONUP => tray.show(),
                WM_RBUTTONUP => tray.menu(),
                _ => {}
            }
            return 0;
        }
        WM_NCDESTROY => {
            RemoveWindowSubclass(h, Some(proc), ID);
        }
        _ => {}
    }
    DefSubclassProc(h, m, w, l)
}
