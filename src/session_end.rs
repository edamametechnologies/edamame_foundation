//! The end of a Windows session: the last moment a program can save.
//!
//! Windows ends a program at a sign-out, a restart or a shutdown without the
//! signal the other platforms send. It tells the program's top-level windows
//! first (`WM_QUERYENDSESSION`, then `WM_ENDSESSION`) and gives them about
//! five seconds. A console handler does not see it: `CTRL_LOGOFF_EVENT` and
//! `CTRL_SHUTDOWN_EVENT` go to services alone once `user32.dll` is loaded.
//!
//! [`on_session_end`] keeps a window of its own for that, never shown, on a
//! thread of its own, so it works for a program with or without a user
//! interface and does not depend on what the interface does with the message.
//! A message-only window would not do: it gets no broadcast.

use anyhow::{anyhow, Result};
use std::cell::RefCell;
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, SetWindowLongPtrW,
    GWLP_WNDPROC, MSG, WINDOW_EX_STYLE, WM_ENDSESSION, WS_POPUP,
};

thread_local! {
    /// What the window of this thread runs when the session ends.
    static SAVE: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // `wparam` is false when another program kept the session open. The
    // system waits for the answer to this message before it ends the program.
    if message == WM_ENDSESSION {
        if wparam.0 != 0 {
            SAVE.with(|save| {
                if let Ok(mut save) = save.try_borrow_mut() {
                    if let Some(save) = save.as_mut() {
                        save();
                    }
                }
            });
        }
        return LRESULT(0);
    }
    // `WM_QUERYENDSESSION` is answered yes by default.
    // SAFETY: the arguments the system called this procedure with.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

/// Run `save` when the user's session ends, on a thread of its own, before
/// the system ends the program. It has to be done within about four seconds,
/// and must not panic. Returns once the window is there; the thread stays for
/// the life of the program.
pub fn on_session_end(save: impl FnMut() + Send + 'static) -> Result<()> {
    listen(save).map(|_| ())
}

/// [`on_session_end`], with the window's handle.
fn listen(save: impl FnMut() + Send + 'static) -> Result<isize> {
    let (made, ready) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("edamame-session-end".to_string())
        .spawn(move || {
            SAVE.with(|slot| *slot.borrow_mut() = Some(Box::new(save)));
            // A class of the system, with this procedure in place of its own.
            // SAFETY: two literals, no parent, menu, module or data.
            let window = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    w!("STATIC"),
                    w!("EDAMAME"),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    None,
                    None,
                )
            };
            let window = match window {
                Ok(window) => window,
                Err(err) => {
                    let _ = made.send(Err(anyhow!("no window for the session's end: {err}")));
                    return;
                }
            };
            // SAFETY: a window of this thread, and a procedure with the
            // signature the system calls.
            unsafe { SetWindowLongPtrW(window, GWLP_WNDPROC, window_proc as *const () as isize) };
            let _ = made.send(Ok(window.0 as isize));
            let mut message = MSG::default();
            // 0: asked to quit; -1: an error, which would repeat.
            // SAFETY: `message` is this thread's own, for both calls.
            while unsafe { GetMessageW(&mut message, None, 0, 0) }.0 > 0 {
                // SAFETY: as above.
                unsafe { DispatchMessageW(&message) };
            }
        })?;
    ready.recv()?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use windows::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_QUERYENDSESSION};

    /// The messages as the system sends them: the program agrees to the end,
    /// saves when it comes, and has saved when the system gets its answer. An
    /// end that another program refused saves nothing.
    #[test]
    fn the_save_is_done_before_the_system_gets_its_answer() {
        let saves = Arc::new(AtomicUsize::new(0));
        let counted = saves.clone();
        let window = listen(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            counted.fetch_add(1, Ordering::SeqCst);
        })
        .expect("a window");
        let tell = |message: u32, ending: usize| {
            // SAFETY: a window that lives as long as its thread, which does
            // not end; the messages carry no pointer.
            unsafe {
                SendMessageW(
                    HWND(window as *mut _),
                    message,
                    Some(WPARAM(ending)),
                    Some(LPARAM(0)),
                )
            }
        };
        assert_ne!(tell(WM_QUERYENDSESSION, 0).0, 0, "the end is not refused");
        tell(WM_ENDSESSION, 0);
        assert_eq!(saves.load(Ordering::SeqCst), 0);
        tell(WM_ENDSESSION, 1);
        assert_eq!(saves.load(Ordering::SeqCst), 1);
    }
}
