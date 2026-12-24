use std::cell::RefCell;
use std::ffi::c_void;
use std::io::{self, Write};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};

static THREAD_DROPS: AtomicUsize = AtomicUsize::new(0);
struct ThreadValue(u32);
impl Drop for ThreadValue {
    fn drop(&mut self) {
        if self.0 == 42 {
            THREAD_DROPS.fetch_add(1, Ordering::SeqCst);
        }
    }
}
thread_local! { static LOCAL: RefCell<Option<ThreadValue>> = const { RefCell::new(None) }; }

type Handle = *mut c_void;

#[link(name = "winhttp")]
extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access: u32,
        proxy: *const u16,
        bypass: *const u16,
        flags: u32,
    ) -> Handle;
    fn WinHttpConnect(session: Handle, server: *const u16, port: u16, reserved: u32) -> Handle;
    fn WinHttpOpenRequest(
        connection: Handle,
        verb: *const u16,
        path: *const u16,
        version: *const u16,
        referer: *const u16,
        accept: *const *const u16,
        flags: u32,
    ) -> Handle;
    fn WinHttpSetTimeouts(
        handle: Handle,
        resolve: i32,
        connect: i32,
        send: i32,
        receive: i32,
    ) -> i32;
    fn WinHttpSetOption(handle: Handle, option: u32, value: *mut c_void, length: u32) -> i32;
    fn WinHttpSendRequest(
        request: Handle,
        headers: *const u16,
        header_length: u32,
        optional: *mut c_void,
        optional_length: u32,
        total_length: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: Handle, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        request: Handle,
        level: u32,
        name: *const u16,
        buffer: *mut c_void,
        length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(request: Handle, buffer: *mut c_void, length: u32, read: *mut u32) -> i32;
    fn WinHttpCloseHandle(handle: Handle) -> i32;
}

struct Internet(Handle);
impl Internet {
    fn checked(handle: Handle) -> io::Result<Self> {
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }
}
impl Drop for Internet {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn checked(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn verify_http() -> io::Result<()> {
    unsafe {
        let session = Internet::checked(WinHttpOpen(
            wide("Churro Rust E2E").as_ptr(),
            0,
            null(),
            null(),
            0,
        ))?;
        checked(WinHttpSetTimeouts(
            session.0, 20_000, 20_000, 20_000, 20_000,
        ))?;
        // Use TLS 1.2 on every tested Windows version without changing machine
        // policy or relaxing any certificate checks.
        let mut tls12: u32 = 0x0800;
        checked(WinHttpSetOption(
            session.0,
            84,
            &mut tls12 as *mut _ as *mut c_void,
            4,
        ))?;
        let connection = Internet::checked(WinHttpConnect(
            session.0,
            wide("example.com").as_ptr(),
            443,
            0,
        ))?;
        let request = Internet::checked(WinHttpOpenRequest(
            connection.0,
            wide("GET").as_ptr(),
            wide("/").as_ptr(),
            null(),
            null(),
            null(),
            0x0080_0000,
        ))?;
        // Disable redirects; leave Windows' certificate verification enabled.
        let mut disable_redirects: u32 = 2;
        checked(WinHttpSetOption(
            request.0,
            63,
            &mut disable_redirects as *mut _ as *mut c_void,
            4,
        ))?;
        checked(WinHttpSendRequest(
            request.0,
            null(),
            0,
            null_mut(),
            0,
            0,
            0,
        ))?;
        checked(WinHttpReceiveResponse(request.0, null_mut()))?;
        let mut status: u32 = 0;
        let mut length = 4;
        checked(WinHttpQueryHeaders(
            request.0,
            19 | 0x2000_0000,
            null(),
            &mut status as *mut _ as *mut c_void,
            &mut length,
            null_mut(),
        ))?;
        if status != 200 {
            return Err(io::Error::other(format!("expected HTTP 200, got {status}")));
        }
        let mut buffer = [0u8; 4096];
        loop {
            let mut read = 0;
            checked(WinHttpReadData(
                request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut read,
            ))?;
            if read == 0 {
                break;
            }
        }
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn StartW() {
    // Exercise dynamic TLS isolation and destruction on a real Rust thread.
    LOCAL.with(|local| *local.borrow_mut() = Some(ThreadValue(7)));
    let result = std::thread::spawn(|| {
        LOCAL.with(|local| {
            assert!(local.borrow().is_none());
            *local.borrow_mut() = Some(ThreadValue(42));
        });
        verify_http()
    })
    .join();
    match result {
        Ok(Ok(())) => {}
        other => {
            eprintln!("Rust fixture: {other:?}");
            std::process::exit(1);
        }
    }
    assert_eq!(THREAD_DROPS.load(Ordering::SeqCst), 1);
    LOCAL.with(|local| assert_eq!(local.borrow().as_ref().unwrap().0, 7));
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "CHURRO_E2E_RUST_HTTP_200")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        std::process::exit(1);
    }
}
