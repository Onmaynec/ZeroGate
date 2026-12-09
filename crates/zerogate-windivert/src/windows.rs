//! FFI соответствует include/windivert.h версии 2.2.2, только x64.
//! Буферы и структура OVERLAPPED живут до окончательного завершения операции I/O.
use super::{verified_files, VerifiedFiles};
use std::{
    ffi::{c_char, c_void, CString, OsStr},
    mem::{size_of, zeroed},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
};
use zerogate_core::{pump, Config, RunMode, Stats};
use zerogate_platform::{BackendError, PacketBackend, Received};

type Handle = *mut c_void;
type Bool = i32;
const INVALID_HANDLE: Handle = (-1isize) as Handle;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_NO_DATA: u32 = 232;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ALREADY_EXISTS: u32 = 183;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const NAME: &str = "Local\\ZeroGate.NetworkFoundation.v1";
static STOP: AtomicBool = AtomicBool::new(false);

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Address {
    stamp: i64,
    flags: u32,
    reserved: u32,
    details: [u8; 64],
}
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}
const _: () = assert!(size_of::<Address>() == 80);
const _: () = assert!(size_of::<Overlapped>() == 32);

type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> Handle;
type RecvEx = unsafe extern "C" fn(
    Handle,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut Address,
    *mut u32,
    *mut Overlapped,
) -> Bool;
type Send = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> Bool;
type Shutdown = unsafe extern "C" fn(Handle, i32) -> Bool;
type Close = unsafe extern "C" fn(Handle) -> Bool;
type Param = unsafe extern "C" fn(Handle, i32, u64) -> Bool;
type GetParam = unsafe extern "C" fn(Handle, i32, *mut u64) -> Bool;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn CloseHandle(handle: Handle) -> Bool;
    fn CreateEventW(attr: *const c_void, manual: Bool, initial: Bool, name: *const u16) -> Handle;
    fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
    fn ResetEvent(handle: Handle) -> Bool;
    fn GetOverlappedResult(
        handle: Handle,
        overlap: *mut Overlapped,
        bytes: *mut u32,
        wait: Bool,
    ) -> Bool;
    fn CancelIoEx(handle: Handle, overlap: *mut Overlapped) -> Bool;
    fn CreateMutexW(attr: *const c_void, initial: Bool, name: *const u16) -> Handle;
    fn OpenMutexW(access: u32, inherit: Bool, name: *const u16) -> Handle;
    fn SetConsoleCtrlHandler(handler: unsafe extern "system" fn(u32) -> Bool, add: Bool) -> Bool;
}
fn error_code() -> u32 {
    unsafe { GetLastError() }
}
fn error(op: &str, code: u32) -> BackendError {
    BackendError(format!(
        "{op}: ошибка Windows {code} ({})",
        std::io::Error::from_raw_os_error(code as i32)
    ))
}
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}
struct KernelHandle(Handle);
impl Drop for KernelHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct Module(Handle);
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}
impl Module {
    fn load(files: &VerifiedFiles) -> Result<Self, BackendError> {
        let path = files.dir.join("WinDivert.dll");
        let name = wide(path.as_os_str());
        // Только каталог проверенной DLL и System32, без поиска в рабочем каталоге/PATH.
        let module = unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), 0x100 | 0x800) };
        if module.is_null() {
            return Err(error("LoadLibraryExW", error_code()));
        }
        Ok(Self(module))
    }
    fn symbol(&self, name: &'static [u8]) -> Result<*mut c_void, BackendError> {
        let p = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        if p.is_null() {
            return Err(error("GetProcAddress WinDivert", error_code()));
        }
        Ok(p)
    }
}
struct Api {
    _module: Module,
    open: Open,
    recv: RecvEx,
    send: Send,
    shutdown: Shutdown,
    close: Close,
    param: Param,
    get_param: GetParam,
}
impl Api {
    fn load(files: &VerifiedFiles) -> Result<Self, BackendError> {
        let module = Module::load(files)?;
        // Имена и сигнатуры сверены с закреплённым заголовком WinDivert.
        macro_rules! sym {
            ($name:literal,$ty:ty) => {{
                let p = module.symbol(concat!($name, "\0").as_bytes())?;
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        Ok(Self {
            open: sym!("WinDivertOpen", Open),
            recv: sym!("WinDivertRecvEx", RecvEx),
            send: sym!("WinDivertSend", Send),
            shutdown: sym!("WinDivertShutdown", Shutdown),
            close: sym!("WinDivertClose", Close),
            param: sym!("WinDivertSetParam", Param),
            get_param: sym!("WinDivertGetParam", GetParam),
            _module: module,
        })
    }
}
struct Native {
    api: Api,
    handle: Handle,
    _files: VerifiedFiles,
    event: KernelHandle,
    last: Option<Address>,
    mode: RunMode,
    stopping: bool,
}
impl Drop for Native {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.handle);
        }
    }
}
impl Native {
    fn open(config: &Config, dir: &Path) -> Result<Self, BackendError> {
        let filter = CString::new(config.filter().map_err(BackendError)?)
            .map_err(|_| BackendError("Некорректный фильтр".into()))?;
        let files = verified_files(dir)?;
        let api = Api::load(&files)?;
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(error("CreateEventW", error_code()));
        }
        let event = KernelHandle(event);
        let flags = if config.mode == RunMode::Observe {
            0x1 | 0x4
        } else {
            0
        };
        let handle = unsafe { (api.open)(filter.as_ptr(), 0, 0, flags) };
        if handle == INVALID_HANDLE || handle.is_null() {
            return Err(error("WinDivertOpen", error_code()));
        }
        let backend = Self {
            api,
            handle,
            _files: files,
            event,
            last: None,
            mode: config.mode,
            stopping: false,
        };
        let mut major = 0;
        let mut minor = 0;
        if unsafe { (backend.api.get_param)(handle, 3, &mut major) } == 0
            || unsafe { (backend.api.get_param)(handle, 4, &mut minor) } == 0
        {
            return Err(error("WinDivertGetParam", error_code()));
        }
        if (major, minor) != (2, 2) {
            return Err(BackendError(format!(
                "Несовместимый работающий драйвер WinDivert {major}.{minor}"
            )));
        }
        for (param, value) in [(0, 512), (1, 500), (2, 2_097_152)] {
            if unsafe { (backend.api.param)(handle, param, value) } == 0 {
                return Err(error("WinDivertSetParam", error_code()));
            }
        }
        Ok(backend)
    }
    fn received(
        &mut self,
        len: u32,
        buf_len: usize,
        addr: Address,
        addr_len: u32,
    ) -> Result<Received, BackendError> {
        if len == 0 || len as usize > buf_len || addr_len != size_of::<Address>() as u32 {
            return Err(BackendError("WinDivert вернул некорректные данные".into()));
        }
        self.last = Some(addr);
        Ok(Received::Packet(len as usize))
    }
    fn receive_error(&self, code: u32) -> Result<Received, BackendError> {
        if code == ERROR_NO_DATA && self.stopping {
            Ok(Received::End)
        } else {
            Err(error("WinDivertRecvEx", code))
        }
    }
}
impl PacketBackend for Native {
    fn receive(&mut self, buffer: &mut [u8]) -> Result<Received, BackendError> {
        self.last = None;
        if unsafe { ResetEvent(self.event.0) } == 0 {
            return Err(error("ResetEvent", error_code()));
        }
        // Zero — допустимые начальные значения обеих C-структур.
        let mut addr: Address = unsafe { zeroed() };
        let mut addr_len = size_of::<Address>() as u32;
        let mut overlap: Overlapped = unsafe { zeroed() };
        overlap.event = self.event.0;
        let mut len = 0u32;
        let ok = unsafe {
            (self.api.recv)(
                self.handle,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut len,
                0,
                &mut addr,
                &mut addr_len,
                &mut overlap,
            )
        };
        if ok != 0 {
            return self.received(len, buffer.len(), addr, addr_len);
        }
        let code = error_code();
        if code != ERROR_IO_PENDING {
            return self.receive_error(code);
        }
        let wait = unsafe { WaitForSingleObject(self.event.0, 100) };
        if wait != WAIT_OBJECT_0 {
            // CancelIoEx не означает немедленного завершения. Обязательно дождаться
            // результата, прежде чем адрес или OVERLAPPED покинут стек.
            unsafe {
                CancelIoEx(self.handle, &mut overlap);
            }
        }
        let ok = unsafe { GetOverlappedResult(self.handle, &mut overlap, &mut len, 1) };
        if ok != 0 {
            return self.received(len, buffer.len(), addr, addr_len);
        }
        let code = error_code();
        if wait == WAIT_TIMEOUT && code == ERROR_OPERATION_ABORTED {
            return Ok(Received::Timeout);
        }
        self.receive_error(code)
    }
    fn forward(&mut self, packet: &[u8]) -> Result<(), BackendError> {
        if self.mode != RunMode::Passthrough {
            return Err(BackendError("Отправка запрещена в режиме Observe".into()));
        }
        let addr = self
            .last
            .take()
            .ok_or_else(|| BackendError("Нет метаданных предыдущего пакета".into()))?;
        let mut sent = 0;
        if unsafe {
            (self.api.send)(
                self.handle,
                packet.as_ptr().cast(),
                packet.len() as u32,
                &mut sent,
                &addr,
            )
        } == 0
        {
            return Err(error("WinDivertSend", error_code()));
        }
        if sent as usize != packet.len() {
            return Err(BackendError("Неполная отправка пакета".into()));
        }
        Ok(())
    }
    fn stop_receiving(&mut self) -> Result<(), BackendError> {
        if !self.stopping {
            if unsafe { (self.api.shutdown)(self.handle, 1) } == 0 {
                return Err(error("WinDivertShutdown", error_code()));
            }
            self.stopping = true;
        }
        Ok(())
    }
}
unsafe extern "system" fn on_console(kind: u32) -> Bool {
    if kind == 0 || kind == 1 {
        STOP.store(true, Ordering::Relaxed);
        1
    } else {
        0
    }
}
struct ConsoleGuard;
impl ConsoleGuard {
    fn register() -> Result<Self, BackendError> {
        STOP.store(false, Ordering::Relaxed);
        if unsafe { SetConsoleCtrlHandler(on_console, 1) } == 0 {
            return Err(error("SetConsoleCtrlHandler", error_code()));
        }
        Ok(Self)
    }
}
impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        unsafe {
            SetConsoleCtrlHandler(on_console, 0);
        }
    }
}
fn acquire() -> Result<KernelHandle, BackendError> {
    let name = wide(OsStr::new(NAME));
    // CreateMutexW leaves last-error unchanged when it creates a new object.
    // Clear it first so a stale ERROR_ALREADY_EXISTS cannot reject a valid start.
    unsafe { SetLastError(0) };
    let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    let code = error_code();
    if h.is_null() {
        return Err(error("CreateMutexW", code));
    }
    let guard = KernelHandle(h);
    if code == ERROR_ALREADY_EXISTS {
        return Err(BackendError("ZeroGate уже запущен в текущем сеансе".into()));
    }
    Ok(guard)
}
pub fn status() -> Result<bool, BackendError> {
    let name = wide(OsStr::new(NAME));
    let h = unsafe { OpenMutexW(0x0010_0000, 0, name.as_ptr()) };
    if h.is_null() {
        let code = error_code();
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        return Err(error("OpenMutexW", code));
    }
    let _guard = KernelHandle(h);
    Ok(true)
}
pub fn run(config: &Config, dir: &Path) -> Result<Stats, BackendError> {
    config.validate().map_err(BackendError)?;
    let _single = acquire()?;
    let _console = ConsoleGuard::register()?;
    let mut native = Native::open(config, dir)?;
    pump(&mut native, config, || STOP.load(Ordering::Relaxed))
}
