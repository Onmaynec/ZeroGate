//! FFI соответствует include/windivert.h версии 2.2.2, только x64.
//! Буферы и структура OVERLAPPED живут до окончательного завершения операции I/O.
use super::{verified_files, VerifiedFiles};
mod ip_helper;
use ip_helper::{IpHelperMonitor, IpHelperSource, UnavailableReason};
use std::{
    ffi::{c_char, c_void, CString, OsStr},
    mem::{size_of, zeroed},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zerogate_core::{pump, Config, FlowDiagnostics, RunMode, SocketDiagnostics, Stats};
use zerogate_packet::{FlowKey, Transport as PacketTransport};
use zerogate_platform::{
    compare_independent, normalize_executable_path, BackendError, EstablishOutcome,
    EvidenceVerdict, FlowLookup, IndependentObservation, PacketBackend, PacketDirection,
    ParentRelation, ProcessFlowTable, ProcessIdentity, Received, SocketComparison,
    SocketEvidenceTable, SystemEvidence,
};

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
type Recv = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> Bool;
type Send = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> Bool;
type Shutdown = unsafe extern "C" fn(Handle, i32) -> Bool;
type Close = unsafe extern "C" fn(Handle) -> Bool;
type Param = unsafe extern "C" fn(Handle, i32, u64) -> Bool;
type GetParam = unsafe extern "C" fn(Handle, i32, *mut u64) -> Bool;
type FileTimeWord = u32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    low: FileTimeWord,
    high: FileTimeWord,
}
impl FileTime {
    fn value(self) -> u64 {
        (u64::from(self.high) << 32) | u64::from(self.low)
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn CloseHandle(handle: Handle) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn OpenProcess(access: u32, inherit: Bool, process_id: u32) -> Handle;
    fn GetProcessTimes(
        process: Handle,
        creation: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> Bool;
    fn QueryFullProcessImageNameW(
        process: Handle,
        flags: u32,
        image_name: *mut u16,
        size: *mut u32,
    ) -> Bool;
    fn QueryPerformanceCounter(counter: *mut i64) -> Bool;
    fn QueryPerformanceFrequency(frequency: *mut i64) -> Bool;
    fn GetSystemTimePreciseAsFileTime(time: *mut FileTime);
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
    recv_sync: Recv,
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
            recv_sync: sym!("WinDivertRecv", Recv),
            send: sym!("WinDivertSend", Send),
            shutdown: sym!("WinDivertShutdown", Shutdown),
            close: sym!("WinDivertClose", Close),
            param: sym!("WinDivertSetParam", Param),
            get_param: sym!("WinDivertGetParam", GetParam),
            _module: module,
        })
    }
}

/// QPC -> FILETIME mapping used to reject a PID that was recycled after
/// the FLOW event but before OpenProcess could snapshot it.
#[derive(Clone, Copy)]
struct EventClock {
    qpc_base: i64,
    frequency: i64,
    filetime_base: u64,
}
impl EventClock {
    fn capture() -> Result<Self, BackendError> {
        let mut frequency = 0i64;
        let mut before = 0i64;
        let mut after = 0i64;
        let mut wall = FileTime::default();
        unsafe {
            if QueryPerformanceFrequency(&mut frequency) == 0
                || frequency <= 0
                || QueryPerformanceCounter(&mut before) == 0
            {
                return Err(error("QueryPerformanceCounter", error_code()));
            }
            GetSystemTimePreciseAsFileTime(&mut wall);
            if QueryPerformanceCounter(&mut after) == 0 {
                return Err(error("QueryPerformanceCounter", error_code()));
            }
        }
        let qpc_base = before.saturating_add(after.saturating_sub(before) / 2);
        Ok(Self {
            qpc_base,
            frequency,
            filetime_base: wall.value(),
        })
    }

    fn filetime_at(self, qpc: i64) -> Option<u64> {
        if self.frequency <= 0 {
            return None;
        }
        let ticks = i128::from(qpc) - i128::from(self.qpc_base);
        let delta = ticks.checked_mul(10_000_000)? / i128::from(self.frequency);
        let filetime = i128::from(self.filetime_base).checked_add(delta)?;
        u64::try_from(filetime).ok()
    }
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    fn GetTokenInformation(
        token: Handle,
        class: i32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> Bool;
}

pub fn is_elevated() -> Result<bool, BackendError> {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 {
        return Err(error("OpenProcessToken", error_code()));
    }
    let _token = KernelHandle(token);
    let mut elevated = 0u32;
    let mut returned = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            20, // TokenElevation
            (&mut elevated as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(error("GetTokenInformation(TokenElevation)", error_code()));
    }
    if returned != size_of::<u32>() as u32 {
        return Err(BackendError("Unexpected TokenElevation size".into()));
    }
    Ok(elevated != 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotFailure {
    Clock,
    ZeroPid,
    Open,
    Times,
    Creation,
    PathQuery(u32),
    PathLength,
    PathUtf16,
    PathValidation,
    PathSystemLabel,
}

fn record_snapshot_failure(stats: &mut FlowDiagnostics, reason: SnapshotFailure) {
    stats.snapshot_failed = stats.snapshot_failed.saturating_add(1);
    let counter = match reason {
        SnapshotFailure::Clock => &mut stats.snapshot_clock_failed,
        SnapshotFailure::ZeroPid => &mut stats.snapshot_pid_zero,
        SnapshotFailure::Open => &mut stats.snapshot_open_failed,
        SnapshotFailure::Times => &mut stats.snapshot_times_failed,
        SnapshotFailure::Creation => &mut stats.snapshot_creation_invalid,
        SnapshotFailure::PathQuery(code) => {
            stats.snapshot_path_failed = stats.snapshot_path_failed.saturating_add(1);
            match stats.snapshot_path_query_first_error {
                None => stats.snapshot_path_query_first_error = Some(code),
                Some(first) if first != code => stats.snapshot_path_query_multiple_errors = true,
                Some(_) => {}
            }
            if code == 5 {
                stats.snapshot_path_query_access_denied =
                    stats.snapshot_path_query_access_denied.saturating_add(1);
            } else {
                stats.snapshot_path_query_other_error =
                    stats.snapshot_path_query_other_error.saturating_add(1);
            }
            &mut stats.snapshot_path_query_failed
        }
        SnapshotFailure::PathLength => {
            stats.snapshot_path_failed = stats.snapshot_path_failed.saturating_add(1);
            &mut stats.snapshot_path_length_invalid
        }
        SnapshotFailure::PathUtf16 => {
            stats.snapshot_path_failed = stats.snapshot_path_failed.saturating_add(1);
            &mut stats.snapshot_path_utf16_invalid
        }
        SnapshotFailure::PathValidation => {
            stats.snapshot_path_failed = stats.snapshot_path_failed.saturating_add(1);
            &mut stats.snapshot_path_validation_failed
        }
        SnapshotFailure::PathSystemLabel => {
            stats.snapshot_path_failed = stats.snapshot_path_failed.saturating_add(1);
            &mut stats.snapshot_path_system_label
        }
    };
    *counter = counter.saturating_add(1);
}

fn record_parent_relation(stats: &mut FlowDiagnostics, relation: ParentRelation) {
    let counter = match relation {
        ParentRelation::None => &mut stats.parent_none,
        ParentRelation::SelfReference => &mut stats.parent_self,
        ParentRelation::ObservedParent => &mut stats.parent_observed,
        ParentRelation::ObservedChild => &mut stats.child_observed,
        ParentRelation::SharedParent => &mut stats.parent_shared,
        ParentRelation::Unobserved => &mut stats.parent_unobserved,
    };
    *counter = counter.saturating_add(1);
}

fn decode_process_image(path: &[u16], length: usize) -> Result<String, SnapshotFailure> {
    if length == 0 || length > path.len() {
        return Err(SnapshotFailure::PathLength);
    }
    let image = String::from_utf16(&path[..length]).map_err(|_| SnapshotFailure::PathUtf16)?;
    // Diagnostic classification, not identity. A label is not a verified executable.
    if image.eq_ignore_ascii_case("System") {
        return Err(SnapshotFailure::PathSystemLabel);
    }
    normalize_executable_path(&image).map_err(|_| SnapshotFailure::PathValidation)
}

fn snapshot_process(
    pid: u32,
    event_qpc: i64,
    clock: EventClock,
) -> Result<ProcessIdentity, SnapshotFailure> {
    if pid == 0 {
        return Err(SnapshotFailure::ZeroPid);
    }
    let event_time = clock.filetime_at(event_qpc).ok_or(SnapshotFailure::Clock)?;
    let process = unsafe { OpenProcess(0x1000, 0, pid) }; // PROCESS_QUERY_LIMITED_INFORMATION
    if process.is_null() {
        return Err(SnapshotFailure::Open);
    }
    let _process = KernelHandle(process);
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(SnapshotFailure::Times);
    }
    let created_at = creation.value();
    // If this PID now belongs to a process created after the event, it was reused.
    if created_at == 0 || created_at > event_time {
        return Err(SnapshotFailure::Creation);
    }

    let mut path = vec![0u16; 32_768];
    let mut length = path.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) } == 0 {
        return Err(SnapshotFailure::PathQuery(error_code()));
    }
    let executable = decode_process_image(&path, length as usize)?;
    Ok(ProcessIdentity {
        pid,
        created_at,
        executable: executable.into(),
    })
}

fn flow_ip(raw: &[u8]) -> Option<std::net::IpAddr> {
    if raw.len() != 16 {
        return None;
    }
    // WinDivertHelperHtonIPv6Address in 2.2.2 reverses all 16 bytes.
    let mut network: [u8; 16] = raw.try_into().ok()?;
    network.reverse();
    let ipv6 = std::net::Ipv6Addr::from(network);
    Some(
        ipv6.to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(ipv6)),
    )
}

fn network_packet_direction(address: &Address) -> PacketDirection {
    // NETWORK layer/event = 0; loopback and impostor addresses must not
    // contribute to this diagnostic (even if a filter is misconfigured).
    if address.flags & 0xffff != 0 || address.flags & ((1 << 18) | (1 << 19)) != 0 {
        return PacketDirection::Unknown;
    }
    if address.flags & (1 << 17) != 0 {
        PacketDirection::Outbound
    } else {
        PacketDirection::Inbound
    }
}

fn flow_key_from_address(address: &Address) -> Option<(u64, u64, u32, FlowKey)> {
    // FLOW_ESTABLISHED must be outbound. FLOW_DELETED can be directionless;
    // endpoint ID + exact tuple still make deletion safe.
    let layer = address.flags & 0xff;
    let event = (address.flags >> 8) & 0xff;
    let outbound = address.flags & (1 << 17) != 0;
    if layer != 2 || (event == 1 && !outbound) || (event != 1 && event != 2) {
        return None;
    }
    decode_endpoint_details(address)
}

fn socket_connect_from_address(address: &Address) -> Option<(u64, u64, u32, FlowKey)> {
    let layer = address.flags & 0xff;
    let event = (address.flags >> 8) & 0xff;
    if layer != 3 || event != 4 || address.flags & (1 << 17) == 0 || address.flags & (1 << 18) != 0
    {
        return None;
    }
    let decoded = decode_endpoint_details(address)?;
    (decoded.3.transport == PacketTransport::Tcp).then_some(decoded)
}

fn decode_endpoint_details(address: &Address) -> Option<(u64, u64, u32, FlowKey)> {
    let details = &address.details;
    let endpoint_id = u64::from_le_bytes(details.get(0..8)?.try_into().ok()?);
    let parent_id = u64::from_le_bytes(details.get(8..16)?.try_into().ok()?);
    let pid = u32::from_le_bytes(details.get(16..20)?.try_into().ok()?);
    let local = flow_ip(details.get(20..36)?)?;
    let remote = flow_ip(details.get(36..52)?)?;
    let local_port = u16::from_le_bytes(details.get(52..54)?.try_into().ok()?);
    let remote_port = u16::from_le_bytes(details.get(54..56)?.try_into().ok()?);
    let transport = match *details.get(56)? {
        6 => PacketTransport::Tcp,
        17 => PacketTransport::Udp,
        _ => return None,
    };
    Some((
        endpoint_id,
        parent_id,
        pid,
        FlowKey {
            source: local,
            destination: remote,
            source_port: local_port,
            destination_port: remote_port,
            transport,
        },
    ))
}

#[derive(Clone)]
struct SocketSource {
    table: Arc<Mutex<SocketEvidenceTable>>,
    running: Arc<AtomicBool>,
}

impl SocketSource {
    fn compare(
        &self,
        key: FlowKey,
        endpoint: u64,
        stamp: i64,
        identity: Option<&ProcessIdentity>,
    ) -> Option<SocketComparison> {
        let mut table = self.table.lock().ok()?;
        if !self.running.load(Ordering::Acquire) {
            return None;
        }
        Some(table.compare_flow(key, endpoint, stamp, identity, Instant::now()))
    }
}

struct SocketCleanup(SocketSource);
impl Drop for SocketCleanup {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        if let Ok(mut table) = self.0.table.lock() {
            table.clear();
        }
    }
}

struct SocketMonitor {
    handle: usize,
    shutdown: Shutdown,
    close: Close,
    join: Option<JoinHandle<()>>,
    source: SocketSource,
    diagnostics: Arc<Mutex<SocketDiagnostics>>,
}

impl SocketMonitor {
    fn start(
        dir: &Path,
        config: Config,
        shutdown: Shutdown,
        close: Close,
    ) -> Result<Self, BackendError> {
        let filter = CString::new(config.socket_filter().map_err(BackendError)?)
            .map_err(|_| BackendError("Invalid SOCKET filter".into()))?;
        let source = SocketSource {
            table: Arc::new(Mutex::new(SocketEvidenceTable::new(
                4096,
                Duration::from_secs(60),
                Instant::now(),
            ))),
            running: Arc::new(AtomicBool::new(false)),
        };
        let diagnostics = Arc::new(Mutex::new(SocketDiagnostics::default()));
        let worker_source = source.clone();
        let worker_diagnostics = Arc::clone(&diagnostics);
        let dir = dir.to_path_buf();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<usize, String>>(1);
        let join = thread::Builder::new()
            .name("zerogate-socket-evidence".into())
            .spawn(move || {
                let _cleanup = SocketCleanup(worker_source.clone());
                let init = (|| -> Result<(VerifiedFiles, Api, Handle), String> {
                    let files = verified_files(&dir).map_err(|e| e.to_string())?;
                    let api = Api::load(&files).map_err(|e| e.to_string())?;
                    // SOCKET is explicitly SNIFF | RECV_ONLY; no policy or send.
                    let handle = unsafe { (api.open)(filter.as_ptr(), 3, 0, 0x1 | 0x4) };
                    if handle == INVALID_HANDLE || handle.is_null() {
                        return Err(error("WinDivertOpen(SOCKET)", error_code()).to_string());
                    }
                    for (param, value) in [(0, 4096), (1, 1000), (2, 4_194_304)] {
                        if unsafe { (api.param)(handle, param, value) } == 0 {
                            let failure = error("WinDivertSetParam(SOCKET)", error_code());
                            unsafe {
                                (api.close)(handle);
                            }
                            return Err(failure.to_string());
                        }
                    }
                    Ok((files, api, handle))
                })();
                let (_files, api, handle) = match init {
                    Ok(value) => value,
                    Err(message) => {
                        let _ = ready_tx.send(Err(message));
                        return;
                    }
                };
                worker_source.running.store(true, Ordering::Release);
                if ready_tx.send(Ok(handle as usize)).is_err() {
                    unsafe {
                        (api.shutdown)(handle, 1);
                        (api.close)(handle);
                    }
                    return;
                }
                loop {
                    let mut address: Address = unsafe { zeroed() };
                    if unsafe { (api.recv_sync)(handle, null_mut(), 0, null_mut(), &mut address) }
                        == 0
                    {
                        let code = error_code();
                        if code != ERROR_NO_DATA {
                            if let Ok(mut stats) = worker_diagnostics.lock() {
                                stats.receive_error = Some(code);
                            }
                        }
                        break;
                    }
                    let Ok(mut stats) = worker_diagnostics.lock() else {
                        break;
                    };
                    stats.received = stats.received.saturating_add(1);
                    let Some((endpoint, _, pid, key)) = socket_connect_from_address(&address)
                    else {
                        stats.rejected_address = stats.rejected_address.saturating_add(1);
                        continue;
                    };
                    if !config.matches_flow(key) {
                        stats.outside_scope = stats.outside_scope.saturating_add(1);
                        continue;
                    }
                    stats.connect = stats.connect.saturating_add(1);
                    let identity = EventClock::capture()
                        .map_err(|_| SnapshotFailure::Clock)
                        .and_then(|clock| snapshot_process(pid, address.stamp, clock))
                        .ok();
                    if identity.is_none() {
                        stats.snapshot_failed = stats.snapshot_failed.saturating_add(1);
                    }
                    let Ok(mut table) = worker_source.table.lock() else {
                        break;
                    };
                    if !table.observe_connect(
                        key,
                        endpoint,
                        address.stamp,
                        identity,
                        Instant::now(),
                    ) {
                        stats.record_rejected = stats.record_rejected.saturating_add(1);
                    }
                }
                // Handle is closed by SocketMonitor; Native retains the DLL.
            })
            .map_err(|e| BackendError(format!("Cannot start SOCKET collector: {e}")))?;
        let handle = match ready_rx.recv() {
            Ok(Ok(handle)) => handle,
            Ok(Err(message)) => {
                let _ = join.join();
                return Err(BackendError(message));
            }
            Err(_) => {
                let _ = join.join();
                return Err(BackendError(
                    "SOCKET collector stopped before startup".into(),
                ));
            }
        };
        Ok(Self {
            handle,
            shutdown,
            close,
            join: Some(join),
            source,
            diagnostics,
        })
    }
}

impl Drop for SocketMonitor {
    fn drop(&mut self) {
        self.source.running.store(false, Ordering::Release);
        unsafe {
            (self.shutdown)(self.handle as Handle, 1);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        unsafe {
            (self.close)(self.handle as Handle);
        }
    }
}

struct FlowWorkerCleanup {
    table: Arc<Mutex<ProcessFlowTable>>,
    running: Arc<AtomicBool>,
}
impl Drop for FlowWorkerCleanup {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Ok(mut table) = self.table.lock() {
            table.clear();
        }
    }
}

struct FlowMonitor {
    handle: usize,
    shutdown: Shutdown,
    close: Close,
    join: Option<JoinHandle<()>>,
    table: Arc<Mutex<ProcessFlowTable>>,
    running: Arc<AtomicBool>,
    diagnostics: Arc<Mutex<FlowDiagnostics>>,
    independent_source: Option<IpHelperSource>,
}
impl FlowMonitor {
    fn start(
        dir: &Path,
        config: Config,
        shutdown: Shutdown,
        close: Close,
        socket_source: Option<SocketSource>,
        independent_source: Option<IpHelperSource>,
    ) -> Result<Self, BackendError> {
        let table = Arc::new(Mutex::new(ProcessFlowTable::new(
            4096,
            Duration::from_secs(60),
            Instant::now(),
        )));
        let running = Arc::new(AtomicBool::new(false));
        let worker_table = Arc::clone(&table);
        let worker_running = Arc::clone(&running);
        let diagnostics = Arc::new(Mutex::new(FlowDiagnostics::default()));
        let worker_diagnostics = Arc::clone(&diagnostics);
        let dir = dir.to_path_buf();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<usize, String>>(1);
        let join = thread::Builder::new()
            .name("zerogate-flow-attribution".into())
            .spawn(move || {
                let _cleanup = FlowWorkerCleanup {
                    table: Arc::clone(&worker_table),
                    running: Arc::clone(&worker_running),
                };
                let init = (|| -> Result<(VerifiedFiles, Api, Handle), String> {
                    let files = verified_files(&dir).map_err(|e| e.to_string())?;
                    let api = Api::load(&files).map_err(|e| e.to_string())?;
                    let filter = CString::new(config.flow_filter().map_err(|e| e.to_string())?)
                        .map_err(|_| "Некорректный FLOW filter".to_owned())?;
                    // FLOW requires SNIFF | RECV_ONLY. It receives metadata events, not packets.
                    let handle = unsafe { (api.open)(filter.as_ptr(), 2, 0, 0x1 | 0x4) };
                    if handle == INVALID_HANDLE || handle.is_null() {
                        return Err(error("WinDivertOpen(FLOW)", error_code()).to_string());
                    }
                    // FLOW events have no payload and are cheap; give their queue
                    // enough headroom to reduce silent loss during connection bursts.
                    for (param, value) in [(0, 4096), (1, 1000), (2, 4_194_304)] {
                        if unsafe { (api.param)(handle, param, value) } == 0 {
                            let failure = error("WinDivertSetParam(FLOW)", error_code());
                            unsafe {
                                (api.close)(handle);
                            }
                            return Err(failure.to_string());
                        }
                    }
                    Ok((files, api, handle))
                })();

                let (files, api, handle) = match init {
                    Ok(value) => value,
                    Err(message) => {
                        let _ = ready_tx.send(Err(message));
                        return;
                    }
                };
                worker_running.store(true, Ordering::Release);
                if ready_tx.send(Ok(handle as usize)).is_err() {
                    unsafe {
                        (api.shutdown)(handle, 1);
                        (api.close)(handle);
                    }
                    worker_running.store(false, Ordering::Release);
                    return;
                }

                loop {
                    let mut address: Address = unsafe { zeroed() };
                    let ok =
                        unsafe { (api.recv_sync)(handle, null_mut(), 0, null_mut(), &mut address) };
                    if ok == 0 {
                        let code = error_code();
                        if code != ERROR_NO_DATA {
                            if let Ok(mut stats) = worker_diagnostics.lock() {
                                stats.receive_error = Some(code);
                            }
                        }
                        break;
                    }
                    let Ok(mut stats) = worker_diagnostics.lock() else {
                        break;
                    };
                    stats.received = stats.received.saturating_add(1);
                    let event = (address.flags >> 8) & 0xff;
                    let Some((endpoint_id, parent_id, pid, key)) = flow_key_from_address(&address)
                    else {
                        stats.rejected_address = stats.rejected_address.saturating_add(1);
                        continue;
                    };
                    if !config.matches_flow(key) {
                        stats.outside_scope = stats.outside_scope.saturating_add(1);
                        continue;
                    }
                    if let Ok(mut table) = worker_table.lock() {
                        let now = Instant::now();
                        match event {
                            1 => {
                                let snapshot = EventClock::capture()
                                    .map_err(|_| SnapshotFailure::Clock)
                                    .and_then(|clock| snapshot_process(pid, address.stamp, clock));
                                stats.established = stats.established.saturating_add(1);
                                let relation =
                                    table.parent_relation(key, endpoint_id, parent_id, now);
                                record_parent_relation(&mut stats, relation);
                                // PID 4 is only an observation; never an attribution rule.
                                if pid == 4 {
                                    stats.established_pid4 =
                                        stats.established_pid4.saturating_add(1);
                                    if snapshot.is_err() {
                                        stats.failed_pid4 = stats.failed_pid4.saturating_add(1);
                                    }
                                }
                                let identity = match snapshot {
                                    Ok(identity) => Some(identity),
                                    Err(reason) => {
                                        record_snapshot_failure(&mut stats, reason);
                                        None
                                    }
                                };
                                if let Some(source) = &socket_source {
                                    if key.transport == PacketTransport::Tcp {
                                        let comparison = source.compare(
                                            key,
                                            endpoint_id,
                                            address.stamp,
                                            identity.as_ref(),
                                        );
                                        let counter = match comparison {
                                            Some(SocketComparison::Agree) => {
                                                &mut stats.socket_agree
                                            }
                                            Some(SocketComparison::Conflict) => {
                                                &mut stats.socket_conflict
                                            }
                                            Some(SocketComparison::Missing) => {
                                                &mut stats.socket_missing
                                            }
                                            Some(SocketComparison::Unverified) => {
                                                &mut stats.socket_unverified
                                            }
                                            Some(SocketComparison::LaterThanFlow) => {
                                                &mut stats.socket_later_than_flow
                                            }
                                            None => &mut stats.socket_unavailable,
                                        };
                                        *counter = counter.saturating_add(1);
                                    }
                                }
                                let failed = identity.is_none();
                                let outcome = table.established_with_evidence(
                                    key,
                                    endpoint_id,
                                    parent_id,
                                    identity,
                                    pid == 4 && failed,
                                    now,
                                );
                                let counter = match outcome {
                                    EstablishOutcome::Inserted => {
                                        if pid == 4 {
                                            stats.inserted_pid4 =
                                                stats.inserted_pid4.saturating_add(1);
                                            if failed {
                                                stats.inserted_pid4_failed =
                                                    stats.inserted_pid4_failed.saturating_add(1);
                                            }
                                        }
                                        continue;
                                    }
                                    EstablishOutcome::AdditionalEndpoint => {
                                        if failed {
                                            stats.additional_snapshot_failed =
                                                stats.additional_snapshot_failed.saturating_add(1);
                                        }
                                        if pid == 4 {
                                            stats.additional_pid4 =
                                                stats.additional_pid4.saturating_add(1);
                                        }
                                        if matches!(
                                            relation,
                                            ParentRelation::ObservedParent
                                                | ParentRelation::ObservedChild
                                                | ParentRelation::SharedParent
                                        ) {
                                            stats.additional_parent_linked =
                                                stats.additional_parent_linked.saturating_add(1);
                                        }
                                        &mut stats.additional_endpoint
                                    }
                                    EstablishOutcome::Duplicate => &mut stats.duplicate_endpoint,
                                    EstablishOutcome::Conflict => &mut stats.conflicting_endpoint,
                                    EstablishOutcome::Rejected => &mut stats.table_rejected,
                                };
                                *counter = counter.saturating_add(1);
                            }
                            2 => {
                                stats.deleted = stats.deleted.saturating_add(1);
                                if !table.deleted(key, endpoint_id, now) {
                                    stats.delete_miss = stats.delete_miss.saturating_add(1);
                                }
                            }
                            _ => {}
                        }
                    }
                }

                drop(files);
                drop(api);
                // The handle is closed by FlowMonitor after the worker has stopped.
            })
            .map_err(|e| BackendError(format!("Не удалось запустить FLOW collector: {e}")))?;

        let handle = match ready_rx.recv() {
            Ok(Ok(handle)) => handle,
            Ok(Err(message)) => {
                let _ = join.join();
                return Err(BackendError(message));
            }
            Err(_) => {
                let _ = join.join();
                return Err(BackendError(
                    "FLOW collector завершился до инициализации".into(),
                ));
            }
        };
        Ok(Self {
            handle,
            shutdown,
            close,
            join: Some(join),
            table,
            running,
            diagnostics,
            independent_source,
        })
    }

    fn identity_for_flow(&self, key: FlowKey) -> Option<ProcessIdentity> {
        // Release the table before acquiring diagnostics: the worker locks in the
        // opposite direction. Lookup failure never blocks direct forwarding.
        let result = if self.running.load(Ordering::Acquire) {
            self.table.lock().ok().and_then(|mut table| {
                self.running
                    .load(Ordering::Acquire)
                    .then(|| table.lookup_for_research(key, Instant::now()))
            })
        } else {
            None
        };
        let result = result.filter(|_| self.running.load(Ordering::Acquire));
        let independent = self.independent_source.as_ref().map(|source| {
            let (observation, unavailable_reason) = source.lookup(key);
            let verdict = compare_independent(
                result
                    .as_ref()
                    .map(|(flow, system, candidate)| (flow, *system, candidate.as_ref())),
                &observation,
            );
            (observation, verdict, unavailable_reason)
        });
        if let Ok(mut stats) = self.diagnostics.lock() {
            if let Some((observation, verdict, unavailable_reason)) = independent {
                if let Some(reason) = unavailable_reason {
                    let counter = match reason {
                        UnavailableReason::NotReady => &mut stats.independent_not_ready,
                        UnavailableReason::Failed => &mut stats.independent_sample_failed,
                        UnavailableReason::Expired => &mut stats.independent_sample_expired,
                        UnavailableReason::Busy => &mut stats.independent_lock_busy,
                        UnavailableReason::WorkerUnavailable => {
                            &mut stats.independent_worker_unavailable
                        }
                    };
                    *counter = counter.saturating_add(1);
                }
                let coverage = match observation {
                    IndependentObservation::Known(_) => &mut stats.independent_known,
                    IndependentObservation::Missing => &mut stats.independent_missing,
                    IndependentObservation::Unverified => &mut stats.independent_unverified,
                    IndependentObservation::Conflict => &mut stats.independent_conflict,
                    IndependentObservation::Unavailable => &mut stats.independent_unavailable,
                };
                *coverage = coverage.saturating_add(1);
                let counter = match verdict {
                    EvidenceVerdict::Corroborated => &mut stats.evidence_corroborated,
                    EvidenceVerdict::MixedCandidateCorroborated => {
                        &mut stats.evidence_mixed_candidate_corroborated
                    }
                    EvidenceVerdict::Disagreement => &mut stats.evidence_disagreement,
                    EvidenceVerdict::IndependentOnly => &mut stats.evidence_independent_only,
                    EvidenceVerdict::FlowOnly => &mut stats.evidence_flow_only,
                    EvidenceVerdict::NoEvidence => &mut stats.evidence_no_evidence,
                    EvidenceVerdict::UnresolvedConflict => &mut stats.evidence_unresolved_conflict,
                    EvidenceVerdict::IndependentUnavailable => {
                        &mut stats.evidence_independent_unavailable
                    }
                    EvidenceVerdict::FlowUnavailable => &mut stats.evidence_flow_unavailable,
                };
                *counter = counter.saturating_add(1);
            }
            if let Some((_, evidence, _)) = &result {
                let counter = match evidence {
                    SystemEvidence::OnlyUnresolvedPid4 => Some(&mut stats.lookup_pid4_only),
                    SystemEvidence::MixedWithVerified => {
                        Some(&mut stats.lookup_pid4_mixed_verified)
                    }
                    SystemEvidence::MixedOther => Some(&mut stats.lookup_pid4_mixed_other),
                    SystemEvidence::None => None,
                };
                if let Some(counter) = counter {
                    *counter = counter.saturating_add(1);
                }
            }
            let counter = match &result {
                Some((FlowLookup::Known(_), _, _)) => &mut stats.lookup_known,
                Some((FlowLookup::Missing, _, _)) => &mut stats.lookup_missing,
                Some((FlowLookup::UnknownOwner, _, _)) => &mut stats.lookup_unknown_owner,
                Some((FlowLookup::Ambiguous, _, _)) => &mut stats.lookup_ambiguous,
                Some((FlowLookup::Overflow, _, _)) => &mut stats.lookup_overflow,
                Some((FlowLookup::InvalidEndpoint, _, _)) => &mut stats.lookup_invalid_endpoint,
                None => &mut stats.lookup_unavailable,
            };
            *counter = counter.saturating_add(1);
        }
        match result {
            Some((FlowLookup::Known(identity), _, _)) => Some(identity),
            _ => None,
        }
    }
}
impl Drop for FlowMonitor {
    fn drop(&mut self) {
        unsafe {
            (self.shutdown)(self.handle as Handle, 1);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        unsafe {
            (self.close)(self.handle as Handle);
        }
        self.running.store(false, Ordering::Release);
        if let Ok(mut table) = self.table.lock() {
            table.clear();
        }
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
    flow_monitor: Option<FlowMonitor>,
    socket_monitor: Option<SocketMonitor>,
    independent_monitor: Option<IpHelperMonitor>,
}
impl Drop for Native {
    fn drop(&mut self) {
        // Stop and join the FLOW worker while both WinDivert DLL references are alive.
        self.flow_monitor.take();
        self.socket_monitor.take();
        self.independent_monitor.take();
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
        // Start metadata collection before the NETWORK handle so new flows are not missed
        // merely because the packet receiver opened first.
        let independent_monitor = if config.independent_evidence {
            Some(IpHelperMonitor::start(config.clone())?)
        } else {
            None
        };
        let socket_monitor = if config.socket_evidence {
            Some(SocketMonitor::start(
                dir,
                config.clone(),
                api.shutdown,
                api.close,
            )?)
        } else {
            None
        };
        let flow_monitor = if config.applications.is_empty() {
            None
        } else {
            Some(FlowMonitor::start(
                dir,
                config.clone(),
                api.shutdown,
                api.close,
                socket_monitor
                    .as_ref()
                    .map(|monitor| monitor.source.clone()),
                independent_monitor
                    .as_ref()
                    .map(|monitor| monitor.source.clone()),
            )?)
        };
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
            flow_monitor,
            socket_monitor,
            independent_monitor,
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
    fn packet_direction(&self) -> PacketDirection {
        self.last
            .as_ref()
            .map_or(PacketDirection::Unknown, network_packet_direction)
    }
    fn process_identity(&mut self, flow: FlowKey) -> Option<ProcessIdentity> {
        self.flow_monitor.as_ref()?.identity_for_flow(flow)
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
    if !is_elevated()? {
        return Err(BackendError(
            "WinDivert requires an elevated terminal (Run as administrator)".into(),
        ));
    }
    let _single = acquire()?;
    let _console = ConsoleGuard::register()?;
    let mut native = Native::open(config, dir)?;
    let mut stats = pump(&mut native, config, || STOP.load(Ordering::Relaxed))?;
    if let Some(monitor) = native.flow_monitor.take() {
        let diagnostics = Arc::clone(&monitor.diagnostics);
        drop(monitor);
        stats.flow_diagnostics = diagnostics.lock().ok().map(|value| value.clone());
    }
    if let Some(monitor) = native.socket_monitor.take() {
        let diagnostics = Arc::clone(&monitor.diagnostics);
        drop(monitor);
        stats.socket_diagnostics = diagnostics.lock().ok().map(|value| value.clone());
    }
    if let Some(monitor) = native.independent_monitor.take() {
        stats.independent_diagnostics = Some(monitor.finish());
    }
    Ok(stats)
}

#[cfg(test)]
mod process_flow_tests {
    use super::*;

    #[test]
    fn network_direction_requires_network_packet_metadata() {
        let mut address = Address {
            stamp: 0,
            flags: 0,
            reserved: 0,
            details: [0; 64],
        };
        assert_eq!(network_packet_direction(&address), PacketDirection::Inbound);
        address.flags = 1 << 17;
        assert_eq!(
            network_packet_direction(&address),
            PacketDirection::Outbound
        );
        for flags in [2, 1 << 8, 1 << 18, 1 << 19] {
            address.flags = flags;
            assert_eq!(network_packet_direction(&address), PacketDirection::Unknown);
        }
    }

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn write_host_order_ipv6(target: &mut [u8], offset: usize, address: Ipv6Addr) {
        target[offset..offset + 16].copy_from_slice(&u128::from(address).to_le_bytes());
    }

    fn flow_address() -> Address {
        let mut address = Address {
            stamp: 1234,
            flags: 2 | (1 << 8) | (1 << 17),
            reserved: 0,
            details: [0; 64],
        };
        address.details[0..8].copy_from_slice(&900u64.to_le_bytes());
        address.details[8..16].copy_from_slice(&700u64.to_le_bytes());
        address.details[16..20].copy_from_slice(&42u32.to_le_bytes());
        write_host_order_ipv6(
            &mut address.details,
            20,
            Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
        );
        write_host_order_ipv6(
            &mut address.details,
            36,
            Ipv4Addr::new(198, 51, 100, 20).to_ipv6_mapped(),
        );
        address.details[52..54].copy_from_slice(&51000u16.to_le_bytes());
        address.details[54..56].copy_from_slice(&443u16.to_le_bytes());
        address.details[56] = 6;
        address
    }

    #[test]
    fn flow_ip_uses_fixed_windivert_host_order_vectors() {
        let v4 = [196, 0, 168, 192, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let v6 = [6, 0, 5, 0, 4, 0, 3, 0, 2, 0, 1, 0, 184, 13, 1, 32];
        assert_eq!(
            flow_ip(&v4),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 196)))
        );
        assert_eq!(flow_ip(&v6), Some("2001:db8:1:2:3:4:5:6".parse().unwrap()));
        assert_eq!(flow_ip(&v4[..15]), None);
    }

    #[test]
    fn elevation_can_be_read_without_driver() {
        assert!(is_elevated().is_ok());
    }

    #[test]
    fn flow_address_maps_ipv4_and_host_order_ports_to_packet_tuple() {
        let address = flow_address();
        let (endpoint, parent, pid, key) = flow_key_from_address(&address).unwrap();
        assert_eq!(endpoint, 900);
        assert_eq!(parent, 700);
        assert_eq!(pid, 42);
        assert_eq!(
            key,
            FlowKey {
                source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                source_port: 51000,
                destination_port: 443,
                transport: PacketTransport::Tcp,
            }
        );
    }

    #[test]
    fn flow_address_preserves_native_ipv6_and_udp() {
        let mut address = flow_address();
        write_host_order_ipv6(
            &mut address.details,
            20,
            "2001:db8::10".parse::<Ipv6Addr>().unwrap(),
        );
        write_host_order_ipv6(
            &mut address.details,
            36,
            "2001:db8::20".parse::<Ipv6Addr>().unwrap(),
        );
        address.details[56] = 17;
        let (_, _, _, key) = flow_key_from_address(&address).unwrap();
        assert_eq!(key.source, "2001:db8::10".parse::<IpAddr>().unwrap());
        assert_eq!(key.destination, "2001:db8::20".parse::<IpAddr>().unwrap());
        assert_eq!(key.transport, PacketTransport::Udp);
    }

    #[test]
    fn flow_address_rejects_inbound_establishments_but_accepts_directionless_deletes() {
        let mut address = flow_address();
        address.flags &= !(1 << 17);
        assert!(flow_key_from_address(&address).is_none());
        address.flags = 2 | (2 << 8);
        assert!(flow_key_from_address(&address).is_some());
        address.flags = 2 | (1 << 8) | (1 << 17);
        address.details[56] = 1;
        assert!(flow_key_from_address(&address).is_none());
    }

    #[test]
    fn socket_decoder_requires_tcp_outbound_connect() {
        let mut address = flow_address();
        assert!(socket_connect_from_address(&address).is_none());
        address.flags = 3 | (4 << 8) | (1 << 17);
        let (endpoint, parent, pid, key) = socket_connect_from_address(&address).unwrap();
        assert_eq!((endpoint, parent, pid), (900, 700, 42));
        assert_eq!(key.transport, PacketTransport::Tcp);
        address.flags |= 1 << 18;
        assert!(socket_connect_from_address(&address).is_none());
        address.flags = 3 | (7 << 8) | (1 << 17);
        assert!(socket_connect_from_address(&address).is_none());
        address.flags = 3 | (4 << 8) | (1 << 17);
        address.details[56] = 17;
        assert!(socket_connect_from_address(&address).is_none());
    }

    #[test]
    fn current_process_snapshot_has_stable_path_and_creation_time() {
        let clock = EventClock::capture().unwrap();
        let mut qpc = 0i64;
        assert_ne!(unsafe { QueryPerformanceCounter(&mut qpc) }, 0);
        let identity = snapshot_process(std::process::id(), qpc, clock).unwrap();
        let expected =
            normalize_executable_path(&std::env::current_exe().unwrap().to_string_lossy()).unwrap();
        assert_eq!(identity.pid, std::process::id());
        assert!(identity.created_at > 0);
        assert_eq!(identity.executable.as_ref(), expected);
    }

    #[test]
    fn process_snapshot_rejects_a_pid_created_after_the_flow_event() {
        let clock = EventClock {
            qpc_base: 0,
            frequency: 10_000_000,
            filetime_base: 1,
        };
        assert_eq!(
            snapshot_process(std::process::id(), 1, clock),
            Err(SnapshotFailure::Creation)
        );
    }

    #[test]
    fn snapshot_reasons_are_counted_without_identifiers() {
        let clock = EventClock::capture().unwrap();
        assert_eq!(snapshot_process(0, 0, clock), Err(SnapshotFailure::ZeroPid));
        let mut stats = FlowDiagnostics::default();
        for reason in [
            SnapshotFailure::Clock,
            SnapshotFailure::ZeroPid,
            SnapshotFailure::Open,
            SnapshotFailure::Times,
            SnapshotFailure::Creation,
            SnapshotFailure::PathQuery(5),
            SnapshotFailure::PathQuery(87),
            SnapshotFailure::PathLength,
            SnapshotFailure::PathUtf16,
            SnapshotFailure::PathValidation,
            SnapshotFailure::PathSystemLabel,
        ] {
            record_snapshot_failure(&mut stats, reason);
        }
        assert_eq!(stats.snapshot_failed, 11);
        assert_eq!(stats.snapshot_path_failed, 6);
        assert_eq!(stats.snapshot_path_query_failed, 2);
        assert_eq!(stats.snapshot_path_query_access_denied, 1);
        assert_eq!(stats.snapshot_path_query_other_error, 1);
        assert_eq!(stats.snapshot_path_query_first_error, Some(5));
        assert!(stats.snapshot_path_query_multiple_errors);
        assert_eq!(stats.snapshot_pid_zero, 1);
        assert_eq!(stats.snapshot_creation_invalid, 1);
    }

    #[test]
    fn process_image_errors_are_distinct_and_labels_are_not_executables() {
        assert_eq!(
            decode_process_image(&[], 0),
            Err(SnapshotFailure::PathLength)
        );
        assert_eq!(
            decode_process_image(&[65], 2),
            Err(SnapshotFailure::PathLength)
        );
        assert_eq!(
            decode_process_image(&[0xd800], 1),
            Err(SnapshotFailure::PathUtf16)
        );
        let system: Vec<u16> = "System".encode_utf16().collect();
        assert_eq!(
            decode_process_image(&system, system.len()),
            Err(SnapshotFailure::PathSystemLabel)
        );
        let relative: Vec<u16> = "app.exe".encode_utf16().collect();
        assert_eq!(
            decode_process_image(&relative, relative.len()),
            Err(SnapshotFailure::PathValidation)
        );
        let absolute: Vec<u16> = r"C:\Apps\One.EXE".encode_utf16().collect();
        assert_eq!(
            decode_process_image(&absolute, absolute.len()).unwrap(),
            r"c:\apps\one.exe"
        );
    }

    #[test]
    fn qpc_event_clock_conversion_is_bounded() {
        let clock = EventClock {
            qpc_base: 100,
            frequency: 10_000_000,
            filetime_base: 1_000,
        };
        assert_eq!(clock.filetime_at(5_000_100), Some(5_001_000));
        assert_eq!(clock.filetime_at(99), Some(999));
    }
}
