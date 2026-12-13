// ZeroGate offline ETL header reader. Windows SDK ABI, no event payload processing.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <cstdio>
#include <cwchar>

namespace {
constexpr ULONGLONG max_bytes = 64ULL * 1024ULL * 1024ULL;

void WINAPI ignore_record(PEVENT_RECORD) {}

int error(const char* operation, DWORD code) {
    std::fprintf(stderr, "%s failed (Windows error %lu)\n", operation, code);
    return 2;
}

struct FileGuard {
    HANDLE value;
    ~FileGuard() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 2) {
        std::fputs("Usage: zerogate-etw-header.exe LOCAL_FILE.etl\n", stderr);
        return 2;
    }
    wchar_t path[32768]{};
    constexpr DWORD path_capacity = static_cast<DWORD>(sizeof(path) / sizeof(path[0]));
    const DWORD length = GetFullPathNameW(argv[1], path_capacity, path, nullptr);
    if (length == 0 || length >= path_capacity || length < 7 ||
        path[1] != L':' || path[2] != L'\\' ||
        _wcsicmp(path + length - 4, L".etl") != 0) {
        std::fputs("Expected a local drive path ending in .etl\n", stderr);
        return 2;
    }
    const wchar_t root[] = {path[0], L':', L'\\', L'\0'};
    const UINT drive = GetDriveTypeW(root);
    if (drive != DRIVE_FIXED && drive != DRIVE_REMOVABLE && drive != DRIVE_RAMDISK) {
        std::fputs("Only local storage is supported\n", stderr);
        return 2;
    }
    FileGuard file{CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (file.value == INVALID_HANDLE_VALUE) return error("CreateFileW", GetLastError());
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.value, &info)) return error("GetFileInformationByHandle", GetLastError());
    const ULONGLONG size = (static_cast<ULONGLONG>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (GetFileType(file.value) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        size == 0 || size > max_bytes) {
        std::fputs("Expected a regular ETL file of 1 byte to 64 MiB\n", stderr);
        return 2;
    }

    EVENT_TRACE_LOGFILEW trace{};
    trace.LogFileName = path;
    trace.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    trace.EventRecordCallback = ignore_record;
    const TRACEHANDLE handle = OpenTraceW(&trace);
    if (handle == INVALID_PROCESSTRACE_HANDLE) return error("OpenTraceW", GetLastError());
    // OpenTrace fills LogfileHeader. Do not call ProcessTrace: no records are consumed.
    const auto h = trace.LogfileHeader;
    const DWORD status = CloseTrace(handle);
    if (status != ERROR_SUCCESS) return error("CloseTrace", status);
    std::printf(
        "{\"schema_version\":1,\"source\":\"OpenTraceW.LogfileHeader\","
        "\"events_lost\":%lu,\"buffers_lost\":%lu,\"buffers_written\":%lu,"
        "\"log_file_mode\":%lu,\"clock_type\":%lu,\"perf_frequency\":%lld,"
        "\"pointer_size\":%lu,\"header_only\":true}\n",
        h.EventsLost, h.BuffersLost, h.BuffersWritten, h.LogFileMode,
        h.ReservedFlags, static_cast<long long>(h.PerfFreq.QuadPart), h.PointerSize);
    return 0;
}
