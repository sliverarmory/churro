#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "observer.h"

#if defined(__i386__)
#define NATIVE_ARCH "386"
#elif defined(__x86_64__)
#define NATIVE_ARCH "amd64"
#elif defined(__aarch64__)
#define NATIVE_ARCH "arm64"
#else
#error Unsupported fixture architecture
#endif

static NativeObserver observed;

#define REQUIRE(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "FAIL line=%d check=%s win32_error=%lu\n", \
                __LINE__, #expression, (unsigned long)GetLastError()); \
        return 1; \
    } \
} while (0)

static LONG read_counter(volatile LONG *value) {
    return InterlockedCompareExchange(value, 0, 0);
}

static int load_fixture(const wchar_t *path, HMODULE *module, NativeIncrementFn *increment) {
    NativeSetObserverFn set_observer;
    ZeroMemory(&observed, sizeof(observed));
    REQUIRE(GetModuleHandleW(path) == NULL);
    *module = LoadLibraryW(path);
    REQUIRE(*module != NULL);
    set_observer = (NativeSetObserverFn)(void *)GetProcAddress(*module, "NativeSetObserver");
    *increment = (NativeIncrementFn)(void *)GetProcAddress(*module, "NativeIncrement");
    REQUIRE(set_observer != NULL);
    REQUIRE(*increment != NULL);
    REQUIRE(set_observer(&observed, sizeof(observed)));
    REQUIRE(read_counter(&observed.process_attach) == 1);
    REQUIRE(read_counter(&observed.dynamic_attach) == 1);
    REQUIRE(read_counter(&observed.process_detach) == 0);
    return 0;
}

static int unload_fixture(const wchar_t *path, HMODULE module) {
    REQUIRE(FreeLibrary(module));
    REQUIRE(read_counter(&observed.process_detach) == 1);
    REQUIRE(read_counter(&observed.dynamic_detach) == 1);
    REQUIRE(GetModuleHandleW(path) == NULL);
    return 0;
}

static int attach_export_detach(const wchar_t *path) {
    HMODULE module;
    NativeIncrementFn increment;
    REQUIRE(load_fixture(path, &module, &increment) == 0);
    REQUIRE(increment(41) == 42);
    REQUIRE(read_counter(&observed.export_calls) == 1);
    REQUIRE(unload_fixture(path, module) == 0);
    return 0;
}

static int reference_count(const wchar_t *path) {
    HMODULE first, second;
    NativeIncrementFn increment;
    REQUIRE(load_fixture(path, &first, &increment) == 0);
    second = LoadLibraryW(path);
    REQUIRE(second != NULL);
    REQUIRE(second == first);
    REQUIRE(read_counter(&observed.process_attach) == 1);
    REQUIRE(FreeLibrary(first));
    REQUIRE(read_counter(&observed.process_detach) == 0);
    REQUIRE(GetModuleHandleW(path) == second);
    REQUIRE(increment(9) == 10);
    REQUIRE(read_counter(&observed.export_calls) == 1);
    REQUIRE(unload_fixture(path, second) == 0);
    return 0;
}

static DWORD WINAPI worker(LPVOID context) {
    NativeObserver *value = (NativeObserver *)context;
    return read_counter(&value->thread_attach) == 1 ? 0 : 1;
}

static int thread_notifications(const wchar_t *path) {
    HMODULE module;
    NativeIncrementFn increment;
    HANDLE thread;
    DWORD exit_code = STILL_ACTIVE;
    REQUIRE(load_fixture(path, &module, &increment) == 0);
    REQUIRE(read_counter(&observed.thread_attach) == 0);
    REQUIRE(read_counter(&observed.thread_detach) == 0);
    thread = CreateThread(NULL, 0, worker, &observed, 0, NULL);
    REQUIRE(thread != NULL);
    REQUIRE(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    REQUIRE(GetExitCodeThread(thread, &exit_code));
    REQUIRE(CloseHandle(thread));
    REQUIRE(exit_code == 0);
    REQUIRE(read_counter(&observed.thread_attach) == 1);
    REQUIRE(read_counter(&observed.thread_detach) == 1);
    REQUIRE(read_counter(&observed.process_detach) == 0);
    REQUIRE(unload_fixture(path, module) == 0);
    return 0;
}

static int repeated_load(const wchar_t *path) {
    int cycle;
    for (cycle = 0; cycle < 16; ++cycle) {
        HMODULE module;
        NativeIncrementFn increment;
        REQUIRE(load_fixture(path, &module, &increment) == 0);
        REQUIRE(increment(cycle) == cycle + 1);
        REQUIRE(read_counter(&observed.export_calls) == 1);
        REQUIRE(unload_fixture(path, module) == 0);
    }
    printf("Completed 16 independent load/unload cycles.\n");
    return 0;
}

static int rejected_attach(const wchar_t *path) {
    int attempt;
    for (attempt = 0; attempt < 2; ++attempt) {
        HMODULE module;
        DWORD error;
        REQUIRE(GetModuleHandleW(path) == NULL);
        SetLastError(ERROR_SUCCESS);
        module = LoadLibraryW(path);
        error = GetLastError();
        REQUIRE(module == NULL);
        REQUIRE(error == ERROR_DLL_INIT_FAILED);
        REQUIRE(GetModuleHandleW(path) == NULL);
    }
    return 0;
}

static int missing_export(const wchar_t *path) {
    HMODULE module;
    NativeIncrementFn increment;
    FARPROC absent;
    DWORD error;
    REQUIRE(load_fixture(path, &module, &increment) == 0);
    SetLastError(ERROR_SUCCESS);
    absent = GetProcAddress(module, "NativeExportThatDoesNotExist");
    error = GetLastError();
    REQUIRE(absent == NULL);
    REQUIRE(error == ERROR_PROC_NOT_FOUND);
    REQUIRE(increment(100) == 101);
    REQUIRE(unload_fixture(path, module) == 0);
    return 0;
}

int wmain(int argc, wchar_t **argv) {
    const char *name = NULL;
    int result = 1;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 4) {
        fprintf(stderr, "Usage: native-lifecycle.exe CASE FIXTURE_DLL REJECT_DLL\n");
        return 2;
    }
    if (wcscmp(argv[1], L"attach-export-detach") == 0) {
        name = "attach-export-detach";
        result = attach_export_detach(argv[2]);
    } else if (wcscmp(argv[1], L"reference-count") == 0) {
        name = "reference-count";
        result = reference_count(argv[2]);
    } else if (wcscmp(argv[1], L"thread-notifications") == 0) {
        name = "thread-notifications";
        result = thread_notifications(argv[2]);
    } else if (wcscmp(argv[1], L"repeated-load") == 0) {
        name = "repeated-load";
        result = repeated_load(argv[2]);
    } else if (wcscmp(argv[1], L"rejected-attach") == 0) {
        name = "rejected-attach";
        result = rejected_attach(argv[3]);
    } else if (wcscmp(argv[1], L"missing-export") == 0) {
        name = "missing-export";
        result = missing_export(argv[2]);
    } else {
        fprintf(stderr, "Unknown test case.\n");
        return 2;
    }
    if (result == 0) {
        printf("NATIVE_LIFECYCLE_PASS case=%s arch=%s\n", name, NATIVE_ARCH);
    }
    return result;
}
