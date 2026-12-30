#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    volatile LONG tls_detach;
    volatile LONG dll_detach;
    uintptr_t image;
    uintptr_t entry;
} ChurroShared;

static volatile int constructed;
static volatile int tls_attached;
static volatile int dll_attached;
static HINSTANCE image_instance;
static HANDLE shared_mapping;
static ChurroShared *shared;
static wchar_t shared_name[64];
static int answer = 42;
/* The address in this writable global must be fixed up when the image moves. */
static int *volatile relocated = &answer;
static DWORD slot;

__declspec(dllexport) void __cdecl StartW(void);

__attribute__((constructor)) static void initialize(void) { constructed = 6; }

static void detach_marker(const char *marker, DWORD length) {
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), marker, length, &written, NULL);
}

static void record_detach(int tls) {
    HANDLE mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shared_name);
    if (!mapping) {
        if (shared) {
            if (tls) InterlockedIncrement(&shared->tls_detach);
            else InterlockedIncrement(&shared->dll_detach);
        }
        return;
    }
    ChurroShared *state = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(*state));
    if (state) {
        if (tls) InterlockedIncrement(&state->tls_detach);
        else InterlockedIncrement(&state->dll_detach);
        UnmapViewOfFile(state);
    }
    CloseHandle(mapping);
}

static void NTAPI tls_callback(PVOID image, DWORD reason, PVOID reserved) {
    (void)image;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) tls_attached = 1;
    if (reason == DLL_PROCESS_DETACH) {
        record_detach(1);
        detach_marker("CHURRO_C_TLS_DETACH\n", 20);
    }
}

/* Retain a real PE TLS callback through MinGW's CRT startup. */
PIMAGE_TLS_CALLBACK const callback __attribute__((section(".CRT$XLB"), used)) = tls_callback;

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        dll_attached = 1;
        image_instance = instance;
#ifdef CHURRO_REJECT_ATTACH
        return FALSE;
#endif
    }
    if (reason == DLL_PROCESS_DETACH) record_detach(0);
    return TRUE;
}

extern BOOL WINAPI _CRT_INIT(HINSTANCE, DWORD, LPVOID);
BOOL WINAPI ChurroDllEntry(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) detach_marker("CHURRO_C_DLL_ATTACH\n", 20);
    if (reason == DLL_PROCESS_DETACH) detach_marker("CHURRO_C_DLL_DETACH\n", 20);
    BOOL result = TRUE;
    if (reason == DLL_PROCESS_ATTACH || reason == DLL_THREAD_ATTACH) result = _CRT_INIT(instance, reason, reserved);
    if (result) result = DllMain(instance, reason, reserved);
    if (reason == DLL_PROCESS_DETACH || reason == DLL_THREAD_DETACH) result = _CRT_INIT(instance, reason, reserved);
    return result;
}

static DWORD WINAPI worker(LPVOID unused) {
    (void)unused;
    if (TlsGetValue(slot) != NULL) return 1;
    if (!TlsSetValue(slot, (void *)(ULONG_PTR)42)) return 2;
    return TlsGetValue(slot) == (void *)(ULONG_PTR)42 ? 0 : 3;
}

static void initialize_shared_state(void) {
    if (swprintf(shared_name, 64, L"Local\\ChurroE2E-%lu", GetCurrentProcessId()) < 0) exit(12);
    shared_mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(*shared), shared_name);
    if (!shared_mapping) exit(12);
    shared = MapViewOfFile(shared_mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(*shared));
    if (!shared) exit(12);
    shared->image = (uintptr_t)image_instance;
    shared->entry = (uintptr_t)(void *)&StartW;
}

static void check_scrubbed_metadata(void) {
    unsigned char *base = (unsigned char *)image_instance;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY reloc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!reloc.VirtualAddress || !reloc.Size) exit(13);
    const unsigned char *bytes = base + reloc.VirtualAddress;
    for (DWORD i = 0; i < reloc.Size; ++i) {
        if (bytes[i]) exit(13);
    }
    IMAGE_DATA_DIRECTORY imports = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *descriptor = (IMAGE_IMPORT_DESCRIPTOR *)(base + imports.VirtualAddress);
    unsigned scrubbed = 0;
    for (; descriptor->Name; ++descriptor) {
        if (!descriptor->OriginalFirstThunk || descriptor->OriginalFirstThunk == descriptor->FirstThunk) continue;
        IMAGE_THUNK_DATA *lookup = (IMAGE_THUNK_DATA *)(base + descriptor->OriginalFirstThunk);
        IMAGE_THUNK_DATA *iat = (IMAGE_THUNK_DATA *)(base + descriptor->FirstThunk);
        for (; iat->u1.Function; ++lookup, ++iat) {
            if (lookup->u1.AddressOfData) exit(14);
        }
        if (lookup->u1.AddressOfData) exit(14);
        ++scrubbed;
    }
    if (!scrubbed) exit(14);
}

static const char *optional_environment(const char *name) {
    const char *value = getenv(name);
    return value && *value ? value : NULL;
}

static void check_image_expectations(void) {
    const char *expected_type = optional_environment("CHURRO_EXPECT_TYPE");
    if (expected_type) {
        DWORD expected;
        if (!strcmp(expected_type, "mapped")) expected = MEM_MAPPED;
        else if (!strcmp(expected_type, "image")) expected = MEM_IMAGE;
        else {
            fprintf(stderr, "C image type expectation is invalid: %s\n", expected_type);
            exit(8);
        }
        MEMORY_BASIC_INFORMATION image_info;
        if (!VirtualQuery((LPCVOID)image_instance, &image_info, sizeof(image_info))) {
            fprintf(stderr, "C image VirtualQuery failed (Windows error %lu)\n", GetLastError());
            exit(8);
        }
        if (image_info.Type != expected) {
            fprintf(stderr, "C image type for %s is %lu, expected %lu\n", expected_type,
                    (unsigned long)image_info.Type, (unsigned long)expected);
            exit(8);
        }
    }

    const char *expected_header = optional_environment("CHURRO_EXPECT_HEADER");
    if (expected_header) {
        int zero;
        if (!strcmp(expected_header, "zero")) zero = 1;
        else if (!strcmp(expected_header, "decoy")) zero = 0;
        else {
            fprintf(stderr, "C image header expectation is invalid: %s\n", expected_header);
            exit(9);
        }
        const unsigned char *header = (const unsigned char *)image_instance;
        unsigned mz = (unsigned)header[0] | (unsigned)header[1] << 8;
        if ((zero && mz != 0) || (!zero && mz != 0x5a4d)) {
            fprintf(stderr, "C image header for %s has MZ 0x%04x\n", expected_header, mz);
            exit(9);
        }
    }

    if (optional_environment("CHURRO_EXPECT_SCRUB")) check_scrubbed_metadata();

    const char *native_path = optional_environment("CHURRO_NATIVE_PATH");
    if (native_path && *native_path) {
        HMODULE native = GetModuleHandleA(native_path);
        if (!native) {
            fprintf(stderr, "C native module %s was not found (Windows error %lu)\n",
                    native_path, GetLastError());
            exit(10);
        }
        if ((HINSTANCE)native != image_instance) {
            fprintf(stderr, "C native module base is %p, expected %p\n",
                    (void *)native, (void *)image_instance);
            exit(10);
        }
    }
}

__declspec(dllexport) void __cdecl StartW(void) {
    if (constructed * 7 != 42 || !tls_attached || !dll_attached || *relocated != 42) {
        fprintf(stderr, "C initialization: constructor=%d tls=%d dll=%d relocation=%d\n",
                constructed, tls_attached, dll_attached, *relocated);
        exit(1);
    }
    initialize_shared_state();
    check_image_expectations();
    MEMORY_BASIC_INFORMATION code_info, data_info;
    if (!VirtualQuery((LPCVOID)StartW, &code_info, sizeof(code_info)) ||
        !VirtualQuery(&answer, &data_info, sizeof(data_info))) exit(5);
    DWORD code_protection = code_info.Protect & 0xff;
    DWORD data_protection = data_info.Protect & 0xff;
    if ((code_protection != PAGE_EXECUTE_READ && code_protection != PAGE_EXECUTE) ||
        (data_protection != PAGE_READWRITE && data_protection != PAGE_WRITECOPY)) {
        fprintf(stderr, "C section protection: code=%lu data=%lu\n", code_protection, data_protection);
        exit(6);
    }
#if defined(_WIN64)
    DWORD64 unwind_base = 0;
    PRUNTIME_FUNCTION unwind = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)StartW, &unwind_base, NULL);
    if (!unwind || unwind_base != (DWORD64)(ULONG_PTR)image_instance) {
        fputs("C unwind table missing or wrong image base\n", stderr);
        exit(7);
    }
    if (optional_environment("CHURRO_EXPECT_UNWIND")) {
        DWORD64 loader_base = 0;
        PRUNTIME_FUNCTION loader = RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)__builtin_return_address(0), &loader_base, NULL);
        if (!loader || !loader_base) {
            fputs("C stage0 unwind record missing\n", stderr);
            exit(11);
        }
    }
#endif
    if (optional_environment("CHURRO_RAISE_EXCEPTION")) {
        fprintf(stderr, "CHURRO_RAISE_EXCEPTION=%s\n", optional_environment("CHURRO_RAISE_EXCEPTION"));
        RaiseException(0xC0000005, 0, 0, NULL);
    }
    slot = TlsAlloc();
    if (slot == TLS_OUT_OF_INDEXES || !TlsSetValue(slot, (void *)(ULONG_PTR)7)) exit(2);
    HANDLE thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    DWORD result = 1;
    if (!thread || WaitForSingleObject(thread, 10000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &result) || result ||
        TlsGetValue(slot) != (void *)(ULONG_PTR)7) exit(3);
    CloseHandle(thread);
    TlsFree(slot);
    if (puts("CHURRO_E2E_C_OK") == EOF || fflush(stdout)) exit(4);
}
