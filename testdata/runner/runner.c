#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

typedef uint32_t (__cdecl *blob_entry)(void);
typedef void (__cdecl *library_entry)(void);

static uintptr_t active_blob;
static size_t active_blob_size;
static HANDLE diagnostic_output;
#if defined(__i386__)
static jmp_buf exception_jump;
static int exception_jump_valid;
static uint32_t active_exception_code;
#endif

#define PLAIN_DESCRIPTOR_SIZE 480
#define RANDOMIZED_DECODER_SIZE 4096
#define DIRECT_SYSCALLS_FLAG 0x200

typedef struct {
    volatile LONG tls_detach;
    volatile LONG dll_detach;
    uintptr_t image;
    uintptr_t entry;
} ChurroShared;

static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int is_randomized(const unsigned char *blob, size_t length) {
    if (length < RANDOMIZED_DECODER_SIZE || memcmp(blob + 252, "CR02", 4)) return 0;
    uint32_t payload_offset = read_le32(blob + 244);
    return payload_offset >= RANDOMIZED_DECODER_SIZE && payload_offset < length;
}

static size_t plain_loader_size(const unsigned char *blob, size_t length) {
    if (length < PLAIN_DESCRIPTOR_SIZE) return 0;
    for (size_t config = 0; config <= length - PLAIN_DESCRIPTOR_SIZE; ++config) {
        if (memcmp(blob + config, "CHURRO01", 8)) continue;
        uint32_t packed_len = read_le32(blob + config + 16);
        if ((uint64_t)config + PLAIN_DESCRIPTOR_SIZE + packed_len == (uint64_t)length)
            return config + PLAIN_DESCRIPTOR_SIZE;
    }
    return 0;
}

/* Keep the exception path allocation-free and leave the exception unhandled.
 * CI must retain the actual crash status, while recording an address that can
 * be matched against the generated loader's disassembly. */
static char *append_hex(char *out, const char *label, uintptr_t value) {
    while (*label) *out++ = *label++;
    *out++ = '0'; *out++ = 'x';
    for (int shift = (int)(sizeof(value) * 8) - 4; shift >= 0; shift -= 4) {
        unsigned digit = (unsigned)((value >> shift) & 15);
        *out++ = (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
    }
    return out;
}

static LONG CALLBACK report_exception(EXCEPTION_POINTERS *exception) {
    DWORD code = exception->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_ILLEGAL_INSTRUCTION &&
        code != EXCEPTION_DATATYPE_MISALIGNMENT) return EXCEPTION_CONTINUE_SEARCH;
    char line[768], *end = line;
    uintptr_t pc = (uintptr_t)exception->ExceptionRecord->ExceptionAddress;
    end = append_hex(end, "CHURRO_EXCEPTION code=", code);
    end = append_hex(end, " pc=", pc);
    end = append_hex(end, " blob=", active_blob);
    if (pc >= active_blob && pc - active_blob < active_blob_size)
        end = append_hex(end, " blob_offset=", pc - active_blob);
    if (exception->ExceptionRecord->NumberParameters >= 2) {
        end = append_hex(end, " access=", exception->ExceptionRecord->ExceptionInformation[0]);
        ULONG_PTR address = exception->ExceptionRecord->ExceptionInformation[1];
        end = append_hex(end, " address=", address);
        MEMORY_BASIC_INFORMATION info;
        if (VirtualQuery((LPCVOID)address, &info, sizeof(info))) {
            end = append_hex(end, " state=", info.State);
            end = append_hex(end, " protect=", info.Protect);
            end = append_hex(end, " type=", info.Type);
        }
    }
#if defined(__i386__)
    end = append_hex(end, " eax=", exception->ContextRecord->Eax);
    end = append_hex(end, " ebx=", exception->ContextRecord->Ebx);
    end = append_hex(end, " ecx=", exception->ContextRecord->Ecx);
    end = append_hex(end, " edx=", exception->ContextRecord->Edx);
    end = append_hex(end, " ebp=", exception->ContextRecord->Ebp);
    end = append_hex(end, " esp=", exception->ContextRecord->Esp);
    end = append_hex(end, " edi=", exception->ContextRecord->Edi);
    end = append_hex(end, " esi=", exception->ContextRecord->Esi);
#elif defined(__x86_64__)
    end = append_hex(end, " rax=", exception->ContextRecord->Rax);
    end = append_hex(end, " rbx=", exception->ContextRecord->Rbx);
    end = append_hex(end, " rcx=", exception->ContextRecord->Rcx);
    end = append_hex(end, " rdx=", exception->ContextRecord->Rdx);
    end = append_hex(end, " rdi=", exception->ContextRecord->Rdi);
    end = append_hex(end, " rsi=", exception->ContextRecord->Rsi);
    end = append_hex(end, " rbp=", exception->ContextRecord->Rbp);
    end = append_hex(end, " rsp=", exception->ContextRecord->Rsp);
#elif defined(__aarch64__)
    for (unsigned reg = 0; reg < 4; ++reg) {
        char label[] = " x0=";
        label[2] = (char)('0' + reg);
        end = append_hex(end, label, (uintptr_t)exception->ContextRecord->X[reg]);
    }
    end = append_hex(end, " x18=", (uintptr_t)exception->ContextRecord->X[18]);
    end = append_hex(end, " lr=", (uintptr_t)exception->ContextRecord->Lr);
    end = append_hex(end, " sp=", (uintptr_t)exception->ContextRecord->Sp);
#endif
    *end++ = '\n';
    DWORD written;
    WriteFile(diagnostic_output, line, (DWORD)(end - line), &written, NULL);
#if defined(__i386__)
    if (exception_jump_valid) {
        exception_jump_valid = 0;
        active_exception_code = code;
        longjmp(exception_jump, 1);
    }
#endif
    return EXCEPTION_CONTINUE_SEARCH;
}

static int failure(const char *what) {
    fprintf(stderr, "%s failed (Windows error %lu)\n", what, GetLastError());
    return 1;
}

static int expect_protection(const void *address, DWORD expected, const char *what) {
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(address, &info, sizeof(info))) return failure("VirtualQuery");
    DWORD actual = info.Protect & 0xff;
    if (actual == expected) return 0;
    fprintf(stderr, "%s protection is 0x%lx, expected 0x%lx\n", what,
            (unsigned long)actual, (unsigned long)expected);
    return 1;
}

#if defined(__x86_64__)
/* A near jump preserves the original ZwFlushInstructionCache prologue in an
 * executable trampoline. Direct resolution therefore sees the real SSN while
 * ordinary ntdll calls increment a counter before issuing the real syscall. */
typedef struct {
    unsigned char *target;
    unsigned char *trampoline;
    unsigned char original[5];
    DWORD original_protection;
    volatile LONG calls;
    int active;
} FlushHook;

static void store_le32(unsigned char *p, uint32_t value) {
    p[0] = (unsigned char)value;
    p[1] = (unsigned char)(value >> 8);
    p[2] = (unsigned char)(value >> 16);
    p[3] = (unsigned char)(value >> 24);
}

static int install_flush_hook(FlushHook *hook) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return failure("GetModuleHandleW(ntdll)");
    unsigned char *target = (unsigned char *)GetProcAddress(ntdll, "NtFlushInstructionCache");
    if (!target) return failure("GetProcAddress(NtFlushInstructionCache)");
    /* The usual x64 stub starts with mov r10,rcx; mov eax,SSN. Keep those
     * eight bytes at the jump destination so hooked-layout decoding remains
     * on the normal direct-syscall path rather than clean-image fallback. */
    if (target[0] != 0x4c || target[1] != 0x8b || target[2] != 0xd1 || target[3] != 0xb8) {
        fprintf(stderr, "Unexpected NtFlushInstructionCache prologue: %02x %02x %02x %02x\n",
                target[0], target[1], target[2], target[3]);
        return 1;
    }
    memcpy(hook->original, target, sizeof(hook->original));
    uintptr_t allocation_granularity = 0x10000;
    uintptr_t aligned = (uintptr_t)target & ~(allocation_granularity - 1);
    for (uintptr_t distance = allocation_granularity; distance <= 0x70000000 && !hook->trampoline;
         distance += allocation_granularity) {
        uintptr_t candidates[2] = { aligned - distance, aligned + distance };
        for (unsigned i = 0; i < 2; ++i) {
            unsigned char *trampoline = VirtualAlloc((LPVOID)candidates[i], 4096,
                                                     MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!trampoline) continue;
            int64_t displacement = (int64_t)(trampoline - (target + 5));
            if (displacement >= INT32_MIN && displacement <= INT32_MAX) {
                hook->trampoline = trampoline;
                break;
            }
            VirtualFree(trampoline, 0, MEM_RELEASE);
        }
    }
    if (!hook->trampoline) {
        fputs("Could not allocate an NtFlushInstructionCache trampoline within rel32 range\n", stderr);
        return 1;
    }
    unsigned char *out = hook->trampoline;
    memcpy(out, target, 8);
    out += 8;
    /* r11 is caller-saved and the real stub overwrites it during syscall. */
    *out++ = 0x49; *out++ = 0xbb; /* mov r11, &hook->calls */
    uint64_t counter = (uint64_t)(uintptr_t)&hook->calls;
    memcpy(out, &counter, sizeof(counter));
    out += sizeof(counter);
    *out++ = 0x41; *out++ = 0xff; *out++ = 0x03; /* inc dword ptr [r11] */
    memcpy(out, target + 8, 24); /* syscall and ret, plus harmless tail bytes */
    if (!FlushInstructionCache(GetCurrentProcess(), hook->trampoline, 4096))
        return failure("FlushInstructionCache(trampoline)");

    DWORD ignored;
    if (!VirtualProtect(target, 5, PAGE_EXECUTE_READWRITE, &hook->original_protection))
        return failure("VirtualProtect(NtFlushInstructionCache)");
    target[0] = 0xe9;
    store_le32(target + 1, (uint32_t)(int32_t)(hook->trampoline - (target + 5)));
    hook->target = target;
    hook->active = 1;
    if (!VirtualProtect(target, 5, hook->original_protection, &ignored))
        return failure("VirtualProtect(restore ntdll protection)");
    if (!FlushInstructionCache(GetCurrentProcess(), target, 5))
        return failure("FlushInstructionCache(ntdll hook)");
    /* The runner's own cache flush above goes through the new hook. */
    hook->calls = 0;
    return 0;
}

static int restore_flush_hook(FlushHook *hook) {
    if (!hook->active) return 0;
    int failed = 0;
    DWORD ignored;
    if (!VirtualProtect(hook->target, 5, PAGE_EXECUTE_READWRITE, &ignored))
        failed = failure("VirtualProtect(restore ntdll bytes)") || failed;
    memcpy(hook->target, hook->original, sizeof(hook->original));
    if (!VirtualProtect(hook->target, 5, hook->original_protection, &ignored))
        failed = failure("VirtualProtect(restored ntdll protection)") || failed;
    if (!FlushInstructionCache(GetCurrentProcess(), hook->target, 5))
        failed = failure("FlushInstructionCache(restored ntdll)") || failed;
    hook->active = 0;
    if (!VirtualFree(hook->trampoline, 0, MEM_RELEASE))
        failed = failure("VirtualFree(ntdll trampoline)") || failed;
    return failed;
}
#endif

static int check_outer_memory(const unsigned char *blob, size_t length) {
    if (expect_protection(blob, PAGE_EXECUTE_READ, "Loader")) return 1;
    /* An unaligned blob can share its first payload page with the loader tail,
     * which must remain executable. The final payload page is unambiguous. */
    return expect_protection(blob + length - 1, PAGE_READONLY, "Payload");
}

static int check_unload(const unsigned char *unload, uint32_t flags, ChurroShared *shared, HANDLE mapping) {
    int failed = 0;
    if (shared) {
        if (shared->tls_detach != 1 || shared->dll_detach != 1) {
            fprintf(stderr, "Detach counts are TLS=%ld DllMain=%ld\n", shared->tls_detach, shared->dll_detach);
        }
        MEMORY_BASIC_INFORMATION info;
        SIZE_T queried = VirtualQuery((LPCVOID)shared->image, &info, sizeof(info));
        if ((flags & 256) && (!queried || info.State == MEM_FREE)) failed = failure("Kept image VirtualQuery");
        if (!(flags & 256) && queried && info.State != MEM_FREE) {
            fprintf(stderr, "Image at %p remains mapped after unload (state=%lu)\n", (void *)shared->image, info.State);
            failed = 1;
        }
#if defined(_WIN64)
        DWORD64 base = 0;
        PRUNTIME_FUNCTION payload_unwind = RtlLookupFunctionEntry((DWORD64)shared->entry, &base, NULL);
        if (!(flags & 256) && payload_unwind) {
            fputs("Payload unwind registration remains after unload\n", stderr);
            failed = 1;
        }
        if ((flags & 256) && (flags & 16) && !payload_unwind) {
            fputs("Kept native module unwind registration is missing\n", stderr);
            failed = 1;
        }
#endif
        if (!UnmapViewOfFile(shared)) failed = failure("UnmapViewOfFile");
        if (!CloseHandle(mapping)) failed = failure("CloseHandle");
    }
#if defined(_WIN64)
    DWORD64 loader_base = 0;
    if (RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)unload, &loader_base, NULL)) {
        fputs("Loader unwind registration remains after unload\n", stderr);
        failed = 1;
    }
#else
    (void)unload;
#endif
    return failed;
}

typedef struct {
    unsigned char *base, *blob;
    size_t length, config_offset;
    uint32_t randomized;
    PVOID handler;
} AsyncUnload;

static AsyncUnload async_state;

static DWORD WINAPI async_unload_worker(LPVOID parameter) {
    AsyncUnload *state = parameter;
    int failed = 0;
    HANDLE mapping = NULL;
    ChurroShared *shared = NULL;
    wchar_t name[64];
    if (swprintf(name, 64, L"Local\\ChurroE2E-%lu", GetCurrentProcessId()) < 0) ExitProcess(1);
    mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
    if (mapping) {
        shared = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(*shared));
        if (!shared) failed = failure("MapViewOfFile") || failed;
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        failed = failure("OpenFileMapping") || failed;
    }
    if (swprintf(name, 64, L"Local\\ChurroUnload-%lu", GetCurrentProcessId()) < 0) ExitProcess(1);
    HANDLE release = CreateEventW(NULL, TRUE, FALSE, name);
    if (!release) ExitProcess(failure("CreateEvent"));
    fputs("CHURRO_UNLOAD_ASYNC=1\n", stderr);
    if (WaitForSingleObject(release, INFINITE) != WAIT_OBJECT_0) ExitProcess(failure("WaitForSingleObject"));
    if (!CloseHandle(release)) failed = failure("CloseHandle") || failed;
    /* Randomized entry decrypts the descriptor in place. The unload signal
     * follows initialization, so only read descriptor fields after waiting. */
    uint32_t flags = read_le32(state->blob + state->config_offset + 12);
    uint32_t unload_rva = read_le32(state->blob + state->config_offset + 28);
    size_t prefix = state->randomized ? RANDOMIZED_DECODER_SIZE : 0;
    if (memcmp(state->blob + state->config_offset, "CHURRO01", 8) || !(flags & 64) ||
        !unload_rva || prefix > state->config_offset || unload_rva >= state->config_offset - prefix) {
        fputs("Invalid initialized unload descriptor\n", stderr);
        ExitProcess(1);
    }
    failed = check_outer_memory(state->blob, state->length) || failed;
    fputs("CHURRO_UNLOAD_BEGIN\n", stderr);
    unsigned char *unload = state->blob + prefix + unload_rva;
    uint32_t result = ((blob_entry)unload)();
    fprintf(stderr, "CHURRO_UNLOAD_END=%lu\n", (unsigned long)result);
    if (result) {
        fprintf(stderr, "churro_unload returned %lu\n", (unsigned long)result);
        failed = 1;
        if (shared) UnmapViewOfFile(shared);
        if (mapping) CloseHandle(mapping);
    } else {
        uint32_t again = ((blob_entry)unload)();
        fprintf(stderr, "CHURRO_UNLOAD_AGAIN=%lu\n", (unsigned long)again);
        if (again != 1 || check_unload(unload, flags, shared, mapping)) failed = 1;
    }
    if (!RemoveVectoredExceptionHandler(state->handler)) failed = failure("RemoveVectoredExceptionHandler") || failed;
    else fputs("CHURRO_HANDLER_REMOVED\n", stderr);
    if (!VirtualFree(state->base, 0, MEM_RELEASE)) failed = failure("VirtualFree") || failed;
    else fputs("CHURRO_BUFFER_FREED\n", stderr);
    fflush(stdout);
    fflush(stderr);
    if (failed) ExitProcess(1);
    Sleep(INFINITE);
    return 0;
}

int main(int argc, char **argv) {
    /* Accept --wait before or after the existing argument forms. It only
     * keeps a successfully returned payload alive; loader failures still exit.
     * Long-running exports may never return, and the harness owns their timeout. */
    int wait_on_success = 0;
    int rwx = 0;
    int async_unload = 0;
    int hook_flush = 0;
    int remaining = 1;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--wait")) {
            if (wait_on_success) return 2;
            wait_on_success = 1;
        } else if (!strcmp(argv[i], "--rwx")) {
            if (rwx) return 2;
            rwx = 1;
        } else if (!strcmp(argv[i], "--async-unload")) {
            if (async_unload) return 2;
            async_unload = 1;
        } else if (!strcmp(argv[i], "--hook-flush")) {
            if (hook_flush) return 2;
            hook_flush = 1;
        } else {
            argv[remaining++] = argv[i];
        }
    }
    argc = remaining;
    argv[argc] = NULL;
#if defined(__i386__)
    puts("CHURRO_RUNNER_ARCH=386");
#elif defined(__x86_64__)
    puts("CHURRO_RUNNER_ARCH=amd64");
#elif defined(__aarch64__)
    puts("CHURRO_RUNNER_ARCH=arm64");
#else
#error unsupported architecture
#endif
    if (fflush(stdout)) return 1;
    if (argc == 3 && !strcmp(argv[1], "--library")) {
        HMODULE module = LoadLibraryA(argv[2]);
        if (!module) return failure("LoadLibrary");
        library_entry entry = (library_entry)GetProcAddress(module, "StartW");
        if (!entry) return failure("GetProcAddress");
        entry();
        /* Go DLL runtimes own threads which outlive an exported function call. */
        puts("CHURRO_RUNNER_RETURNED=0");
        if (fflush(stdout)) return 1;
        if (wait_on_success) Sleep(INFINITE);
        return 0;
    }
    size_t offset = 0;
    const char *path = NULL;
    if (argc == 2) path = argv[1];
    if (argc == 4 && !strcmp(argv[1], "--offset")) {
        char *end;
        unsigned long value = strtoul(argv[2], &end, 10);
        if (!*argv[2] || *end || value > 4096 || value % 4) return 2;
        offset = value;
        path = argv[3];
    }
    if (!path) {
        fputs("usage: runner [--wait] [--rwx] [--async-unload] [--hook-flush] [--offset multiple-of-4] FILE.bin | [--wait] --library FILE.dll\n", stderr);
        return 2;
    }
    FILE *file = fopen(path, "rb");
    if (!file) return failure("fopen");
    if (fseek(file, 0, SEEK_END)) return 1;
    long length = ftell(file);
    if (length <= 0 || length > 256 * 1024 * 1024 || fseek(file, 0, SEEK_SET)) return 1;
    size_t allocation = (size_t)length + offset;
    unsigned char *base = VirtualAlloc(NULL, allocation, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return failure("VirtualAlloc");
    if (fread(base + offset, 1, (size_t)length, file) != (size_t)length || fclose(file)) return 1;
    unsigned char *blob = base + offset;
    int randomized = is_randomized(blob, (size_t)length);
    size_t payload_offset = randomized ? read_le32(blob + 244) : plain_loader_size(blob, (size_t)length);
    size_t config_offset = payload_offset ? payload_offset - PLAIN_DESCRIPTOR_SIZE : 0;
    uint32_t plain_flags = payload_offset && !randomized ? read_le32(blob + config_offset + 12) : 0;
    /* Direct stubs are patched with their SSNs before the API resolver is
     * available, so direct profiles need the same initial RWX as section gates. */
    int initial_rwx = rwx || (plain_flags & (32 | DIRECT_SYSCALLS_FLAG));
    DWORD previous;
    if (randomized || initial_rwx || !payload_offset) {
        /* Unknown and randomized layouts retain the original whole-range
         * behavior. Randomized stage0 subsequently tightens its own pages.
         * Section gates also write before their API resolver is available. */
        if (!VirtualProtect(base, allocation, initial_rwx ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ, &previous))
            return failure("VirtualProtect");
    } else {
        /* Protect the payload first so the loader remains executable when an
         * unaligned --offset places the payload and loader tail on one page. */
        if ((size_t)length > payload_offset &&
            !VirtualProtect(blob + payload_offset, (size_t)length - payload_offset, PAGE_READONLY, &previous))
            return failure("VirtualProtect payload");
        if (!VirtualProtect(blob, payload_offset, PAGE_EXECUTE_READ, &previous)) return failure("VirtualProtect loader");
    }
    if (!FlushInstructionCache(GetCurrentProcess(), base, allocation)) return failure("FlushInstructionCache");
    active_blob = (uintptr_t)blob;
    active_blob_size = (size_t)length;
    diagnostic_output = GetStdHandle(STD_ERROR_HANDLE);
    PVOID handler = AddVectoredExceptionHandler(1, report_exception);
    if (!handler) return failure("AddVectoredExceptionHandler");
    HANDLE async_thread = NULL;
    if (async_unload) {
        if (!payload_offset) return 2;
        async_state.base = base;
        async_state.blob = blob;
        async_state.length = (size_t)length;
        async_state.config_offset = config_offset;
        async_state.randomized = randomized;
        async_state.handler = handler;
        async_thread = CreateThread(NULL, 0, async_unload_worker, &async_state, 0, NULL);
        if (!async_thread) return failure("CreateThread");
        CloseHandle(async_thread);
    }
#if defined(__x86_64__)
    FlushHook flush_hook;
    memset(&flush_hook, 0, sizeof(flush_hook));
    if (hook_flush) {
        if (!(plain_flags & DIRECT_SYSCALLS_FLAG)) {
            fputs("--hook-flush requires a non-randomized direct-syscall profile\n", stderr);
            return 2;
        }
        if (install_flush_hook(&flush_hook)) return 1;
    }
#else
    if (hook_flush) {
        fputs("--hook-flush currently requires the amd64 runner\n", stderr);
        return 2;
    }
#endif
    uint32_t result = 0;
#if defined(__i386__)
    exception_jump_valid = 1;
    if (setjmp(exception_jump)) {
        result = active_exception_code;
    } else {
        result = ((blob_entry)blob)();
    }
#else
    __try {
        result = ((blob_entry)blob)();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result = GetExceptionCode();
    }
#endif
#if defined(__i386__)
    exception_jump_valid = 0;
#endif
    printf("CHURRO_RUNNER_RETURNED=%lu\n", (unsigned long)result);
    int flush_failed = fflush(stdout);
    if (async_thread) Sleep(INFINITE);
    int runtime_failed = 0;
    if (!result && payload_offset) {
        runtime_failed = check_outer_memory(blob, (size_t)length);
        uint32_t flags = read_le32(blob + config_offset + 12);
        uint32_t unload_rva = read_le32(blob + config_offset + 28);
        if (!runtime_failed && (flags & 64) && unload_rva) {
            HANDLE mapping = NULL;
            ChurroShared *shared = NULL;
            wchar_t name[64];
            if (swprintf(name, 64, L"Local\\ChurroE2E-%lu", GetCurrentProcessId()) < 0) return 1;
            mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
            if (mapping) {
                shared = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(*shared));
                if (!shared) runtime_failed = failure("MapViewOfFile");
            } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
                runtime_failed = failure("OpenFileMapping");
            }
            Sleep(30000);
            fputs("CHURRO_UNLOAD_BEGIN\n", stderr);
            uint32_t unload_result = ((blob_entry)(blob + (randomized ? RANDOMIZED_DECODER_SIZE : 0) + unload_rva))();
            fprintf(stderr, "CHURRO_UNLOAD_END=%lu\n", (unsigned long)unload_result);
            if (unload_result) {
                fprintf(stderr, "churro_unload returned %lu\n", (unsigned long)unload_result);
                runtime_failed = 1;
            } else {
                unsigned char *unload = blob + (randomized ? RANDOMIZED_DECODER_SIZE : 0) + unload_rva;
                uint32_t again = ((blob_entry)unload)();
                fprintf(stderr, "CHURRO_UNLOAD_AGAIN=%lu\n", (unsigned long)again);
                if (again != 1 || check_unload(unload, flags, shared, mapping)) runtime_failed = 1;
            }
        }
    }
    if (!result && !flush_failed && !runtime_failed && wait_on_success) Sleep(INFINITE);
#if defined(__x86_64__)
    if (hook_flush) {
        int hook_failed = 0;
        if (flush_hook.calls != 0) {
            fprintf(stderr, "Direct profile made %ld hooked NtFlushInstructionCache calls\n", flush_hook.calls);
            hook_failed = 1;
        }
        /* Prove that the trampoline works independently of Churro, then restore
         * ntdll before the runner releases its own allocations. */
        LONG (NTAPI *ordinary_flush)(HANDLE, PVOID, SIZE_T) = (LONG (NTAPI *)(HANDLE, PVOID, SIZE_T))(void *)flush_hook.target;
        if (ordinary_flush(GetCurrentProcess(), base, allocation) < 0 || flush_hook.calls != 1) {
            fprintf(stderr, "Ordinary NtFlushInstructionCache control count is %ld, expected 1\n", flush_hook.calls);
            hook_failed = 1;
        }
        if (restore_flush_hook(&flush_hook)) hook_failed = 1;
        if (!hook_failed) puts("CHURRO_DIRECT_HOOK_BYPASS=1");
        runtime_failed = hook_failed || runtime_failed;
    }
#endif
    if (!RemoveVectoredExceptionHandler(handler)) runtime_failed = failure("RemoveVectoredExceptionHandler") || runtime_failed;
    else fputs("CHURRO_HANDLER_REMOVED\n", stderr);
    if (!VirtualFree(base, 0, MEM_RELEASE)) runtime_failed = failure("VirtualFree") || runtime_failed;
    else fputs("CHURRO_BUFFER_FREED\n", stderr);
    return result || flush_failed || runtime_failed ? 1 : 0;
}
