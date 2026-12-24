#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t (__cdecl *blob_entry)(void);
typedef void (__cdecl *library_entry)(void);

static uintptr_t active_blob;
static size_t active_blob_size;
static HANDLE diagnostic_output;

#define PLAIN_DESCRIPTOR_SIZE 480
#define RANDOMIZED_DECODER_SIZE 4096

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
        end = append_hex(end, " address=", exception->ExceptionRecord->ExceptionInformation[1]);
    }
#if defined(__aarch64__)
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
    return EXCEPTION_CONTINUE_SEARCH;
}

static int failure(const char *what) {
    fprintf(stderr, "%s failed (Windows error %lu)\n", what, GetLastError());
    return 1;
}

int main(int argc, char **argv) {
    /* Accept --wait before or after the existing argument forms. It only
     * keeps a successfully returned payload alive; loader failures still exit.
     * Long-running exports may never return, and the harness owns their timeout. */
    int wait_on_success = 0;
    int rwx = 0;
    int remaining = 1;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--wait")) {
            if (wait_on_success) return 2;
            wait_on_success = 1;
        } else if (!strcmp(argv[i], "--rwx")) {
            if (rwx) return 2;
            rwx = 1;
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
        fputs("usage: runner [--wait] [--rwx] [--offset multiple-of-4] FILE.bin | [--wait] --library FILE.dll\n", stderr);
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
    size_t loader_size = is_randomized(blob, (size_t)length) ? 0 : plain_loader_size(blob, (size_t)length);
    DWORD previous;
    if (rwx || !loader_size) {
        /* Unknown and randomized layouts retain the original whole-range
         * behavior. Randomized stage0 subsequently tightens its own pages. */
        if (!VirtualProtect(base, allocation, rwx ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ, &previous))
            return failure("VirtualProtect");
    } else {
        /* Protect the payload first so the loader remains executable when an
         * unaligned --offset places the payload and loader tail on one page. */
        if ((size_t)length > loader_size &&
            !VirtualProtect(blob + loader_size, (size_t)length - loader_size, PAGE_READONLY, &previous))
            return failure("VirtualProtect payload");
        if (!VirtualProtect(blob, loader_size, PAGE_EXECUTE_READ, &previous)) return failure("VirtualProtect loader");
    }
    if (!FlushInstructionCache(GetCurrentProcess(), base, allocation)) return failure("FlushInstructionCache");
    active_blob = (uintptr_t)blob;
    active_blob_size = (size_t)length;
    diagnostic_output = GetStdHandle(STD_ERROR_HANDLE);
    PVOID handler = AddVectoredExceptionHandler(1, report_exception);
    if (!handler) return failure("AddVectoredExceptionHandler");
    uint32_t result = ((blob_entry)blob)();
    printf("CHURRO_RUNNER_RETURNED=%lu\n", (unsigned long)result);
    int flush_failed = fflush(stdout);
    if (!result && !flush_failed && wait_on_success) Sleep(INFINITE);
    RemoveVectoredExceptionHandler(handler);
    VirtualFree(base, 0, MEM_RELEASE);
    return result || flush_failed ? 1 : 0;
}
