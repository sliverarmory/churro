#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t (__cdecl *blob_entry)(void);
typedef void (__cdecl *library_entry)(void);

static int failure(const char *what) {
    fprintf(stderr, "%s failed (Windows error %lu)\n", what, GetLastError());
    return 1;
}

int main(int argc, char **argv) {
#if defined(__i386__)
    puts("CHURRO_RUNNER_ARCH=386");
#elif defined(__x86_64__)
    puts("CHURRO_RUNNER_ARCH=amd64");
#elif defined(__aarch64__)
    puts("CHURRO_RUNNER_ARCH=arm64");
#else
#error unsupported architecture
#endif
    if (argc == 3 && !strcmp(argv[1], "--library")) {
        HMODULE module = LoadLibraryA(argv[2]);
        if (!module) return failure("LoadLibrary");
        library_entry entry = (library_entry)GetProcAddress(module, "StartW");
        if (!entry) return failure("GetProcAddress");
        entry();
        /* Go DLL runtimes own threads which outlive an exported function call. */
        puts("CHURRO_RUNNER_RETURNED=0");
        return fflush(stdout) ? 1 : 0;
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
        fputs("usage: runner [--offset multiple-of-4] FILE.bin | --library FILE.dll\n", stderr);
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
    DWORD previous;
    if (!VirtualProtect(base, allocation, PAGE_EXECUTE_READ, &previous)) return failure("VirtualProtect");
    if (!FlushInstructionCache(GetCurrentProcess(), base, allocation)) return failure("FlushInstructionCache");
    uint32_t result = ((blob_entry)(base + offset))();
    printf("CHURRO_RUNNER_RETURNED=%lu\n", (unsigned long)result);
    fflush(stdout);
    VirtualFree(base, 0, MEM_RELEASE);
    return result ? 1 : 0;
}
