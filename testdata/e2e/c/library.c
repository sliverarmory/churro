#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static volatile int constructed;
static volatile int tls_attached;
static volatile int dll_attached;
static HINSTANCE image_instance;
static int answer = 42;
/* The address in this writable global must be fixed up when the image moves. */
static int *volatile relocated = &answer;
static DWORD slot;

__attribute__((constructor)) static void initialize(void) { constructed = 6; }

static void NTAPI tls_callback(PVOID image, DWORD reason, PVOID reserved) {
    (void)image;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) tls_attached = 1;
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
    return TRUE;
}

static DWORD WINAPI worker(LPVOID unused) {
    (void)unused;
    if (TlsGetValue(slot) != NULL) return 1;
    if (!TlsSetValue(slot, (void *)(ULONG_PTR)42)) return 2;
    return TlsGetValue(slot) == (void *)(ULONG_PTR)42 ? 0 : 3;
}

__declspec(dllexport) void __cdecl StartW(void) {
    if (constructed * 7 != 42 || !tls_attached || !dll_attached || *relocated != 42) {
        fprintf(stderr, "C initialization: constructor=%d tls=%d dll=%d relocation=%d\n",
                constructed, tls_attached, dll_attached, *relocated);
        exit(1);
    }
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
#endif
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
