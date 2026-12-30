#include "observer.h"

static NativeObserver *observer;
static LONG process_attach_count;
static LONG dynamic_attach;

__declspec(dllexport) BOOL __cdecl NativeSetObserver(NativeObserver *value, DWORD size) {
    if (value == NULL || size != sizeof(*value) || observer != NULL) {
        return FALSE;
    }
    observer = value;
    InterlockedExchange(&observer->process_attach, process_attach_count);
    InterlockedExchange(&observer->dynamic_attach, dynamic_attach);
    return TRUE;
}

__declspec(dllexport) LONG __cdecl NativeIncrement(LONG value) {
    if (observer != NULL) {
        InterlockedIncrement(&observer->export_calls);
    }
    return value + 1;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    /* No allocation, I/O, waits, or loader calls while the loader lock is held. */
    switch (reason) {
    case DLL_PROCESS_ATTACH:
#ifdef NATIVE_REJECT_ATTACH
        return FALSE;
#else
        ++process_attach_count;
        dynamic_attach = reserved == NULL;
        break;
#endif
    case DLL_THREAD_ATTACH:
        if (observer != NULL) {
            InterlockedIncrement(&observer->thread_attach);
        }
        break;
    case DLL_THREAD_DETACH:
        if (observer != NULL) {
            InterlockedIncrement(&observer->thread_detach);
        }
        break;
    case DLL_PROCESS_DETACH:
        if (observer != NULL) {
            InterlockedExchange(&observer->dynamic_detach, reserved == NULL);
            InterlockedIncrement(&observer->process_detach);
        }
        break;
    }
    return TRUE;
}
