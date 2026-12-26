#ifndef NATIVE_LIFECYCLE_OBSERVER_H
#define NATIVE_LIFECYCLE_OBSERVER_H

#include <windows.h>

/* The host owns this storage, so it remains valid after FreeLibrary. */
typedef struct NativeObserver {
    volatile LONG process_attach;
    volatile LONG process_detach;
    volatile LONG thread_attach;
    volatile LONG thread_detach;
    volatile LONG export_calls;
    volatile LONG dynamic_attach;
    volatile LONG dynamic_detach;
} NativeObserver;

typedef BOOL (__cdecl *NativeSetObserverFn)(NativeObserver *, DWORD);
typedef LONG (__cdecl *NativeIncrementFn)(LONG);

#endif
