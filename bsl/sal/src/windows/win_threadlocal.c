/*
 * This file is part of the openHiTLS project.
 *
 * openHiTLS is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *
 *     http://license.coscl.org.cn/MulanPSL2
 *
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include "hitls_build.h"

#if defined(HITLS_BSL_ASYNC) && defined(HITLS_BSL_SAL_WINDOWS)

#include <stdbool.h>
#include <stdint.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_threadlocalimpl.h"

/*
 * Win32 thread local backend.
 *
 * Values live in TlsAlloc slots, not FlsAlloc ones: a fiber local slot is
 * private to each fiber, while the bsl async core reads its execution domain
 * from a task coroutine (a fiber of the same thread in the Win32 coroutine
 * backend) and has to see the value bound by the host. TlsAlloc has no
 * destructor. Use FLS only for exit notification, never for the bindings.
 * Do not run application callbacks from DLL_THREAD_DETACH under the loader lock.
 */

/* TLS_MINIMUM_AVAILABLE (64) plus the 1024 expansion slots of a process. */
#define SAL_TLS_MAX_SLOTS 1088
/* Same bound as PTHREAD_DESTRUCTOR_ITERATIONS: a cleanup may bind a new value. */
#define SAL_TLS_CLEANUP_ROUNDS 4

typedef struct {
    bool used;
    BSL_SAL_ThreadLocalCleanup cleanup;
} SalTlsSlot;

typedef BOOLEAN(NTAPI *SalShutdownQuery)(void);

static SRWLOCK g_tlsSlotLock = SRWLOCK_INIT;
static SalTlsSlot g_tlsSlots[SAL_TLS_MAX_SLOTS];
static SalShutdownQuery g_shutdownInProgress = NULL;
static INIT_ONCE g_exitOnce = INIT_ONCE_STATIC_INIT;
static DWORD g_exitSlot = FLS_OUT_OF_INDEXES;
static LONG64 g_nextMarker = 0;

static void *SalNextMarker(void)
{
    return (void *)(uintptr_t)InterlockedIncrement64(&g_nextMarker);
}

static bool SalThreadHasPendingCleanup(void)
{
    bool pending = false;
    AcquireSRWLockShared(&g_tlsSlotLock);
    for (DWORD index = 0; index < SAL_TLS_MAX_SLOTS; index++) {
        if (!g_tlsSlots[index].used || g_tlsSlots[index].cleanup == NULL) {
            continue;
        }
        if (TlsGetValue(index) != NULL) {
            pending = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_tlsSlotLock);
    return pending;
}

static void NTAPI SalOnFlsNotify(void *marker)
{
    DWORD savedError = GetLastError();
    DWORD slot = g_exitSlot;
    /* At process shutdown, a terminated thread may still own a SAL lock.
     * Do not take locks or invoke user destructors from this notification. */
    if (slot == FLS_OUT_OF_INDEXES || marker == NULL || g_shutdownInProgress()) {
        SetLastError(savedError);
        return;
    }
    SetLastError(ERROR_SUCCESS);
    void *current = FlsGetValue(slot);
    DWORD readError = GetLastError();
    SetLastError(savedError);
    /* An untouched FLS slot on a fiber reads as NULL with
     * ERROR_INVALID_PARAMETER even though the index is valid. */
    if (readError != ERROR_SUCCESS && readError != ERROR_INVALID_PARAMETER) {
        return;
    }
    if (current != NULL) {
        /* DeleteFiber runs the deleted fiber's callback on the deleting fiber.
         * Only the exiting thread's current context may drain its TLS bindings. */
        if (current == marker) {
            SAL_ThreadLocalRunCleanups();
            SetLastError(savedError);
        }
        return;
    }
    if (!SalThreadHasPendingCleanup()) {
        SetLastError(savedError);
        return;
    }
    /* The host never armed its own FLS slot before a child fiber bound a value
     * that has a cleanup callback. Arm the current fiber with a fresh marker
     * and leave the TLS bindings untouched for the thread-exit notification. */
    if (FlsSetValue(slot, SalNextMarker()) == FALSE) {
        /* Preserve the binding; the external scheduler owns explicit cleanup. */
        SetLastError(savedError);
        return;
    }
    SetLastError(savedError);
}

static BOOL CALLBACK SalInitExitSlot(PINIT_ONCE once, PVOID param, PVOID *context)
{
    (void)once;
    (void)param;
    (void)context;
    /* Resolve once before installing the callback, never during teardown. */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) {
        return FALSE;
    }
    g_shutdownInProgress = (SalShutdownQuery)(void *)GetProcAddress(ntdll, "RtlDllShutdownInProgress");
    if (g_shutdownInProgress == NULL) {
        return FALSE;
    }
    g_exitSlot = FlsAlloc(SalOnFlsNotify);
    return g_exitSlot != FLS_OUT_OF_INDEXES;
}

static bool SalArmCleanupForCurrentFiber(void)
{
    if (!InitOnceExecuteOnce(&g_exitOnce, SalInitExitSlot, NULL, NULL)) {
        return false;
    }
    DWORD slot = g_exitSlot;
    if (slot == FLS_OUT_OF_INDEXES) {
        return false;
    }
    DWORD savedError = GetLastError();
    SetLastError(ERROR_SUCCESS);
    void *current = FlsGetValue(slot);
    DWORD readError = GetLastError();
    if (current != NULL) {
        SetLastError(savedError);
        return true;
    }
    if (readError != ERROR_SUCCESS && readError != ERROR_INVALID_PARAMETER) {
        SetLastError(savedError);
        return false;
    }
    BOOL armed = FlsSetValue(slot, SalNextMarker());
    SetLastError(savedError);
    return armed != FALSE;
}

int32_t SAL_ThreadLocalKeyCreate(BSL_SAL_ThreadLocalKey *key, BSL_SAL_ThreadLocalCleanup cleanup)
{
    DWORD index = TlsAlloc();
    if (index == TLS_OUT_OF_INDEXES) {
        return BSL_SAL_ERR_NO_MEMORY;
    }
    if (index >= SAL_TLS_MAX_SLOTS) {
        (void)TlsFree(index);
        return BSL_SAL_ERR_NO_MEMORY;
    }
    AcquireSRWLockExclusive(&g_tlsSlotLock);
    g_tlsSlots[index].used = true;
    g_tlsSlots[index].cleanup = cleanup;
    ReleaseSRWLockExclusive(&g_tlsSlotLock);
    *key = (BSL_SAL_ThreadLocalKey)index;
    return BSL_SUCCESS;
}

int32_t SAL_ThreadLocalKeyDelete(BSL_SAL_ThreadLocalKey key)
{
    if (key >= SAL_TLS_MAX_SLOTS) {
        return BSL_INVALID_ARG;
    }
    AcquireSRWLockExclusive(&g_tlsSlotLock);
    bool used = g_tlsSlots[key].used;
    g_tlsSlots[key].used = false;
    g_tlsSlots[key].cleanup = NULL;
    ReleaseSRWLockExclusive(&g_tlsSlotLock);
    if (!used || TlsFree((DWORD)key) == FALSE) {
        return BSL_INVALID_ARG;
    }
    return BSL_SUCCESS;
}

void *SAL_ThreadLocalGet(BSL_SAL_ThreadLocalKey key)
{
    if (key >= SAL_TLS_MAX_SLOTS) {
        return NULL;
    }
    AcquireSRWLockShared(&g_tlsSlotLock);
    void *value = g_tlsSlots[key].used ? TlsGetValue((DWORD)key) : NULL;
    ReleaseSRWLockShared(&g_tlsSlotLock);
    return value;
}

int32_t SAL_ThreadLocalSet(BSL_SAL_ThreadLocalKey key, void *value)
{
    if (key >= SAL_TLS_MAX_SLOTS) {
        return BSL_INVALID_ARG;
    }
    AcquireSRWLockShared(&g_tlsSlotLock);
    bool used = g_tlsSlots[key].used;
    bool needsCleanup = used && value != NULL && g_tlsSlots[key].cleanup != NULL;
    ReleaseSRWLockShared(&g_tlsSlotLock);
    if (needsCleanup && !SalArmCleanupForCurrentFiber()) {
        return BSL_SAL_ERR_NO_MEMORY;
    }
    AcquireSRWLockShared(&g_tlsSlotLock);
    used = g_tlsSlots[key].used;
    BOOL success = used && TlsSetValue((DWORD)key, value);
    DWORD error = success ? ERROR_SUCCESS : GetLastError();
    ReleaseSRWLockShared(&g_tlsSlotLock);
    if (!used || (!success && error == ERROR_INVALID_PARAMETER)) {
        return BSL_INVALID_ARG;
    }
    return success ? BSL_SUCCESS : BSL_SAL_ERR_NO_MEMORY;
}

/* A destructor may delete another key or change its value. Look up the next
 * binding only after the preceding destructor has returned. */
static bool SalThreadLocalCleanupPass(void)
{
    bool ran = false;
    AcquireSRWLockShared(&g_tlsSlotLock);
    for (DWORD index = 0; index < SAL_TLS_MAX_SLOTS; index++) {
        if (!g_tlsSlots[index].used || g_tlsSlots[index].cleanup == NULL) {
            continue;
        }
        void *value = TlsGetValue(index);
        if (value == NULL) {
            continue;
        }
        BSL_SAL_ThreadLocalCleanup cleanup = g_tlsSlots[index].cleanup;
        (void)TlsSetValue(index, NULL);
        ReleaseSRWLockShared(&g_tlsSlotLock);
        cleanup(value);
        ran = true;
        AcquireSRWLockShared(&g_tlsSlotLock);
    }
    ReleaseSRWLockShared(&g_tlsSlotLock);
    return ran;
}

void SAL_ThreadLocalRunCleanups(void)
{
    for (uint32_t round = 0; round < SAL_TLS_CLEANUP_ROUNDS; round++) {
        if (!SalThreadLocalCleanupPass()) {
            return;
        }
    }
    /* A later FLS notification must not start another four rounds for a
     * destructor that keeps rebinding a value on a SAL-created thread. */
    AcquireSRWLockShared(&g_tlsSlotLock);
    for (DWORD index = 0; index < SAL_TLS_MAX_SLOTS; index++) {
        if (g_tlsSlots[index].used && g_tlsSlots[index].cleanup != NULL && TlsGetValue(index) != NULL) {
            (void)TlsSetValue(index, NULL);
        }
    }
    ReleaseSRWLockShared(&g_tlsSlotLock);
}

static void NTAPI SalThreadLocalOnThreadEvent(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module;
    if (reason == DLL_PROCESS_DETACH && reserved == NULL) {
        /* A PE TLS callback can also receive NULL at process exit. Disarm cleanup before freeing the slot. */
        if (g_exitSlot != FLS_OUT_OF_INDEXES) {
            DWORD index = g_exitSlot;
            g_exitSlot = FLS_OUT_OF_INDEXES;
            (void)FlsFree(index);
        }
        for (DWORD index = 0; index < SAL_TLS_MAX_SLOTS; index++) {
            if (g_tlsSlots[index].used) {
                (void)TlsFree(index);
            }
        }
    }
}

/* Registers the function in the PE TLS callback array (.CRT$XLA .. .CRT$XLZ),
 * which the loader walks for every thread of an executable or a DLL. */
/* Some MinGW CRTs provide the PE TLS directory in a separate archive member.
 * A callback pointer alone does not pull it into the image. Keep a relocation
 * here so both shared and static consumers get the directory without having
 * to add linker flags to each final executable. */
extern const IMAGE_TLS_DIRECTORY _tls_used;
static const IMAGE_TLS_DIRECTORY *const g_salTlsDirectory __attribute__((used)) = &_tls_used;
static PIMAGE_TLS_CALLBACK g_salThreadLocalCallback __attribute__((section(".CRT$XLF"), used)) =
    SalThreadLocalOnThreadEvent;

#endif
