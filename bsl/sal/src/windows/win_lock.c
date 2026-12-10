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
#ifdef HITLS_BSL_SAL_WINDOWS

#include <stdbool.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <process.h>
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_lockimpl.h"
#include "sal_threadlocalimpl.h"

/* BSL_SAL_OnceControl in bsl_sal.h must stay layout-compatible with INIT_ONCE. */
typedef char SalOnceControlSizeCheck[(sizeof(BSL_SAL_OnceControl) == sizeof(INIT_ONCE)) ? 1 : -1];

#ifdef HITLS_BSL_SAL_LOCK
/* SRWLOCK is released differently in shared and exclusive mode, but SAL_RwUnlock is
 * mode-agnostic. The flag is only written while the lock is held exclusively, so a
 * thread that holds the lock in shared mode always reads false. */
typedef struct {
    SRWLOCK rwlock;
    bool exclusive;
} BslOsalRWLock;

int32_t SAL_RwLockNew(BSL_SAL_ThreadLockHandle *lock)
{
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    BslOsalRWLock *newLock = (BslOsalRWLock *)BSL_SAL_Calloc(1, sizeof(BslOsalRWLock));
    if (newLock == NULL) {
        return BSL_MALLOC_FAIL;
    }

    InitializeSRWLock(&newLock->rwlock);
    newLock->exclusive = false;
    *lock = newLock;
    return BSL_SUCCESS;
}

int32_t SAL_RwReadLock(BSL_SAL_ThreadLockHandle rwLock)
{
    BslOsalRWLock *lock = (BslOsalRWLock *)rwLock;
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    AcquireSRWLockShared(&lock->rwlock);
    return BSL_SUCCESS;
}

int32_t SAL_RwWriteLock(BSL_SAL_ThreadLockHandle rwLock)
{
    BslOsalRWLock *lock = (BslOsalRWLock *)rwLock;
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    AcquireSRWLockExclusive(&lock->rwlock);
    lock->exclusive = true;
    return BSL_SUCCESS;
}

int32_t SAL_RwUnlock(BSL_SAL_ThreadLockHandle rwLock)
{
    BslOsalRWLock *lock = (BslOsalRWLock *)rwLock;
    if (lock == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }

    if (lock->exclusive) {
        lock->exclusive = false;
        ReleaseSRWLockExclusive(&lock->rwlock);
    } else {
        ReleaseSRWLockShared(&lock->rwlock);
    }
    return BSL_SUCCESS;
}

void SAL_RwLockFree(BSL_SAL_ThreadLockHandle rwLock)
{
    BslOsalRWLock *lock = (BslOsalRWLock *)rwLock;
    if (lock != NULL) {
        /* SRWLOCK does not need explicit destruction. */
        BSL_SAL_FREE(lock);
    }
}
#endif

/* InitOnceExecuteOnce passes a context pointer, the SAL routine takes none. */
static BOOL CALLBACK SalRunOnceTrampoline(PINIT_ONCE initOnce, PVOID parameter, PVOID *context)
{
    (void)initOnce;
    (void)context;
    ((BSL_SAL_ThreadInitRoutine)parameter)();
    return TRUE;
}

int32_t SAL_RunOnce(BSL_SAL_OnceControl *onceControl, BSL_SAL_ThreadInitRoutine initFunc)
{
    if (onceControl == NULL || initFunc == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }

    if (InitOnceExecuteOnce((PINIT_ONCE)onceControl, SalRunOnceTrampoline, (PVOID)initFunc, NULL) == FALSE) {
        return BSL_SAL_ERR_UNKNOWN;
    }

    return BSL_SUCCESS;
}

#ifdef HITLS_BSL_SAL_THREAD
uint64_t SAL_GetThreadId(void)
{
    return (uint64_t)GetCurrentThreadId();
}

/* Adapts the POSIX-style void *(*)(void *) entry point to the CRT thread signature. */
typedef struct {
    void *(*startFunc)(void *);
    void *arg;
} BslOsalThreadParam;

static unsigned __stdcall SalThreadTrampoline(void *param)
{
    BslOsalThreadParam *threadParam = (BslOsalThreadParam *)param;
    void *(*startFunc)(void *) = threadParam->startFunc;
    void *arg = threadParam->arg;
    BSL_SAL_FREE(threadParam);
    (void)startFunc(arg);
#ifdef HITLS_BSL_ASYNC
    /* Normal SAL threads can run destructors before entering the loader lock. */
    SAL_ThreadLocalRunCleanups();
#endif
    return 0;
}

int32_t SAL_ThreadCreate(BSL_SAL_ThreadId *thread, void *(*startFunc)(void *), void *arg)
{
    if (thread == NULL || startFunc == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    BslOsalThreadParam *threadParam = (BslOsalThreadParam *)BSL_SAL_Malloc(sizeof(BslOsalThreadParam));
    if (threadParam == NULL) {
        return BSL_MALLOC_FAIL;
    }
    threadParam->startFunc = startFunc;
    threadParam->arg = arg;
    /* _beginthreadex (not CreateThread) so that the CRT per-thread state is set up and released. */
    uintptr_t handle = _beginthreadex(NULL, 0, SalThreadTrampoline, threadParam, 0, NULL);
    if (handle == 0) {
        BSL_SAL_FREE(threadParam);
        return BSL_SAL_ERR_UNKNOWN;
    }
    *thread = (BSL_SAL_ThreadId)handle;
    return BSL_SUCCESS;
}

void SAL_ThreadClose(BSL_SAL_ThreadId thread)
{
    if (thread == NULL) {
        return;
    }
    HANDLE handle = (HANDLE)thread;
    DWORD state = WaitForSingleObject(handle, 0);
    if (state == WAIT_TIMEOUT) {
        /* A terminated thread's ID can already have been reused. */
        DWORD id = GetThreadId(handle);
        if (id == 0 || id == GetCurrentThreadId()) {
            return;
        }
        state = WaitForSingleObject(handle, INFINITE);
    }
    if (state == WAIT_OBJECT_0) {
        (void)CloseHandle(handle);
    }
}

int32_t SAL_CreateCondVar(BSL_SAL_CondVar *condVar)
{
    if (condVar == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    CONDITION_VARIABLE *cond = (CONDITION_VARIABLE *)BSL_SAL_Malloc(sizeof(CONDITION_VARIABLE));
    if (cond == NULL) {
        return BSL_MALLOC_FAIL;
    }
    InitializeConditionVariable(cond);
    *condVar = cond;
    return BSL_SUCCESS;
}

int32_t SAL_CondSignal(BSL_SAL_CondVar condVar)
{
    if (condVar == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    WakeConditionVariable((CONDITION_VARIABLE *)condVar);
    return BSL_SUCCESS;
}

int32_t SAL_CondTimedwaitMs(BSL_SAL_Mutex condMutex, BSL_SAL_CondVar condVar, int32_t timeout)
{
    /* On Windows, BSL_SAL_Mutex points to an initialized CRITICAL_SECTION, the
     * counterpart of the pthread_mutex_t expected by the POSIX backend. */
    if (condMutex == NULL || condVar == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    /* A deadline in the past times out at once on POSIX; a negative DWORD would wait almost forever. */
    DWORD waitMs = (timeout < 0) ? 0 : (DWORD)timeout;
    CRITICAL_SECTION *mutex = (CRITICAL_SECTION *)condMutex;
    EnterCriticalSection(mutex);
    BOOL ret = SleepConditionVariableCS((CONDITION_VARIABLE *)condVar, mutex, waitMs);
    LeaveCriticalSection(mutex);
    if (ret == FALSE) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return BSL_SUCCESS;
}

int32_t SAL_DeleteCondVar(BSL_SAL_CondVar condVar)
{
    if (condVar == NULL) {
        return BSL_SAL_ERR_BAD_PARAM;
    }
    /* CONDITION_VARIABLE does not need explicit destruction. */
    BSL_SAL_FREE(condVar);
    return BSL_SUCCESS;
}
#endif

#ifdef HITLS_BSL_SAL_PID
int32_t SAL_GetPid(void)
{
    return (int32_t)GetCurrentProcessId();
}
#endif

#endif /* HITLS_BSL_SAL_WINDOWS */
