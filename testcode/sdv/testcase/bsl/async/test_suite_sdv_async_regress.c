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

/* INCLUDE_BASE test_suite_sdv_async */

/* BEGIN_HEADER */
/* macOS exposes <ucontext.h> only with _XOPEN_SOURCE; the late define is
 * scoped the same way as bsl/sal/src/posix/posix_coroutine.c and the test
 * build already carries -Wno-deprecated-declarations. */
#if defined(__APPLE__) && defined(__MACH__) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#ifdef _WIN32
/* The Windows coroutine backend is the fiber backend: it takes its stacks from
 * CreateFiberEx and switches with SwitchToFiber, and never calls mmap or
 * swapcontext. The scenarios that count, fail or order those calls therefore
 * have nothing to observe here, and fork() is not available to isolate them.
 * Only the scenarios written against the public BSL_ASYNC / allocator
 * interfaces are driven on this platform (see the case below). */
#include <io.h>
#include <process.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
/* Pin the interposed wrapper to the plain "mmap" symbol: with
 * _FILE_OFFSET_BITS=64, newer glibc redirects mmap to mmap64 through an asm
 * label on its declaration, which renames the stub wrapper generated below
 * and silently breaks the interposition (the library keeps calling plain
 * mmap). macOS is unaffected (no mmap64 redirect) and its SDK declaration
 * already carries __DARWIN_ALIAS, which an explicit asm label would
 * conflict with. */
#if !defined(__APPLE__)
extern void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset) __asm__("mmap");
#endif
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include "stub_utils.h"
#endif

#define CHECK_REGRESS(expr)                                               \
    do {                                                                  \
        if (!(expr)) {                                                    \
            fprintf(stderr, "Regression line %d: %s\n", __LINE__, #expr); \
            return 1;                                                     \
        }                                                                 \
    } while (0)

#ifndef _WIN32
STUB_DEFINE_RET2(int32_t, BSL_SAL_ThreadRunOnce, BSL_SAL_OnceControl *, BSL_SAL_ThreadInitRoutine);

typedef void (*KeyCleanup)(void *);
STUB_DEFINE_RET2(int, pthread_key_create, pthread_key_t *, KeyCleanup);
STUB_DEFINE_RET1(int, pthread_key_delete, pthread_key_t);
/* pthread_setspecific is written out instead of STUB_DEFINE_RET2: glibc 2.39
 * declares it with __attr_access_none(2), and combined with GCC 13's
 * -Wmaybe-uninitialized that falsely flags the parameter passed through to
 * the indirect calls. Copying the parameter first keeps the same wrapper
 * behavior without the false positive. */
typedef int (*real_pthread_setspecific_func_t)(pthread_key_t, const void *);
typedef struct {
    const char *stub_target_symbol;
    int (*stub_impl)(pthread_key_t, const void *);
    real_pthread_setspecific_func_t real_impl;
} pthread_setspecific_Stub;
pthread_setspecific_Stub pthread_setspecific_stub = {
    .stub_target_symbol = "pthread_setspecific",
    .stub_impl = NULL,
};
static real_pthread_setspecific_func_t get_real_pthread_setspecific(void)
{
    if (pthread_setspecific_stub.real_impl == NULL) {
        pthread_setspecific_stub.real_impl = (real_pthread_setspecific_func_t)dlsym(RTLD_NEXT, "pthread_setspecific");
    }
    return pthread_setspecific_stub.real_impl;
}
void pthread_setspecific_restore(void)
{
    pthread_setspecific_stub.stub_impl = NULL;
}
int pthread_setspecific(pthread_key_t arg0, const void *arg1)
{
    const void *value = arg1;
    if (pthread_setspecific_stub.stub_impl != NULL) {
        return pthread_setspecific_stub.stub_impl(arg0, value);
    }
    real_pthread_setspecific_func_t real_func = get_real_pthread_setspecific();
    if (real_func != NULL) {
        return real_func(arg0, value);
    }
    int default_ret = {0};
    return default_ret;
}
STUB_DEFINE_RET2(int, swapcontext, ucontext_t *, const ucontext_t *);
STUB_DEFINE_RET6(void *, mmap, void *, size_t, int, int, int, off_t);
STUB_DEFINE_RET2(int, munmap, void *, size_t);

static int g_failSwitch;
static int g_failSetAt;
static int g_entryCalls;
static int g_deleteCalls;
static int g_liveMaps;

static int FailSwitch(ucontext_t *from, const ucontext_t *to)
{
    if (g_failSwitch > 0) {
        g_failSwitch--;
        errno = EFAULT;
        return -1;
    }
    return get_real_swapcontext()(from, to);
}

static int FailKeyCreate(pthread_key_t *key, KeyCleanup cleanup)
{
    (void)key;
    (void)cleanup;
    return EAGAIN;
}

static int CountKeyDelete(pthread_key_t key)
{
    int ret = get_real_pthread_key_delete()(key);
    if (ret == 0) {
        g_deleteCalls++;
    }
    return ret;
}

static int FailSetSpecific(pthread_key_t key, const void *value)
{
    if (--g_failSetAt == 0) {
        STUB_RESTORE(pthread_setspecific);
        return ENOMEM;
    }
    return get_real_pthread_setspecific()(key, value);
}

static void *CountMap(void *addr, size_t len, int prot, int flags, int fd, off_t offset)
{
    void *map = get_real_mmap()(addr, len, prot, flags, fd, offset);
    if (map != MAP_FAILED) {
        g_liveMaps++;
    }
    return map;
}

static void *FailMap(void *addr, size_t len, int prot, int flags, int fd, off_t offset)
{
    (void)addr;
    (void)len;
    (void)prot;
    (void)flags;
    (void)fd;
    (void)offset;
    errno = ENOMEM;
    return MAP_FAILED;
}

static int CountUnmap(void *addr, size_t len)
{
    int ret = get_real_munmap()(addr, len);
    if (ret == 0) {
        g_liveMaps--;
    }
    return ret;
}

static int32_t FinishWithSwitchFailure(void *arg)
{
    (void)arg;
    if (++g_entryCalls == 1) {
        g_failSwitch = 2;
    }
    return JOB_SYNC_RET;
}

static int CheckFinish(void)
{
    BSL_ASYNC_Task *task = NULL;
    int32_t result = -1;
    BSL_ASYNC_TaskParam param = {NULL, FinishWithSwitchFailure, NULL, 0};
    STUB_REPLACE(swapcontext, FailSwitch);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(task == NULL && result == JOB_SYNC_RET && g_entryCalls == 1);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(g_entryCalls == 2);
    BSL_ASYNC_CleanupThread();
    return 0;
}

static int CheckPrivateKey(void)
{
    pthread_key_t foreign;
    int marker = 0;
    CHECK_REGRESS(pthread_key_create(&foreign, NULL) == 0);
    CHECK_REGRESS(pthread_setspecific(foreign, &marker) == 0);
    BSL_ERR_ClearError();
    STUB_REPLACE(pthread_key_create, FailKeyCreate);
    /* The execution-domain key is the only pthread key the core owns
     * (backends keep no private TLS slot). */
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(pthread_getspecific(foreign) == &marker);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    STUB_RESTORE(pthread_key_create);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 1, 0) == BSL_SUCCESS);
    CHECK_REGRESS(pthread_getspecific(foreign) == &marker);
    BSL_ASYNC_CleanupThread();
    CHECK_REGRESS(pthread_getspecific(foreign) == &marker);
    CHECK_REGRESS(pthread_key_delete(foreign) == 0);
    return 0;
}
#endif /* !_WIN32 */

/* Shared by the scenarios that run on every backend. */
static int g_cleanupCalls;

static void CleanupSource(BSL_ASYNC_NotifyCtx *ctx, const void *key, BSL_ASYNC_NotifyHandle handle, void *data)
{
    (void)ctx;
    (void)key;
    (void)handle;
    (void)data;
    g_cleanupCalls++;
}

static int CheckClear(void)
{
    BSL_ASYNC_NotifyCtx *ctx = BSL_ASYNC_NotifyCtxNew();
    BSL_ASYNC_Task *task = NULL;
    SrcJobArgs args = {0};
    ArgRef argsRef = {&args};
    BSL_ASYNC_TaskParam param = {ctx, jobSources, &argsRef, sizeof(argsRef)};
    BSL_ASYNC_NotifyHandle handle = 99;
    BSL_ASYNC_NotifyHandle deleted = 0;
    BSL_ASYNC_NotifyHandleList add = {NULL, 0, 0};
    BSL_ASYNC_NotifyHandleList del = {&deleted, 1, 0};
    int32_t result = -1;
    int key;
    CHECK_REGRESS(ctx != NULL);
    args.opCount = 8;
    args.ops[0] = SRC_OP_SET;
    args.values[0] = (SrcValue){&key, 11, NULL, CleanupSource};
    args.ops[1] = SRC_OP_PAUSE;
    args.ops[2] = SRC_OP_SET;
    args.values[2] = (SrcValue){&key, 22, NULL, CleanupSource};
    args.ops[3] = SRC_OP_CLEAR;
    args.values[3].key = &key;
    args.ops[4] = SRC_OP_CLEAR;
    args.values[4].key = &key;
    args.ops[5] = SRC_OP_PAUSE;
    args.ops[6] = SRC_OP_SNAPSHOT;
    args.ops[7] = SRC_OP_PAUSE;
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_PAUSE);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, NULL) == BSL_ASYNC_PAUSE);
    CHECK_REGRESS(args.rets[2] == 0 && args.rets[3] == 0 && args.rets[4] == 0);
    CHECK_REGRESS(BSL_ASYNC_NotifyCtxGetNotifySource(ctx, &key, &handle, NULL) == BSL_ASYNC_ERR_NOT_FOUND);
    CHECK_REGRESS(handle == 99 && g_cleanupCalls == 1);
    CHECK_REGRESS(BSL_ASYNC_NotifyCtxGetChangedNotifySources(ctx, &add, &del) == BSL_SUCCESS);
    CHECK_REGRESS(add.numHandles == 0 && del.numHandles == 1 && deleted == 11);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, NULL) == BSL_ASYNC_PAUSE);
    CHECK_REGRESS(g_cleanupCalls == 2 && args.allCount == 0);
    CHECK_REGRESS(BSL_ASYNC_NotifyCtxGetChangedNotifySources(ctx, &add, &del) == BSL_SUCCESS);
    CHECK_REGRESS(add.numHandles == 0 && del.numHandles == 0);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, NULL) == BSL_ASYNC_FINISH);
    BSL_ASYNC_NotifyCtxFree(ctx);
    CHECK_REGRESS(g_cleanupCalls == 2);
    BSL_ASYNC_CleanupThread();
    return 0;
}

static int32_t ResumeInsideTask(void *arg)
{
    BSL_ASYNC_Task **other = arg;
    BSL_ASYNC_Task *savedOther = *other;
    BSL_ASYNC_Task *self = BSL_ASYNC_GetCurrentTask();
    int32_t result = 99;
    CHECK_REGRESS(BSL_ASYNC_StartTask(other, &result, NULL) == BSL_ASYNC_ERR);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_ASYNC_ERR_STATE_CONFLICT);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    CHECK_REGRESS(result == 99 && *other == savedOther && BSL_ASYNC_GetCurrentTask() == self);
    CHECK_REGRESS(BSL_ASYNC_PauseTask() == BSL_SUCCESS);
    return JOB_SYNC_RET;
}

static int CheckNestedResume(void)
{
    BSL_ASYNC_Task *first = NULL;
    BSL_ASYNC_Task *second = NULL;
    int32_t result = -1;
    BSL_ASYNC_TaskParam param = {NULL, jobPauseOnce, NULL, 0};
    CHECK_REGRESS(BSL_ASYNC_StartTask(&first, &result, &param) == BSL_ASYNC_PAUSE);
    param.func = ResumeInsideTask;
    param.args = &first;
    param.argsSize = sizeof(first);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&second, &result, &param) == BSL_ASYNC_PAUSE);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&first, &result, NULL) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(result == JOB_SYNC_RET);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&second, &result, NULL) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(result == JOB_SYNC_RET);
    BSL_ASYNC_CleanupThread();
    return 0;
}

#ifndef _WIN32
static void *ExitWithTask(void *arg)
{
    int32_t result = BSL_ASYNC_InitThread(1, 1, 0);
    if (result == BSL_SUCCESS && arg != NULL) {
        BSL_ASYNC_Task *task = NULL;
        BSL_ASYNC_TaskParam param = {NULL, jobPauseOnce, NULL, 0};
        result = BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_PAUSE ? BSL_SUCCESS : BSL_INVALID_ARG;
    }
    return (void *)(intptr_t)result;
}

static int CheckExit(int paused)
{
    pthread_key_t occupied;
    pthread_t worker;
    void *result = NULL;
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SUCCESS);
    BSL_ASYNC_CleanupThread();
    CHECK_REGRESS(pthread_key_create(&occupied, NULL) == 0);
    STUB_REPLACE(mmap, CountMap);
    STUB_REPLACE(munmap, CountUnmap);
    CHECK_REGRESS(pthread_create(&worker, NULL, ExitWithTask, paused ? &worker : NULL) == 0);
    CHECK_REGRESS(pthread_join(worker, &result) == 0 && result == NULL);
    /* The paused variant leaves one outstanding task: it is abandoned at
     * thread exit (not reclaimed), so its coroutine stack stays
     * mapped; the non-paused variant destroys its idle task. */
    CHECK_REGRESS(g_liveMaps == (paused ? 1 : 0));
    CHECK_REGRESS(pthread_key_delete(occupied) == 0);
    return 0;
}

static BSL_SAL_OnceControl *g_failedOnceControl;

static int32_t FailAsyncOnce(BSL_SAL_OnceControl *control, BSL_SAL_ThreadInitRoutine init)
{
    if (g_failedOnceControl == NULL) {
        g_failedOnceControl = control;
    }
    if (control == g_failedOnceControl) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    return get_real_BSL_SAL_ThreadRunOnce()(control, init);
}

static int CheckOnceFailure(void)
{
    int32_t retryExpected = ASYNC_BACKEND_READY() ? BSL_SUCCESS : BSL_ASYNC_ERR_STATE_CONFLICT;
    CHECK_REGRESS(BSL_ASYNC_InitThread(0, 1, 0) == BSL_INVALID_ARG);
    BSL_ERR_ClearError();
    STUB_REPLACE(BSL_SAL_ThreadRunOnce, FailAsyncOnce);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SAL_ERR_NO_MEMORY);
    STUB_RESTORE(BSL_SAL_ThreadRunOnce);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    /* Without a backend the retry still cannot establish a domain: the host
     * context is a backend object. */
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == retryExpected);
    BSL_ASYNC_CleanupThread();
    return 0;
}
#endif /* !_WIN32 */

static int CheckLockFailure(void)
{
    CHECK_REGRESS(BSL_ASYNC_InitThread(0, 1, 0) == BSL_INVALID_ARG);
    BSL_ERR_ClearError();
    InjectArm(0);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SAL_ERR_NO_MEMORY);
    InjectDisarm();
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    InjectArm(-1);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(g_allocCount == 0);
    InjectDisarm();
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    CHECK_REGRESS(BSL_ASYNC_GetCurrentTask() == NULL);
    BSL_ASYNC_CleanupThread();
    return 0;
}

#ifndef _WIN32
static int CheckReinit(void)
{
    BSL_ASYNC_Task *task = NULL;
    int32_t result = 99;
    BSL_ASYNC_TaskParam param = {NULL, jobSync, NULL, 0};
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SUCCESS);
    STUB_REPLACE(pthread_key_delete, CountKeyDelete);
    STUB_REPLACE(mmap, CountMap);
    STUB_REPLACE(munmap, CountUnmap);
    /* Scale up in place: the key is never retired, the slot never rebound. */
    CHECK_REGRESS(BSL_ASYNC_InitThread(2, 2, 0) == BSL_SUCCESS);
    CHECK_REGRESS(g_deleteCalls == 0 && g_liveMaps == 2);
    BSL_ERR_ClearError();
    InjectArm(2);
    /* A mid-way failed scale-up rolls the pool back and keeps the domain:
     * the key survives together with the thread's reservation. */
    CHECK_REGRESS(BSL_ASYNC_InitThread(4, 4, 0) == BSL_MALLOC_FAIL);
    InjectDisarm();
    CHECK_REGRESS(g_deleteCalls == 0 && g_liveMaps == 2);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_MALLOC_FAIL);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    /* The restored pool still schedules with its previous limit. */
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(result == JOB_SYNC_RET);
    CHECK_REGRESS(BSL_ASYNC_InitThread(4, 4, 0) == BSL_SUCCESS);
    CHECK_REGRESS(g_liveMaps == 4);
    /* Scale down: the idle surplus is released back to the backend. */
    CHECK_REGRESS(BSL_ASYNC_InitThread(2, 2, 0) == BSL_SUCCESS);
    CHECK_REGRESS(g_liveMaps == 2);
    STUB_RESTORE(mmap);
    STUB_RESTORE(munmap);
    BSL_ASYNC_CleanupThread();
    CHECK_REGRESS(g_deleteCalls == 1);
    return 0;
}


static int CheckInitError(int mode)
{
    int32_t expected = mode == 0 ? BSL_INVALID_ARG : BSL_SAL_ERR_NO_MEMORY;
    if (mode == 1) {
        STUB_REPLACE(pthread_key_create, FailKeyCreate);
    } else if (mode == 2) {
        STUB_REPLACE(mmap, FailMap);
    } else if (mode == 3) {
        g_failSetAt = 1;
        STUB_REPLACE(pthread_setspecific, FailSetSpecific);
    }
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 1, mode == 0 ? 1 : 0) == expected);
    STUB_RESTORE(pthread_key_create);
    STUB_RESTORE(mmap);
    STUB_RESTORE(pthread_setspecific);
    CHECK_REGRESS(BSL_ERR_GetLastError() == expected);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 1, 0) == BSL_SUCCESS);
    BSL_ASYNC_CleanupThread();
    return 0;
}

static int g_setSpecificCalls;

static int CountSetSpecific(pthread_key_t key, const void *value)
{
    g_setSpecificCalls++;
    return get_real_pthread_setspecific()(key, value);
}

/* Re-entry resizes the pool without touching the thread local slot: neither
 * the clear nor the rebind of a rebuild happens, so a failure between them
 * cannot drop the domain. The first-initialization binding failure stays
 * covered by CheckInitError(3). */
static int CheckReinitKeepsSlot(void)
{
    BSL_ASYNC_Task *task = NULL;
    int32_t result = 99;
    BSL_ASYNC_TaskParam param = {NULL, jobSync, NULL, 0};
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SUCCESS);
    g_setSpecificCalls = 0;
    STUB_REPLACE(pthread_setspecific, CountSetSpecific);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 1, 0) == BSL_SUCCESS);
    CHECK_REGRESS(g_setSpecificCalls == 0);
    STUB_RESTORE(pthread_setspecific);
    /* The domain kept alive by the untouched slot still schedules. */
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_FINISH);
    CHECK_REGRESS(result == JOB_SYNC_RET);
    BSL_ASYNC_CleanupThread();
    return 0;
}

static void *ConcurrentInit(void *arg)
{
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        if (BSL_ASYNC_InitThread(1, 0, 0) != BSL_SUCCESS || BSL_ASYNC_GetCurrentTask() != NULL) {
            return (void *)(uintptr_t)1;
        }
        BSL_ASYNC_CleanupThread();
        if (BSL_ASYNC_GetCurrentTask() != NULL) {
            return (void *)(uintptr_t)2;
        }
    }
    return NULL;
}

static int CheckConcurrent(void)
{
    pthread_t workers[4];
    void *result;
    for (int i = 0; i < 4; i++) {
        CHECK_REGRESS(pthread_create(&workers[i], NULL, ConcurrentInit, NULL) == 0);
    }
    for (int i = 0; i < 4; i++) {
        CHECK_REGRESS(pthread_join(workers[i], &result) == 0 && result == NULL);
    }
    return 0;
}
#endif /* !_WIN32 */

static int CheckTaskAllocation(void)
{
    BSL_ASYNC_Task *task = NULL;
    int32_t result = 99;
    BSL_ASYNC_TaskParam param = {NULL, jobSync, NULL, 0};
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SUCCESS);
    InjectArm(0);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_ERR);
    InjectDisarm();
    CHECK_REGRESS(task == NULL && result == 99);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_MALLOC_FAIL);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    CHECK_REGRESS(BSL_ASYNC_StartTask(&task, &result, &param) == BSL_ASYNC_FINISH);
    BSL_ASYNC_CleanupThread();
    return 0;
}
/* END_HEADER */

#ifdef _WIN32
/* Windows has no fork(). The POSIX build runs every scenario in a forked child
 * so that each one starts from a process that has never initialised the async
 * framework: the process lock is created once per process, and scenario 8 can
 * only observe its allocation failure while that first creation is still
 * ahead. The same isolation is kept here by re-executing this program with the
 * scenario number in the environment: the child runs that one scenario before
 * the test framework starts and reports the outcome as its exit code. */
#define REGRESS_SCENARIO_ENV "SDV_ASYNC_REGRESS_SCENARIO"

/* Scenario 17 (run-once failure). The POSIX build interposes the
 * BSL_SAL_ThreadRunOnce symbol of the test executable; a definition in the
 * executable never intercepts the call the library makes from inside its DLL,
 * so the failure is injected here through the callback the dispatch layer of
 * that function consults first, which the library call does go through. */
static BSL_SAL_OnceControl *g_failedOnceControl;

static int32_t FailAsyncOnce(BSL_SAL_OnceControl *control, BSL_SAL_ThreadInitRoutine init)
{
    if (g_failedOnceControl == NULL) {
        g_failedOnceControl = control;
    }
    if (control == g_failedOnceControl) {
        return BSL_SAL_ERR_UNKNOWN;
    }
    /* The async module guards one object only (the process lock), so a control
     * other than the failed one does not occur; running the routine directly is
     * what a first run-once call does for it. */
    init();
    return BSL_SUCCESS;
}

static int CheckOnceFailure(void)
{
    /* The fiber backend is available, so the retry establishes the domain. */
    const int32_t retryExpected = BSL_SUCCESS;
    CHECK_REGRESS(BSL_ASYNC_InitThread(0, 1, 0) == BSL_INVALID_ARG);
    BSL_ERR_ClearError();
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, (void *)FailAsyncOnce);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == BSL_SAL_ERR_NO_MEMORY);
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_THREAD_RUN_ONCE_CB_FUNC, NULL);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SAL_ERR_NO_MEMORY);
    CHECK_REGRESS(BSL_ERR_GetLastError() == BSL_SUCCESS);
    CHECK_REGRESS(BSL_ASYNC_InitThread(1, 0, 0) == retryExpected);
    BSL_ASYNC_CleanupThread();
    return 0;
}

static int RegressRunScenario(int scenario)
{
    int result = 1;
    switch (scenario) {
        case 5:
            result = CheckClear();
            break;
        case 6:
            result = CheckNestedResume();
            break;
        case 8:
            result = CheckLockFailure();
            break;
        case 10:
            result = CheckTaskAllocation();
            break;
        case 17:
            result = CheckOnceFailure();
            break;
        default:
            break;
    }
    return result;
}

/* Runs before main(): a child started by RegressRunInChild never reaches the test framework. */
__attribute__((constructor)) static void RegressChildMain(void)
{
    const char *text = getenv(REGRESS_SCENARIO_ENV);
    char *end = NULL;
    /* Only the child sees the variable: the parent sets it for the child alone and
     * unsets it in its own environment right away. */
    if (text == NULL || text[0] == '\0') {
        return;
    }
    long scenario = strtol(text, &end, 10);
    if (end == NULL || *end != '\0' || scenario < 0 || scenario > 255) {
        _exit(1);
    }
    BSL_ERR_ClearError();
    _exit(RegressRunScenario((int)scenario));
}

/* Runs one scenario in a fresh copy of this program. Returns its exit code, or
 * -1 when the child could not be started or waited for. */
static int RegressRunInChild(int scenario)
{
    int result = -1;
    char exePath[MAX_PATH] = {0};
    char *envBlock = NULL;
    LPCH parentEnv = NULL;
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    DWORD exitCode = STILL_ACTIVE;
    DWORD exeLen = GetModuleFileNameA(NULL, exePath, (DWORD)sizeof(exePath));
    if (exeLen == 0 || exeLen >= (DWORD)sizeof(exePath)) {
        return -1;
    }
    /* The child needs the whole environment of this process (PATH above all, to
     * find the DLLs) plus the one variable that tells it which scenario to run.
     * An environment block is a sequence of NUL-terminated strings closed by a
     * second NUL. */
    parentEnv = GetEnvironmentStringsA();
    if (parentEnv == NULL) {
        return -1;
    }
    size_t parentLen = 0;
    while (parentEnv[parentLen] != '\0' || parentEnv[parentLen + 1] != '\0') {
        parentLen++;
    }
    parentLen += 1; /* the terminating NUL of the last string */
    size_t blockLen = parentLen + sizeof(REGRESS_SCENARIO_ENV) + 4 + 2;
    envBlock = (char *)malloc(blockLen);
    if (envBlock == NULL) {
        goto EXIT;
    }
    (void)memcpy(envBlock, parentEnv, parentLen);
    int n = snprintf(envBlock + parentLen, blockLen - parentLen, REGRESS_SCENARIO_ENV "=%d", scenario);
    if (n <= 0 || (size_t)n >= blockLen - parentLen - 1) {
        goto EXIT;
    }
    envBlock[parentLen + n + 1] = '\0';

    (void)memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    (void)memset(&process, 0, sizeof(process));
    if (!CreateProcessA(exePath, NULL, NULL, NULL, FALSE, 0U, envBlock, NULL, &startup, &process)) {
        goto EXIT;
    }
    (void)CloseHandle(process.hThread);
    if (WaitForSingleObject(process.hProcess, 60000) != WAIT_OBJECT_0) {
        (void)TerminateProcess(process.hProcess, (UINT)-1);
        (void)WaitForSingleObject(process.hProcess, 5000);
        (void)CloseHandle(process.hProcess);
        goto EXIT;
    }
    if (!GetExitCodeProcess(process.hProcess, &exitCode)) {
        (void)CloseHandle(process.hProcess);
        goto EXIT;
    }
    (void)CloseHandle(process.hProcess);
    result = (int)exitCode;
EXIT:
    free(envBlock);
    if (parentEnv != NULL) {
        FreeEnvironmentStringsA(parentEnv);
    }
    return result;
}
#endif

/**
 * @test SDV_BSL_ASYNC_REGRESS_FUNC_TC001
 * @precon POSIX coroutine backend
 * @brief Inject scheduling and initialization failures in fresh child processes;
 *        verify retry, ownership, error-stack and resource reclamation contracts.
 * @expect Each scenario preserves outputs on failure and releases its resources.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_REGRESS_FUNC_TC001(int scenario)
{
#ifdef _WIN32
    /* Scenarios 5, 6, 8, 10 and 17 are written against the public BSL_ASYNC,
     * allocator and SAL callback interfaces and are driven in a child process
     * each. Every other scenario observes mmap, swapcontext or the pthread key
     * calls of the ucontext backend, which the fiber backend never makes, so
     * there is nothing for them to check. */
    int result = 1;
    switch (scenario) {
        case 5:
        case 6:
        case 8:
        case 10:
        case 17:
            break;
        default:
            SKIP_TEST();
            return;
    }
    result = RegressRunInChild(scenario);
    ASSERT_TRUE(result == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#else
    pid_t child;
    int status = 0;
    int result = 1;
    /* Scenarios 8 (process-lock allocation failure) and 17 (run-once
     * failure) exercise failure paths that exist without a backend; every
     * other scenario needs a working execution domain. */
    if (!ASYNC_BACKEND_READY() && scenario != 8 && scenario != 17) {
        SKIP_TEST();
    }
    /* Resolve interposed libc symbols before concurrent calls. */
    (void)get_real_BSL_SAL_ThreadRunOnce();
    (void)get_real_pthread_key_create();
    (void)get_real_pthread_key_delete();
    (void)get_real_pthread_setspecific();
    (void)get_real_swapcontext();
    (void)get_real_mmap();
    (void)get_real_munmap();
    child = fork();
    if (child == 0) {
        BSL_ERR_ClearError();
        switch (scenario) {
            case 1:
                result = CheckFinish();
                break;
            case 2:
                result = CheckPrivateKey();
                break;
            case 3:
                result = CheckConcurrent();
                break;
            case 5:
                result = CheckClear();
                break;
            case 6:
                result = CheckNestedResume();
                break;
            case 7:
                result = CheckExit(0);
                break;
            case 8:
                result = CheckLockFailure();
                break;
            case 9:
                result = CheckReinit();
                break;
            case 10:
                result = CheckTaskAllocation();
                break;
            case 11:
                result = CheckInitError(0);
                break;
            case 12:
                result = CheckInitError(1);
                break;
            case 13:
                result = CheckInitError(2);
                break;
            case 14:
                result = CheckInitError(3);
                break;
            case 15:
                result = CheckExit(1);
                break;
            case 16:
                result = CheckReinitKeepsSlot();
                break;
            case 17:
                result = CheckOnceFailure();
                break;
            default:
                break;
        }
        _exit(result);
    }
    ASSERT_TRUE(child > 0);
    ASSERT_TRUE(waitpid(child, &status, 0) == child);
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(WEXITSTATUS(status), 0);
EXIT:
    return;
#endif
}
/* END_CASE */
