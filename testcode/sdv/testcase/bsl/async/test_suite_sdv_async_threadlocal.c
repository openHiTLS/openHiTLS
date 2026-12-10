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
#include <errno.h>
#if defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN)
#include <pthread.h>
#include "stub_utils.h"

typedef void (*KeyCleanup)(void *);
STUB_DEFINE_RET2(int, pthread_key_create, pthread_key_t *, KeyCleanup);

static int g_keyCreateError;

static int FailKeyCreate(pthread_key_t *key, KeyCleanup cleanup)
{
    *key = (pthread_key_t)17;
    (void)cleanup;
    return g_keyCreateError;
}
#elif defined(HITLS_BSL_SAL_WINDOWS)
#include "stub_utils.h"
#include "sal_threadlocalimpl.h"
#endif
/* END_HEADER */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC001
 * @precon Backend with at least 128 available platform keys
 * @brief Keep 128 independent bindings, delete alternating keys, then recreate them.
 * @expect More than 64 keys remain independent through deletion and reuse.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC001(void)
{
#if defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN) || defined(HITLS_BSL_SAL_WINDOWS)
    BSL_SAL_ThreadLocalKey keys[128];
    bool created[128] = {false};
    int values[128];

    for (uint32_t i = 0; i < 128; i++) {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&keys[i], NULL), BSL_SUCCESS);
        created[i] = true;
        values[i] = (int)i;
        ASSERT_EQ(BSL_SAL_ThreadLocalSet(keys[i], &values[i]), BSL_SUCCESS);
    }
    for (uint32_t i = 0; i < 128; i++) {
        ASSERT_TRUE(BSL_SAL_ThreadLocalGet(keys[i]) == &values[i]);
    }
    for (uint32_t i = 0; i < 128; i += 2) {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyDelete(keys[i]), BSL_SUCCESS);
        created[i] = false;
    }
    for (uint32_t i = 0; i < 128; i += 2) {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&keys[i], NULL), BSL_SUCCESS);
        created[i] = true;
        ASSERT_TRUE(BSL_SAL_ThreadLocalGet(keys[i]) == NULL);
        ASSERT_EQ(BSL_SAL_ThreadLocalSet(keys[i], &values[i]), BSL_SUCCESS);
    }
    for (uint32_t i = 0; i < 128; i++) {
        ASSERT_TRUE(BSL_SAL_ThreadLocalGet(keys[i]) == &values[i]);
    }
EXIT:
    for (uint32_t i = 0; i < 128; i++) {
        if (created[i]) {
            (void)BSL_SAL_ThreadLocalKeyDelete(keys[i]);
        }
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC002
 * @precon POSIX or Windows backend; native pthread keys require POSIX
 * @brief Use a SAL-created or native key while the BSL allocator fails.
 * @expect SAL and the native API share bindings without BSL allocations.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC002(int nativeKey)
{
#ifdef HITLS_BSL_SAL_WINDOWS
    if (nativeKey) {
        SKIP_TEST();
    }
    BSL_SAL_ThreadLocalKey key = 0;
    bool created = false;
    int value = 1;
    int replacement = 2;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(NULL, NULL), BSL_NULL_INPUT);
    BSL_ERR_ClearError();
    InjectArm(0);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&key, NULL), BSL_SUCCESS);
    created = true;
    ASSERT_TRUE(TlsSetValue((DWORD)key, &value));
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(key) == &value);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(key, &replacement), BSL_SUCCESS);
    ASSERT_TRUE(TlsGetValue((DWORD)key) == &replacement);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(key, NULL), BSL_SUCCESS);
    ASSERT_TRUE(TlsGetValue((DWORD)key) == NULL);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyDelete(key), BSL_SUCCESS);
    created = false;
    ASSERT_EQ(g_allocCount, 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
EXIT:
    InjectDisarm();
    if (created) {
        (void)BSL_SAL_ThreadLocalKeyDelete(key);
    }
#elif defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN)
    BSL_SAL_ThreadLocalKey key = 0;
    pthread_key_t posixKey;
    bool created = false;
    int value = 1;
    int replacement = 2;

    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(NULL, NULL), BSL_NULL_INPUT);
    BSL_ERR_ClearError();
    InjectArm(0);
    if (nativeKey) {
        ASSERT_EQ(pthread_key_create(&posixKey, NULL), 0);
        key = (BSL_SAL_ThreadLocalKey)posixKey;
    } else {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&key, NULL), BSL_SUCCESS);
        posixKey = (pthread_key_t)key;
    }
    created = true;
    ASSERT_EQ(pthread_setspecific(posixKey, &value), 0);
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(key) == &value);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(key, &replacement), BSL_SUCCESS);
    ASSERT_TRUE(pthread_getspecific(posixKey) == &replacement);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(key, NULL), BSL_SUCCESS);
    ASSERT_TRUE(pthread_getspecific(posixKey) == NULL);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyDelete(key), BSL_SUCCESS);
    created = false;
    ASSERT_EQ(g_allocCount, 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
EXIT:
    InjectDisarm();
    if (created) {
        if (nativeKey) {
            (void)pthread_key_delete(posixKey);
        } else {
            (void)BSL_SAL_ThreadLocalKeyDelete(key);
        }
    }
#else
    (void)nativeKey;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC003
 * @precon POSIX or Windows backend
 * @brief Inject platform key creation failure, then retry and delete the key.
 * @expect Failure preserves the output and existing binding, pushes once and allocates no BSL memory.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC003(int platformError)
{
#ifdef HITLS_BSL_SAL_WINDOWS
    /* TlsAlloc has one failure code; pthread's distinct ENOMEM is POSIX-only. */
    if (platformError != EAGAIN) {
        SKIP_TEST();
    }
    DWORD slots[1088];
    size_t count = 0;
    BSL_SAL_ThreadLocalKey existing = UINTPTR_MAX;
    BSL_SAL_ThreadLocalKey key = UINTPTR_MAX;
    int value = 1;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&existing, NULL), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(existing, &value), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(NULL, NULL), BSL_NULL_INPUT);
    BSL_ERR_ClearError();
    while (count < sizeof(slots) / sizeof(slots[0])) {
        DWORD slot = TlsAlloc();
        if (slot == TLS_OUT_OF_INDEXES) {
            break;
        }
        slots[count++] = slot;
    }
    ASSERT_TRUE(count > 0);
    InjectArm(-1);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&key, NULL), BSL_SAL_ERR_NO_MEMORY);
    ASSERT_EQ(key, UINTPTR_MAX);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SAL_ERR_NO_MEMORY);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(existing) == &value);
    ASSERT_TRUE(TlsFree(slots[--count]));
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&key, NULL), BSL_SUCCESS);
    ASSERT_EQ(g_allocCount, 0);
EXIT:
    InjectDisarm();
    while (count > 0) {
        (void)TlsFree(slots[--count]);
    }
    if (key != UINTPTR_MAX) {
        (void)BSL_SAL_ThreadLocalKeyDelete(key);
    }
    if (existing != UINTPTR_MAX) {
        (void)BSL_SAL_ThreadLocalKeyDelete(existing);
    }
#elif defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN)
    BSL_SAL_ThreadLocalKey existing;
    BSL_SAL_ThreadLocalKey key = (BSL_SAL_ThreadLocalKey)UINTPTR_MAX;
    bool existingCreated = false;
    bool keyCreated = false;
    int value = 1;
    int32_t ret;

    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&existing, NULL), BSL_SUCCESS);
    existingCreated = true;
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(existing, &value), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(NULL, NULL), BSL_NULL_INPUT);
    BSL_ERR_ClearError();
    g_keyCreateError = platformError;
    STUB_REPLACE(pthread_key_create, FailKeyCreate);
    InjectArm(-1);
    ret = BSL_SAL_ThreadLocalKeyCreate(&key, NULL);
    keyCreated = ret == BSL_SUCCESS;
    ASSERT_EQ(ret, BSL_SAL_ERR_NO_MEMORY);
    ASSERT_EQ(key, (BSL_SAL_ThreadLocalKey)UINTPTR_MAX);
    ASSERT_EQ(g_allocCount, 0);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SAL_ERR_NO_MEMORY);
    ASSERT_EQ(BSL_ERR_GetLastError(), BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(existing) == &value);
    STUB_RESTORE(pthread_key_create);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&key, NULL), BSL_SUCCESS);
    keyCreated = true;
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(key, &value), BSL_SUCCESS);
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(key) == &value);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyDelete(key), BSL_SUCCESS);
    keyCreated = false;
    ASSERT_EQ(g_allocCount, 0);
EXIT:
    STUB_RESTORE(pthread_key_create);
    if (keyCreated) {
        (void)BSL_SAL_ThreadLocalKeyDelete(key);
    }
    InjectDisarm();
    if (existingCreated) {
        (void)BSL_SAL_ThreadLocalKeyDelete(existing);
    }
#else
    (void)platformError;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

#if defined(HITLS_BSL_SAL_THREAD) && (defined(HITLS_BSL_SAL_WINDOWS) || defined(HITLS_BSL_SAL_LINUX) || \
    defined(HITLS_BSL_SAL_DARWIN))
typedef struct {
    BSL_SAL_ThreadLocalKey key;
    int calls;
    int32_t ret;
#ifdef HITLS_BSL_SAL_WINDOWS
    HANDLE helper;
    HANDLE started;
    bool deferStartCheck;
    bool resumed;
    DWORD waitResult;
#endif
} ExitBinding;

static void CleanupBinding(void *arg)
{
    ExitBinding *binding = arg;
    binding->calls++;
    if (BSL_SAL_ThreadLocalGet(binding->key) != NULL) {
        binding->ret = BSL_INVALID_ARG;
    } else if (binding->calls == 1) {
#ifdef HITLS_BSL_SAL_WINDOWS
        if (binding->helper != NULL) {
            binding->resumed = ResumeThread(binding->helper) == 1;
            if (binding->resumed && !binding->deferStartCheck) {
                /* Native Windows must allow DLL thread attach during cleanup. */
                binding->waitResult = WaitForSingleObject(binding->started, 3000);
            }
        }
#endif
        binding->ret = BSL_SAL_ThreadLocalSet(binding->key, binding);
    }
}

static void *BindOnWorker(void *arg)
{
    ExitBinding *binding = arg;
    binding->ret = BSL_SAL_ThreadLocalSet(binding->key, binding);
    return NULL;
}

#ifdef HITLS_BSL_SAL_WINDOWS
static DWORD WINAPI SignalThreadStart(void *arg)
{
    return SetEvent((HANDLE)arg) ? 0 : 1;
}

static DWORD WINAPI BindOnNativeWorker(void *arg)
{
    (void)BindOnWorker(arg);
    return 0;
}
#endif
#endif

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC004
 * @precon Thread support and a native thread-local backend.
 * @brief Rebind a key in its first thread-exit destructor.
 * @expect Both cleanup rounds see an unbound key and leave the caller's binding intact.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC004(void)
{
#if defined(HITLS_BSL_SAL_THREAD) && (defined(HITLS_BSL_SAL_WINDOWS) || defined(HITLS_BSL_SAL_LINUX) || \
    defined(HITLS_BSL_SAL_DARWIN))
    ExitBinding binding = {.key = UINTPTR_MAX, .ret = BSL_SUCCESS};
    BSL_SAL_ThreadId thread = NULL;
    int mainValue = 0;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&binding.key, CleanupBinding), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadLocalSet(binding.key, &mainValue), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadCreate(&thread, BindOnWorker, &binding), BSL_SUCCESS);
    BSL_SAL_ThreadClose(thread);
    ASSERT_EQ(binding.ret, BSL_SUCCESS);
    ASSERT_EQ(binding.calls, 2);
#ifdef HITLS_BSL_SAL_WINDOWS
    binding.calls = 0;
    /* Wine can serialize DLL thread attach with FLS teardown. Detect it before entering the callback. */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    binding.deferStartCheck = ntdll != NULL && GetProcAddress(ntdll, "wine_get_version") != NULL;
    binding.waitResult = WAIT_FAILED;
    binding.started = CreateEvent(NULL, TRUE, FALSE, NULL);
    ASSERT_TRUE(binding.started != NULL);
    binding.helper = CreateThread(NULL, 0, SignalThreadStart, binding.started, CREATE_SUSPENDED, NULL);
    ASSERT_TRUE(binding.helper != NULL);
    ASSERT_TRUE(AsyncTestRunNativeWorker(BindOnNativeWorker, &binding));
    ASSERT_EQ(binding.ret, BSL_SUCCESS);
    ASSERT_EQ(binding.calls, 2);
#endif
    ASSERT_TRUE(BSL_SAL_ThreadLocalGet(binding.key) == &mainValue);
#ifdef HITLS_BSL_SAL_WINDOWS
    ASSERT_TRUE(binding.resumed);
    if (binding.deferStartCheck) {
        binding.waitResult = WaitForSingleObject(binding.started, 3000);
    }
    ASSERT_EQ(binding.waitResult, WAIT_OBJECT_0);
    AsyncTestWaitWorker(binding.helper);
    DWORD code = STILL_ACTIVE;
    ASSERT_TRUE(GetExitCodeThread(binding.helper, &code));
    ASSERT_EQ(code, 0);
#endif
EXIT:
#ifdef HITLS_BSL_SAL_WINDOWS
    if (binding.helper != NULL) {
        /* Release the suspended helper even if the worker never reached its destructor. */
        if (!binding.resumed) {
            (void)ResumeThread(binding.helper);
        }
        AsyncTestWaitWorker(binding.helper);
        (void)CloseHandle(binding.helper);
    }
    if (binding.started != NULL) {
        (void)CloseHandle(binding.started);
    }
#endif
    if (binding.key != UINTPTR_MAX) {
        (void)BSL_SAL_ThreadLocalKeyDelete(binding.key);
    }
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
typedef struct {
    BSL_SAL_ThreadLocalKey key;
    volatile LONG mode;
    volatile LONG calls;
    volatile LONG callbackTid;
    volatile LONG expectedTid;
    volatile LONG wrongThread;
    volatile LONG badGet;
    volatile LONG rebindFail;
} TlsRecord;

static void TlsRecordCleanup(void *arg)
{
    TlsRecord *record = (TlsRecord *)arg;
    LONG calls = InterlockedIncrement(&record->calls);
    DWORD tid = GetCurrentThreadId();
    record->callbackTid = (LONG)tid;
    if ((LONG)tid != record->expectedTid) {
        InterlockedIncrement(&record->wrongThread);
    }
    if (BSL_SAL_ThreadLocalGet(record->key) != NULL) {
        InterlockedIncrement(&record->badGet);
    }
    if ((record->mode == 1 && calls == 1) || record->mode == 2) {
        if (BSL_SAL_ThreadLocalSet(record->key, record) != BSL_SUCCESS) {
            InterlockedIncrement(&record->rebindFail);
        }
    }
}

static void TlsInitRecord(TlsRecord *record, BSL_SAL_ThreadLocalKey key, LONG mode)
{
    (void)memset(record, 0, sizeof(*record));
    record->key = key;
    record->mode = mode;
}

typedef BOOL (WINAPI *TlsFlsSetValueFn)(DWORD, PVOID);
static TlsFlsSetValueFn g_tlsRealFlsSetValue;
static volatile LONG g_tlsFlsSetCalls;
static volatile LONG g_tlsFlsSetFailures;
static volatile LONG g_tlsFlsSetFailAt;

static BOOL WINAPI TlsHookFlsSetValue(DWORD index, PVOID value)
{
    LONG call = InterlockedIncrement(&g_tlsFlsSetCalls);
    if (call == InterlockedCompareExchange(&g_tlsFlsSetFailAt, 0, 0)) {
        (void)InterlockedIncrement(&g_tlsFlsSetFailures);
        return FALSE;
    }
    return g_tlsRealFlsSetValue(index, value);
}

typedef enum {
    TL_CHECK_EXIT,
    TL_EXPLICIT_CLEANUP,
    TL_RETRY_SET
} TlsAction;

typedef struct {
    TlsRecord record;
    LPVOID hostFiber;
    LONG fiberCreated;
    LONG setRet;
    LONG beforeDeleteCalls;
    LONG sawHostValue;
    LONG convertRet;
    LONG skipGet;
    TlsAction action;
    LONG setsBeforeDelete;
    LONG setsAfterDelete;
    LONG failuresAfterDelete;
    LONG getAfterCleanupNull;
    LONG callsAfterCleanup;
    LONG retrySetRet;
    LONG retrySawValue;
    LONG callsAfterRetry;
    LONG deleteCalls;
} TlsChildCtx;

static VOID CALLBACK TlsChildFiberEntry(LPVOID arg)
{
    TlsChildCtx *ctx = (TlsChildCtx *)arg;
    ctx->setRet = BSL_SAL_ThreadLocalSet(ctx->record.key, &ctx->record);
    for (;;) {
        SwitchToFiber(ctx->hostFiber);
    }
}

static DWORD WINAPI TlsChildWorker(LPVOID arg)
{
    TlsChildCtx *ctx = (TlsChildCtx *)arg;
    ctx->record.expectedTid = (LONG)GetCurrentThreadId();
    ctx->hostFiber = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    if (ctx->hostFiber == NULL) {
        return 0;
    }
    LPVOID child = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, TlsChildFiberEntry, ctx);
    if (child != NULL) {
        ctx->fiberCreated = 1;
        SwitchToFiber(child);
        ctx->beforeDeleteCalls = ctx->record.calls;
        ctx->setsBeforeDelete = g_tlsFlsSetCalls;
        DeleteFiber(child);
        ctx->setsAfterDelete = g_tlsFlsSetCalls;
        ctx->failuresAfterDelete = g_tlsFlsSetFailures;
        ctx->deleteCalls = ctx->record.calls;
        if (!ctx->skipGet) {
            ctx->sawHostValue = (BSL_SAL_ThreadLocalGet(ctx->record.key) == &ctx->record);
        }
        if (ctx->action == TL_EXPLICIT_CLEANUP) {
            SAL_ThreadLocalRunCleanups();
            ctx->getAfterCleanupNull = (BSL_SAL_ThreadLocalGet(ctx->record.key) == NULL);
            ctx->callsAfterCleanup = ctx->record.calls;
        } else if (ctx->action == TL_RETRY_SET) {
            ctx->retrySetRet = BSL_SAL_ThreadLocalSet(ctx->record.key, &ctx->record);
            ctx->retrySawValue = (BSL_SAL_ThreadLocalGet(ctx->record.key) == &ctx->record);
            ctx->callsAfterRetry = ctx->record.calls;
        }
    }
    ctx->convertRet = ConvertFiberToThread() ? 1 : 0;
    return 0;
}

typedef struct {
    TlsRecord record;
    LONG setRet;
    LONG sawValue;
    LONG beforeExitCalls;
} TlsSalCtx;

static void *TlsSalWorker(void *arg)
{
    TlsSalCtx *ctx = (TlsSalCtx *)arg;
    ctx->record.expectedTid = (LONG)GetCurrentThreadId();
    ctx->setRet = BSL_SAL_ThreadLocalSet(ctx->record.key, &ctx->record);
    ctx->sawValue = (BSL_SAL_ThreadLocalGet(ctx->record.key) == &ctx->record);
    ctx->beforeExitCalls = ctx->record.calls;
    return NULL;
}

typedef struct {
    TlsRecord records[2];
    BSL_SAL_ThreadLocalKey keys[2];
    LONG mode;
    LONG workerTid;
    LONG setRet[2];
    LONG getRet[2];
    LONG clearRet;
    LONG getAfterClearNull;
    LONG deleteRet;
    LONG keyDeleted;
    LONG callsBeforeExit;
} TlsKeysCtx;

static DWORD WINAPI TlsKeysWorker(LPVOID arg)
{
    TlsKeysCtx *ctx = (TlsKeysCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    ctx->workerTid = (LONG)tid;
    for (int i = 0; i < 2; i++) {
        ctx->records[i].expectedTid = (LONG)tid;
    }
    if (ctx->mode == 0) {
        for (int i = 0; i < 2; i++) {
            ctx->setRet[i] = BSL_SAL_ThreadLocalSet(ctx->keys[i], &ctx->records[i]);
        }
        ctx->getRet[0] = (BSL_SAL_ThreadLocalGet(ctx->keys[0]) == &ctx->records[0]);
        ctx->getRet[1] = (BSL_SAL_ThreadLocalGet(ctx->keys[1]) == &ctx->records[1]);
        ctx->callsBeforeExit = ctx->records[0].calls + ctx->records[1].calls;
    } else if (ctx->mode == 1) {
        ctx->setRet[0] = BSL_SAL_ThreadLocalSet(ctx->keys[0], &ctx->records[0]);
        ctx->getRet[0] = (BSL_SAL_ThreadLocalGet(ctx->keys[0]) == &ctx->records[0]);
        ctx->clearRet = BSL_SAL_ThreadLocalSet(ctx->keys[0], NULL);
        ctx->getAfterClearNull = (BSL_SAL_ThreadLocalGet(ctx->keys[0]) == NULL);
    } else {
        ctx->setRet[0] = BSL_SAL_ThreadLocalSet(ctx->keys[0], &ctx->records[0]);
        ctx->getRet[0] = (BSL_SAL_ThreadLocalGet(ctx->keys[0]) == &ctx->records[0]);
        ctx->deleteRet = BSL_SAL_ThreadLocalKeyDelete(ctx->keys[0]);
        ctx->keyDeleted = (ctx->deleteRet == BSL_SUCCESS) ? 1 : 0;
    }
    return 0;
}

typedef struct {
    TlsRecord record;
    BSL_SAL_ThreadLocalKey key;
    LONG setRet;
    LONG getRet;
    LONG callsAfterFirst;
    LONG callsAfterSecond;
    LONG callsBeforeExit;
    LONG getAfterFirstNull;
    LONG getAfterSecondNull;
} TlsExplicitCtx;

static DWORD WINAPI TlsExplicitWorker(LPVOID arg)
{
    TlsExplicitCtx *ctx = (TlsExplicitCtx *)arg;
    ctx->record.expectedTid = (LONG)GetCurrentThreadId();
    ctx->setRet = BSL_SAL_ThreadLocalSet(ctx->key, &ctx->record);
    ctx->getRet = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->record);
    SAL_ThreadLocalRunCleanups();
    ctx->callsAfterFirst = ctx->record.calls;
    ctx->getAfterFirstNull = (BSL_SAL_ThreadLocalGet(ctx->key) == NULL);
    SAL_ThreadLocalRunCleanups();
    ctx->callsAfterSecond = ctx->record.calls;
    ctx->getAfterSecondNull = (BSL_SAL_ThreadLocalGet(ctx->key) == NULL);
    ctx->callsBeforeExit = ctx->record.calls;
    return 0;
}

typedef struct {
    TlsRecord records[2];
    BSL_SAL_ThreadLocalKey key;
    LPVOID hostFiber;
    LPVOID fiberB;
    LPVOID fiberC;
    LONG bSetRet;
    LONG cGetFirst;
    LONG cSetRet;
    LONG bSawSecond;
    LONG hostSaw;
    LONG beforeDeleteCalls;
    LONG afterDeleteCalls;
    LONG convertRet;
} TlsSwitchCtx;

static VOID CALLBACK TlsSwitchFiberB(LPVOID arg)
{
    TlsSwitchCtx *ctx = (TlsSwitchCtx *)arg;
    ctx->bSetRet = BSL_SAL_ThreadLocalSet(ctx->key, &ctx->records[0]);
    SwitchToFiber(ctx->hostFiber);
    ctx->bSawSecond = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[1]);
    SwitchToFiber(ctx->hostFiber);
    for (;;) {
        SwitchToFiber(ctx->hostFiber);
    }
}

static VOID CALLBACK TlsSwitchFiberC(LPVOID arg)
{
    TlsSwitchCtx *ctx = (TlsSwitchCtx *)arg;
    ctx->cGetFirst = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[0]);
    ctx->cSetRet = BSL_SAL_ThreadLocalSet(ctx->key, &ctx->records[1]);
    SwitchToFiber(ctx->hostFiber);
    for (;;) {
        SwitchToFiber(ctx->hostFiber);
    }
}

static DWORD WINAPI TlsSwitchWorker(LPVOID arg)
{
    TlsSwitchCtx *ctx = (TlsSwitchCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    ctx->records[0].expectedTid = (LONG)tid;
    ctx->records[1].expectedTid = (LONG)tid;
    ctx->hostFiber = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    if (ctx->hostFiber == NULL) {
        return 0;
    }
    ctx->fiberB = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, TlsSwitchFiberB, ctx);
    ctx->fiberC = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, TlsSwitchFiberC, ctx);
    if (ctx->fiberB != NULL && ctx->fiberC != NULL) {
        SwitchToFiber(ctx->fiberB);
        SwitchToFiber(ctx->fiberC);
        SwitchToFiber(ctx->fiberB);
        ctx->hostSaw = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[1]);
        ctx->beforeDeleteCalls = ctx->records[0].calls + ctx->records[1].calls;
        DeleteFiber(ctx->fiberC);
        DeleteFiber(ctx->fiberB);
        ctx->fiberB = NULL;
        ctx->fiberC = NULL;
        ctx->afterDeleteCalls = ctx->records[0].calls + ctx->records[1].calls;
    } else {
        if (ctx->fiberB != NULL) {
            DeleteFiber(ctx->fiberB);
        }
        if (ctx->fiberC != NULL) {
            DeleteFiber(ctx->fiberC);
        }
    }
    ctx->convertRet = ConvertFiberToThread() ? 1 : 0;
    return 0;
}

typedef struct {
    TlsRecord records[2];
    BSL_SAL_ThreadLocalKey key;
    HANDLE ready;
    HANDLE release;
    PVOID fiber1;
    LPVOID host1;
    LONG t1Tid;
    LONG t2Tid;
    LONG f1SetRet;
    LONG t1SawBeforePark;
    LONG t1Wait;
    LONG t1SawAfterDelete;
    LONG t1ConvertRet;
    LONG t2WaitReady;
    LONG t2SetRet;
    LONG t2SawBeforeDelete;
    LONG t2Deleted;
    LONG t2SawAfterDelete;
} TlsCrossCtx;

static VOID CALLBACK TlsCrossFiberEntry(LPVOID arg)
{
    TlsCrossCtx *ctx = (TlsCrossCtx *)arg;
    ctx->f1SetRet = BSL_SAL_ThreadLocalSet(ctx->key, &ctx->records[0]);
    SwitchToFiber(ctx->host1);
    for (;;) {
        SwitchToFiber(ctx->host1);
    }
}

static DWORD WINAPI TlsCrossThread1(LPVOID arg)
{
    TlsCrossCtx *ctx = (TlsCrossCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    ctx->t1Tid = (LONG)tid;
    ctx->records[0].expectedTid = (LONG)tid;
    ctx->host1 = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    if (ctx->host1 == NULL) {
        (void)SetEvent(ctx->ready);
        return 0;
    }
    LPVOID fiber = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, TlsCrossFiberEntry, ctx);
    if (fiber != NULL) {
        (void)InterlockedExchangePointer(&ctx->fiber1, fiber);
        SwitchToFiber(fiber);
        ctx->t1SawBeforePark = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[0]);
        (void)SetEvent(ctx->ready);
        ctx->t1Wait = (LONG)WaitForSingleObject(ctx->release, ASYNC_TEST_WAIT_MS);
        ctx->t1SawAfterDelete = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[0]);
    } else {
        (void)SetEvent(ctx->ready);
    }
    ctx->t1ConvertRet = ConvertFiberToThread() ? 1 : 0;
    return 0;
}

static DWORD WINAPI TlsCrossThread2(LPVOID arg)
{
    TlsCrossCtx *ctx = (TlsCrossCtx *)arg;
    DWORD tid = GetCurrentThreadId();
    ctx->t2Tid = (LONG)tid;
    ctx->records[1].expectedTid = (LONG)tid;
    ctx->t2WaitReady = (LONG)WaitForSingleObject(ctx->ready, ASYNC_TEST_WAIT_MS);
    if (ctx->t2WaitReady == WAIT_OBJECT_0) {
        ctx->t2SetRet = BSL_SAL_ThreadLocalSet(ctx->key, &ctx->records[1]);
        ctx->t2SawBeforeDelete = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[1]);
        LPVOID fiber = InterlockedExchangePointer(&ctx->fiber1, NULL);
        if (fiber != NULL) {
            DeleteFiber(fiber);
            ctx->t2Deleted = 1;
        }
        ctx->t2SawAfterDelete = (BSL_SAL_ThreadLocalGet(ctx->key) == &ctx->records[1]);
    }
    (void)SetEvent(ctx->release);
    return 0;
}
#endif

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC005
 * @precon Windows native fibers, thread support and async backend
 * @brief Bind only in a child fiber, delete it on the host thread, then return from the thread.
 * @expect Delete runs no destructor; thread exit runs one on the worker with Get NULL; host still sees the binding.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC005(int skipGet)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsChildCtx ctx = {.skipGet = skipGet, .action = TL_CHECK_EXIT};
    ctx.record.key = UINTPTR_MAX;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.record.key, TlsRecordCleanup), BSL_SUCCESS);
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsChildWorker, &ctx));
    ASSERT_EQ(ctx.fiberCreated, 1);
    ASSERT_EQ(ctx.setRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.beforeDeleteCalls, 0);
    ASSERT_EQ(ctx.deleteCalls, 0);
    if (!skipGet) {
        ASSERT_EQ(ctx.sawHostValue, 1);
    }
    ASSERT_EQ(ctx.convertRet, 1);
    ASSERT_EQ(ctx.record.calls, 1);
    ASSERT_EQ(ctx.record.callbackTid, ctx.record.expectedTid);
    ASSERT_EQ(ctx.record.wrongThread, 0);
    ASSERT_EQ(ctx.record.badGet, 0);
EXIT:
    if (ctx.record.key != UINTPTR_MAX) {
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.record.key);
    }
#else
    (void)skipGet;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC006
 * @precon Windows thread support
 * @brief Bind and normally return from a BSL_SAL_ThreadCreate worker.
 * @expect Thread exit destructs once on the same thread and Get returns NULL inside the callback.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC006(void)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    BSL_SAL_ThreadId thread = NULL;
    TlsSalCtx ctx = {0};
    ctx.record.key = UINTPTR_MAX;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.record.key, TlsRecordCleanup), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadCreate(&thread, TlsSalWorker, &ctx), BSL_SUCCESS);
    AsyncTestWaitWorker((HANDLE)thread);
    BSL_SAL_ThreadClose(thread);
    ASSERT_EQ(ctx.setRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.sawValue, 1);
    ASSERT_EQ(ctx.beforeExitCalls, 0);
    ASSERT_EQ(ctx.record.calls, 1);
    ASSERT_EQ(ctx.record.callbackTid, ctx.record.expectedTid);
    ASSERT_EQ(ctx.record.wrongThread, 0);
    ASSERT_EQ(ctx.record.badGet, 0);
EXIT:
    if (ctx.record.key != UINTPTR_MAX) {
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.record.key);
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC007
 * @precon Windows thread support and async backend
 * @brief Exercise two keys, clear before delete and deleting a bound key on one worker thread.
 * @expect Two keys each destruct once; cleared and deleted keys run no destructor at exit.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC007(int mode)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsKeysCtx ctx = {0};
    bool keyCreated[2] = {false, false};
    int keyCount = (mode == 0) ? 2 : 1;
    ctx.mode = mode;
    for (int i = 0; i < keyCount; i++) {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.keys[i], TlsRecordCleanup), BSL_SUCCESS);
        keyCreated[i] = true;
        TlsInitRecord(&ctx.records[i], ctx.keys[i], 0);
    }
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsKeysWorker, &ctx));
    ASSERT_EQ(ctx.setRet[0], BSL_SUCCESS);
    ASSERT_EQ(ctx.getRet[0], 1);
    if (mode == 0) {
        ASSERT_EQ(ctx.setRet[1], BSL_SUCCESS);
        ASSERT_EQ(ctx.getRet[1], 1);
        for (int i = 0; i < 2; i++) {
            ASSERT_EQ(ctx.records[i].calls, 1);
            ASSERT_EQ(ctx.records[i].callbackTid, ctx.workerTid);
            ASSERT_EQ(ctx.records[i].wrongThread, 0);
            ASSERT_EQ(ctx.records[i].badGet, 0);
        }
    } else if (mode == 1) {
        ASSERT_EQ(ctx.clearRet, BSL_SUCCESS);
        ASSERT_EQ(ctx.getAfterClearNull, 1);
        ASSERT_EQ(ctx.records[0].calls, 0);
    } else {
        ASSERT_EQ(ctx.deleteRet, BSL_SUCCESS);
        ASSERT_EQ(ctx.keyDeleted, 1);
        ASSERT_EQ(ctx.records[0].calls, 0);
    }
EXIT:
    for (int i = 0; i < 2; i++) {
        if (keyCreated[i] && !(mode == 2 && i == 0 && ctx.keyDeleted)) {
            (void)BSL_SAL_ThreadLocalKeyDelete(ctx.keys[i]);
        }
    }
#else
    (void)mode;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC008
 * @precon Windows thread support and async backend
 * @brief Run the explicit cleanup drain twice, then return from the thread.
 * @expect The first drain runs one destructor with Get NULL; the second and thread exit run none.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC008(void)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsExplicitCtx ctx = {0};
    bool keyCreated = false;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.key, TlsRecordCleanup), BSL_SUCCESS);
    keyCreated = true;
    TlsInitRecord(&ctx.record, ctx.key, 0);
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsExplicitWorker, &ctx));
    ASSERT_EQ(ctx.setRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.getRet, 1);
    ASSERT_EQ(ctx.callsAfterFirst, 1);
    ASSERT_EQ(ctx.getAfterFirstNull, 1);
    ASSERT_EQ(ctx.callsAfterSecond, 1);
    ASSERT_EQ(ctx.getAfterSecondNull, 1);
    ASSERT_EQ(ctx.callsBeforeExit, 1);
    ASSERT_EQ(ctx.record.calls, 1);
    ASSERT_EQ(ctx.record.callbackTid, ctx.record.expectedTid);
    ASSERT_EQ(ctx.record.wrongThread, 0);
    ASSERT_EQ(ctx.record.badGet, 0);
EXIT:
    if (keyCreated) {
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.key);
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC009
 * @precon Windows thread support and async backend
 * @brief Rebind once in one cleanup and on every cleanup round in another key.
 * @expect First key destructs twice, perpetual key exactly four times; each callback sees Get NULL.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC009(void)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsKeysCtx ctx = {0};
    bool keyCreated[2] = {false, false};
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.keys[i], TlsRecordCleanup), BSL_SUCCESS);
        keyCreated[i] = true;
        TlsInitRecord(&ctx.records[i], ctx.keys[i], (i == 0) ? 1 : 2);
    }
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsKeysWorker, &ctx));
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(ctx.setRet[i], BSL_SUCCESS);
        ASSERT_EQ(ctx.getRet[i], 1);
    }
    ASSERT_EQ(ctx.callsBeforeExit, 0);
    ASSERT_EQ(ctx.records[0].calls, 2);
    ASSERT_EQ(ctx.records[1].calls, 4);
    for (int i = 0; i < 2; i++) {
        ASSERT_EQ(ctx.records[i].callbackTid, ctx.workerTid);
        ASSERT_EQ(ctx.records[i].wrongThread, 0);
        ASSERT_EQ(ctx.records[i].badGet, 0);
        ASSERT_EQ(ctx.records[i].rebindFail, 0);
    }
EXIT:
    for (int i = 0; i < 2; i++) {
        if (keyCreated[i]) {
            (void)BSL_SAL_ThreadLocalKeyDelete(ctx.keys[i]);
        }
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC010
 * @precon Windows native fibers and instrumented SDV test DLL
 * @brief Fail the FLS re-arm write when the host deletes a child fiber, then clean up explicitly or retry.
 * @expect Binding survives the failed arm without premature cleanup; explicit cleanup or retry destructs once.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC010(int mode)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsChildCtx ctx = {.action = mode == 0 ? TL_EXPLICIT_CLEANUP : TL_RETRY_SET};
    ctx.record.key = UINTPTR_MAX;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.record.key, TlsRecordCleanup), BSL_SUCCESS);
    g_tlsRealFlsSetValue = (TlsFlsSetValueFn)SdvLookupReal("FlsSetValue");
    (void)InterlockedExchange(&g_tlsFlsSetCalls, 0);
    (void)InterlockedExchange(&g_tlsFlsSetFailures, 0);
    (void)InterlockedExchange(&g_tlsFlsSetFailAt, 2);
    SdvSetHook("FlsSetValue", (SdvRealProc)TlsHookFlsSetValue);
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsChildWorker, &ctx));
    ASSERT_EQ(ctx.fiberCreated, 1);
    ASSERT_EQ(ctx.setRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.beforeDeleteCalls, 0);
    /* The injected failure must be the host's re-arm inside DeleteFiber. */
    ASSERT_EQ(ctx.setsBeforeDelete, 1);
    ASSERT_EQ(ctx.setsAfterDelete, 2);
    ASSERT_EQ(ctx.failuresAfterDelete, 1);
    ASSERT_EQ(g_tlsFlsSetFailures, 1);
    ASSERT_EQ(ctx.sawHostValue, 1);
    ASSERT_EQ(ctx.deleteCalls, 0);
    ASSERT_EQ(ctx.convertRet, 1);
    if (mode == 0) {
        ASSERT_EQ(g_tlsFlsSetCalls, 2);
        ASSERT_EQ(ctx.getAfterCleanupNull, 1);
        ASSERT_EQ(ctx.callsAfterCleanup, 1);
    } else {
        ASSERT_EQ(g_tlsFlsSetCalls, 3);
        ASSERT_EQ(ctx.retrySetRet, BSL_SUCCESS);
        ASSERT_EQ(ctx.retrySawValue, 1);
        ASSERT_EQ(ctx.callsAfterRetry, 0);
    }
    ASSERT_EQ(ctx.record.calls, 1);
    ASSERT_EQ(ctx.record.callbackTid, ctx.record.expectedTid);
    ASSERT_EQ(ctx.record.wrongThread, 0);
    ASSERT_EQ(ctx.record.badGet, 0);
EXIT:
    if (ctx.record.key != UINTPTR_MAX) {
        SdvSetHook("FlsSetValue", NULL);
        (void)InterlockedExchange(&g_tlsFlsSetFailAt, 0);
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.record.key);
    }
#else
    (void)mode;
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC011
 * @precon Windows native fibers and async backend
 * @brief Switch between a host and two child fibers, then delete both inactive children on the host.
 * @expect Same-thread binding is shared; delete runs no destructor; thread exit destructs the final value once.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC011(void)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    TlsSwitchCtx ctx = {0};
    bool keyCreated = false;
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.key, TlsRecordCleanup), BSL_SUCCESS);
    keyCreated = true;
    TlsInitRecord(&ctx.records[0], ctx.key, 0);
    TlsInitRecord(&ctx.records[1], ctx.key, 0);
    ASSERT_TRUE(AsyncTestRunNativeWorker(TlsSwitchWorker, &ctx));
    ASSERT_EQ(ctx.bSetRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.cGetFirst, 1);
    ASSERT_EQ(ctx.cSetRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.bSawSecond, 1);
    ASSERT_EQ(ctx.hostSaw, 1);
    ASSERT_EQ(ctx.beforeDeleteCalls, 0);
    ASSERT_EQ(ctx.afterDeleteCalls, 0);
    ASSERT_EQ(ctx.convertRet, 1);
    ASSERT_EQ(ctx.records[0].calls, 0);
    ASSERT_EQ(ctx.records[1].calls, 1);
    ASSERT_EQ(ctx.records[1].callbackTid, ctx.records[1].expectedTid);
    ASSERT_EQ(ctx.records[1].wrongThread, 0);
    ASSERT_EQ(ctx.records[1].badGet, 0);
EXIT:
    if (keyCreated) {
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.key);
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_ASYNC_THREADLOCAL_TC012
 * @precon Windows native fibers and async backend
 * @brief Delete an inactive fiber of another thread while both threads hold distinct bindings.
 * @expect The deleting thread keeps its own binding and destructs it once; the original thread keeps its binding.
 */
/* BEGIN_CASE */
void SDV_BSL_ASYNC_THREADLOCAL_TC012(void)
{
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_THREAD) && defined(HITLS_BSL_ASYNC)
    HANDLE t1 = NULL;
    HANDLE t2 = NULL;
    bool keyCreated = false;
    TlsCrossCtx ctx = {0};
    ctx.ready = CreateEvent(NULL, TRUE, FALSE, NULL);
    ctx.release = CreateEvent(NULL, TRUE, FALSE, NULL);
    ASSERT_TRUE(ctx.ready != NULL);
    ASSERT_TRUE(ctx.release != NULL);
    ASSERT_EQ(BSL_SAL_ThreadLocalKeyCreate(&ctx.key, TlsRecordCleanup), BSL_SUCCESS);
    keyCreated = true;
    TlsInitRecord(&ctx.records[0], ctx.key, 0);
    TlsInitRecord(&ctx.records[1], ctx.key, 0);
    t1 = CreateThread(NULL, 0, TlsCrossThread1, &ctx, 0, NULL);
    ASSERT_TRUE(t1 != NULL);
    t2 = CreateThread(NULL, 0, TlsCrossThread2, &ctx, 0, NULL);
    ASSERT_TRUE(t2 != NULL);
    AsyncTestWaitWorker(t2);
    AsyncTestWaitWorker(t1);
    ASSERT_EQ(ctx.f1SetRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.t1SawBeforePark, 1);
    ASSERT_EQ(ctx.t1Wait, WAIT_OBJECT_0);
    ASSERT_EQ(ctx.t1SawAfterDelete, 1);
    ASSERT_EQ(ctx.t1ConvertRet, 1);
    ASSERT_EQ(ctx.t2WaitReady, WAIT_OBJECT_0);
    ASSERT_EQ(ctx.t2SetRet, BSL_SUCCESS);
    ASSERT_EQ(ctx.t2SawBeforeDelete, 1);
    ASSERT_EQ(ctx.t2Deleted, 1);
    ASSERT_EQ(ctx.t2SawAfterDelete, 1);
    ASSERT_EQ(ctx.records[0].calls, 0);
    ASSERT_EQ(ctx.records[1].calls, 1);
    ASSERT_EQ(ctx.records[1].callbackTid, ctx.t2Tid);
    ASSERT_EQ(ctx.records[1].wrongThread, 0);
    ASSERT_EQ(ctx.records[1].badGet, 0);
EXIT:
    if (t1 != NULL && t2 == NULL) {
        /* Creation of the deleting thread failed. Let the owner finish first. */
        (void)SetEvent(ctx.release);
        AsyncTestWaitWorker(t1);
    }
    if (t1 != NULL) {
        (void)CloseHandle(t1);
    }
    if (t2 != NULL) {
        (void)CloseHandle(t2);
    }
    if (ctx.fiber1 != NULL) {
        DeleteFiber(ctx.fiber1);
    }
    if (ctx.ready != NULL) {
        (void)CloseHandle(ctx.ready);
    }
    if (ctx.release != NULL) {
        (void)CloseHandle(ctx.release);
    }
    if (keyCreated) {
        (void)BSL_SAL_ThreadLocalKeyDelete(ctx.key);
    }
#else
    SKIP_TEST();
#endif
    return;
}
/* END_CASE */
