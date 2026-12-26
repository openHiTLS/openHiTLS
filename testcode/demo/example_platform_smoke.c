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

/*
 * Platform smoke test: exercises the OS abstraction layer (locks, run-once, threads,
 * condition variables, thread local storage, coroutines, time, files, sockets) and
 * runs a few crypto operations and a TLS handshake on top of it, through the public
 * APIs only. It is meant to validate a build on a newly supported platform; the same
 * source runs on Linux, macOS and Windows and exits with 0 only if every check passes.
 */

#include <stdio.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET NativeSocket;
typedef int NativeSockLen;
#define NATIVE_SOCKET_INVALID INVALID_SOCKET
#define NativeSocketClose     closesocket
#define NativeSleepMs(ms)     Sleep(ms)
#else
#include <pthread.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
typedef int NativeSocket;
typedef socklen_t NativeSockLen;
#define NATIVE_SOCKET_INVALID (-1)
#define NativeSocketClose     close
#define NativeSleepMs(ms)     usleep((ms) * 1000)
#endif

#include "bsl_sal.h"
#include "bsl_async.h"
#include "bsl_err.h"
#include "bsl_errno.h"
#include "bsl_obj.h"
#include "bsl_uio.h"
#include "crypt_algid.h"
#include "crypt_errno.h"
#include "crypt_eal_init.h"
#include "crypt_eal_rand.h"
#include "crypt_eal_md.h"
#include "crypt_eal_cipher.h"
#include "crypt_eal_pkey.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_error.h"
#include "hitls_psk.h"

#if defined(__SANITIZE_ADDRESS__)
#define PLATFORM_SMOKE_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PLATFORM_SMOKE_ASAN 1
#endif
#endif

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, name)                                           \
    do {                                                            \
        g_checks++;                                                 \
        if (cond) {                                                 \
            printf("PASS: %s\n", name);                             \
        } else {                                                    \
            printf("FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__); \
            g_failures++;                                           \
        }                                                           \
    } while (0)

/* ---------- locks, run-once, threads ---------- */

static atomic_int g_onceCounter = 0;
BSL_SAL_DECLARE_THREAD_ONCE(g_counterOnce);
static BSL_SAL_ThreadLockHandle g_counterLock = NULL;
static int g_threadCounter = 0;

typedef struct {
    BSL_SAL_ThreadLockHandle lock;
    atomic_bool acquired;
    int32_t unlockResult;
} SharedReader;

static void *ReadWorker(void *arg)
{
    SharedReader *reader = arg;
    if (BSL_SAL_ThreadReadLock(reader->lock) == BSL_SUCCESS) {
        atomic_store(&reader->acquired, true);
        reader->unlockResult = BSL_SAL_ThreadUnlock(reader->lock);
    }
    return NULL;
}

static void OnceInit(void)
{
    g_onceCounter++;
}

static void *CounterWorker(void *arg)
{
    (void)arg;
    if (BSL_SAL_ThreadRunOnce(&g_counterOnce, OnceInit) != BSL_SUCCESS) {
        return NULL;
    }
    for (int i = 0; i < 1000; i++) {
        (void)BSL_SAL_ThreadWriteLock(g_counterLock);
        g_threadCounter++;
        (void)BSL_SAL_ThreadUnlock(g_counterLock);
    }
    return NULL;
}

static void TestThread(void)
{
    BSL_SAL_ThreadLockHandle lock = NULL;
    CHECK(BSL_SAL_ThreadLockNew(&lock) == BSL_SUCCESS, "lock new");
    CHECK(BSL_SAL_ThreadReadLock(lock) == BSL_SUCCESS, "read lock");
    SharedReader reader = {lock, false, BSL_INVALID_ARG};
    BSL_SAL_ThreadId worker = NULL;
    CHECK(BSL_SAL_ThreadCreate(&worker, ReadWorker, &reader) == BSL_SUCCESS, "start second reader");
    for (int i = 0; worker != NULL && !atomic_load(&reader.acquired) && i < 500; i++) {
        NativeSleepMs(10);
    }
    CHECK(atomic_load(&reader.acquired), "a different thread shares the read lock");
    CHECK(BSL_SAL_ThreadUnlock(lock) == BSL_SUCCESS, "read unlock");
    BSL_SAL_ThreadClose(worker);
    CHECK(reader.unlockResult == BSL_SUCCESS, "second read unlock");
    CHECK(BSL_SAL_ThreadWriteLock(lock) == BSL_SUCCESS, "write lock");
    CHECK(BSL_SAL_ThreadUnlock(lock) == BSL_SUCCESS, "write unlock");
    CHECK(BSL_SAL_ThreadReadLock(lock) == BSL_SUCCESS, "read lock after write unlock");
    CHECK(BSL_SAL_ThreadUnlock(lock) == BSL_SUCCESS, "read unlock after write unlock");
    BSL_SAL_ThreadLockFree(lock);

    BSL_SAL_DECLARE_THREAD_ONCE(once);
    int32_t onceRet = BSL_SUCCESS;
    for (int i = 0; i < 4; i++) {
        onceRet |= BSL_SAL_ThreadRunOnce(&once, OnceInit);
    }
    CHECK(onceRet == BSL_SUCCESS && g_onceCounter == 1, "run once executes the routine exactly once");
    g_onceCounter = 0;

    CHECK(BSL_SAL_ThreadLockNew(&g_counterLock) == BSL_SUCCESS, "counter lock new");
    BSL_SAL_ThreadId threads[4] = {0};
    int32_t createRet = BSL_SUCCESS;
    for (int i = 0; i < 4; i++) {
        createRet |= BSL_SAL_ThreadCreate(&threads[i], CounterWorker, NULL);
    }
    CHECK(createRet == BSL_SUCCESS, "thread create");
    for (int i = 0; i < 4; i++) {
        BSL_SAL_ThreadClose(threads[i]);
    }
    CHECK(g_onceCounter == 1, "concurrent run once executes the routine exactly once");
    CHECK(g_threadCounter == 4000, "4 threads x 1000 increments under the write lock");
    BSL_SAL_ThreadLockFree(g_counterLock);

    CHECK(BSL_SAL_ThreadGetId() != 0, "thread id");
    CHECK(BSL_SAL_GetPid() > 0, "process id");
}

static void TestCondVar(void)
{
#ifdef _WIN32
    CRITICAL_SECTION mutex;
    InitializeCriticalSection(&mutex);
#else
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
#endif
    BSL_SAL_CondVar cond = NULL;
    CHECK(BSL_SAL_CreateCondVar(&cond) == BSL_SUCCESS, "condvar create");

    /* Nobody signals: the 100 ms wait has to end with the timeout error. */
    uint64_t start = BSL_SAL_TIME_GetNSec();
    int32_t ret = BSL_SAL_CondTimedwaitMs(&mutex, cond, 100);
    uint64_t elapsedMs = (BSL_SAL_TIME_GetNSec() - start) / 1000000;
    CHECK(ret != BSL_SUCCESS, "condvar timed wait reports the timeout");
    CHECK(elapsedMs >= 50 && elapsedMs < 5000, "condvar timed wait waited about 100 ms");
    CHECK(BSL_SAL_CondSignal(cond) == BSL_SUCCESS, "condvar signal");
    CHECK(BSL_SAL_DeleteCondVar(cond) == BSL_SUCCESS, "condvar delete");
#ifdef _WIN32
    DeleteCriticalSection(&mutex);
#else
    (void)pthread_mutex_destroy(&mutex);
#endif
}

/* ---------- thread local storage ---------- */

static BSL_SAL_ThreadLocalKey g_tlsKey;
static int g_tlsCleanupCount = 0;
static void *g_tlsCleanupArg = NULL;
static int g_tlsWorkerValue = 0;
static bool g_tlsWorkerSawEmptySlot = false;
static bool g_tlsWorkerReadBack = false;

static void TlsCleanup(void *arg)
{
    g_tlsCleanupCount++;
    g_tlsCleanupArg = arg;
}

static void *TlsWorker(void *arg)
{
    (void)arg;
    g_tlsWorkerSawEmptySlot = (BSL_SAL_ThreadLocalGet(g_tlsKey) == NULL);
    (void)BSL_SAL_ThreadLocalSet(g_tlsKey, &g_tlsWorkerValue);
    g_tlsWorkerReadBack = (BSL_SAL_ThreadLocalGet(g_tlsKey) == &g_tlsWorkerValue);
    return NULL;
}

static void TestThreadLocal(void)
{
    int mainValue = 0;
    BSL_SAL_ThreadId thread = NULL;

    CHECK(BSL_SAL_ThreadLocalKeyCreate(&g_tlsKey, TlsCleanup) == BSL_SUCCESS, "thread local key create");
    CHECK(BSL_SAL_ThreadLocalGet(g_tlsKey) == NULL, "thread local slot starts empty");
    CHECK(BSL_SAL_ThreadLocalSet(g_tlsKey, &mainValue) == BSL_SUCCESS, "thread local set");
    CHECK(BSL_SAL_ThreadLocalGet(g_tlsKey) == &mainValue, "thread local get");

    CHECK(BSL_SAL_ThreadCreate(&thread, TlsWorker, NULL) == BSL_SUCCESS, "thread local worker create");
    BSL_SAL_ThreadClose(thread);
    CHECK(g_tlsWorkerSawEmptySlot, "thread local value is private to a thread");
    CHECK(g_tlsWorkerReadBack, "thread local value reads back in the worker");
    CHECK(g_tlsCleanupCount == 1 && g_tlsCleanupArg == &g_tlsWorkerValue,
          "thread local cleanup runs once at thread exit with the bound value");
    CHECK(BSL_SAL_ThreadLocalGet(g_tlsKey) == &mainValue, "thread local value of the main thread is untouched");

    CHECK(BSL_SAL_ThreadLocalSet(g_tlsKey, NULL) == BSL_SUCCESS, "thread local clear");
    CHECK(BSL_SAL_ThreadLocalGet(g_tlsKey) == NULL, "thread local slot is empty after clear");
    CHECK(BSL_SAL_ThreadLocalKeyDelete(g_tlsKey) == BSL_SUCCESS, "thread local key delete");
    CHECK(g_tlsCleanupCount == 1, "thread local key delete does not run the cleanup");
}

#if !defined(PLATFORM_SMOKE_ASAN)

/* ---------- coroutines ---------- */

static BSL_ASYNC_Coroutine *g_coHost = NULL;
static BSL_ASYNC_Coroutine *g_coTask = NULL;
static BSL_SAL_ThreadLocalKey g_coKey;
static int g_coSteps = 0;
static void *g_coSeenLocal = NULL;
static int g_coCleanups = 0;

static void CoroutineKeyCleanup(void *value)
{
    (void)value;
    g_coCleanups++;
}

static void CoroutineEntry(void *arg)
{
    for (;;) {
        g_coSteps += *(int *)arg;
        g_coSeenLocal = BSL_SAL_ThreadLocalGet(g_coKey);
        if (BSL_SAL_ThreadLocalSet(g_coKey, g_coSeenLocal) != BSL_SUCCESS) {
            g_coSeenLocal = NULL;
        }
        (void)BSL_SAL_CoroutineSwitch(g_coTask, g_coHost);
    }
}

static void TestCoroutine(void)
{
    int increment = 7;
    int marker = 0;
    BSL_ASYNC_Coroutine *rejected = NULL;

    if (!BSL_SAL_CoroutineIsSupported()) {
        printf("SKIP: no coroutine backend in this build\n");
        return;
    }
    CHECK(BSL_SAL_ThreadLocalKeyCreate(&g_coKey, CoroutineKeyCleanup) == BSL_SUCCESS, "coroutine: thread local key");
    CHECK(BSL_SAL_ThreadLocalSet(g_coKey, &marker) == BSL_SUCCESS, "coroutine: host binds a thread local value");

    CHECK(BSL_SAL_CoroutineInitCurrent(&g_coHost) == BSL_SUCCESS, "coroutine: host context");
    CHECK(BSL_SAL_CoroutineCreate(&rejected, 1, CoroutineEntry, &increment) == BSL_INVALID_ARG && rejected == NULL,
          "coroutine: stack size below the minimum is rejected");
    CHECK(BSL_SAL_CoroutineCreate(&g_coTask, 0, CoroutineEntry, &increment) == BSL_SUCCESS, "coroutine: create");
    if (g_coHost != NULL && g_coTask != NULL) {
        CHECK(BSL_SAL_CoroutineSwitch(g_coHost, g_coTask) == BSL_SUCCESS && g_coSteps == increment,
              "coroutine: first switch runs the entry and comes back");
        CHECK(g_coSeenLocal == &marker, "coroutine: sees the thread local value of its thread");
        CHECK(BSL_SAL_CoroutineSwitch(g_coHost, g_coTask) == BSL_SUCCESS && g_coSteps == 2 * increment,
              "coroutine: second switch resumes after the previous yield");
        CHECK(BSL_SAL_CoroutineSwitch(g_coHost, g_coHost) == BSL_ASYNC_ERR_STATE_CONFLICT,
              "coroutine: switching to itself is rejected");
    }
    BSL_SAL_CoroutineDestroy(g_coTask);
    BSL_SAL_CoroutineDestroy(g_coHost);
    CHECK(g_coCleanups == 0 && BSL_SAL_ThreadLocalGet(g_coKey) == &marker,
          "coroutine: destroying a task does not run thread exit cleanup");
    CHECK(BSL_SAL_ThreadLocalSet(g_coKey, NULL) == BSL_SUCCESS, "coroutine: thread local clear");
    CHECK(BSL_SAL_ThreadLocalKeyDelete(g_coKey) == BSL_SUCCESS, "coroutine: thread local key delete");
}

/* ---------- async framework on top of thread local storage and coroutines ---------- */

static int32_t AsyncEntry(void *args)
{
    int *steps = *(int **)args;
    (*steps)++;
    if (BSL_ASYNC_PauseTask() != BSL_SUCCESS) {
        return -1;
    }
    (*steps)++;
    return 42;
}

static bool AsyncRunOneTask(int *steps)
{
    BSL_ASYNC_TaskParam param = {NULL, AsyncEntry, &steps, (uint32_t)sizeof(steps)};
    BSL_ASYNC_Task *task = NULL;
    int32_t taskRet = 0;
    int before = *steps;
    if (BSL_ASYNC_StartTask(&task, &taskRet, &param) != BSL_ASYNC_PAUSE || task == NULL || *steps != before + 1) {
        return false;
    }
    return BSL_ASYNC_StartTask(&task, &taskRet, NULL) == BSL_ASYNC_FINISH && task == NULL && taskRet == 42 &&
           *steps == before + 2;
}

/* Leaves its execution domain behind: the thread-exit cleanup has to release it. */
static void *AsyncWorker(void *arg)
{
    bool *ok = (bool *)arg;
    int steps = 0;
    *ok = BSL_ASYNC_InitThread(1, 1, 0) == BSL_SUCCESS && AsyncRunOneTask(&steps);
    BSL_ERR_RemoveErrorStack(false);
    return NULL;
}

static void TestAsync(void)
{
    int steps = 0;
    bool workerOk = false;
    BSL_SAL_ThreadId thread = NULL;

    if (!BSL_ASYNC_IsSupported()) {
        printf("SKIP: the async framework has no coroutine backend in this build\n");
        return;
    }
    CHECK(BSL_ASYNC_InitThread(0, 0, 0) == BSL_SUCCESS, "async: execution domain of the main thread");
    CHECK(BSL_ASYNC_GetCurrentTask() == NULL, "async: the host stack is not a task");
    CHECK(AsyncRunOneTask(&steps), "async: a task pauses, resumes and returns its result");
    CHECK(AsyncRunOneTask(&steps) && steps == 4, "async: the pooled task is reused");
    BSL_ASYNC_CleanupThread();

    CHECK(BSL_SAL_ThreadCreate(&thread, AsyncWorker, &workerOk) == BSL_SUCCESS, "async: worker thread");
    BSL_SAL_ThreadClose(thread);
    CHECK(workerOk, "async: a worker thread runs a task and exits without cleanup");
    CHECK(BSL_ASYNC_InitThread(0, 0, 0) == BSL_SUCCESS, "async: the main thread can set up a domain again");
    BSL_ASYNC_CleanupThread();
}

#endif /* !PLATFORM_SMOKE_ASAN */

/* ---------- time ---------- */

static bool DateIs(const BSL_TIME *date, uint16_t year, uint8_t month, uint8_t day, uint8_t hour, uint8_t minute,
                   uint8_t second)
{
    return date->year == year && date->month == month && date->day == day && date->hour == hour &&
           date->minute == minute && date->second == second;
}

static void TestTime(void)
{
    /* 1748736000 is 2025-06-01: a lower bound for "now". */
    CHECK(BSL_SAL_CurrentSysTimeGet() > (BslUnixTime)1748736000, "unix time is current");

    BSL_TIME now = {0};
    CHECK(BSL_SAL_SysTimeGet(&now) == BSL_SUCCESS, "system time get");
    CHECK(now.year >= 2025 && now.month >= 1 && now.month <= 12 && now.day >= 1 && now.day <= 31 && now.hour <= 23 &&
              now.minute <= 59 && now.second <= 59 && now.millSec <= 999 && now.microSec <= 999,
          "system time fields are in range");

    BSL_TIME date = {0};
    CHECK(BSL_SAL_UtcTimeToDateConvert(0, &date) == BSL_SUCCESS && DateIs(&date, 1970, 1, 1, 0, 0, 0),
          "utc 0 is 1970-01-01 00:00:00");
    CHECK(BSL_SAL_UtcTimeToDateConvert(-1, &date) == BSL_SUCCESS && DateIs(&date, 1969, 12, 31, 23, 59, 59),
          "utc -1 is 1969-12-31 23:59:59");
    CHECK(BSL_SAL_UtcTimeToDateConvert(-2208988800LL, &date) == BSL_SUCCESS && DateIs(&date, 1900, 1, 1, 0, 0, 0),
          "utc -2208988800 is 1900-01-01 00:00:00");
    CHECK(BSL_SAL_UtcTimeToDateConvert(951782400LL, &date) == BSL_SUCCESS && DateIs(&date, 2000, 2, 29, 0, 0, 0),
          "utc 951782400 is the leap day 2000-02-29");
    CHECK(BSL_SAL_UtcTimeToDateConvert(4102444800LL, &date) == BSL_SUCCESS && DateIs(&date, 2100, 1, 1, 0, 0, 0),
          "utc 4102444800 (beyond 2038) is 2100-01-01");
    CHECK(BSL_SAL_UtcTimeToDateConvert(4107542399LL, &date) == BSL_SUCCESS && DateIs(&date, 2100, 2, 28, 23, 59, 59),
          "2100 is not a leap year");

    int64_t utc = 0;
    CHECK(BSL_SAL_DateToUtcTimeConvert(&date, &utc) == BSL_SUCCESS && utc == 4107542399LL, "date -> utc round trip");

    uint64_t ns1 = BSL_SAL_TIME_GetNSec();
    NativeSleepMs(20);
    uint64_t ns2 = BSL_SAL_TIME_GetNSec();
    CHECK(ns1 != 0 && ns2 > ns1 && (ns2 - ns1) >= 10000000ULL && (ns2 - ns1) < 5000000000ULL,
          "nanosecond clock measures a 20 ms sleep");
    CHECK(BSL_SAL_TicksPerSec() > 0, "ticks per second");
}

/* ---------- files and library names ---------- */

static void TestFile(void)
{
    const char *path = "platform_smoke_tmp.txt";
    const char content[] = "openHiTLS platform smoke test\nsecond line\n";
    bsl_sal_file_handle file = NULL;

    CHECK(BSL_SAL_FileOpen(&file, path, "wb") == BSL_SUCCESS, "file open for write");
    CHECK(BSL_SAL_FileWrite(file, content, 1, sizeof(content) - 1) == BSL_SUCCESS, "file write");
    BSL_SAL_FileClose(file);

    size_t len = 0;
    CHECK(BSL_SAL_FileLength(path, &len) == BSL_SUCCESS && len == sizeof(content) - 1, "file length");

    char buf[128] = {0};
    size_t readLen = 0;
    file = NULL;
    CHECK(BSL_SAL_FileOpen(&file, path, "rb") == BSL_SUCCESS, "file open for read");
    CHECK(BSL_SAL_FileRead(file, buf, 1, sizeof(buf), &readLen) == BSL_SUCCESS, "file read");
    CHECK(readLen == sizeof(content) - 1 && memcmp(buf, content, readLen) == 0, "file content is unchanged");
    BSL_SAL_FileClose(file);
    (void)remove(path);

    file = NULL;
    CHECK(BSL_SAL_FileOpen(&file, "platform_smoke_missing.txt", "rb") != BSL_SUCCESS && file == NULL,
          "opening a missing file fails");

    /* Bytes that a text-mode stream would alter: line endings and the 0x1A end-of-file marker. */
    const uint8_t binary[] = {0x30, 0x0d, 0x0a, 0x1a, 0x00, 0x0a, 0xff};
    uint8_t readBack[sizeof(binary) + 1] = {0};
    uint32_t ioLen = 0;
    BSL_UIO *out = BSL_UIO_New(BSL_UIO_FileMethod());
    bool written = out != NULL &&
                   BSL_UIO_Ctrl(out, BSL_UIO_FILE_OPEN, BSL_UIO_FILE_WRITE, (void *)(uintptr_t)path) == BSL_SUCCESS &&
                   BSL_UIO_Write(out, binary, sizeof(binary), &ioLen) == BSL_SUCCESS && ioLen == sizeof(binary);
    BSL_UIO_Free(out);
    CHECK(written, "file UIO writes binary data");
    CHECK(BSL_SAL_FileLength(path, &len) == BSL_SUCCESS && len == sizeof(binary),
          "file UIO does not translate line endings on write");
    BSL_UIO *in = BSL_UIO_New(BSL_UIO_FileMethod());
    ioLen = 0;
    bool readOk = in != NULL &&
                  BSL_UIO_Ctrl(in, BSL_UIO_FILE_OPEN, BSL_UIO_FILE_READ, (void *)(uintptr_t)path) == BSL_SUCCESS &&
                  BSL_UIO_Read(in, readBack, sizeof(readBack), &ioLen) == BSL_SUCCESS;
    BSL_UIO_Free(in);
    CHECK(readOk && ioLen == sizeof(binary) && memcmp(readBack, binary, sizeof(binary)) == 0,
          "file UIO reads binary data back unchanged");
    (void)remove(path);
}

static void TestOidString(void)
{
    /* 1.2.4294967296: the last arc does not fit into 32 bits. */
    const uint8_t oid[] = {0x2a, 0x90, 0x80, 0x80, 0x80, 0x00};
    char *text = BSL_OBJ_GetOidNumericString(oid, sizeof(oid));
    CHECK(text != NULL && strcmp(text, "1.2.4294967296") == 0, "OID arc above 32 bits is printed in full");
    BSL_SAL_Free(text);
}

static void TestLibName(void)
{
    char *name = NULL;
    CHECK(BSL_SAL_LibNameFormat(BSL_SAL_LIB_FMT_LIBSO, "smoke", &name) == BSL_SUCCESS, "library name format");
#if defined(_WIN32)
    CHECK(name != NULL && strcmp(name, "libsmoke.dll") == 0, "library name uses .dll");
#elif defined(__APPLE__)
    CHECK(name != NULL && strcmp(name, "libsmoke.dylib") == 0, "library name uses .dylib");
#else
    CHECK(name != NULL && strcmp(name, "libsmoke.so") == 0, "library name uses .so");
#endif
    BSL_SAL_Free(name);

    void *handle = NULL;
    CHECK(BSL_SAL_LoadLib("platform_smoke_missing_library", &handle) == BSL_SAL_ERR_DL_NOT_FOUND,
          "loading a missing library reports not found");
}

/* ---------- sockets ---------- */

static NativeSocket ListenOnLoopback(uint16_t *port)
{
    struct sockaddr_in addr;
    NativeSockLen addrLen = (NativeSockLen)sizeof(addr);
    NativeSocket listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == NATIVE_SOCKET_INVALID) {
        return NATIVE_SOCKET_INVALID;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr *)&addr, &addrLen) != 0) {
        NativeSocketClose(listener);
        return NATIVE_SOCKET_INVALID;
    }
    *port = ntohs(addr.sin_port);
    return listener;
}

/* The client side is created and connected through the SAL wrappers. */
static int32_t ConnectToLoopback(uint16_t port)
{
    struct sockaddr_in addr;
    int32_t reuse = 1;
    int32_t fd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, SAL_NET_IPPROTO_TCP);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (BSL_SAL_SetSockopt(fd, SAL_NET_SOL_SOCKET, SAL_NET_SO_REUSEADDR, &reuse, (int32_t)sizeof(reuse)) !=
            BSL_SUCCESS ||
        BSL_SAL_SockConnect(fd, (BSL_SAL_SockAddr)&addr, sizeof(addr)) != BSL_SUCCESS) {
        (void)BSL_SAL_SockClose(fd);
        return -1;
    }
    return fd;
}

static void TestSocket(void)
{
    uint16_t port = 0;
    const char msg[] = "ping";
    char echo[16] = {0};
    uint32_t readLen = 0;
    uint32_t flags = 0;

#ifdef _WIN32
    /* This test creates its listener itself, so it starts Winsock like any application. */
    WSADATA wsaData;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsaData) == 0, "WSAStartup");
#endif
    NativeSocket listener = ListenOnLoopback(&port);
    CHECK(listener != NATIVE_SOCKET_INVALID, "native listener");
    if (listener == NATIVE_SOCKET_INVALID) {
        return;
    }
    int32_t client = ConnectToLoopback(port);
    CHECK(client >= 0, "SAL socket, setsockopt(SO_REUSEADDR) and connect");
    if (client < 0) {
        NativeSocketClose(listener);
        return;
    }
    NativeSocket server = accept(listener, NULL, NULL);
    CHECK(server != NATIVE_SOCKET_INVALID, "native accept");
    if (server == NATIVE_SOCKET_INVALID) {
        (void)BSL_SAL_SockClose(client);
        NativeSocketClose(listener);
        return;
    }

    CHECK(BSL_SAL_SockSend(client, msg, sizeof(msg), 0) == (int32_t)sizeof(msg), "SAL send");
    CHECK(recv(server, echo, sizeof(echo), 0) == (int)sizeof(msg), "native recv");
    CHECK(send(server, echo, sizeof(msg), 0) == (int)sizeof(msg), "native send");
    memset(echo, 0, sizeof(echo));
    CHECK(BSL_SAL_SockRecv(client, echo, sizeof(echo), 0) == (int32_t)sizeof(msg), "SAL recv");
    CHECK(memcmp(echo, msg, sizeof(msg)) == 0, "echo payload is unchanged");

    /* A non-blocking read with nothing pending has to be reported as "retry", not as an error. */
    unsigned long nonBlocking = 1;
    CHECK(BSL_SAL_Ioctlsocket(client, (long)FIONBIO, &nonBlocking) == BSL_SUCCESS, "SAL ioctl(FIONBIO)");
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    CHECK(uio != NULL && BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(client), &client) == BSL_SUCCESS,
          "TCP UIO on the client socket");
    if (uio != NULL) {
        CHECK(BSL_UIO_Read(uio, echo, sizeof(echo), &readLen) == BSL_SUCCESS && readLen == 0,
              "non-blocking UIO read without data succeeds with 0 bytes");
        CHECK(BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_SHOULD_RETRY, &flags) == BSL_SUCCESS && flags != 0,
              "non-blocking UIO read without data asks for a retry");
        CHECK(send(server, msg, sizeof(msg), 0) == (int)sizeof(msg), "native send for the UIO read");
        for (int i = 0; i < 2000 && readLen == 0; i++) {
            if (BSL_UIO_Read(uio, echo, sizeof(echo), &readLen) != BSL_SUCCESS) {
                break;
            }
            if (readLen == 0) {
                NativeSleepMs(1);
            }
        }
        CHECK(readLen == sizeof(msg), "non-blocking UIO read delivers the data once it arrives");
        BSL_UIO_Free(uio);
    }

    CHECK(BSL_SAL_SockClose(client) == BSL_SUCCESS, "SAL socket close");
    NativeSocketClose(server);
    NativeSocketClose(listener);
}

/* A datagram that is longer than the read buffer is cut to the buffer size and the rest is
 * dropped. It must not turn into a read error: any host can send one to an open UDP port. */
static void TestUdpSocket(void)
{
    struct sockaddr_in addr;
    NativeSockLen addrLen = (NativeSockLen)sizeof(addr);
    uint8_t datagram[600];
    uint8_t buf[100] = {0};
    uint32_t readLen = 0;
    int32_t soError = -1;
    int32_t soErrorLen = (int32_t)sizeof(soError);
    int32_t sendClose;

    int32_t receiver = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, SAL_NET_IPPROTO_UDP);
    int32_t sender = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, SAL_NET_IPPROTO_UDP);
    CHECK(receiver >= 0 && sender >= 0, "SAL UDP sockets");
    if (receiver < 0 || sender < 0) {
        if (sender >= 0) {
            (void)BSL_SAL_SockClose(sender);
        }
        if (receiver >= 0) {
            (void)BSL_SAL_SockClose(receiver);
        }
        return;
    }
#ifdef _WIN32
    DWORD timeout = 3000;
#else
    struct timeval timeout = {3, 0};
#endif
    /* A local firewall may discard a datagram even after sendto succeeds. */
    if (setsockopt((NativeSocket)receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) != 0) {
        CHECK(false, "set UDP receive timeout");
        goto cleanup;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(BSL_SAL_SockBind(receiver, (BSL_SAL_SockAddr)&addr, sizeof(addr)) == BSL_SUCCESS, "SAL bind");
    CHECK(getsockname((NativeSocket)receiver, (struct sockaddr *)&addr, &addrLen) == 0, "native getsockname");
    CHECK(BSL_SAL_GetSockopt(receiver, SAL_NET_SOL_SOCKET, SAL_NET_SO_ERROR, &soError, &soErrorLen) == BSL_SUCCESS &&
              soError == 0,
          "SAL getsockopt(SO_ERROR)");

    memset(datagram, 0x5a, sizeof(datagram));
    datagram[0] = 1;
    int sent = (int)sendto((NativeSocket)sender, (const char *)datagram, (int)sizeof(datagram), 0,
                           (struct sockaddr *)&addr, (NativeSockLen)sizeof(addr));
    CHECK(sent == (int)sizeof(datagram), "native sendto, 600 bytes");
    if (sent != (int)sizeof(datagram)) {
        goto cleanup;
    }
    datagram[0] = 2;
    sent = (int)sendto((NativeSocket)sender, (const char *)datagram, 10, 0, (struct sockaddr *)&addr,
                       (NativeSockLen)sizeof(addr));
    CHECK(sent == 10, "native sendto, 10 bytes");
    if (sent != 10) {
        goto cleanup;
    }

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_UdpMethod());
    CHECK(uio != NULL && BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(receiver), &receiver) == BSL_SUCCESS,
          "UDP UIO on the receiving socket");
    if (uio != NULL) {
        CHECK(BSL_UIO_Read(uio, buf, sizeof(buf), &readLen) == BSL_SUCCESS && readLen == sizeof(buf) && buf[0] == 1,
              "UDP UIO read cuts an oversized datagram to the buffer size");
        readLen = 0;
        CHECK(BSL_UIO_Read(uio, buf, sizeof(buf), &readLen) == BSL_SUCCESS && readLen == 10 && buf[0] == 2,
              "UDP UIO read then delivers the next datagram");
        BSL_UIO_Free(uio);
    }
cleanup:
    sendClose = BSL_SAL_SockClose(sender);
    CHECK(BSL_SAL_SockClose(receiver) == BSL_SUCCESS && sendClose == BSL_SUCCESS, "SAL UDP socket close");
}

/* ---------- crypto ---------- */

static void TestRand(void)
{
    uint8_t buf1[64] = {0};
    uint8_t buf2[64] = {0};
    const uint8_t zero[64] = {0};
    CHECK(CRYPT_EAL_RandbytesEx(NULL, buf1, sizeof(buf1)) == CRYPT_SUCCESS, "drbg random bytes");
    CHECK(CRYPT_EAL_RandbytesEx(NULL, buf2, sizeof(buf2)) == CRYPT_SUCCESS, "drbg random bytes again");
    CHECK(memcmp(buf1, zero, sizeof(buf1)) != 0 && memcmp(buf1, buf2, sizeof(buf1)) != 0,
          "drbg outputs are non-zero and differ");
    CHECK(CRYPT_EAL_RandSeedEx(NULL) == CRYPT_SUCCESS, "drbg reseed from the system entropy source");
}

static void TestDigest(CRYPT_MD_AlgId id, const char *name, const uint8_t *expected, uint32_t expectedLen)
{
    const uint8_t data[] = {'a', 'b', 'c'};
    uint8_t digest[64] = {0};
    uint32_t digestLen = sizeof(digest);
    CRYPT_EAL_MdCtx *ctx = CRYPT_EAL_MdNewCtx(id);
    bool ok = ctx != NULL && CRYPT_EAL_MdInit(ctx) == CRYPT_SUCCESS &&
              CRYPT_EAL_MdUpdate(ctx, data, sizeof(data)) == CRYPT_SUCCESS &&
              CRYPT_EAL_MdFinal(ctx, digest, &digestLen) == CRYPT_SUCCESS;
    CHECK(ok && digestLen == expectedLen && memcmp(digest, expected, expectedLen) == 0, name);
    CRYPT_EAL_MdFreeCtx(ctx);
}

static void TestDigests(void)
{
    /* FIPS 180-4 "abc" known answers. */
    static const uint8_t sha256[] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                     0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                     0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    static const uint8_t sha512[] = {0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae,
                                     0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e,
                                     0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1,
                                     0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23,
                                     0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f};
    TestDigest(CRYPT_MD_SHA256, "sha256 known answer", sha256, sizeof(sha256));
    TestDigest(CRYPT_MD_SHA512, "sha512 known answer", sha512, sizeof(sha512));
}

static void TestAesCbc(void)
{
    uint8_t key[16] = {0};
    uint8_t iv[16] = {0};
    const char plain[] = "platform smoke test plaintext";
    uint8_t cipherText[64] = {0};
    uint8_t plainText[64] = {0};
    uint32_t outLen = sizeof(cipherText);
    uint32_t cipherLen = 0;
    uint32_t plainLen = 0;
    bool ok = CRYPT_EAL_RandbytesEx(NULL, key, sizeof(key)) == CRYPT_SUCCESS &&
              CRYPT_EAL_RandbytesEx(NULL, iv, sizeof(iv)) == CRYPT_SUCCESS;

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(CRYPT_CIPHER_AES128_CBC);
    ok = ok && ctx != NULL && CRYPT_EAL_CipherInit(ctx, key, sizeof(key), iv, sizeof(iv), true) == CRYPT_SUCCESS &&
         CRYPT_EAL_CipherSetPadding(ctx, CRYPT_PADDING_PKCS7) == CRYPT_SUCCESS &&
         CRYPT_EAL_CipherUpdate(ctx, (const uint8_t *)plain, sizeof(plain), cipherText, &outLen) == CRYPT_SUCCESS;
    cipherLen = outLen;
    outLen = sizeof(cipherText) - cipherLen;
    ok = ok && CRYPT_EAL_CipherFinal(ctx, cipherText + cipherLen, &outLen) == CRYPT_SUCCESS;
    cipherLen += outLen;
    CHECK(ok && cipherLen == 32 && memcmp(cipherText, plain, sizeof(plain)) != 0, "aes-128-cbc encrypt");

    outLen = sizeof(plainText);
    ok = ok && CRYPT_EAL_CipherInit(ctx, key, sizeof(key), iv, sizeof(iv), false) == CRYPT_SUCCESS &&
         CRYPT_EAL_CipherSetPadding(ctx, CRYPT_PADDING_PKCS7) == CRYPT_SUCCESS &&
         CRYPT_EAL_CipherUpdate(ctx, cipherText, cipherLen, plainText, &outLen) == CRYPT_SUCCESS;
    plainLen = outLen;
    outLen = sizeof(plainText) - plainLen;
    ok = ok && CRYPT_EAL_CipherFinal(ctx, plainText + plainLen, &outLen) == CRYPT_SUCCESS;
    plainLen += outLen;
    CHECK(ok && plainLen == sizeof(plain) && memcmp(plainText, plain, plainLen) == 0, "aes-128-cbc round trip");
    CRYPT_EAL_CipherFreeCtx(ctx);
}

static void TestEcdsa(void)
{
    const uint8_t msg[] = "message signed by the platform smoke test";
    uint8_t tampered[sizeof(msg)];
    uint8_t sig[160] = {0};
    uint32_t sigLen = sizeof(sig);

    CRYPT_EAL_PkeyCtx *ctx = CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_ECDSA);
    bool ok = ctx != NULL && CRYPT_EAL_PkeySetParaById(ctx, CRYPT_ECC_NISTP256) == CRYPT_SUCCESS &&
              CRYPT_EAL_PkeyGen(ctx) == CRYPT_SUCCESS;
    CHECK(ok, "ecdsa p-256 key generation");
    ok = ok && CRYPT_EAL_PkeySign(ctx, CRYPT_MD_SHA256, msg, sizeof(msg), sig, &sigLen) == CRYPT_SUCCESS;
    CHECK(ok && CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SHA256, msg, sizeof(msg), sig, sigLen) == CRYPT_SUCCESS,
          "ecdsa p-256 sign and verify");
    memcpy(tampered, msg, sizeof(msg));
    tampered[0] ^= 0x01;
    CHECK(ok && CRYPT_EAL_PkeyVerify(ctx, CRYPT_MD_SHA256, tampered, sizeof(tampered), sig, sigLen) != CRYPT_SUCCESS,
          "ecdsa p-256 rejects a tampered message");
    CRYPT_EAL_PkeyFreeCtx(ctx);
}

/* ---------- TLS 1.2 PSK handshake over a loopback TCP connection ---------- */

#define TLS_PSK_HINT     "platform-smoke"
#define TLS_PSK_IDENTITY "smoke-client"
#define TLS_REQUEST      "tls request"
#define TLS_REPLY        "tls reply"

static const uint8_t g_tlsPsk[] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
                                   0x11, 0x33, 0x55, 0x77, 0x99, 0xbb, 0xdd, 0xff};

typedef struct {
    NativeSocket listener;
    uint16_t cipherSuite;
    int32_t result;
} TlsServerArg;

static uint32_t TlsPskClientCb(HITLS_Ctx *ctx, const uint8_t *hint, uint8_t *identity, uint32_t maxIdentityLen,
                               uint8_t *psk, uint32_t maxPskLen)
{
    (void)ctx;
    if (hint == NULL || strcmp((const char *)hint, TLS_PSK_HINT) != 0 || identity == NULL || psk == NULL ||
        maxIdentityLen <= strlen(TLS_PSK_IDENTITY) || maxPskLen < sizeof(g_tlsPsk)) {
        return 0;
    }
    memcpy(identity, TLS_PSK_IDENTITY, strlen(TLS_PSK_IDENTITY) + 1);
    memcpy(psk, g_tlsPsk, sizeof(g_tlsPsk));
    return sizeof(g_tlsPsk);
}

static uint32_t TlsPskServerCb(HITLS_Ctx *ctx, const uint8_t *identity, uint8_t *psk, uint32_t maxPskLen)
{
    (void)ctx;
    if (identity == NULL || strcmp((const char *)identity, TLS_PSK_IDENTITY) != 0 || psk == NULL ||
        maxPskLen < sizeof(g_tlsPsk)) {
        return 0;
    }
    memcpy(psk, g_tlsPsk, sizeof(g_tlsPsk));
    return sizeof(g_tlsPsk);
}

static HITLS_Config *TlsNewConfig(uint16_t cipherSuite, bool server)
{
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    if (config == NULL) {
        return NULL;
    }
    int32_t ret = HITLS_CFG_SetCipherSuites(config, &cipherSuite, 1);
    if (ret == HITLS_SUCCESS && server) {
        ret = HITLS_CFG_SetClientVerifySupport(config, false);
        ret |= HITLS_CFG_SetPskIdentityHint(config, (const uint8_t *)TLS_PSK_HINT, (uint32_t)strlen(TLS_PSK_HINT));
        ret |= HITLS_CFG_SetPskServerCallback(config, TlsPskServerCb);
    } else if (ret == HITLS_SUCCESS) {
        ret = HITLS_CFG_SetPskClientCallback(config, TlsPskClientCb);
    }
    if (ret != HITLS_SUCCESS) {
        HITLS_CFG_FreeConfig(config);
        return NULL;
    }
    return config;
}

/* Runs one side of the exchange on an already connected socket. */
static int32_t TlsRunPeer(int32_t fd, uint16_t cipherSuite, bool server)
{
    uint8_t buf[64] = {0};
    uint32_t len = 0;
    const char *sendText = server ? TLS_REPLY : TLS_REQUEST;
    const char *expectText = server ? TLS_REQUEST : TLS_REPLY;
    HITLS_Config *config = TlsNewConfig(cipherSuite, server);
    HITLS_Ctx *ctx = (config == NULL) ? NULL : HITLS_New(config);
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    int32_t ret = (ctx != NULL && uio != NULL) ? HITLS_SUCCESS : HITLS_MEMALLOC_FAIL;

    if (ret == HITLS_SUCCESS) {
        ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_SetUio(ctx, uio);
    }
    if (ret == HITLS_SUCCESS) {
        ret = server ? HITLS_Accept(ctx) : HITLS_Connect(ctx);
    }
    if (ret == HITLS_SUCCESS && !server) {
        ret = HITLS_Write(ctx, (const uint8_t *)sendText, (uint32_t)strlen(sendText), &len);
    }
    if (ret == HITLS_SUCCESS) {
        ret = HITLS_Read(ctx, buf, sizeof(buf) - 1, &len);
    }
    if (ret == HITLS_SUCCESS && (len != strlen(expectText) || memcmp(buf, expectText, len) != 0)) {
        ret = HITLS_INTERNAL_EXCEPTION;
    }
    if (ret == HITLS_SUCCESS && server) {
        ret = HITLS_Write(ctx, (const uint8_t *)sendText, (uint32_t)strlen(sendText), &len);
    }
    if (ctx != NULL) {
        (void)HITLS_Close(ctx);
    }
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(config);
    BSL_UIO_Free(uio);
    return ret;
}

static void *TlsServerThread(void *arg)
{
    TlsServerArg *serverArg = (TlsServerArg *)arg;
    NativeSocket conn = accept(serverArg->listener, NULL, NULL);
    if (conn == NATIVE_SOCKET_INVALID) {
        serverArg->result = HITLS_INTERNAL_EXCEPTION;
        return NULL;
    }
    serverArg->result = TlsRunPeer((int32_t)conn, serverArg->cipherSuite, true);
    NativeSocketClose(conn);
    /* The error stack is per thread: release the one of this thread before it exits. */
    BSL_ERR_RemoveErrorStack(false);
    return NULL;
}

static void TestTlsHandshake(uint16_t cipherSuite, const char *name)
{
    uint16_t port = 0;
    BSL_SAL_ThreadId thread = NULL;
    TlsServerArg serverArg = {NATIVE_SOCKET_INVALID, cipherSuite, HITLS_INTERNAL_EXCEPTION};
    int32_t clientRet = HITLS_INTERNAL_EXCEPTION;

    serverArg.listener = ListenOnLoopback(&port);
    if (serverArg.listener == NATIVE_SOCKET_INVALID) {
        CHECK(false, name);
        return;
    }
    int32_t fd = ConnectToLoopback(port);
    /* Connect to the listening socket before starting a blocking accept. */
    if (fd < 0 || BSL_SAL_ThreadCreate(&thread, TlsServerThread, &serverArg) != BSL_SUCCESS) {
        if (fd >= 0) {
            (void)BSL_SAL_SockClose(fd);
        }
        NativeSocketClose(serverArg.listener);
        CHECK(false, name);
        return;
    }
    clientRet = TlsRunPeer(fd, cipherSuite, false);
    (void)BSL_SAL_SockClose(fd);
    BSL_SAL_ThreadClose(thread);
    NativeSocketClose(serverArg.listener);
    if (clientRet != HITLS_SUCCESS || serverArg.result != HITLS_SUCCESS) {
        printf("      client result 0x%x, server result 0x%x\n", (unsigned int)clientRet,
               (unsigned int)serverArg.result);
    }
    CHECK(clientRet == HITLS_SUCCESS && serverArg.result == HITLS_SUCCESS, name);
}

int main(void)
{
    /* Unbuffered, so that the log is complete even if a check crashes the process. */
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    printf("== openHiTLS platform smoke test ==\n");

    int32_t ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    CHECK(ret == CRYPT_SUCCESS, "CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL)");
    if (ret != CRYPT_SUCCESS) {
        printf("      CRYPT_EAL_Init returned 0x%x\n", (unsigned int)ret);
        return 1;
    }
    HITLS_CertMethodInit();
    HITLS_CryptMethodInit();

    TestThread();
    TestCondVar();
    TestThreadLocal();
#if !defined(PLATFORM_SMOKE_ASAN)
    TestCoroutine();
    TestAsync();
#else
    printf("SKIP: coroutine and async tests are excluded under AddressSanitizer\n");
#endif
    TestTime();
    TestFile();
    TestLibName();
    TestOidString();
    TestSocket();
    TestUdpSocket();
    TestRand();
    TestDigests();
    TestAesCbc();
    TestEcdsa();
    TestTlsHandshake(HITLS_PSK_WITH_AES_128_CBC_SHA256, "tls 1.2 handshake and data, PSK with AES-128-CBC-SHA256");
    TestTlsHandshake(HITLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256,
                     "tls 1.2 handshake and data, ECDHE-PSK with AES-128-GCM-SHA256");

    BSL_ERR_RemoveErrorStack(true);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);

    if (g_failures != 0) {
        printf("== %d of %d checks FAILED ==\n", g_failures, g_checks);
        return 1;
    }
    printf("== all %d checks passed ==\n", g_checks);
    return 0;
}
