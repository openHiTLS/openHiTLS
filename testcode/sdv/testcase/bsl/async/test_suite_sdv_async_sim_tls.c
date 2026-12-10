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

/* INCLUDE_BASE test_suite_sdv_async_sim */

/* BEGIN_HEADER */
#include "hitls.h"
#include "hitls_config.h"
#include "frame_tls.h"
#include "frame_link.h"
#include "bsl_log.h"
#include "simulate_io.h"
#include "hlt_type.h"
#include "cert_callback.h"
#include "hitls_session.h"
#include "frame_async.h"
#include "sim_prov_ctrl.h"
#include "crypt_errno.h"
#include <errno.h>
#include <pthread.h>
#ifdef _WIN32
/* The notify object is a loopback socket pair on Windows; Winsock waits on sockets only. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

/* ---- cross-case helpers for TC012 / TC019 (kept in the BEGIN_HEADER block
 * per the suite convention: every static definition lives inside
 * BEGIN_HEADER..END_HEADER) ---- */
typedef struct {
    HITLS_Ctx *ctx;
    int32_t ret;
} UserT2Args;

static UserT2Args g_userT2Arg;

#define USER_DRIVE_MAX_ROUNDS 64

static bool UserDriveCanContinue(int32_t rc)
{
    return rc == HITLS_SUCCESS || rc == HITLS_REC_NORMAL_RECV_BUF_EMPTY ||
           rc == HITLS_REC_NORMAL_IO_BUSY || rc == HITLS_WANT_ASYNC_JOB;
}

static void *UserT2Entry(void *arg)
{
    (void)arg;
    (void)BSL_ASYNC_InitThread(2, 0, 0);
    g_userT2Arg.ret = HITLS_Accept(g_userT2Arg.ctx);
    BSL_ASYNC_CleanupThread();
    return NULL;
}

/* Drive a secondary handshake (renegotiation/PHA) with the given client entry
 * (0=Read, 1=Peek, 2=Write, 3=DoHandShake). Alternates: entry call ->
 * transfer -> server Accept -> transfer, until a pause or completion. Returns
 * PAUSED when either end pauses (*pausedClient reports which end). */
static int32_t UserDriveSecondary(FRAME_LinkObj *cl, FRAME_LinkObj *sl, int entry,
    uint8_t *buf, uint32_t size, uint32_t *len, bool *pausedClient, bool srvAccept)
{
    HITLS_Ctx *cc = FRAME_GetTlsCtx(cl);
    HITLS_Ctx *sc = FRAME_GetTlsCtx(sl);
    for (uint32_t i = 0; i < USER_DRIVE_MAX_ROUNDS; i++) {
        int32_t rc;
        if (entry == 0) {
            rc = HITLS_Read(cc, buf, size, len);
        } else if (entry == 1) {
            rc = HITLS_Peek(cc, buf, size, len);
        } else if (entry == 2) {
            rc = HITLS_Write(cc, buf, size, len);
        } else {
            rc = HITLS_DoHandShake(cc);
        }
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (pausedClient != NULL) {
                *pausedClient = true;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        (void)FRAME_TrasferMsgBetweenLink(cl, sl);
        /* server driven with Read (secondary handshake) or Accept (initial
         * handshake) per the caller's srvAccept */
        {
            uint8_t sbuf[64];
            uint32_t slen = 0;
            rc = srvAccept ? HITLS_Accept(sc) : HITLS_Read(sc, sbuf, sizeof(sbuf), &slen);
        }
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (pausedClient != NULL) {
                *pausedClient = false;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        /* check completion: during renegotiation the state transitions
         * through SecRenego; when both return to Transporting (= TLS_CONNECTED),
         * the secondary handshake is done */
        {
            uint32_t stc = 0;
            uint32_t sts = 0;
            (void)HITLS_GetHandShakeState(cc, &stc);
            (void)HITLS_GetHandShakeState(sc, &sts);
            if (stc == (uint32_t)TLS_CONNECTED && sts == (uint32_t)TLS_CONNECTED) {
                return HITLS_SUCCESS;
            }
        }
    }
    return HITLS_INTERNAL_EXCEPTION;
}

/* One server Accept round, with IO_BUSY retry. */
static int32_t UserServerRound(FRAME_LinkObj *cl, FRAME_LinkObj *sl)
{
    int32_t ret = HITLS_INTERNAL_EXCEPTION;
    for (uint32_t guard = 0; guard < 8; guard++) {
        ret = HITLS_Accept(FRAME_GetTlsCtx(sl));
                if (ret != HITLS_REC_NORMAL_IO_BUSY) {
            return ret;
        }
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        (void)FRAME_TrasferMsgBetweenLink(cl, sl);
    }
    return ret;
}


typedef struct {
    int32_t ret;
} UserBslJobArg;

static int32_t UserBslPauseOnceJob(void *arg)
{
    UserBslJobArg *a = (UserBslJobArg *)arg;
    (void)BSL_ASYNC_PauseTask();
    return a->ret;
}
/* END_HEADER */

/*
 * This suite implements the SR-ASYNC-001 test case document. Naming rule:
 * SDV_TLS_ASYNC_TC0NN maps to case N of that document. Every case drives the
 * connection pair manually from the user's perspective: alternating
 * HITLS_Connect / HITLS_Accept calls, moving the memory-UIO data between the
 * two links with FRAME_TrasferMsgBetweenLink. FRAME_ASYNC_Pump/Handshake is
 * not used: it would swallow the PAUSED return of the handshake, and every
 * case must observe that return.
 */

/* Total PAUSED count observed by the drive helpers (both ends combined). */
typedef struct {
    uint32_t pausedCount;
} UserDriveStat;

/* Returns true when the protocol return code means the handshake can continue. */

/*
 * Manual drive loop: client Connect -> transfer -> server Accept -> transfer.
 * Returns HITLS_ASYNC_ERR_PAUSED (counted) when either end pauses, the fatal
 * error code on failure, and HITLS_SUCCESS once both ends are TLS_CONNECTED.
 */
static int32_t UserDrivePair(FRAME_LinkObj *cl, FRAME_LinkObj *sl, UserDriveStat *ds)
{
    HITLS_Ctx *cc = FRAME_GetTlsCtx(cl);
    HITLS_Ctx *sc = FRAME_GetTlsCtx(sl);
    for (uint32_t i = 0; i < USER_DRIVE_MAX_ROUNDS; i++) {
        int32_t rc = HITLS_Connect(cc);
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (ds != NULL) {
                ds->pausedCount++;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        (void)FRAME_TrasferMsgBetweenLink(cl, sl);
        rc = HITLS_Accept(sc);
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (ds != NULL) {
                ds->pausedCount++;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        uint32_t stc = 0;
        uint32_t sts = 0;
        (void)HITLS_GetHandShakeState(cc, &stc);
        (void)HITLS_GetHandShakeState(sc, &sts);
        if (stc == (uint32_t)TLS_CONNECTED && sts == (uint32_t)TLS_CONNECTED) {
            return HITLS_SUCCESS;
        }
    }
    return HITLS_INTERNAL_EXCEPTION;
}

/*
 * Pull-model manual drive loop, mirroring the pump discipline: data is moved
 * into an end only when that end reported WANT_READ (its receive buffer is
 * drained). The unconditional transfer of UserDrivePair is safe only for
 * single-pause flows: with many pauses at arbitrary points it can drop a
 * pending record when the receiver still holds data (the memory UIO takes one
 * blob per direction and a failed receive discards the pulled bytes), which
 * desynchronizes the record stream and stalls the handshake.
 * Returns HITLS_ASYNC_ERR_PAUSED (counted) when either end pauses, the fatal
 * error code on failure, and HITLS_SUCCESS once both ends are TLS_CONNECTED.
 */
static int32_t UserDrivePairPull(FRAME_LinkObj *cl, FRAME_LinkObj *sl, UserDriveStat *ds)
{
    HITLS_Ctx *cc = FRAME_GetTlsCtx(cl);
    HITLS_Ctx *sc = FRAME_GetTlsCtx(sl);
    for (uint32_t i = 0; i < USER_DRIVE_MAX_ROUNDS; i++) {
        int32_t rc = HITLS_Connect(cc);
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (ds != NULL) {
                ds->pausedCount++;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        if (HITLS_GetError(cc, rc) == HITLS_WANT_READ) {
            (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        }
        rc = HITLS_Accept(sc);
        if (rc == HITLS_ASYNC_ERR_PAUSED) {
            if (ds != NULL) {
                ds->pausedCount++;
            }
            return rc;
        }
        if (!UserDriveCanContinue(rc)) {
            return rc;
        }
        if (HITLS_GetError(sc, rc) == HITLS_WANT_READ) {
            (void)FRAME_TrasferMsgBetweenLink(cl, sl);
        }
        uint32_t stc = 0;
        uint32_t sts = 0;
        (void)HITLS_GetHandShakeState(cc, &stc);
        (void)HITLS_GetHandShakeState(sc, &sts);
        if (stc == (uint32_t)TLS_CONNECTED && sts == (uint32_t)TLS_CONNECTED) {
            return HITLS_SUCCESS;
        }
    }
    return HITLS_INTERNAL_EXCEPTION;
}

/* Application callback for the callback-path cases: count and enqueue the ctx.
 * Nothing else: the callback never modifies protocol state. */
#define USER_QUEUE_DEPTH 8
typedef struct {
    HITLS_Ctx *ctx[USER_QUEUE_DEPTH];
    uint32_t queued;
    uint32_t count;
} UserCbQueue;

static int32_t UserDoneCallback(HITLS_Ctx *ctx, void *arg)
{
    UserCbQueue *q = (UserCbQueue *)arg;
    q->count++;
    if (q->queued < USER_QUEUE_DEPTH) {
        q->ctx[q->queued++] = ctx;
    }
    return HITLS_SUCCESS;
}

/* Create a TLS1.2 / ECDHE_RSA async config pair; returns false on failure. */
static bool UserNewTls12Pair(CRYPT_EAL_LibCtx *libCtx, HITLS_Config **cfgC, HITLS_Config **cfgS)
{
    uint16_t suite = HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    *cfgC = HITLS_CFG_ProviderNewTLS12Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    *cfgS = HITLS_CFG_ProviderNewTLS12Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    if (*cfgC == NULL || *cfgS == NULL) {
        return false;
    }
    if (HITLS_CFG_SetCipherSuites(*cfgC, &suite, 1) != HITLS_SUCCESS ||
        HITLS_CFG_SetCipherSuites(*cfgS, &suite, 1) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetModeSupport(*cfgC, HITLS_MODE_ASYNC) != HITLS_SUCCESS ||
        HITLS_CFG_SetModeSupport(*cfgS, HITLS_MODE_ASYNC) != HITLS_SUCCESS) {
        return false;
    }
    return true;
}

/* END_HEADER is not used here; the base file owns the header block. */


/* ======== secondary-handshake helpers (renego / PHA) ======== */

/* Establish the connection pair with the manual drive loop (empty scenario table). */
static int32_t UserEstablish(FRAME_LinkObj *cl, FRAME_LinkObj *sl)
{
    return UserDrivePair(cl, sl, NULL);
}

/* TLS1.3 + PHA on both ends + server-side client verification enabled; the
 * client loads its own certificate so its CertificateVerify signature runs
 * during the PHA. */
static bool UserNewTls13PhaPair(CRYPT_EAL_LibCtx *libCtx, HITLS_Config **cfgC, HITLS_Config **cfgS,
    bool clientCert)
{
    uint16_t group = HITLS_EC_GROUP_SECP256R1;
    *cfgC = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    *cfgS = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    if (*cfgC == NULL || *cfgS == NULL) {
        return false;
    }
    if (HITLS_CFG_SetGroups(*cfgC, &group, 1) != HITLS_SUCCESS ||
        HITLS_CFG_SetGroups(*cfgS, &group, 1) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetTicketNums(*cfgC, 0) != HITLS_SUCCESS ||
        HITLS_CFG_SetTicketNums(*cfgS, 0) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetModeSupport(*cfgC, HITLS_MODE_ASYNC) != HITLS_SUCCESS ||
        HITLS_CFG_SetModeSupport(*cfgS, HITLS_MODE_ASYNC) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetPostHandshakeAuthSupport(*cfgC, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetPostHandshakeAuthSupport(*cfgS, true) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetClientVerifySupport(*cfgS, true) != HITLS_SUCCESS) {
        return false;
    }
    if (clientCert &&
        HiTLS_X509_LoadCertAndKey(*cfgC, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
            RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3, NULL) != HITLS_SUCCESS) {
        return false;
    }
    return true;
}

/* TLS1.2 + optional server-side client verification (mutual auth) + optional
 * client certificate. */
static bool UserNewTls12PairOpt(CRYPT_EAL_LibCtx *libCtx, HITLS_Config **cfgC, HITLS_Config **cfgS,
    bool clientVerify, bool clientCert, uint16_t suite)
{
    *cfgC = HITLS_CFG_ProviderNewTLS12Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    *cfgS = HITLS_CFG_ProviderNewTLS12Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    if (*cfgC == NULL || *cfgS == NULL) {
        return false;
    }
    if (HITLS_CFG_SetCipherSuites(*cfgC, &suite, 1) != HITLS_SUCCESS ||
        HITLS_CFG_SetCipherSuites(*cfgS, &suite, 1) != HITLS_SUCCESS) {
        return false;
    }
    if (HITLS_CFG_SetModeSupport(*cfgC, HITLS_MODE_ASYNC) != HITLS_SUCCESS ||
        HITLS_CFG_SetModeSupport(*cfgS, HITLS_MODE_ASYNC) != HITLS_SUCCESS) {
        return false;
    }
    if (clientVerify && HITLS_CFG_SetClientVerifySupport(*cfgS, true) != HITLS_SUCCESS) {
        return false;
    }
    if (clientCert &&
        HiTLS_X509_LoadCertAndKey(*cfgC, RSA_SHA_CA_PATH, RSA_SHA_CHAIN_PATH,
            RSA_SHA256_EE_PATH3, NULL, RSA_SHA256_PRIV_PATH3, NULL) != HITLS_SUCCESS) {
        return false;
    }
    return true;
}


/**
 * @test   SDV_TLS_ASYNC_TC001
 * @title  Case 1: fd-mode user integration loop (handshake driven by a poll event loop)
 * @precon Setup: simulated slow signing card (SIGN hit1 PAUSE once), INLINE device;
 *         user side: TLS1.2/ECDHE_RSA, async mode on, no callback registered (fd path).
 * @brief
 *    1. Manually drive the pair to the server ServerKeyExchange signature pause and verify
 *       the pause triple.
 *    2. Query the notify handle with the two-phase GetAllAsyncNotifyHandles; the capacity-0
 *       misuse must return SMALL_BUFFER without writing the array (sentinel 0xAA).
 *    3. Plug in the user's own event loop: poll registration -> poll wait -> read.
 *    4. Resume by re-calling the same API with the same params and drive to completion;
 *       PAUSED exactly once and no second notification on the handle (read EAGAIN).
 *    5. GetAsyncStatus / GetAllAsyncNotifyHandles both report NOT_PAUSED afterwards.
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED; HITLS_GetError maps it to
 *       HITLS_WANT_ASYNC and the rwstate is HITLS_ASYNC_PAUSED.
 *    2. The counting query reports numHandles == 1; the capacity-0 call returns
 *       HITLS_ASYNC_ERR_SMALL_BUFFER and the sentinel 0xAA survives untouched.
 *    3. poll reports exactly one readable event and reading the handle yields a positive
 *       result.
 *    4. The resumed drive returns HITLS_SUCCESS with pausedCount == 1; the follow-up read
 *       returns -1 with errno EAGAIN.
 *    5. Both queries return HITLS_ASYNC_ERR_NOT_PAUSED.
 */
/* Access to the notify object with the eventfd semantics these cases assert on:
 * a read returns the signal's 8-byte counter, fails with EAGAIN when no signal is
 * pending, and - as the eventfd read resets its counter - a drain clears every
 * signal that piled up. On Windows the object is a loopback socket pair, which
 * is a stream: a single read would leave later signals behind and make the
 * "no second notification" checks fail, so the drain loops until it would block. */
#ifdef _WIN32
static int32_t UserPollSignal(BSL_ASYNC_NotifyHandle handle, int timeoutMs)
{
    fd_set readFds;
    struct timeval tv;
    FD_ZERO(&readFds);
    FD_SET((SOCKET)handle, &readFds);
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    return select(0, &readFds, NULL, NULL, &tv);
}

/* Bytes read, or -1 with errno set (EAGAIN when nothing is pending). */
static int32_t UserReadSignal(BSL_ASYNC_NotifyHandle handle, uint64_t *val)
{
    int n = (int)recv((SOCKET)handle, (char *)val, sizeof(*val), 0);
    if (n < 0) {
        /* Winsock reports "nothing to read on a non-blocking socket" as WSAEWOULDBLOCK. */
        errno = (WSAGetLastError() == WSAEWOULDBLOCK) ? EAGAIN : EIO;
    }
    return n;
}

static void UserSleepMs(uint32_t ms)
{
    Sleep(ms);
}
#else
static int32_t UserPollSignal(BSL_ASYNC_NotifyHandle handle, int timeoutMs)
{
    struct pollfd pfd = {.fd = (int)(uintptr_t)handle, .events = POLLIN, .revents = 0};
    return poll(&pfd, 1, timeoutMs);
}

static int32_t UserReadSignal(BSL_ASYNC_NotifyHandle handle, uint64_t *val)
{
    return (int32_t)read((int)(uintptr_t)handle, val, sizeof(*val));
}

static void UserSleepMs(uint32_t ms)
{
    (void)usleep(ms * 1000);
}
#endif

/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC001(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    UserDriveStat ds = {0};
    HITLS_Ctx *sctx = NULL;
    int32_t err = 0;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    /* step 1: drive to the server-side sign pause */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* step 2: diagnose the pause (three values) */
    err = HITLS_GetError(sctx, ret);
    ASSERT_EQ(err, HITLS_WANT_ASYNC);
    ASSERT_EQ(HITLS_GetRwstate(sctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* step 3: two-phase handle query */
    BSL_ASYNC_NotifyHandleList list = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list), HITLS_SUCCESS);
    ASSERT_EQ(list.numHandles, 1u);
    BSL_ASYNC_NotifyHandle hd[1] = {0};
    BSL_ASYNC_NotifyHandleList list2 = {.handles = hd, .capacity = 1};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list2), HITLS_SUCCESS);

    /* step 4: capacity-0 misuse (sentinel 0xAA) */
    BSL_ASYNC_NotifyHandle sent[1] = {0xAA};
    BSL_ASYNC_NotifyHandleList small = {.handles = sent, .capacity = 0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &small), HITLS_ASYNC_ERR_SMALL_BUFFER);
    ASSERT_EQ(sent[0], (BSL_ASYNC_NotifyHandle)0xAA);

    /* step 5: the user's own event loop: poll + read (portable: the notify
     * object is an eventfd on Linux and a pipe elsewhere) */
    ASSERT_EQ(UserPollSignal(hd[0], 1000), 1);
    uint64_t cnt = 0;
    int32_t rn = UserReadSignal(hd[0], &cnt);
    ASSERT_TRUE(rn > 0); /* eventfd: 8-byte counter; pipe: >= 1 byte */

    /* step 6: same-param resume, drive to completion; PAUSED exactly once */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(ds.pausedCount, 1u);
    /* no second notification: the notify object is drained (EAGAIN) */
    rn = UserReadSignal(hd[0], &cnt);
    ASSERT_EQ(rn, -1);
    ASSERT_EQ(errno, EAGAIN);

    /* step 7: no residue */
    BSL_ASYNC_NotifyHandleList l3 = {0};
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &l3), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC002
 * @title  Case 2: callback-mode user integration loop (resume via callback queue dequeue)
 * @precon Setup: simulated slow signing card (SIGN hit1 PAUSE once), INLINE device;
 *         user side: TLS1.2/ECDHE_RSA, async mode on, user registers an own callback
 *         (count + enqueue).
 * @brief
 *    1. Drive to the signature pause; GetAsyncStatus reports OK and GetAll reports
 *       numHandles == 0.
 *    2. The callback counter reaches 1 (under INLINE the callback fires before the pause
 *       returns); the rwstate stays PAUSED.
 *    3. Pop the connection from the user's own queue, re-call with the same params to
 *       resume and reach completion; the counter stays 1.
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED; GetAsyncStatus returns
 *       BSL_ASYNC_NOTIFY_STATUS_OK and the handle query returns 0 handles.
 *    2. q.count == 1 with the queued ctx equal to the server ctx; the rwstate remains
 *       HITLS_ASYNC_PAUSED.
 *    3. The resumed drive returns HITLS_SUCCESS, the counter is still 1 and GetAsyncStatus
 *       reports NOT_PAUSED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC002(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    UserDriveStat ds = {0};
    UserCbQueue q = {0};
    HITLS_Ctx *sctx = NULL;
    int32_t st = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    /* the user registers their own callback (count + queue only) */
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    /* step 1: drive to the sign pause */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* step 2: the callback path: status OK, no handles */
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_SUCCESS);
    ASSERT_EQ(st, BSL_ASYNC_NOTIFY_STATUS_OK);
    BSL_ASYNC_NotifyHandleList list = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list), HITLS_SUCCESS);
    ASSERT_EQ(list.numHandles, 0u);

    /* step 3: the callback fired exactly once before the pause returned */
    ASSERT_EQ(q.count, 1u);
    ASSERT_EQ(q.queued, 1u);
    ASSERT_EQ(q.ctx[0], sctx);
    uint8_t rw = 0;
    ASSERT_EQ(HITLS_GetRwstate(sctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* step 4: user pops the connection and resumes with the same params */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(q.count, 1u);

    /* no residue */
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC003
 * @title  Case 3: fd fallback when no callback is configured, and no handle residue
 *         after Clear and reuse
 * @brief
 *    1. Connection A (no callback installed): after the pause the status is UNSUPPORTED and
 *       numHandles == 1 (fd fallback).
 *    2. Connection C round 1 (driven as a whole by Handshake, with internal pause and
 *       resume, having registered handle_1).
 *    3. Connection C round 2 (re-handshake after Clear, manually driven to the pause that
 *       registers handle_2): the GetChanged delta contains only this round's handle and
 *       GetAll numHandles == 1 (no accumulation).
 * @expect
 *    1. Connection A pauses with BSL_ASYNC_NOTIFY_STATUS_UNSUPPORTED and exactly one
 *       handle; the follow-up drive completes with HITLS_SUCCESS.
 *    2. FRAME_ASYNC_Handshake returns SUCCESS with a pauses delta >= 1.
 *    3. The round-2 pause reports one pending-add handle in the change window and one
 *       handle in the full set; the resumed drive returns HITLS_SUCCESS and GetAsyncStatus
 *       reports NOT_PAUSED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC003(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    HITLS_Ctx *sctx = NULL;
    FRAME_ASYNC_Link *client = NULL;
    FRAME_ASYNC_Link *server = NULL;
    int32_t st = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* ---- connection A: no callback installed -> fd fallback ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    /* the fallback signal: no callback -> UNSUPPORTED + one handle */
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_SUCCESS);
    ASSERT_EQ(st, BSL_ASYNC_NOTIFY_STATUS_UNSUPPORTED);
    BSL_ASYNC_NotifyHandleList listA = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &listA), HITLS_SUCCESS);
    ASSERT_EQ(listA.numHandles, 1u);
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;

    /* ---- connection C: round 1 via Handshake, round 2 after Clear ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    /* re-SET: connection A consumed the hit1 rule; SET resets counters */
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ASSERT_EQ(FRAME_ASYNC_AttachLink(cl, &client), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_AttachLink(sl, &server), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_Handshake(client, server, 10000), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_TRUE(now.pauses - base.pauses >= 1); /* round 1 paused (registered handle_1) */

    /* round 2: re-SET the same scenario (resets hit counters, requires
     * outstanding == 0), clear both ends, re-handshake to the sign pause.
     * hitIndex=1/once=1: only the server sign pauses; the client-side cert
     * verify (also a SIGN-category hit) runs to completion. */
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(HITLS_Clear(sctx), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Clear(FRAME_GetTlsCtx(cl)), HITLS_SUCCESS);
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* the change window holds only this round's registration */
    BSL_ASYNC_NotifyHandleList addL = {0};
    BSL_ASYNC_NotifyHandleList delL = {0};
    ASSERT_EQ(HITLS_GetChangedAsyncNotifyHandles(sctx, &addL, &delL), HITLS_SUCCESS);
    ASSERT_EQ(addL.numHandles, 1u); /* only this round's registration is pending-add */
    /* delL may carry round 1's deferred clear (PENDING_DEL survives until the
     * next consume per the change-window design) - not a residue of sources. */
    BSL_ASYNC_NotifyHandleList allL = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &allL), HITLS_SUCCESS);
    ASSERT_EQ(allL.numHandles, 1u); /* no accumulation from round 1 */

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    if (client != NULL) {
        (void)FRAME_ASYNC_DetachLink(client);
    }
    if (server != NULL) {
        (void)FRAME_ASYNC_DetachLink(server);
    }
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC004
 * @title  Case 4: three connections pause independently and resume out of order without
 *         interfering
 * @brief
 *    1. Three connections pause one after another (scenario waitNs 300/100/200 ms, WORKER
 *       device).
 *    2. The completion order is C2 -> C3 -> C1; wait until all three notifications arrive
 *       and resume manually in that order.
 *    3. Before and after resuming C2 the C1/C3 scenes stay untouched; all three links reach
 *       completion.
 * @expect
 *    1. Every pair pauses with HITLS_ASYNC_ERR_PAUSED and exactly one registered handle.
 *    2. The notifications delta reaches 3; resuming C2 returns HITLS_SUCCESS with a submits
 *       delta of 0 (no re-submission).
 *    3. C1/C3 keep rwstate HITLS_ASYNC_PAUSED while C2 is resumed first; after the ordered
 *       resumes all three links are TLS_CONNECTED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC004(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC[3];
    HITLS_Config *cfgS[3];
    FRAME_LinkObj *cl[3];
    FRAME_LinkObj *sl[3];
    SIM_PROV_SCENARIO sc[3];
    SIM_PROV_STATS snap1 = {0};
    SIM_PROV_STATS snap2 = {0};
    HITLS_Ctx *scx[3];
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    for (int i = 0; i < 3; i++) {
        cfgC[i] = NULL;
        cfgS[i] = NULL;
        cl[i] = NULL;
        sl[i] = NULL;
        scx[i] = NULL;
        ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC[i], &cfgS[i]));
        cl[i] = FRAME_CreateLink(cfgC[i], BSL_UIO_TCP);
        sl[i] = FRAME_CreateLink(cfgS[i], BSL_UIO_TCP);
        ASSERT_TRUE(cl[i] != NULL && sl[i] != NULL);
        scx[i] = FRAME_GetTlsCtx(sl[i]);
    }

    /* three scenarios: hit order C1, C2, C3; completion order by waitNs */
    for (int i = 0; i < 3; i++) {
        (void)memset(&sc[i], 0, sizeof(sc[i]));
        sc[i].operaId = CRYPT_EAL_OPERAID_SIGN;
        sc[i].hitIndex = (uint32_t)(i + 1);
        sc[i].action = SIM_PROV_ACTION_PAUSE;
        sc[i].resumeCount = 1;
        sc[i].once = 1;
    }
    sc[0].waitNs = 300 * 1000 * 1000; /* C1: slowest */
    sc[1].waitNs = 100 * 1000 * 1000; /* C2: fastest */
    sc[2].waitNs = 200 * 1000 * 1000; /* C3: middle */
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_WORKER, 3, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(sc, 3), FRAME_ASYNC_SUCCESS);

    /* drive each pair to its own sign pause */
    for (int i = 0; i < 3; i++) {
        ret = UserDrivePair(cl[i], sl[i], NULL);
        ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
        BSL_ASYNC_NotifyHandleList l = {0};
        BSL_ASYNC_NotifyHandle hd[1] = {0};
        BSL_ASYNC_NotifyHandleList l2 = {.handles = hd, .capacity = 1};
        ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(scx[i], &l), HITLS_SUCCESS);
        ASSERT_EQ(l.numHandles, 1u);
        ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(scx[i], &l2), HITLS_SUCCESS);
    }

    /* Each operation owns its notify object, so per-connection readiness order
     * is not observable through a single wait. Wait for all three device
     * completions (notifications += 3), then resume in the documented order
     * C2 -> C3 -> C1 (by waitNs: 100/200/300ms). */
    SIM_PROV_STATS waitS = {0};
    ASSERT_EQ(FRAME_ASYNC_GetStats(&waitS), FRAME_ASYNC_SUCCESS);
    for (uint32_t spin = 0; spin < 200; spin++) {
        SIM_PROV_STATS cur = {0};
        UserSleepMs(20);
        ASSERT_EQ(FRAME_ASYNC_GetStats(&cur), FRAME_ASYNC_SUCCESS);
        if (cur.notifications - waitS.notifications >= 3) {
            break;
        }
    }
    {
        SIM_PROV_STATS cur = {0};
        ASSERT_EQ(FRAME_ASYNC_GetStats(&cur), FRAME_ASYNC_SUCCESS);
        ASSERT_EQ(cur.notifications - waitS.notifications, 3u); /* all three done */
    }

    /* before resuming C2: C1/C3 untouched */
    ASSERT_EQ(HITLS_GetRwstate(scx[0], &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    ASSERT_EQ(HITLS_GetRwstate(scx[2], &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&snap1), FRAME_ASYNC_SUCCESS);

    /* resume in readiness order: C2 -> C3 -> C1 */
    ret = UserDrivePair(cl[1], sl[1], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&snap2), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(snap2.submits - snap1.submits, 0u); /* resuming C2 submits nothing new */
    ret = UserDrivePair(cl[2], sl[2], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ret = UserDrivePair(cl[0], sl[0], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* every pair connected */
    for (int i = 0; i < 3; i++) {
        uint32_t st = 0;
        (void)HITLS_GetHandShakeState(scx[i], &st);
        ASSERT_EQ(st, (uint32_t)TLS_CONNECTED);
    }

EXIT:
    for (int i = 0; i < 3; i++) {
        FRAME_FreeLink(cl[i]);
        FRAME_FreeLink(sl[i]);
        HITLS_CFG_FreeConfig(cfgC[i]);
        HITLS_CFG_FreeConfig(cfgS[i]);
    }
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC005
 * @title  Case 5: synchronous crypto completion produces no spurious pause
 * @precon Setup: empty scenario table (misses take the default COMPLETE action: compute in
 *         place, no pause, no notification).
 * @brief
 *    1. Manually drive the whole handshake, sampling the rwstate every round; no async
 *       value may appear.
 *    2. After the handshake GetAsyncStatus reports NOT_PAUSED; stats: the
 *       pauses/notifications deltas are 0.
 *    3. Sample again after bidirectional application-data traffic; still no pause.
 * @expect
 *    1. Neither side ever returns HITLS_ASYNC_ERR_PAUSED and the sampled rwstate is never
 *       HITLS_ASYNC_PAUSED or HITLS_ASYNC_NO_JOBS; both ends reach TLS_CONNECTED.
 *    2. GetAsyncStatus returns HITLS_ASYNC_ERR_NOT_PAUSED; the pauses and notifications
 *       deltas are both 0.
 *    3. The write/read round-trips return HITLS_SUCCESS with matching payloads and the
 *       rwstate still shows no async value.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC005(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    HITLS_Ctx *cc = NULL;
    HITLS_Ctx *sc = NULL;
    uint8_t rw = 0;
    uint8_t out[16];
    uint8_t in[16];
    uint32_t len = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cc = FRAME_GetTlsCtx(cl);
    sc = FRAME_GetTlsCtx(sl);

    /* empty scenario table: every crypto call misses and completes in place */
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    /* step 1: drive with per-round rwstate sampling */
    for (uint32_t i = 0; i < USER_DRIVE_MAX_ROUNDS; i++) {
        ret = HITLS_Connect(cc);
        ASSERT_TRUE(ret != HITLS_ASYNC_ERR_PAUSED);
        ASSERT_EQ(HITLS_GetRwstate(cc, &rw), HITLS_SUCCESS);
        ASSERT_TRUE(rw != (uint8_t)HITLS_ASYNC_PAUSED && rw != (uint8_t)HITLS_ASYNC_NO_JOBS);
        (void)FRAME_TrasferMsgBetweenLink(cl, sl);
        ret = HITLS_Accept(sc);
        ASSERT_TRUE(ret != HITLS_ASYNC_ERR_PAUSED);
        ASSERT_EQ(HITLS_GetRwstate(sc, &rw), HITLS_SUCCESS);
        ASSERT_TRUE(rw != (uint8_t)HITLS_ASYNC_PAUSED && rw != (uint8_t)HITLS_ASYNC_NO_JOBS);
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        uint32_t stc = 0;
        uint32_t sts = 0;
        (void)HITLS_GetHandShakeState(cc, &stc);
        (void)HITLS_GetHandShakeState(sc, &sts);
        if (stc == (uint32_t)TLS_CONNECTED && sts == (uint32_t)TLS_CONNECTED) {
            break;
        }
    }
    uint32_t stc = 0;
    uint32_t sts = 0;
    (void)HITLS_GetHandShakeState(cc, &stc);
    (void)HITLS_GetHandShakeState(sc, &sts);
    ASSERT_EQ(stc, (uint32_t)TLS_CONNECTED);
    ASSERT_EQ(sts, (uint32_t)TLS_CONNECTED);

    /* step 2: never paused, zero notifications */
    ASSERT_EQ(HITLS_GetAsyncStatus(sc, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.pauses - base.pauses, 0u);
    ASSERT_EQ(now.notifications - base.notifications, 0u);

    /* step 3: bidirectional application data, still no pause */
    for (uint32_t i = 0; i < sizeof(out); i++) {
        out[i] = (uint8_t)(i + 1);
    }
    ASSERT_EQ(HITLS_Write(cc, out, sizeof(out), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(out));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);
    len = 0;
    ASSERT_EQ(HITLS_Read(sc, in, sizeof(in), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(in));
    ASSERT_COMPARE("client to server data differs", out, sizeof(out), in, sizeof(in));
    ASSERT_EQ(HITLS_GetRwstate(sc, &rw), HITLS_SUCCESS);
    ASSERT_TRUE(rw != (uint8_t)HITLS_ASYNC_PAUSED && rw != (uint8_t)HITLS_ASYNC_NO_JOBS);

    ASSERT_EQ(HITLS_Write(sc, out, sizeof(out), &len), HITLS_SUCCESS);
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    len = 0;
    ASSERT_EQ(HITLS_Read(cc, in, sizeof(in), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(in));
    ASSERT_COMPARE("server to client data differs", out, sizeof(out), in, sizeof(in));
    ASSERT_EQ(HITLS_GetAsyncStatus(sc, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC006
 * @title  Case 6: task-pool exhaustion returns NO_JOB and the retry succeeds after the
 *         release
 * @brief
 *    1. Phase 1 (pool limit 1): A pauses and fills the pool; B's call returns NO_JOB (the
 *       triple); after A resumes, B's retry succeeds.
 *    2. Phase 2 (pool rebuilt with limit 2): connections 1 and 2 pause concurrently;
 *       connection 3 returns NO_JOB; after connection 1 completes and releases its slot,
 *       connection 3 retries - its task is now admitted and suspends at the client ECDH -
 *       and completes; connection 2 drains last.
 * @expect
 *    1. B gets HITLS_ASYNC_ERR_NO_JOB with GetError mapping it to
 *       HITLS_WANT_ASYNC_JOB, rwstate HITLS_ASYNC_NO_JOBS and both queries reporting
 *       NOT_PAUSED; after resuming A, both drives return HITLS_SUCCESS.
 *    2. Two concurrent pauses hold with HITLS_ASYNC_ERR_PAUSED; the third connection's
 *       Accept returns HITLS_ASYNC_ERR_NO_JOB; after connection 1 completes, connection
 *       3's retry returns HITLS_ASYNC_ERR_PAUSED (the freed slot admits the task) and its
 *       next drive returns HITLS_SUCCESS; draining connection 2 completes with
 *       HITLS_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC006(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC[3];
    HITLS_Config *cfgS[3];
    FRAME_LinkObj *cl[3];
    FRAME_LinkObj *sl[3];
    SIM_PROV_SCENARIO sc[3];
    HITLS_Ctx *scx[3];
    uint8_t rw = 0;
    int32_t err = 0;
    int32_t st = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    /* phase 1: pool of exactly one task */
    ASSERT_EQ(AsyncSimSetup(1, 0), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    for (int i = 0; i < 3; i++) {
        cfgC[i] = NULL;
        cfgS[i] = NULL;
        cl[i] = NULL;
        sl[i] = NULL;
        scx[i] = NULL;
    }
    for (int i = 0; i < 2; i++) {
        ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC[i], &cfgS[i]));
        cl[i] = FRAME_CreateLink(cfgC[i], BSL_UIO_TCP);
        sl[i] = FRAME_CreateLink(cfgS[i], BSL_UIO_TCP);
        ASSERT_TRUE(cl[i] != NULL && sl[i] != NULL);
        scx[i] = FRAME_GetTlsCtx(sl[i]);
    }
    (void)memset(&sc[0], 0, sizeof(sc[0]));
    sc[0].operaId = CRYPT_EAL_OPERAID_SIGN;
    sc[0].hitIndex = 1;
    sc[0].action = SIM_PROV_ACTION_PAUSE;
    sc[0].resumeCount = 1;
    sc[0].once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc[0], 1), FRAME_ASYNC_SUCCESS);

    /* A pauses, holding the only pool slot */
    ret = UserDrivePair(cl[0], sl[0], NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* B: pool exhausted -> NO_JOB with the triple */
    ret = HITLS_Connect(FRAME_GetTlsCtx(cl[1]));
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_NO_JOB);
    err = HITLS_GetError(FRAME_GetTlsCtx(cl[1]), ret);
    ASSERT_EQ(err, HITLS_WANT_ASYNC_JOB);
    ASSERT_EQ(HITLS_GetRwstate(FRAME_GetTlsCtx(cl[1]), &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_NO_JOBS);
    ASSERT_EQ(HITLS_GetAsyncStatus(FRAME_GetTlsCtx(cl[1]), &st), HITLS_ASYNC_ERR_NOT_PAUSED);
    BSL_ASYNC_NotifyHandleList lB = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(FRAME_GetTlsCtx(cl[1]), &lB), HITLS_ASYNC_ERR_NOT_PAUSED);

    /* resume A: with pool == 1 the client Connect would get NO_JOB, so the
     * paused server task is resumed directly first (its slot frees at FINISH) */
    ret = HITLS_Accept(scx[0]);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    ret = UserDrivePair(cl[0], sl[0], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ret = UserDrivePair(cl[1], sl[1], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* phase 2: rebuild the pool with capacity 2 */
    for (int i = 0; i < 2; i++) {
        FRAME_FreeLink(cl[i]);
        FRAME_FreeLink(sl[i]);
        HITLS_CFG_FreeConfig(cfgC[i]);
        HITLS_CFG_FreeConfig(cfgS[i]);
        cl[i] = NULL;
        sl[i] = NULL;
        cfgC[i] = NULL;
        cfgS[i] = NULL;
    }
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    FRAME_ASYNC_CleanupThread();
    ASSERT_EQ(FRAME_ASYNC_InitThread(2, 0), FRAME_ASYNC_SUCCESS);

    for (int i = 0; i < 3; i++) {
        ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC[i], &cfgS[i]));
        cl[i] = FRAME_CreateLink(cfgC[i], BSL_UIO_TCP);
        sl[i] = FRAME_CreateLink(cfgS[i], BSL_UIO_TCP);
        ASSERT_TRUE(cl[i] != NULL && sl[i] != NULL);
        scx[i] = FRAME_GetTlsCtx(sl[i]);
    }
    (void)memset(&sc[1], 0, sizeof(sc[1]));
    sc[1].operaId = CRYPT_EAL_OPERAID_SIGN;
    sc[1].hitIndex = 2;
    sc[1].action = SIM_PROV_ACTION_PAUSE;
    sc[1].resumeCount = 1;
    sc[1].once = 1;
    /* the third rule arms connection 3's retry: KEYEXCH hit #3 is its client
     * ECDH - connection 1 consumed hits #1 (client) and #2 (server) while
     * completing, and connection 2 stays paused before its first ECDH */
    (void)memset(&sc[2], 0, sizeof(sc[2]));
    sc[2].operaId = CRYPT_EAL_OPERAID_KEYEXCH;
    sc[2].hitIndex = 3;
    sc[2].action = SIM_PROV_ACTION_PAUSE;
    sc[2].resumeCount = 1;
    sc[2].once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetScenario(sc, 3), FRAME_ASYNC_SUCCESS);

    /* two concurrent pauses fill the pool of 2 */
    ret = UserDrivePair(cl[0], sl[0], NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ret = UserDrivePair(cl[1], sl[1], NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* the third connection gets NO_JOB */
    ret = HITLS_Accept(scx[2]);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_NO_JOB);

    /* release one slot: complete connection 1 - the paused server task is
     * resumed directly first (the drive's client-first order would hit
     * NO_JOB while the pool is still full); the slot frees when the task
     * finishes */
    ret = HITLS_Accept(scx[0]);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    ret = UserDrivePair(cl[0], sl[0], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* the rejected connection 3 retries: the freed slot now admits its task
     * and the client ECDH suspends it (the async path instead of NO_JOB) */
    ret = UserDrivePair(cl[2], sl[2], NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ret = UserDrivePair(cl[2], sl[2], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* drain the remaining paused connection 2 */
    ret = HITLS_Accept(scx[1]);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    ret = UserDrivePair(cl[1], sl[1], NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

EXIT:
    for (int i = 0; i < 3; i++) {
        FRAME_FreeLink(cl[i]);
        FRAME_FreeLink(sl[i]);
        HITLS_CFG_FreeConfig(cfgC[i]);
        HITLS_CFG_FreeConfig(cfgS[i]);
    }
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC007
 * @title  Case 7: distinguishing a network wait from a crypto wait
 * @brief
 *    1. TLS1.3 client Connect (no server data yet): RECV_BUF_EMPTY / WANT_READ /
 *       NOT_PAUSED - the task of this network wait has already been recycled.
 *    2. After the server produces its ServerHello, the client's next Connect pauses at the
 *       client ECDH (KEYEXCH hit #2, hitIndex=2).
 *    3. Read the notify handle and manually resume to completion.
 * @expect
 *    1. The first Connect returns HITLS_REC_NORMAL_RECV_BUF_EMPTY, GetError maps it to
 *       HITLS_WANT_READ and both async queries report HITLS_ASYNC_ERR_NOT_PAUSED.
 *    2. The drive returns HITLS_ASYNC_ERR_PAUSED with the client rwstate
 *       HITLS_ASYNC_PAUSED.
 *    3. The handle query reports one handle, reading it succeeds and the resumed drive
 *       returns HITLS_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC007(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *cc = NULL;
    uint8_t rw = 0;
    int32_t err = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* TLS1.3 pair, no callback, no ticket flight */
    cfgC = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    cfgS = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
    ASSERT_TRUE(cfgC != NULL && cfgS != NULL);
    uint16_t group = HITLS_EC_GROUP_SECP256R1;
    ASSERT_EQ(HITLS_CFG_SetGroups(cfgC, &group, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetGroups(cfgS, &group, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(cfgC, 0), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetTicketNums(cfgS, 0), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetModeSupport(cfgC, HITLS_MODE_ASYNC), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetModeSupport(cfgS, HITLS_MODE_ASYNC), HITLS_SUCCESS);

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cc = FRAME_GetTlsCtx(cl);

    /* KEYEXCH hit #2: skip the server-side ECDH (hit #1), pause the client's */
    sc.operaId = CRYPT_EAL_OPERAID_KEYEXCH;
    sc.hitIndex = 2;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    /* step 1: network wait - the task of this call finished and was recycled */
    ret = HITLS_Connect(cc);
    ASSERT_EQ(ret, HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    err = HITLS_GetError(cc, ret);
    ASSERT_EQ(err, HITLS_WANT_READ);
    ASSERT_EQ(HITLS_GetAsyncStatus(cc, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);
    BSL_ASYNC_NotifyHandleList l = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(cc, &l), HITLS_ASYNC_ERR_NOT_PAUSED);

    /* step 2: drive the server flight, then the client pauses at its ECDH */
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(HITLS_GetRwstate(cc, &rw), HITLS_SUCCESS); /* the client is paused */
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    int32_t st = 0;
    ASSERT_EQ(HITLS_GetAsyncStatus(cc, &st), HITLS_SUCCESS);

    /* step 3: fd ready (INLINE completed), manual resume to completion */
    BSL_ASYNC_NotifyHandleList l2 = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(cc, &l2), HITLS_SUCCESS);
    ASSERT_EQ(l2.numHandles, 1u);
    BSL_ASYNC_NotifyHandle hd[1] = {0};
    BSL_ASYNC_NotifyHandleList l3 = {.handles = hd, .capacity = 1};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(cc, &l3), HITLS_SUCCESS);
    uint64_t cnt = 0;
    /* drain the signal: every pending signal, so nothing is left for the next wait */
    ASSERT_TRUE(UserReadSignal(hd[0], &cnt) > 0);
    while (UserPollSignal(hd[0], 0) > 0) {
        (void)UserReadSignal(hd[0], &cnt);
    }
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC008
 * @title  Case 8: Read/Peek-triggered secondary-handshake pause, resumed via the same
 *         entry
 * @brief
 *    2x2 combination: entry (Read/Peek) x mechanism (TLS1.2 renegotiation / TLS1.3 PHA).
 *    Four connections, one per variant: establish (empty scenario) -> SET -> trigger ->
 *    entry pause -> same-entry resume -> data readable; the Peek variants additionally
 *    check "a follow-up Read with the same buffer returns the same data".
 * @expect
 *    1. The entry drive returns HITLS_ASYNC_ERR_PAUSED (the design contract, all variants).
 *    2. The same-entry resume drive returns HITLS_SUCCESS.
 *    3. The post-handshake write/read round-trip returns HITLS_SUCCESS with the payload
 *       matching.
 *    4. In the Peek variants the follow-up Read returns the same bytes with the same
 *       length.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC008(int variant)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    (void)variant;
    SKIP_TEST();
#else

    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    uint8_t buf[512];
    uint8_t buf2[512];
    uint8_t payload[32];
    uint32_t len = 0;
    uint32_t len2 = 0;
    uint32_t plen = 0;
    int32_t ret = 0;
    bool isPha = (variant >= 2);
    bool isPeek = (variant % 2 == 1);

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    (void)plen;
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    for (uint32_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i + 11);
    }
    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);

    if (isPha) {
        ASSERT_TRUE(UserNewTls13PhaPair(libCtx, &cfgC, &cfgS, true));
    } else {
        ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false,
            HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    }
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
    if (!isPha) {
        ASSERT_EQ(HITLS_SetRenegotiationSupport(cctx, true), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetRenegotiationSupport(sctx, true), HITLS_SUCCESS);
    }

    sc.hitIndex = isPha ? 1u : 2u;
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    if (isPha) {
        ASSERT_EQ(HITLS_VerifyClientPostHandshake(sctx), HITLS_SUCCESS);
        ret = HITLS_Accept(sctx);
        ASSERT_TRUE(UserDriveCanContinue(ret));
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    } else {
        ASSERT_EQ(HITLS_Renegotiate(sctx), HITLS_SUCCESS);
        ret = HITLS_Accept(sctx);
        ASSERT_TRUE(UserDriveCanContinue(ret));
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    }

    /* drive the secondary handshake with the specific entry */
    len = 0;
    ret = UserDriveSecondary(cl, sl, isPeek ? 1 : 0, buf, sizeof(buf), &len, NULL, false);

    /* all variants expect PAUSED (the design contract);
     * the record-layer peekFlag gap was fixed (rec_read.c), all 2x2
     * combinations now pass */
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* same-entry resume to completion */
    len = 0;
    ret = UserDriveSecondary(cl, sl, isPeek ? 1 : 0, buf, sizeof(buf), &len, NULL, false);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* after the secondary handshake, write and verify data */
    plen = 0;
    ret = HITLS_Write(sctx, payload, sizeof(payload), &plen);
    for (uint32_t guard = 0; ret == HITLS_REC_NORMAL_IO_BUSY && guard < 4; guard++) {
        (void)FRAME_TrasferMsgBetweenLink(sl, cl);
        plen = 0;
        ret = HITLS_Write(sctx, payload, sizeof(payload), &plen);
    }
    ASSERT_EQ(ret, HITLS_SUCCESS);
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    len = 0;
    ret = isPeek ? HITLS_Peek(cctx, buf, sizeof(buf), &len)
                 : HITLS_Read(cctx, buf, sizeof(buf), &len);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(payload));
    ASSERT_COMPARE("entry data differs", payload, sizeof(payload), buf, len);

    if (isPeek) {
        /* Peek semantics: follow-up Read sees the same bytes */
        len2 = 0;
        ret = HITLS_Read(cctx, buf2, sizeof(buf2), &len2);
        ASSERT_EQ(ret, HITLS_SUCCESS);
        ASSERT_EQ(len2, (uint32_t)sizeof(payload));
        ASSERT_COMPARE("peek semantics differ", payload, sizeof(payload), buf2, len2);
    }

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC009
 * @title  Case 9: Write-triggered secondary-handshake pause and wrong-buffer-address
 *         resume rejection
 * @brief
 *    1. Connection 1 (TLS1.3 PHA, client certificate): the client Read enters the PHA and
 *       pauses at the client CertificateVerify signature; a Write while the Read task is
 *       paused is rejected (wrong op); the same-entry (Read) resume completes the PHA and
 *       the data matches.
 *    2. Connection 2 (TLS1.2 renegotiation + mutual auth): the Write entry drives the
 *       renegotiation and pauses at the client signature; resuming with a different buffer
 *       address is rejected (OPERATION_BUSY, scene untouched); the original-params resume
 *       succeeds.
 * @expect
 *    1. The Read drive returns HITLS_ASYNC_ERR_PAUSED with rwstate HITLS_ASYNC_PAUSED and
 *       a submits delta of 1; the interleaved Write returns
 *       HITLS_ASYNC_ERR_OPERATION_BUSY; the resumed drive returns HITLS_SUCCESS and the
 *       round-trip data matches.
 *    2. The Write-entry drive returns HITLS_ASYNC_ERR_PAUSED; the wrong-address resume
 *       returns HITLS_ASYNC_ERR_OPERATION_BUSY with the scene untouched; the
 *       original-params resume returns HITLS_SUCCESS with the pending write flushed
 *       (wlen == data size) and the fresh round-trip matching.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC009(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    uint8_t data[64];
    uint8_t data2[64];
    uint8_t in[64];
    uint32_t wlen = 0;
    uint32_t rlen = 0;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    for (uint32_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i + 1);
        data2[i] = data[i];
    }

    /* ---- connection 1: TLS1.3 PHA, client-sign pause ---- */
    ASSERT_TRUE(UserNewTls13PhaPair(libCtx, &cfgC, &cfgS, true));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);

    ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1; /* the client's CertificateVerify sign in the PHA */
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    /* trigger PHA + drive: the client Read enters the PHA and pauses at
     * the client sign. NOTE (recorded divergence): the client's WRITE path
     * never enters the PHA (conn_write.c checks the server side only); the
     * write-buffer-address rejection is verified on connection 2 where the
     * WRITE task carries the pause. */
    ASSERT_EQ(HITLS_VerifyClientPostHandshake(sctx), HITLS_SUCCESS);
    ret = UserServerRound(cl, sl);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);

    /* client Read enters the PHA and pauses at the client sign.
     * NOTE (recorded divergence): the client's WRITE path never enters the
     * PHA; the write-buffer-address rejection is verified on connection 2. */
    rlen = 0;
    ret = UserDriveSecondary(cl, sl, 0, in, sizeof(in), &rlen, NULL, false);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(HITLS_GetRwstate(cctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.submits - base.submits, 1u);

    /* any Write while a Read task is paused: rejected (wrong op) */
    wlen = 0;
    ret = HITLS_Write(cctx, data2, sizeof(data2), &wlen);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);

    /* same-entry (Read) resume: the PHA completes */
    rlen = 0;
    ret = UserDriveSecondary(cl, sl, 0, in, sizeof(in), &rlen, NULL, false);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* after the PHA the write goes through and matches */
    wlen = 0;
    ret = HITLS_Write(cctx, data, sizeof(data), &wlen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(wlen, (uint32_t)sizeof(data));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);
    rlen = 0;
    ret = HITLS_Read(sctx, in, sizeof(in), &rlen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(rlen, (uint32_t)sizeof(in));
    ASSERT_COMPARE("PHA path write data differs", data, sizeof(data), in, sizeof(in));

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- connection 2: TLS1.2 renegotiation with client auth ---- */
    ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, true, true,
        HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);

    ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRenegotiationSupport(cctx, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRenegotiationSupport(sctx, true), HITLS_SUCCESS);

    /* OPERAID_SIGN counts the whole pkey-sign family: server SKE sign(1),
     * client SKE verify(2), client CertificateVerify sign(3) - the target */
    sc.hitIndex = 3;
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ASSERT_EQ(HITLS_Renegotiate(sctx), HITLS_SUCCESS);
    ret = HITLS_Accept(sctx);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);

    /* one client Read round first: process the HelloRequest and enter
     * RENEGOTIATION (send CH); a Write in TRANSPORTING would only write
     * app data and never enter the renegotiation */
    rlen = 0;
    ret = HITLS_Read(cctx, in, sizeof(in), &rlen);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);

    /* drive with Write entry: in RENEGOTIATION state the Write continues
     * the handshake (CommonEventInRenegotiationState) and the pause lands
     * on the client's WRITE task at the CertificateVerify sign */
    wlen = 0;
    ret = UserDriveSecondary(cl, sl, 2, data, (uint32_t)sizeof(data), &wlen, NULL, false);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* wrong-address resume is rejected */
    ret = HITLS_Write(cctx, data2, sizeof(data2), &wlen);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_GetRwstate(cctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* original params resume: the renegotiation completes and the pending
     * write flushes after it (the drive's server Read consumes it) */
    wlen = 0;
    ret = UserDriveSecondary(cl, sl, 2, data, (uint32_t)sizeof(data), &wlen, NULL, false);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(wlen, (uint32_t)sizeof(data));

    /* fresh write/read round-trip on the renegotiated connection */
    wlen = 0;
    ret = HITLS_Write(cctx, data, sizeof(data), &wlen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(wlen, (uint32_t)sizeof(data));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);
    rlen = 0;
    ret = HITLS_Read(sctx, in, sizeof(in), &rlen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(rlen, (uint32_t)sizeof(data));
    ASSERT_COMPARE("renego path write data differs", data, sizeof(data), in, sizeof(in));

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC010
 * @title  Case 10: resuming with a wrong API is always rejected
 * @brief
 *    1. Connection A (TLS1.3 PHA, paused inside Peek): a Read resume is rejected with
 *       BUSY; the correct Peek resume makes the data readable and preserves the Peek
 *       semantics.
 *    2. Connection B (TLS1.2, paused at the server Accept signature): a Connect resume is
 *       rejected with BUSY; the correct resume succeeds.
 *    3. Connection C (TLS1.2 mutual auth, paused at the client DoHandShake signature): a
 *       Connect resume is rejected with BUSY; the correct DoHandShake resume succeeds.
 * @expect
 *    1. The Read resume returns HITLS_ASYNC_ERR_OPERATION_BUSY with the rwstate staying
 *       HITLS_ASYNC_PAUSED; the Peek resume returns HITLS_SUCCESS with the payload
 *       readable and a follow-up Read returning the same bytes.
 *    2. Connect on the paused server ctx returns HITLS_ASYNC_ERR_OPERATION_BUSY; the
 *       correct drive returns HITLS_SUCCESS.
 *    3. The Connect resume returns HITLS_ASYNC_ERR_OPERATION_BUSY with the scene
 *       untouched; the DoHandShake resume returns HITLS_SUCCESS and the client reaches
 *       TLS_CONNECTED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC010(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    uint8_t buf[512];
    uint8_t buf2[512];
    uint8_t payload[32];
    uint32_t len = 0;
    uint32_t len2 = 0;
    uint32_t plen = 0;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);

    /* ---- A: TLS1.3 PHA, paused inside Peek ---- */
    ASSERT_TRUE(UserNewTls13PhaPair(libCtx, &cfgC, &cfgS, true));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);

    for (uint32_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i + 7);
    }
    sc.hitIndex = 1; /* client CertificateVerify sign in the PHA */
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    /* server: send the PHA request */
    ASSERT_EQ(HITLS_VerifyClientPostHandshake(sctx), HITLS_SUCCESS);
    ret = HITLS_Accept(sctx);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);

    /* client Peek enters the PHA and pauses at the client sign */
    len = 0;
    ret = UserDriveSecondary(cl, sl, 1, buf, sizeof(buf), &len, NULL, false);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* wrong API (Read) resume is rejected */
    ret = HITLS_Read(cctx, buf, sizeof(buf), &len);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_GetRwstate(cctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* post the app data while paused: the client's receive buffer is
     * empty (the PHA request was consumed) so the payload transfer lands;
     * the client's pending flight stays in its send buffer and the resume
     * drive moves it out - pre-moving it would make the next client-to-
     * server transfer silently drop (non-empty receive buffer) */
    plen = 0;
    ret = HITLS_Write(sctx, payload, sizeof(payload), &plen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);

    /* correct API (Peek) resume: the PHA completes and the pending data
     * becomes readable */
    len = 0;
    ret = UserDriveSecondary(cl, sl, 1, buf, sizeof(buf), &len, NULL, false);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(payload));
    ASSERT_COMPARE("peek A data differs", payload, sizeof(payload), buf, len);

    /* Peek semantics: a follow-up Read still sees the same bytes */
    len2 = 0;
    ret = HITLS_Read(cctx, buf2, sizeof(buf2), &len2);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(len2, (uint32_t)sizeof(payload));
    ASSERT_COMPARE("peek A read-back differs", payload, sizeof(payload), buf2, len2);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- B: TLS1.2, paused inside the server Accept sign ---- */
    ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false,
        HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    sc.hitIndex = 1; /* server SKE sign */
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* wrong API (Connect) on the paused server ctx is rejected */
    ret = HITLS_Connect(sctx);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- C: TLS1.2 mutual auth, paused inside the client DoHandShake sign ---- */
    ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, true, true,
        HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);

    /* OPERAID_SIGN family: server SKE sign(1), client verify(2),
     * client CertificateVerify sign(3) - the pause target */
    sc.hitIndex = 3;
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    /* client Connect sends the ClientHello first (DoHandShake does not
     * start a handshake from the idle state) */
    ret = HITLS_Connect(cctx);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);

    /* drive with DoHandShake on the client side; the pause lands on the
     * client's DoHandShake task at the CertificateVerify sign */
    ret = UserDriveSecondary(cl, sl, 3, NULL, 0, NULL, NULL, true);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* wrong API (Connect) resume is rejected */
    ret = HITLS_Connect(cctx);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_GetRwstate(cctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* correct API (DoHandShake) resume completes the handshake */
    ret = UserDriveSecondary(cl, sl, 3, NULL, 0, NULL, NULL, true);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    uint32_t st = 0;
    (void)HITLS_GetHandShakeState(cctx, &st);
    ASSERT_EQ(st, (uint32_t)TLS_CONNECTED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC011
 * @title  Case 11: after a Read pause, resuming with any changed parameter is rejected
 * @brief
 *    1. Precondition: after a TLS1.2 handshake the server initiates a renegotiation; the
 *       client Read enters the secondary handshake and pauses at the client certificate
 *       verification (SIGN hit #2).
 *    2. Resume one by one with a changed data/bufSize/readLen: all three are rejected
 *       with OPERATION_BUSY.
 *    3. The original-params resume succeeds.
 * @expect
 *    1. The Read drive returns HITLS_ASYNC_ERR_PAUSED.
 *    2. Each of the three tampered resumes returns HITLS_ASYNC_ERR_OPERATION_BUSY while
 *       the rwstate stays HITLS_ASYNC_PAUSED.
 *    3. The original-params resume returns HITLS_SUCCESS and the application-data
 *       round-trip matches.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC011(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    uint8_t buf1[4096];
    uint8_t buf2[4096];
    uint8_t rw = 0;
    uint32_t len1 = 0;
    uint32_t len2 = 0;
    uint8_t payload[32];
    uint32_t plen = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false,
        HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRenegotiationSupport(cctx, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetRenegotiationSupport(sctx, true), HITLS_SUCCESS);

    for (uint32_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i + 3);
    }

    /* renego hit order: server SKE sign(1) COMPLETE, client verify(2) PAUSE */
    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 2;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    ASSERT_EQ(HITLS_Renegotiate(sctx), HITLS_SUCCESS);
    ret = HITLS_Accept(sctx);
    ASSERT_TRUE(UserDriveCanContinue(ret));
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);

    /* drive with Read entry: the client's Read task pauses at the verify */
    len1 = 0;
    ret = UserDriveSecondary(cl, sl, 0, buf1, sizeof(buf1), &len1, NULL, false);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* the three-field tamper family: each is rejected */
    ret = HITLS_Read(cctx, buf2, sizeof(buf2), &len1);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ret = HITLS_Read(cctx, buf1, 256, &len1);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ret = HITLS_Read(cctx, buf1, sizeof(buf1), &len2);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_GetRwstate(cctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* original params resume: the renegotiation finishes (a server Write
     * while the renegotiation is in progress only continues the handshake,
     * so the payload is posted after it completes) */
    len1 = 0;
    ret = UserDriveSecondary(cl, sl, 0, buf1, sizeof(buf1), &len1, NULL, false);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    /* post the app data and verify the round-trip */
    plen = 0;
    ret = HITLS_Write(sctx, payload, sizeof(payload), &plen);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    len1 = 0;
    ret = HITLS_Read(cctx, buf1, sizeof(buf1), &len1);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(len1, (uint32_t)sizeof(payload));
    ASSERT_COMPARE("renego read data differs", payload, sizeof(payload), buf1, len1);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC012
 * @title  Case 12: a resume from another thread is rejected, then the owner thread
 *         resumes successfully
 * @brief
 *    1. The main thread drives to the pause (INLINE: the device has completed, the task
 *       stays paused).
 *    2. T2 builds its own execution domain and calls HITLS_Accept: WRONG_THREAD; the
 *       scene is untouched.
 *    3. The main thread directly re-calls with the same params and the resume succeeds.
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED.
 *    2. The T2 call returns HITLS_ASYNC_ERR_WRONG_THREAD and the paused scene (rwstate)
 *       stays intact.
 *    3. The owner-thread drive returns HITLS_SUCCESS and GetAsyncStatus reports
 *       NOT_PAUSED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC012(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *scx = NULL;
    pthread_t t2;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    scx = FRAME_GetTlsCtx(sl);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* T2: own exec ctx, direct protocol call */
    g_userT2Arg.ctx = scx;
    g_userT2Arg.ret = 0;
    ASSERT_EQ(pthread_create(&t2, NULL, UserT2Entry, NULL), 0);
    ASSERT_EQ(pthread_join(t2, NULL), 0);
    ASSERT_EQ(g_userT2Arg.ret, HITLS_ASYNC_ERR_WRONG_THREAD);

    /* the scene is untouched */
    ASSERT_EQ(HITLS_GetRwstate(scx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* the owner thread resumes directly (INLINE: already completed) */
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(HITLS_GetAsyncStatus(scx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC013
 * @title  Case 13: lifecycle and configuration operations are all rejected while paused
 * @brief
 *    1. While paused, call Clear/Close/SetModeSupport/ClearModeSupport/SetAsyncCallback
 *       in turn: all five return OPERATION_BUSY.
 *    2. After the resume, repeat the five operations: none is rejected any more.
 *    3. Verify the CFG-level callback argument rules on an idle config.
 * @expect
 *    1. Each of the five calls returns HITLS_ASYNC_ERR_OPERATION_BUSY while the rwstate
 *       stays HITLS_ASYNC_PAUSED.
 *    2. After the successful resume all five operations return HITLS_SUCCESS.
 *    3. SetAsyncCallback(NULL, non-NULL arg) returns HITLS_INVALID_INPUT; the set/get
 *       round-trips return HITLS_SUCCESS with the callback and arg correctly reflected,
 *       including the clear-to-NULL form.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC013(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    HITLS_Ctx *scx = NULL;
    HITLS_AsyncCallback cbOut = NULL;
    void *argOut = NULL;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    scx = FRAME_GetTlsCtx(sl);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);

    /* the five operations are all rejected while the task is paused */
    ASSERT_EQ(HITLS_Clear(scx), HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_Close(scx), HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_SetModeSupport(scx, HITLS_MODE_ASYNC), HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_ClearModeSupport(scx, HITLS_MODE_ASYNC), HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_SetAsyncCallback(scx, UserDoneCallback, NULL), HITLS_ASYNC_ERR_OPERATION_BUSY);
    ASSERT_EQ(HITLS_GetRwstate(scx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);

    /* resume, then the same operations are no longer rejected */
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetModeSupport(scx, HITLS_MODE_ASYNC), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_ClearModeSupport(scx, HITLS_MODE_ASYNC), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetAsyncCallback(scx, UserDoneCallback, NULL), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Clear(scx), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Close(scx), HITLS_SUCCESS);

    /* CFG-level callback argument rules on an idle config */
    ASSERT_EQ(HITLS_CFG_SetAsyncCallback(cfgS, NULL, (void *)1), HITLS_INVALID_INPUT);
    ASSERT_EQ(HITLS_CFG_SetAsyncCallback(cfgS, UserDoneCallback, NULL), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetAsyncCallback(cfgS, &cbOut, &argOut), HITLS_SUCCESS);
    ASSERT_TRUE(cbOut == UserDoneCallback);
    ASSERT_TRUE(argOut == NULL);
    ASSERT_EQ(HITLS_CFG_SetAsyncCallback(cfgS, NULL, NULL), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_GetAsyncCallback(cfgS, &cbOut, &argOut), HITLS_SUCCESS);
    ASSERT_TRUE(cbOut == NULL);
    ASSERT_TRUE(argOut == NULL);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC014
 * @title  Case 14: when the device temporarily refuses submission (EAGAIN), an immediate
 *         re-call succeeds
 * @precon Setup: scenario {SIGN hit1 EAGAIN once}; custom counting callback; INLINE device.
 * @brief
 *    1. Drive to the pause; GetAsyncStatus reports EAGAIN and the callback counter is 0.
 *    2. Without waiting for any event, immediately re-call manually with the same params
 *       and drive to completion.
 *    3. stats: submits delta == 1 and resubmits delta == 1; GetAsyncStatus reports
 *       NOT_PAUSED.
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED with GetAsyncStatus reporting
 *       BSL_ASYNC_NOTIFY_STATUS_EAGAIN and q.count == 0.
 *    2. The immediate re-call drive returns HITLS_SUCCESS with pausedCount == 1.
 *    3. The submits/resubmits/notifications deltas are 1/1/1 and GetAsyncStatus reports
 *       HITLS_ASYNC_ERR_NOT_PAUSED.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC014(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    UserDriveStat ds = {0};
    UserCbQueue q = {0};
    HITLS_Ctx *sctx = NULL;
    int32_t st = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));

    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_EAGAIN;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    /* step 1: drive to the EAGAIN pause */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_SUCCESS);
    ASSERT_EQ(st, BSL_ASYNC_NOTIFY_STATUS_EAGAIN);
    ASSERT_EQ(q.count, 0u);

    /* step 2: no event to wait for - immediately same-param re-call, then drive on */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(ds.pausedCount, 1u);
    /* the EAGAIN round posted nothing; the retry's completion notified once */
    ASSERT_EQ(q.count, 1u);

    /* step 3: exactly one submission, one re-submission, one completion notification */
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.submits - base.submits, 1u);
    ASSERT_EQ(now.resubmits - base.resubmits, 1u);
    ASSERT_EQ(now.notifications - base.notifications, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC015
 * @title  Case 15: a device failure unwinds via both notification paths and returns the
 *         injected error code (FAIL)
 * @precon Setup: inject error code X (FAIL contract: the real computation completes, then
 *         X is returned). Connection 1 uses the callback path; connection 2 the fd path
 *         (staged injection, SET resets the hit counters).
 * @brief
 *    1. Connection 1: drive to the pause (INLINE already completed, the callback already
 *       fired), re-call with the same params to collect the failure and record retA; the
 *       failures delta == 1; GetAsyncStatus reports NOT_PAUSED.
 *    2. Connection 2: drive the same way (fd path; read the notify handle to confirm
 *       readability, then re-call) and record retB.
 *    3. retA == retB (both notification paths share the same failure semantics).
 * @expect
 *    1. The resume returns a non-success, non-PAUSED code; the failures delta is 1 and
 *       GetAsyncStatus reports HITLS_ASYNC_ERR_NOT_PAUSED.
 *    2. The fd-path handle is readable; the resume returns the same class of failure code
 *       with a failures delta of 1 and NOT_PAUSED.
 *    3. retA == retB.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC015(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    UserCbQueue q = {0};
    HITLS_Ctx *sctx = NULL;
    int32_t retA = 0;
    int32_t retB = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* ---- connection 1: callback path ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_FAIL;
    sc.resumeCount = 1;
    sc.errCode = CRYPT_EAL_ALG_NOT_SUPPORT;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(q.count, 1u);
    /* resume once: the task collects the injected failure and unwinds */
    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_TRUE(ret != HITLS_SUCCESS);
    ASSERT_TRUE(ret != HITLS_ASYNC_ERR_PAUSED);
    retA = ret;

    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.failures - base.failures, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- connection 2: fd path (fresh SET resets hit counters) ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    /* fd path: the handle is readable (device completed with the failure result) */
    BSL_ASYNC_NotifyHandleList list = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list), HITLS_SUCCESS);
    ASSERT_EQ(list.numHandles, 1u);
    BSL_ASYNC_NotifyHandle hd[1] = {0};
    BSL_ASYNC_NotifyHandleList list2 = {.handles = hd, .capacity = 1};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list2), HITLS_SUCCESS);
    uint64_t cnt = 0;
    /* drain the signal: every pending signal, so nothing is left for the next wait */
    ASSERT_TRUE(UserReadSignal(hd[0], &cnt) > 0);
    while (UserPollSignal(hd[0], 0) > 0) {
        (void)UserReadSignal(hd[0], &cnt);
    }

    ret = UserDrivePair(cl, sl, NULL);
    ASSERT_TRUE(ret != HITLS_SUCCESS);
    ASSERT_TRUE(ret != HITLS_ASYNC_ERR_PAUSED);
    retB = ret;

    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.failures - base.failures, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

    /* both notification paths deliver the same failure code */
    ASSERT_EQ(retA, retB);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC016
 * @title  Case 16: correct handling of an early device completion and duplicated
 *         completion notifications
 * @brief
 *    1. Connection 1 FAST_COMPLETE: Accept still returns PAUSED (the contract is not
 *       broken); the callback counter == 1 (the completion precedes the return); a single
 *       resume finishes the handshake; segmented stats: submits == 1, pauses == 1.
 *    2. Connection 2 DUP_NOTIFY {notifyRepeat=1}: at the pause the callback counter == 2;
 *       a single resume completes; segmented stats: notifications == 2, submits == 1,
 *       pauses == 1.
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED with the rwstate HITLS_ASYNC_PAUSED and
 *       q.count == 1; the resumed drive returns HITLS_SUCCESS with pausedCount == 1 and
 *       submits/pauses deltas of 1/1.
 *    2. At the pause q.count == 2; a single resume returns HITLS_SUCCESS and the
 *       notifications/submits/pauses deltas are 2/1/1.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC016(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    UserCbQueue q = {0};
    UserDriveStat ds = {0};
    HITLS_Ctx *sctx = NULL;
    uint8_t rw = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* ---- connection 1: FAST_COMPLETE (completion before the pause returns) ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_FAST_COMPLETE;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, &ds);
    /* the API contract holds even though the device completed first */
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(HITLS_GetRwstate(sctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    /* completion event already delivered before the pause returned */
    ASSERT_EQ(q.count, 1u);

    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(ds.pausedCount, 1u);
    ASSERT_EQ(q.count, 1u);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.submits - base.submits, 1u);
    ASSERT_EQ(now.pauses - base.pauses, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- connection 2: DUP_NOTIFY (completion posted twice) ---- */
    q = (UserCbQueue){0}; /* per-connection counter: the case counts this link's callbacks */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    sc.action = SIM_PROV_ACTION_DUP_NOTIFY;
    sc.notifyRepeat = 1;
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    /* both notifications merged into the callback queue: count reached 2 */
    ASSERT_EQ(q.count, 2u);

    /* a single same-param resume completes the handshake */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(q.count, 2u);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.notifications - base.notifications, 2u);
    ASSERT_EQ(now.submits - base.submits, 1u);
    ASSERT_EQ(now.pauses - base.pauses, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC018
 * @title  Case 18: async handshake combinations for regular scenarios (session resumption
 *         and signature algorithms)
 * @brief
 *    1. TLS1.3 ticket resumption x (PSK-only / PSK-ECDHE): the server issues one ticket;
 *       the client drains the NewSessionTicket flight, duplicates the session and offers
 *       it on a fresh pair from the same configs. PSK-only resumes without a single
 *       pause; PSK-ECDHE resumes through exactly one ECDH pause.
 *    2. TLS1.2 session resumption x (no scenario / KEYEXCH): the plain variant resumes
 *       with zero pauses; the ECDHE variant's shared-secret ECDH pauses once.
 *    3. Full handshakes x (RSA / ECDSA certificate): each pauses once at the signature
 *       point.
 * @expect
 *    1. Both modes reach TLS_CONNECTED with HITLS_IsSessionReused == true; PSK-only:
 *       pauses/submits deltas of 0 and a cryptoCalls delta of 1 (the client still builds
 *       a key_share in psk_ke mode - one GEN call, completing in place without a pause);
 *       PSK-ECDHE: one HITLS_ASYNC_ERR_PAUSED then HITLS_SUCCESS with pauses == submits
 *       == 1 and a cryptoCalls delta of 4 (GEN x2 + KEYEXCH x2, only the first KEYEXCH
 *       pauses).
 *    2. The plain resumption completes with a pauses delta of 0; the ECDHE variant pauses
 *       once (HITLS_ASYNC_ERR_PAUSED) and completes after one resume with a submits delta
 *       of 1; both variants reach TLS_CONNECTED.
 *    3. Each certificate variant pauses once at the sign point and completes after one
 *       resume with a submits delta of 1.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC018(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    HITLS_Session *session = NULL;
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    uint32_t st = 0;
    bool isReused = false;
    uint8_t drainBuf[64] = {0};
    uint32_t drainLen = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* ====== part 1: TLS1.3 ticket resumption x (PSK-only / PSK-ECDHE) ======
     * The former "known limitation" note misattributed the failure: the
     * ticket path only uses RAND + AES-256-GCM + HMAC (all sync-adapted
     * categories); HITLS_CERT_ERR_ENCRYPT belongs to the static-RSA key
     * exchange. PSK-only resumes with zero orchestrated crypto calls;
     * PSK-ECDHE resumes through exactly one ECDH pause. */
    for (uint32_t mode = 0; mode < 2; mode++) {
        bool isDhe = (mode == 1);

        cfgC = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
        cfgS = HITLS_CFG_ProviderNewTLS13Config(libCtx, FRAME_ASYNC_PROVIDER_ATTR);
        ASSERT_TRUE(cfgC != NULL && cfgS != NULL);
        uint16_t group = HITLS_EC_GROUP_SECP256R1;
        ASSERT_EQ(HITLS_CFG_SetGroups(cfgC, &group, 1), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetGroups(cfgS, &group, 1), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetModeSupport(cfgC, HITLS_MODE_ASYNC), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetModeSupport(cfgS, HITLS_MODE_ASYNC), HITLS_SUCCESS);
        /* the server must issue a ticket for the client to resume */
        ASSERT_EQ(HITLS_CFG_SetTicketNums(cfgS, 1), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetKeyExchMode(cfgC, isDhe ? TLS13_KE_MODE_PSK_WITH_DHE : TLS13_KE_MODE_PSK_ONLY),
            HITLS_SUCCESS);
        ASSERT_EQ(HITLS_CFG_SetKeyExchMode(cfgS, isDhe ? TLS13_KE_MODE_PSK_WITH_DHE : TLS13_KE_MODE_PSK_ONLY),
            HITLS_SUCCESS);

        /* first handshake: plain (no scenario armed), then drain the
         * NewSessionTicket flight so the client session carries the ticket */
        cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
        sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
        ASSERT_TRUE(cl != NULL && sl != NULL);
        cctx = FRAME_GetTlsCtx(cl);
        sctx = FRAME_GetTlsCtx(sl);
        ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
        for (uint32_t guard = 0; guard < 8; guard++) {
            /* the server may still hold the post-handshake flight; the final
             * drive transfer may already have delivered it to the client */
            ret = HITLS_Accept(sctx);
            if (!UserDriveCanContinue(ret)) {
                break;
            }
            (void)FRAME_TrasferMsgBetweenLink(sl, cl);
            drainLen = 0;
            ret = HITLS_Read(cctx, drainBuf, sizeof(drainBuf), &drainLen);
            if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY) {
                break; /* the ticket flight is consumed */
            }
            if (!UserDriveCanContinue(ret)) {
                break;
            }
        }
        session = HITLS_GetDupSession(cctx);
        ASSERT_TRUE(session != NULL);

        /* fresh pair from the SAME configs: the server shares the ticket keys
         * through the config's session manager, so it can decrypt the ticket
         * the client offers in its pre_shared_key extension */
        FRAME_FreeLink(cl);
        FRAME_FreeLink(sl);
        cl = NULL;
        sl = NULL;
        cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
        sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
        ASSERT_TRUE(cl != NULL && sl != NULL);
        cctx = FRAME_GetTlsCtx(cl);
        ASSERT_EQ(HITLS_SetSession(cctx, session), HITLS_SUCCESS);

        if (isDhe) {
            /* the PSK-ECDHE resumed handshake computes an ECDH shared secret:
             * pause exactly once at the first KEYEXCH (every hit, once) */
            (void)memset(&sc, 0, sizeof(sc));
            sc.operaId = CRYPT_EAL_OPERAID_KEYEXCH;
            sc.hitIndex = 0;
            sc.action = SIM_PROV_ACTION_PAUSE;
            sc.resumeCount = 1;
            sc.once = 1;
            ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
        } else {
            /* clear the table: the PSK-only resumed handshake must not pause
             * anywhere (the SET also resets the hit counters, giving a clean
             * per-handshake attribution) */
            ASSERT_EQ(FRAME_ASYNC_SetScenario(NULL, 0), FRAME_ASYNC_SUCCESS);
        }
        ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

        if (isDhe) {
            ret = UserDrivePair(cl, sl, NULL);
            ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
            ret = UserDrivePair(cl, sl, NULL);
            ASSERT_EQ(ret, HITLS_SUCCESS);
        } else {
            ret = UserDrivePair(cl, sl, NULL);
            ASSERT_EQ(ret, HITLS_SUCCESS);
        }

        (void)HITLS_GetHandShakeState(cctx, &st);
        ASSERT_EQ(st, (uint32_t)TLS_CONNECTED);
        ASSERT_EQ(HITLS_IsSessionReused(cctx, &isReused), HITLS_SUCCESS);
        ASSERT_TRUE(isReused);

        ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
        if (isDhe) {
            ASSERT_EQ(now.pauses - base.pauses, 1u);
            ASSERT_EQ(now.submits - base.submits, 1u);
            ASSERT_EQ(now.cryptoCalls - base.cryptoCalls, 4u);
        } else {
            ASSERT_EQ(now.pauses - base.pauses, 0u);
            ASSERT_EQ(now.submits - base.submits, 0u);
            /* the client still builds a key_share even in psk_ke mode: one
             * GEN call enters the orchestration, misses the empty table and
             * completes in place (category attribution verified via gdb) */
            ASSERT_EQ(now.cryptoCalls - base.cryptoCalls, 1u);
        }

        HITLS_SESS_Free(session);
        session = NULL;
        FRAME_FreeLink(cl);
        FRAME_FreeLink(sl);
        cl = NULL;
        sl = NULL;
        HITLS_CFG_FreeConfig(cfgC);
        HITLS_CFG_FreeConfig(cfgS);
        cfgC = NULL;
        cfgS = NULL;
        ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    }

    /* ====== part 2: TLS1.2 ECDHE_RSA resumption x (no scenario / KEYEXCH) ======
     * Static RSA key exchange fails through the provider (encrypt op);
     * both variants use ECDHE_RSA - variant 0 tests plain resumption
     * (zero pauses), variant 1 tests the ECDH point pause. The table is
     * cleared up front so variant 0's zero-pause premise does not depend
     * on part 1's leftover scenario state (its once-rule happens to be
     * disarmed, but that is an implementation detail of part 1). */
    for (int variant = 0; variant < 2; variant++) {
        ASSERT_EQ(FRAME_ASYNC_SetScenario(NULL, 0), FRAME_ASYNC_SUCCESS);
        ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false,
            HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
        sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
        ASSERT_TRUE(cl != NULL && sl != NULL);
        ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
        session = HITLS_GetDupSession(FRAME_GetTlsCtx(cl));
        ASSERT_TRUE(session != NULL);
        FRAME_FreeLink(cl);
        FRAME_FreeLink(sl);
        HITLS_CFG_FreeConfig(cfgC);
        HITLS_CFG_FreeConfig(cfgS);
        cl = NULL;
        sl = NULL;
        cfgC = NULL;
        cfgS = NULL;

        ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false,
            HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
        sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
        ASSERT_TRUE(cl != NULL && sl != NULL);
        cctx = FRAME_GetTlsCtx(cl);
        ASSERT_EQ(HITLS_SetSession(cctx, session), HITLS_SUCCESS);

        if (variant == 0) {
            /* RSA resumption: no crypto point at all */
            ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(UserEstablish(cl, sl), HITLS_SUCCESS);
            ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(now.pauses - base.pauses, 0u); /* no pause in RSA resumption */
        } else {
            /* ECDHE resumption: the ECDH point pauses once */
            (void)memset(&sc, 0, sizeof(sc));
            sc.operaId = CRYPT_EAL_OPERAID_KEYEXCH;
            sc.hitIndex = 0; /* every ECDH: the resumption's shared secret */
            sc.action = SIM_PROV_ACTION_PAUSE;
            sc.resumeCount = 1;
            sc.once = 1;
            ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);
            ret = UserDrivePair(cl, sl, NULL);
            ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
            ret = UserDrivePair(cl, sl, NULL);
            ASSERT_EQ(ret, HITLS_SUCCESS);
            ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
            ASSERT_EQ(now.submits - base.submits, 1u);
        }
        (void)HITLS_GetHandShakeState(cctx, &st);
        ASSERT_EQ(st, (uint32_t)TLS_CONNECTED);
        HITLS_SESS_Free(session);
        session = NULL;
        FRAME_FreeLink(cl);
        FRAME_FreeLink(sl);
        HITLS_CFG_FreeConfig(cfgC);
        HITLS_CFG_FreeConfig(cfgS);
        cl = NULL;
        sl = NULL;
        cfgC = NULL;
        cfgS = NULL;
        ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    }

    /* ====== part 3: full handshakes x (RSA / ECDSA certificate) ====== */
    for (int variant = 0; variant < 2; variant++) {
        uint16_t suite3 = (variant == 0) ? HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 :
                                           HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, false, false, suite3));
        cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
        sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
        ASSERT_TRUE(cl != NULL && sl != NULL);

        (void)memset(&sc, 0, sizeof(sc));
        sc.operaId = CRYPT_EAL_OPERAID_SIGN;
        sc.hitIndex = 1;
        sc.action = SIM_PROV_ACTION_PAUSE;
        sc.resumeCount = 1;
        sc.once = 1;
        ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
        ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);
        ret = UserDrivePair(cl, sl, NULL);
        ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
        ret = UserDrivePair(cl, sl, NULL);
        ASSERT_EQ(ret, HITLS_SUCCESS);
        ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
        ASSERT_EQ(now.submits - base.submits, 1u);
        (void)st;
        FRAME_FreeLink(cl);
        FRAME_FreeLink(sl);
        HITLS_CFG_FreeConfig(cfgC);
        HITLS_CFG_FreeConfig(cfgS);
        cl = NULL;
        sl = NULL;
        cfgC = NULL;
        cfgS = NULL;
        ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);
    }

EXIT:
    if (session != NULL) {
        HITLS_SESS_Free(session);
    }
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC019
 * @title  Case 19: a resume call passing a non-NULL param is tolerated (BSL layer)
 * @brief
 *    1. Direct BSL test: a local task entry pauses once and returns the preset value 3.
 *    2. First StartTask(param) -> PAUSE; resume with the same non-NULL param -> FINISH
 *       with ret == 3 (the resume path neither reads nor validates param).
 * @expect
 *    1. The first BSL_ASYNC_StartTask returns BSL_ASYNC_PAUSE with a non-NULL task handle.
 *    2. The resume returns BSL_ASYNC_FINISH with ret == 3 and the handle reset to NULL.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC019(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    BSL_ASYNC_Task *task = NULL;
    int32_t ret = 0;
    bool inited = false;
    UserBslJobArg jobArg = {.ret = 3};
    BSL_ASYNC_TaskParam param = {0};

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(BSL_ASYNC_InitThread(8, 4, 0), BSL_SUCCESS);
    inited = true;

    param.func = UserBslPauseOnceJob;
    param.args = &jobArg;
    param.argsSize = sizeof(jobArg);

    /* first start: pauses once */
    ASSERT_EQ(BSL_ASYNC_StartTask(&task, &ret, &param), BSL_ASYNC_PAUSE);
    ASSERT_TRUE(task != NULL);

    /* resume with the SAME non-NULL param: tolerated, business value delivered */
    ASSERT_EQ(BSL_ASYNC_StartTask(&task, &ret, &param), BSL_ASYNC_FINISH);
    ASSERT_EQ(ret, 3);
    ASSERT_TRUE(task == NULL);

EXIT:
    if (task != NULL) {
        /* finish the outstanding task so the cleanup finds no live work */
        (void)BSL_ASYNC_StartTask(&task, &ret, &param);
    }
    if (inited) {
        BSL_ASYNC_CleanupThread();
    }
    return;
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC020
 * @title  Case 20: async handshake without calling BSL_ASYNC_InitThread (default
 *         initialization, fd and callback paths)
 * @precon Setup: the bootstrap phase initializes the thread domain and loads the provider
 *         (a load precondition), then CleanupThread tears the domain back down - the
 *         provider stays loaded and the scenario setters keep working; from then on
 *         nothing initializes the domain until the first protocol call, modeling an
 *         application that enables HITLS_MODE_ASYNC and handshakes directly. Simulated
 *         slow signing card (SIGN hit1 PAUSE once), INLINE device.
 * @brief
 *    1. Connection 1 (fd path, no callback): the first HITLS_Connect triggers the BSL
 *       default initialization internally (the StartTask first-start path: no pool limit,
 *       nothing pre-created); drive to the server signature pause and verify the pause
 *       triple, GetAsyncStatus == UNSUPPORTED (fd fallback) and one handle from the
 *       two-phase query; read the notify handle, then resume with the same params to
 *       completion; submits delta == 1 and the handle is drained (EAGAIN).
 *    2. Probe: re-enter InitThread(0, 0, 16K) with a mismatching stack size and expect
 *       STATE_CONFLICT (a non-destructive rejection), proving that the default
 *       initialization really established the execution domain (default stack 32K).
 *    3. Connection 2 (callback path): after a fresh SET, handshake again; at the pause
 *       status == OK, 0 handles and the callback fired exactly once with the right ctx
 *       queued; the same-params resume completes and the counter does not grow.
 *    4. Teardown: free the connection objects, then UnloadProvider succeeds and the raw
 *       BSL_ASYNC_CleanupThread cleans the default domain (the frame's inited flag was
 *       cleared, so FRAME_ASYNC_CleanupThread would be a no-op at this point).
 * @expect
 *    1. The drive returns HITLS_ASYNC_ERR_PAUSED with GetError mapping to
 *       HITLS_WANT_ASYNC, rwstate HITLS_ASYNC_PAUSED, status UNSUPPORTED and one handle;
 *       the resumed drive returns HITLS_SUCCESS with pausedCount == 1, a submits delta of
 *       1 and the drained read returning -1/EAGAIN.
 *    2. BSL_ASYNC_InitThread(0, 0, 16 * 1024) returns BSL_ASYNC_ERR_STATE_CONFLICT.
 *    3. The pause reports BSL_ASYNC_NOTIFY_STATUS_OK with 0 handles, q.count == 1 and
 *       q.ctx[0] == the server ctx; the resume returns HITLS_SUCCESS with pausedCount ==
 *       2, q.count still 1 and NOT_PAUSED afterwards.
 *    4. FRAME_ASYNC_UnloadProvider returns FRAME_ASYNC_SUCCESS and the cleanup leaves no
 *       state behind for the following cases.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC020(void)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    UserDriveStat ds = {0};
    UserCbQueue q = {0};
    HITLS_Ctx *sctx = NULL;
    uint8_t rw = 0;
    int32_t err = 0;
    int32_t st = 0;
    int32_t ret = 0;

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }

    /* bootstrap: the provider load requires an initialized thread domain, so
     * bring one up, load, then tear the domain back down. The provider stays
     * loaded (the scenario setters keep working, the owner thread is
     * retained): from here to the first protocol call nothing initializes
     * the domain - the application model of "async mode on, no
     * BSL_ASYNC_InitThread". */
    ASSERT_EQ(FRAME_ASYNC_InitThread(2, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_LoadProvider(NULL), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);
    ASSERT_EQ(TestRandInit(), 0);
    ASSERT_EQ(TestRandInitEx(libCtx), 0);
    /* SUCCESS here proves the BSL cleanup genuinely ran (the frame's inited
     * flag was set by the bootstrap init): the execution domain is gone. */
    ASSERT_EQ(FRAME_ASYNC_CleanupThread(), FRAME_ASYNC_SUCCESS);

    /* ---- connection 1: fd path, no callback ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);

    sc.operaId = CRYPT_EAL_OPERAID_SIGN;
    sc.hitIndex = 1;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    sc.once = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    /* step 1: the first HITLS_Connect triggers the default initialization
     * inside StartTask; drive to the server sign pause */
    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    err = HITLS_GetError(sctx, ret);
    ASSERT_EQ(err, HITLS_WANT_ASYNC);
    ASSERT_EQ(HITLS_GetRwstate(sctx, &rw), HITLS_SUCCESS);
    ASSERT_EQ(rw, (uint8_t)HITLS_ASYNC_PAUSED);
    /* fd fallback: no callback installed -> UNSUPPORTED + one handle */
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_SUCCESS);
    ASSERT_EQ(st, BSL_ASYNC_NOTIFY_STATUS_UNSUPPORTED);
    BSL_ASYNC_NotifyHandleList list = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list), HITLS_SUCCESS);
    ASSERT_EQ(list.numHandles, 1u);
    BSL_ASYNC_NotifyHandle hd[1] = {0};
    BSL_ASYNC_NotifyHandleList list2 = {.handles = hd, .capacity = 1};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list2), HITLS_SUCCESS);
    uint64_t cnt = 0;
    int32_t rn = UserReadSignal(hd[0], &cnt);
    ASSERT_TRUE(rn > 0);
    ASSERT_TRUE(cnt > 0);

    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(ds.pausedCount, 1u);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(now.submits - base.submits, 1u);
    /* drained: no second notification */
    ASSERT_EQ(UserReadSignal(hd[0], &cnt), -1);
    ASSERT_EQ(errno, EAGAIN);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_ASYNC_ERR_NOT_PAUSED);

    /* step 2: non-destructive probe - a re-entering InitThread with a
     * mismatching stack size (16K vs the 32K default) must report
     * STATE_CONFLICT, proving that the default initialization established
     * the execution domain during the handshake */
    ASSERT_EQ(BSL_ASYNC_InitThread(0, 0, 16 * 1024), BSL_ASYNC_ERR_STATE_CONFLICT);

    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

    /* ---- connection 2: callback path on the same default-init domain ---- */
    ASSERT_TRUE(UserNewTls12Pair(libCtx, &cfgC, &cfgS));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    sctx = FRAME_GetTlsCtx(sl);
    ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);

    /* fresh SET: connection 1 consumed the hit1 rule */
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);

    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_ASYNC_ERR_PAUSED);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_SUCCESS);
    ASSERT_EQ(st, BSL_ASYNC_NOTIFY_STATUS_OK);
    BSL_ASYNC_NotifyHandleList list3 = {0};
    ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(sctx, &list3), HITLS_SUCCESS);
    ASSERT_EQ(list3.numHandles, 0u);
    /* INLINE: the callback fired exactly once, before the pause returned */
    ASSERT_EQ(q.count, 1u);
    ASSERT_EQ(q.queued, 1u);
    ASSERT_EQ(q.ctx[0], sctx);

    ret = UserDrivePair(cl, sl, &ds);
    ASSERT_EQ(ret, HITLS_SUCCESS);
    ASSERT_EQ(ds.pausedCount, 2u);
    ASSERT_EQ(q.count, 1u);
    ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &st), HITLS_ASYNC_ERR_NOT_PAUSED);

    /* step 4: free the connection objects first - the pkey contexts behind
     * their cert chains belong to the loaded provider, so they must not
     * outlive the unload. Then unload, and finish with the raw BSL cleanup:
     * the frame's inited flag was cleared by the bootstrap teardown, so
     * FRAME_ASYNC_CleanupThread would be a no-op while the default-init
     * domain is still up */
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    cl = NULL;
    sl = NULL;
    cfgC = NULL;
    cfgS = NULL;
    ASSERT_EQ(FRAME_ASYNC_UnloadProvider(), FRAME_ASYNC_SUCCESS);
    BSL_ASYNC_CleanupThread();

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    (void)FRAME_ASYNC_UnloadProvider();
    (void)FRAME_ASYNC_CleanupThread();
    BSL_ASYNC_CleanupThread();
#endif
}
/* END_CASE */


/**
 * @test   SDV_TLS_ASYNC_TC021
 * @title  Case 21: every crypto point of a full handshake pauses (all-async, mutual auth)
 * @precon Setup: TLS1.2/ECDHE_RSA full handshake with mutual authentication (no session
 *         resumption); scenario {ANY, every hit, PAUSE x1, persistent} so every
 *         GEN/SIGN/VERIFY/EXCH call entering the provider orchestration pauses exactly
 *         once; INLINE device. variant 0 = fd path (no callback), variant 1 = callback
 *         path (both ends).
 * @brief
 *    1. Loop the pull-model manual drive (UserDrivePairPull): every call returns at the
 *       next pause and data only moves into a drained receiver; loop until both ends
 *       connect, so each PAUSED return is observed individually.
 *    2. Cross-check the pause total from four independent observers: the drive
 *       (pausedCount), the provider stats (pauses/submits/completions), the notification
 *       channel (fd counter or callback count) and the crypto-call counter.
 *    3. Verify submission exactness under INLINE: one submission per pause, no
 *       re-submission, no worker execution and no host-stack sync call in the window.
 *    4. Exchange application data both ways after the handshake and verify the pause
 *       count does not grow (the record path never enters the orchestration).
 * @expect
 *    1. The loop terminates with HITLS_SUCCESS and both ends TLS_CONNECTED; the pauses
 *       delta is exactly 18 for this configuration - GEN x2 (client CKE + server SKE
 *       ephemeral key generation), SIGN family x10 (server SKE sign, client
 *       CertificateVerify sign and every verification including both certificate
 *       chains), KEYEXCH x2 (both shared secrets) and DECODER x4 (in-handshake
 *       public-key decodes) - and equals the drive's pausedCount.
 *    2. variant 0: at the first pause the captured notify handle carries exactly its own
 *       operation's completion signal (one eventfd count, drained afterwards with EAGAIN);
 *       variant 1: the callback count equals the
 *       the pauses delta.
 *    3. submits == pauses, inlineDone == pauses, cryptoCalls == pauses,
 *       notifications == pauses, resubmits == 0, workerDone == 0 and the
 *       syncDirectCalls delta is 0.
 *    4. The bidirectional echo returns HITLS_SUCCESS with matching payloads and the
 *       pauses delta is unchanged after the echo.
 */
/* BEGIN_CASE */
void SDV_TLS_ASYNC_TC021(int variant)
{
#if !defined(HITLS_CRYPTO_PROVIDER) || !defined(HITLS_TLS_FEATURE_PROVIDER) || !defined(HITLS_BSL_ASYNC) || \
    !defined(HITLS_TLS_FEATURE_MODE_ASYNC)
    (void)variant;
    SKIP_TEST();
#else
    CRYPT_EAL_LibCtx *libCtx = NULL;
    HITLS_Config *cfgC = NULL;
    HITLS_Config *cfgS = NULL;
    FRAME_LinkObj *cl = NULL;
    FRAME_LinkObj *sl = NULL;
    SIM_PROV_SCENARIO sc = {0};
    SIM_PROV_STATS base = {0};
    SIM_PROV_STATS now = {0};
    SIM_PROV_STATS fin = {0};
    UserDriveStat ds = {0};
    UserCbQueue q = {0};
    HITLS_Ctx *cctx = NULL;
    HITLS_Ctx *sctx = NULL;
    HITLS_Ctx *pausedCtx = NULL;
    BSL_ASYNC_NotifyHandle hd[1] = {0};
    BSL_ASYNC_NotifyHandleList probe = {0};
    BSL_ASYNC_NotifyHandleList capture = {.handles = hd, .capacity = 1};
    uint8_t out[32];
    uint8_t in[32];
    uint32_t len = 0;
    uint32_t stc = 0;
    uint32_t sts = 0;
    uint64_t pauses = 0;
    uint32_t guard = 0;
    int32_t ret = 0;
    bool isCb = (variant == 1);

    if (!ASYNC_SIM_BACKEND_READY()) {
        SKIP_TEST();
    }
    ASSERT_EQ(AsyncSimSetup(8, 4), FRAME_ASYNC_SUCCESS);
    libCtx = FRAME_ASYNC_GetLibCtx();
    ASSERT_TRUE(libCtx != NULL);

    /* full handshake with mutual auth: both endpoints sign and both verify, so
     * every pausable category (GEN/SIGN/VERIFY/EXCH) occurs in one flow */
    ASSERT_TRUE(UserNewTls12PairOpt(libCtx, &cfgC, &cfgS, true, true,
        HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    cl = FRAME_CreateLink(cfgC, BSL_UIO_TCP);
    sl = FRAME_CreateLink(cfgS, BSL_UIO_TCP);
    ASSERT_TRUE(cl != NULL && sl != NULL);
    cctx = FRAME_GetTlsCtx(cl);
    sctx = FRAME_GetTlsCtx(sl);

    if (isCb) {
        /* the pause may land on either end: both ends need the callback, the
         * other end's pauses would fall back to the fd path otherwise */
        ASSERT_EQ(HITLS_SetAsyncCallback(cctx, UserDoneCallback, &q), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_SetAsyncCallback(sctx, UserDoneCallback, &q), HITLS_SUCCESS);
    }

    /* any category, every hit, persistent (once stays 0): every crypto call
     * entering the orchestration pauses exactly once */
    sc.operaId = SIM_PROV_OPERA_ANY;
    sc.hitIndex = 0;
    sc.action = SIM_PROV_ACTION_PAUSE;
    sc.resumeCount = 1;
    ASSERT_EQ(FRAME_ASYNC_SetDevice(SIM_PROV_EXEC_INLINE, 0, 0), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_SetScenario(&sc, 1), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(FRAME_ASYNC_GetStats(&base), FRAME_ASYNC_SUCCESS);

    /* step 1: loop the pull-model manual drive - each call returns at the
     * next pause; data moves only into a drained receiver */
    do {
        ret = UserDrivePairPull(cl, sl, &ds);
        if (ret == HITLS_ASYNC_ERR_PAUSED && !isCb && hd[0] == 0) {
            /* fd path: capture the paused operation's handle at the first
             * pause (it may sit on either end); each async operation owns a
             * notify object for its lifetime, and this operation's completion
             * delivered exactly one signal on it */
            pausedCtx = cctx;
            if (HITLS_GetAllAsyncNotifyHandles(cctx, &probe) != HITLS_SUCCESS ||
                probe.numHandles != 1u) {
                pausedCtx = sctx;
            }
            ASSERT_EQ(HITLS_GetAllAsyncNotifyHandles(pausedCtx, &capture), HITLS_SUCCESS);
            ASSERT_EQ(capture.numHandles, 1u);
            uint64_t val = 0;
            ASSERT_EQ(UserPollSignal(hd[0], 1000), 1);
            int32_t rn = UserReadSignal(hd[0], &val);
            ASSERT_TRUE(rn > 0);
#ifdef __linux__
            ASSERT_EQ(val, 1u); /* the eventfd counter holds this operation's single completion */
#endif
            rn = UserReadSignal(hd[0], &val);
            ASSERT_EQ(rn, -1);
            ASSERT_EQ(errno, EAGAIN); /* drained: no second signal for this operation */
        }
        guard++;
    } while (ret == HITLS_ASYNC_ERR_PAUSED && guard < 64u);
    ASSERT_EQ(ret, HITLS_SUCCESS);

    (void)HITLS_GetHandShakeState(cctx, &stc);
    (void)HITLS_GetHandShakeState(sctx, &sts);
    ASSERT_EQ(stc, (uint32_t)TLS_CONNECTED);
    ASSERT_EQ(sts, (uint32_t)TLS_CONNECTED);

    /* steps 2 + 3: the pause total, cross-checked by four observers */
    ASSERT_EQ(FRAME_ASYNC_GetStats(&now), FRAME_ASYNC_SUCCESS);
    pauses = now.pauses - base.pauses;
    /* every provider-orchestrated crypto call paused; the exact total for
     * this configuration: GEN x2 (client CKE + server SKE keygen), SIGN
     * family x10 (SKE sign, client CertificateVerify sign, all verifications
     * including both certificate chains), KEYEXCH x2, DECODER x4 */
    ASSERT_EQ(pauses, 18u);
    ASSERT_EQ(ds.pausedCount, pauses);
    ASSERT_EQ(now.submits - base.submits, pauses);
    ASSERT_EQ(now.inlineDone - base.inlineDone, pauses);
    ASSERT_EQ(now.cryptoCalls - base.cryptoCalls, pauses);
    ASSERT_EQ(now.notifications - base.notifications, pauses);
    ASSERT_EQ(now.resubmits - base.resubmits, 0u);
    ASSERT_EQ(now.workerDone - base.workerDone, 0u);
    ASSERT_EQ(now.syncDirectCalls - base.syncDirectCalls, 0u);

    if (isCb) {
        /* callback path: exactly one callback per pause (INLINE fires it
         * before the pause returns) */
        ASSERT_EQ(q.count, pauses);
    } else {
        /* fd path: each operation owns its notify object for its lifetime, so
         * the aggregate-count check was done at the first pause; here only the
         * post-handshake residue on both connections is verified */
        /* no residue on either connection */
        ASSERT_EQ(HITLS_GetAsyncStatus(cctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);
        ASSERT_EQ(HITLS_GetAsyncStatus(sctx, &(int32_t){0}), HITLS_ASYNC_ERR_NOT_PAUSED);
    }

    /* step 4: application data both ways; the record path never pauses */
    for (uint32_t i = 0; i < sizeof(out); i++) {
        out[i] = (uint8_t)(i + 5);
    }
    len = 0;
    ASSERT_EQ(HITLS_Write(cctx, out, sizeof(out), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(out));
    (void)FRAME_TrasferMsgBetweenLink(cl, sl);
    len = 0;
    ASSERT_EQ(HITLS_Read(sctx, in, sizeof(in), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(in));
    ASSERT_COMPARE("client to server data differs", out, sizeof(out), in, sizeof(in));

    len = 0;
    ASSERT_EQ(HITLS_Write(sctx, out, sizeof(out), &len), HITLS_SUCCESS);
    (void)FRAME_TrasferMsgBetweenLink(sl, cl);
    len = 0;
    ASSERT_EQ(HITLS_Read(cctx, in, sizeof(in), &len), HITLS_SUCCESS);
    ASSERT_EQ(len, (uint32_t)sizeof(in));
    ASSERT_COMPARE("server to client data differs", out, sizeof(out), in, sizeof(in));

    ASSERT_EQ(FRAME_ASYNC_GetStats(&fin), FRAME_ASYNC_SUCCESS);
    ASSERT_EQ(fin.pauses - base.pauses, pauses);
    ASSERT_EQ(FRAME_ASYNC_GetOutstanding(), 0u);

EXIT:
    FRAME_FreeLink(cl);
    FRAME_FreeLink(sl);
    HITLS_CFG_FreeConfig(cfgC);
    HITLS_CFG_FreeConfig(cfgS);
    AsyncSimTeardown();
#endif
}
/* END_CASE */
