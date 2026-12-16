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
 * MTC TLS 1.3 three-way adaptive certificate selection demo.
 *
 * Usage: mtc_tls13_adaptive_demo [standalone_cert] [landmark_cert] [mtc_key] [x509_cert] [x509_key]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <signal.h>
#include <poll.h>
#include <errno.h>

#include "bsl_sal.h"
#include "crypt_eal_init.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_cert.h"
#include "hitls_crypt_init.h"

/* Inner RequestedTrustAnchorList blobs: {uint8 idLen, uint8 id[idLen]}* (no u16 outer prefix).
 * CA ID = 44494.3.1.3 -> 82 db 4e 03 01 03 (6 bytes). */
static const uint8_t g_standaloneAnchorId[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
/* Landmark group ID = caId || 2 || log=1 || landmark=42 (matches mtc_data/landmark_mtc.pem). */
static const uint8_t g_landmarkAnchorId[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};

typedef struct {
    const char *name;
    bool serverLoadMtc;       /* load standalone + landmark MTC certs */
    bool serverLoadX509;      /* also load a plain X.509 cert */
    int clientAdvMode;        /* 0=none, 1=standalone CA ID, 2=landmark group ID */
    bool expectHandshakeFail; /* server should find no servable cert */
    bool expectUseMtc;
    bool expectUseLandmark;
} Scenario;

typedef struct {
    const char *standaloneCert;
    const char *landmarkCert;
    const char *mtcKey;
    const char *x509Cert;
    const char *x509Key;
} CertPaths;

static HITLS_Config *BuildServerConfig(const Scenario *sc, const CertPaths *cp)
{
    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        return NULL;
    }
    if (HITLS_CFG_SetMtcSupport(config, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetClientVerifySupport(config, false) != HITLS_SUCCESS) {
        goto ERR;
    }

    if (sc->serverLoadX509) {
        int32_t xret = HITLS_CFG_LoadCertFile(config, cp->x509Cert, TLS_PARSE_FORMAT_PEM);
        if (xret != HITLS_SUCCESS) {
            printf("  [SERVER] load X.509 cert failed: 0x%x\n", xret);
            goto ERR;
        }
        xret = HITLS_CFG_LoadKeyFile(config, cp->x509Key, TLS_PARSE_FORMAT_PEM);
        if (xret != HITLS_SUCCESS) {
            printf("  [SERVER] load X.509 key failed: 0x%x (%s)\n", xret,
                (xret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "x509_key_load_fail" :
                ((xret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "x509_key_mismatch" : "other"));
            goto ERR;
        }
        xret = HITLS_CFG_CheckPrivateKey(config);
        if (xret != HITLS_SUCCESS) {
            printf("  [SERVER] X.509 cert/key mismatch: 0x%x (x509_key_mismatch)\n", xret);
            goto ERR;
        }
    }
    if (sc->serverLoadMtc) {
        int32_t mret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_STANDALONE,
            cp->standaloneCert, TLS_PARSE_FORMAT_PEM, cp->mtcKey, TLS_PARSE_FORMAT_PEM);
        if (mret != HITLS_SUCCESS) {
            printf("  [SERVER] load MTC standalone cert/key failed: 0x%x (%s)\n", mret,
                (mret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
                ((mret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other"));
            goto ERR;
        }
        mret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_LANDMARK,
            cp->landmarkCert, TLS_PARSE_FORMAT_PEM, cp->mtcKey, TLS_PARSE_FORMAT_PEM);
        if (mret != HITLS_SUCCESS) {
            printf("  [SERVER] load MTC landmark cert/key failed: 0x%x (%s)\n", mret,
                (mret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
                ((mret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other"));
            goto ERR;
        }
    }
    return config;
ERR:
    HITLS_CFG_FreeConfig(config);
    return NULL;
}

static bool DemoWriteAll(HITLS_Ctx *ctx, const uint8_t *buf, uint32_t len)
{
    uint32_t sent = 0;
    while (sent < len) {
        uint32_t wl = 0;
        int32_t ret = HITLS_Write(ctx, buf + sent, len - sent, &wl);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || wl == 0 || wl > len - sent) {
            return false;
        }
        sent += wl;
    }
    return true;
}

static bool DemoReadExact(HITLS_Ctx *ctx, uint8_t *buf, uint32_t len)
{
    uint32_t got = 0;
    while (got < len) {
        uint32_t rl = 0;
        int32_t ret = HITLS_Read(ctx, buf + got, len - got, &rl);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || rl == 0 || rl > len - got) {
            return false;
        }
        got += rl;
    }
    return true;
}

static int RunServer(int connFd, const Scenario *sc, HITLS_Config *config)
{
    int rc = -1;
    bool handshakeOk = false;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;

    ctx = HITLS_New(config);
    if (ctx == NULL) {
        goto ERR;
    }
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (uio == NULL ||
        BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(connFd), &connFd) != 0 ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("  [SERVER] UIO setup failed\n");
        goto ERR;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    int32_t ret = HITLS_Accept(ctx);
    if (ret != HITLS_SUCCESS) {
        printf("  [SERVER] Accept failed: 0x%x (err 0x%x)\n", ret, HITLS_GetErrorCode(ctx));
        rc = ret;
        goto ERR;
    }
    handshakeOk = true;

    bool useMtc = false;
    bool useLandmark = false;
    if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark) != HITLS_SUCCESS) {
        goto ERR;
    }
    printf("  [SERVER] handshake OK; useMtc=%d useLandmark=%d (expect %d/%d)\n",
        useMtc, useLandmark, sc->expectUseMtc, sc->expectUseLandmark);

    const uint8_t expectMsg[] = "hi";
    uint8_t buf[sizeof(expectMsg)] = {0};
    if (!DemoReadExact(ctx, buf, (uint32_t)sizeof(expectMsg)) ||
        memcmp(buf, expectMsg, sizeof(expectMsg)) != 0) {
        printf("  [SERVER] application data read failed or mismatched\n");
        rc = -1;
        goto ERR;
    }

    rc = (useMtc == sc->expectUseMtc && useLandmark == sc->expectUseLandmark) ? 0 : 2;

ERR:
    BSL_UIO_Free(uio);
    if (ctx != NULL) {
        if (handshakeOk) {
            (void)HITLS_Close(ctx);
        }
        HITLS_Free(ctx);
    }
    return rc;
}

static int RunClient(uint16_t port, const Scenario *sc)
{
    int rc = -1;
    int fd = -1;
    bool handshakeOk = false;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        return -1;
    }
    if (HITLS_CFG_SetMtcSupport(config, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetVerifyNoneSupport(config, true) != HITLS_SUCCESS) {
        goto ERR;
    }
    if (sc->clientAdvMode == 1) {
        if (HITLS_CFG_SetRequestedTrustAnchorIds(config, g_standaloneAnchorId,
                (uint32_t)sizeof(g_standaloneAnchorId)) != HITLS_SUCCESS) {
            goto ERR;
        }
    } else if (sc->clientAdvMode == 2) {
        if (HITLS_CFG_SetRequestedTrustAnchorIds(config, g_landmarkAnchorId,
                (uint32_t)sizeof(g_landmarkAnchorId)) != HITLS_SUCCESS) {
            goto ERR;
        }
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        goto ERR;
    }
    ctx = HITLS_New(config);
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (ctx == NULL || uio == NULL ||
        BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != 0 ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("  [CLIENT] UIO setup failed\n");
        goto ERR;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    int32_t ret = HITLS_Connect(ctx);
    if (ret != HITLS_SUCCESS) {
        printf("  [CLIENT] Connect failed: 0x%x (err 0x%x)\n", ret, HITLS_GetErrorCode(ctx));
        goto ERR;
    }
    handshakeOk = true;

    bool useMtc = false;
    bool useLandmark = false;
    if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark) != HITLS_SUCCESS) {
        goto ERR;
    }
    const uint8_t *peerIds = NULL;
    uint32_t peerIdsLen = 0;
    (void)HITLS_GetPeerTrustAnchorIds(ctx, &peerIds, &peerIdsLen);
    printf("  [CLIENT] handshake OK; useMtc=%d useLandmark=%d peerAnchorsLen=%u\n",
        useMtc, useLandmark, peerIdsLen);
    const uint8_t msg[] = "hi";
    if (!DemoWriteAll(ctx, msg, (uint32_t)sizeof(msg))) {
        printf("  [CLIENT] application data write failed\n");
        rc = -1;
        goto ERR;
    }
    rc = (useMtc == sc->expectUseMtc && !useLandmark) ? 0 : 2;

ERR:
    BSL_UIO_Free(uio);
    if (ctx != NULL) {
        if (handshakeOk) {
            (void)HITLS_Close(ctx);
        }
        HITLS_Free(ctx);
    }
    HITLS_CFG_FreeConfig(config);
    if (fd >= 0) {
        close(fd);
    }
    return rc;
}

static int AcceptWithChildWatch(int listenFd, pid_t childPid, bool *childReaped, int *childStatus)
{
    for (int i = 0; i < 100; i++) {
        struct pollfd pfd = {.fd = listenFd, .events = POLLIN};
        int pr = poll(&pfd, 1, 100);
        if (pr > 0 && (pfd.revents & POLLIN) != 0) {
            return accept(listenFd, NULL, NULL);
        }
        if (pr < 0 && errno != EINTR) {
            return -1;
        }
        pid_t wr = waitpid(childPid, childStatus, WNOHANG);
        if (wr == childPid) {
            *childReaped = true;
            return -1;
        }
    }
    return -1;
}

static int RunScenario(const Scenario *sc, const CertPaths *cp)
{
    printf("[SCENARIO] %s\n", sc->name);
    HITLS_Config *serverConfig = BuildServerConfig(sc, cp);
    if (serverConfig == NULL) {
        printf("  => FAIL (server config build failed)\n\n");
        return 1;
    }

    int listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0) {
        HITLS_CFG_FreeConfig(serverConfig);
        return -1;
    }
    struct sockaddr_in saddr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t addrLen = sizeof(saddr);
    if (bind(listenFd, (struct sockaddr *)&saddr, sizeof(saddr)) != 0 || listen(listenFd, 1) != 0 ||
        getsockname(listenFd, (struct sockaddr *)&saddr, &addrLen) != 0) {
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        return -1;
    }
    if (pid == 0) {
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        int cret = RunClient(ntohs(saddr.sin_port), sc);
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        exit(cret == 0 ? 0 : 1);
    }
    bool childReaped = false;
    int status = 0;
    int connFd = AcceptWithChildWatch(listenFd, pid, &childReaped, &status);
    close(listenFd);
    int sret = -1;
    if (connFd >= 0) {
        sret = RunServer(connFd, sc, serverConfig);
        close(connFd);
    }
    HITLS_CFG_FreeConfig(serverConfig);
    if (!childReaped) {
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) {
            return -1;
        }
    } else if (!WIFEXITED(status)) {
        return -1;
    }
    int cret = WEXITSTATUS(status);
    int ok;
    if (sc->expectHandshakeFail) {
        ok = (sret == HITLS_MSG_HANDLE_ERR_NO_SERVER_CERTIFICATE && cret != 0);
    } else {
        ok = (sret == 0 && cret == 0);
    }
    printf("  => %s (server rc=%d, client rc=%d)\n\n", ok ? "PASS" : "FAIL", sret, cret);
    return ok ? 0 : 1;
}

int main(int argc, char *argv[])
{
    CertPaths cp = {
        .standaloneCert = (argc > 1) ? argv[1] : "mtc_data/standalone_mtc.pem",
        .landmarkCert = (argc > 2) ? argv[2] : "mtc_data/landmark_mtc.pem",
        .mtcKey = (argc > 3) ? argv[3] : "mtc_data/mtc_server.key",
        .x509Cert = (argc > 4) ? argv[4] : "mtc_data/x509.crt",
        .x509Key = (argc > 5) ? argv[5] : "mtc_data/x509.key",
    };

    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != 0 || HITLS_CertMethodInit() != HITLS_SUCCESS) {
        printf("Crypto/TLS init failed\n");
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }
    HITLS_CryptMethodInit();

    const Scenario scenarios[] = {
        {"standalone",      true,  true,  1, false, true,  false},
        {"landmark",        true,  true,  2, false, true,  true},
        {"x509_noadv",      true,  true,  0, false, false, false},
        {"x509_retract",    false, true,  1, false, false, false},
        {"mtc_only_refuse", true,  false, 0, true,  false, false},
    };

    int failed = 0;
    for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
        if (RunScenario(&scenarios[i], &cp) != 0) {
            failed++;
        }
    }

    printf("=== %s: %d/%zu scenarios passed ===\n",
        failed == 0 ? "ALL PASS" : "SOME FAILED",
        (int)(sizeof(scenarios) / sizeof(scenarios[0])) - failed,
        sizeof(scenarios) / sizeof(scenarios[0]));
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return failed == 0 ? 0 : 1;
}
