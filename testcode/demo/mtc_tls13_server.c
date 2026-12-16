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
 * MTC TLS 1.3 standalone HTTPS server.
 *
 * Usage:
 *   mtc_tls13_server [--accept-once | --max-conns N] [port] [mtc_cert.pem] [server_key.pem] [ca.pem]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "bsl_sal.h"
#include "bsl_err.h"
#include "bsl_types.h"
#include "crypt_algid.h"
#include "crypt_eal_init.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_cert.h"
#include "hitls_crypt_init.h"
#include "hitls_pki_cert.h"

#define DEFAULT_PORT        14433
#define DEFAULT_CERT_FILE   "../../../demo_certs/server.crt"
#define DEFAULT_KEY_FILE    "../../../demo_certs/server.key"
#define LISTEN_BACKLOG      16
#define HTTP_REQ_MAXLEN     (16 * 1024)
#define HTTP_RSP_MAXLEN     (4 * 1024)

static volatile sig_atomic_t g_stop = 0;

static void HandleStopSignal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int GlobalInit(void)
{
    int32_t ret = CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL);
    if (ret != 0) {
        printf("CRYPT_EAL_Init failed: 0x%x\n", ret);
        return -1;
    }
    if (HITLS_CertMethodInit() != HITLS_SUCCESS) {
        printf("HITLS_CertMethodInit failed\n");
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return -1;
    }
    HITLS_CryptMethodInit();
    return 0;
}

static HITLS_Config *BuildServerConfig(const char *certFile, const char *keyFile, const char *caFile)
{
    int32_t ret;
    HITLS_X509_Cert *ca = NULL;
    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        printf("[SERVER] NewTLS13Config failed\n");
        return NULL;
    }

    ret = HITLS_CFG_SetMtcSupport(config, true);
    if (ret != HITLS_SUCCESS) {
        printf("[SERVER] SetMtcSupport failed: 0x%x\n", ret);
        goto ERR;
    }

    ret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_STANDALONE,
        certFile, TLS_PARSE_FORMAT_PEM, keyFile, TLS_PARSE_FORMAT_PEM);
    if (ret != HITLS_SUCCESS) {
        printf("[SERVER] LoadMtcCertAndKeyFile(%s, %s) failed: 0x%x (%s)\n", certFile, keyFile, ret,
            (ret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
            ((ret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other"));
        goto ERR;
    }

    ret = HITLS_CFG_SetClientVerifySupport(config, false);
    if (ret != HITLS_SUCCESS) {
        printf("[SERVER] SetClientVerifySupport failed: 0x%x\n", ret);
        goto ERR;
    }

    if (caFile != NULL) {
        ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caFile, &ca);
        if (ret != 0) {
            printf("[SERVER] CertParseFile(%s) failed: 0x%x\n", caFile, ret);
            goto ERR;
        }
        ret = HITLS_CFG_AddCertToStore(config, ca, TLS_CERT_STORE_TYPE_DEFAULT, true);
        HITLS_X509_CertFree(ca);
        ca = NULL;
        if (ret != HITLS_SUCCESS) {
            printf("[SERVER] AddCertToStore(%s) failed: 0x%x\n", caFile, ret);
            goto ERR;
        }
    }
    return config;

ERR:
    if (ca != NULL) {
        HITLS_X509_CertFree(ca);
    }
    HITLS_CFG_FreeConfig(config);
    return NULL;
}

static void BuildHttpResponse(const uint8_t *request, uint32_t reqLen,
    uint8_t *out, uint32_t outCap, uint32_t *outLen)
{
    (void)request;
    (void)reqLen;

    const char *body =
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        "<title>openHiTLS MTC</title></head><body>"
        "<h1>MTC TLS 1.3 handshake OK</h1>"
        "<p>This page was served by openHiTLS over a Merkle Tree Certificate "
        "handshake.</p></body></html>";

    int n = snprintf((char *)out, outCap,
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        strlen(body), body);

    *outLen = (n > 0 && (uint32_t)n < outCap) ? (uint32_t)n : 0;
}

#define DEMO_IO_DEADLINE_MS    2000
#define DEMO_POLL_SLICE_MS     100
#define DEMO_MAX_FALLBACK_ITER 200u

static bool GetMonotonicMs(int64_t *msOut)
{
    struct timespec ts;
    if (msOut == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    *msOut = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
    return true;
}

static bool SetFdNonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    if ((flags & O_NONBLOCK) != 0) {
        return true;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/* Returns 1 if ready to retry, 0 on timeout, -1 on poll error. */
static int WaitSocketIo(int fd, int32_t ret, bool hasClock, int64_t deadlineMs, uint32_t *fallbackIters)
{
    int waitMs = DEMO_POLL_SLICE_MS;
    if (hasClock) {
        int64_t nowMs = 0;
        if (!GetMonotonicMs(&nowMs) || nowMs >= deadlineMs) {
            return 0;
        }
        int64_t remainMs = deadlineMs - nowMs;
        waitMs = (remainMs > DEMO_POLL_SLICE_MS) ? DEMO_POLL_SLICE_MS : (int)remainMs;
    } else {
        if (*fallbackIters >= DEMO_MAX_FALLBACK_ITER) {
            return 0;
        }
        (*fallbackIters)++;
        waitMs = 10;
    }
    struct pollfd pfd = {
        .fd = fd,
        .events = (ret == HITLS_REC_NORMAL_IO_BUSY) ? (POLLIN | POLLOUT) : POLLIN,
    };
    int pr = poll(&pfd, 1, waitMs);
    if (pr < 0 && errno != EINTR) {
        return -1;
    }
    if (pr > 0 && (pfd.revents & POLLNVAL) != 0) {
        return -1;
    }
    return 1;
}

static bool HasHttpHeaderEnd(const uint8_t *buf, uint32_t len)
{
    for (uint32_t i = 0; i + 4u <= len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            return true;
        }
    }
    return false;
}

/* Returns 1 on complete headers, 0 on deadline timeout, -1 on error/EOF/overflow. */
static int ReadHttpRequestHeaders(HITLS_Ctx *ctx, int fd, uint8_t *buf, uint32_t cap, uint32_t *outLen)
{
    uint32_t total = 0;
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    while (total < cap) {
        uint32_t rl = 0;
        int32_t ret = HITLS_Read(ctx, buf + total, cap - total, &rl);
        if (ret == HITLS_SUCCESS) {
            if (rl == 0 || rl > cap - total) {
                return -1;
            }
            total += rl;
            if (HasHttpHeaderEnd(buf, total)) {
                *outLen = total;
                return 1;
            }
            continue;
        }
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            int w = WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters);
            if (w == 0) {
                return 0;
            }
            if (w < 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return -1;
}

static int AcceptWithDeadline(HITLS_Ctx *ctx, int fd, int32_t *retOut)
{
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    for (;;) {
        int32_t ret = HITLS_Accept(ctx);
        *retOut = ret;
        if (ret == HITLS_SUCCESS) {
            return 1;
        }
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            int w = WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters);
            if (w == 0) {
                return 0;
            }
            if (w < 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
}

static bool WriteAllWithDeadline(HITLS_Ctx *ctx, int fd, const uint8_t *buf, uint32_t len, uint32_t *sentOut)
{
    uint32_t sent = 0;
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    while (sent < len) {
        uint32_t writeLen = 0;
        int32_t wret = HITLS_Write(ctx, buf + sent, len - sent, &writeLen);
        if (wret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || wret == HITLS_REC_NORMAL_IO_BUSY) {
            if (WaitSocketIo(fd, wret, hasClock, deadlineMs, &fallbackIters) <= 0) {
                printf("[SERVER] HITLS_Write timed out\n");
                return false;
            }
            continue;
        }
        if (wret != HITLS_SUCCESS || writeLen == 0 || writeLen > len - sent) {
            printf("[SERVER] HITLS_Write failed: 0x%x\n", wret);
            return false;
        }
        sent += writeLen;
    }
    *sentOut = sent;
    return true;
}

static void CloseWithBriefRetry(HITLS_Ctx *ctx, int fd)
{
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + 200;
    uint32_t fallbackIters = 0;
    for (;;) {
        int32_t ret = HITLS_Close(ctx);
        if (ret != HITLS_REC_NORMAL_IO_BUSY) {
            break;
        }
        if (WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters) <= 0) {
            break;
        }
    }
}

static int ServeConnection(int connFd, HITLS_Config *config)
{
    int rc = -1;
    bool handshakeOk = false;
    BSL_UIO *uio = NULL;
    if (!SetFdNonblock(connFd)) {
        printf("[SERVER] failed to set non-blocking mode\n");
        return -1;
    }
    HITLS_Ctx *ctx = HITLS_New(config);
    if (ctx == NULL) {
        printf("[SERVER] HITLS_New failed\n");
        return -1;
    }

    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (uio == NULL) {
        printf("[SERVER] BSL_UIO_New failed\n");
        goto EXIT;
    }
    if (BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(connFd), &connFd) != 0) {
        printf("[SERVER] BSL_UIO_SET_FD failed\n");
        goto EXIT;
    }
    if (HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("[SERVER] HITLS_SetUio failed\n");
        goto EXIT;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    int32_t ret = HITLS_SUCCESS;
    int acceptRes = AcceptWithDeadline(ctx, connFd, &ret);
    if (acceptRes == 0) {
        printf("[SERVER] HITLS_Accept timed out\n");
        goto EXIT;
    }
    if (acceptRes < 0) {
        printf("[SERVER] HITLS_Accept failed: 0x%x (errcode 0x%x)\n", ret, HITLS_GetErrorCode(ctx));
        goto EXIT;
    }
    handshakeOk = true;
    printf("[SERVER] TLS 1.3 + MTC handshake SUCCESS\n");

    uint8_t reqBuf[HTTP_REQ_MAXLEN + 1] = {0};
    uint32_t reqLen = 0;
    int hdrRes = ReadHttpRequestHeaders(ctx, connFd, reqBuf, HTTP_REQ_MAXLEN, &reqLen);
    if (hdrRes == 0) {
        printf("[SERVER] HTTP request read timed out\n");
        goto EXIT;
    }
    if (hdrRes < 0) {
        printf("[SERVER] incomplete or failed HTTP request\n");
        goto EXIT;
    }
    reqBuf[reqLen] = '\0';

    uint8_t rspBuf[HTTP_RSP_MAXLEN] = {0};
    uint32_t rspLen = 0;
    BuildHttpResponse(reqBuf, reqLen, rspBuf, (uint32_t)sizeof(rspBuf), &rspLen);

    uint32_t sent = 0;
    if (!WriteAllWithDeadline(ctx, connFd, rspBuf, rspLen, &sent)) {
        goto EXIT;
    }
    if (rspLen > 0) {
        printf("[SERVER] Sent HTTP response (%u bytes)\n", sent);
        rc = 0;
    }

EXIT:
    BSL_UIO_Free(uio);
    if (handshakeOk) {
        CloseWithBriefRetry(ctx, connFd);
    }
    HITLS_Free(ctx);
    return rc;
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IONBF, 0);

    uint16_t port = DEFAULT_PORT;
    const char *cert = DEFAULT_CERT_FILE;
    const char *key = DEFAULT_KEY_FILE;
    const char *caFile = NULL;
    uint32_t maxConns = 0; /* 0 = unlimited */
    int posArg = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--accept-once") == 0) {
            maxConns = 1u;
        } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v <= 0) {
                printf("[SERVER] invalid --max-conns\n");
                return 1;
            }
            maxConns = (uint32_t)v;
        } else if (posArg == 0) {
            int p = atoi(argv[i]);
            if (p <= 0 || p > 65535) {
                printf("[SERVER] invalid port: %s\n", argv[i]);
                return 1;
            }
            port = (uint16_t)p;
            posArg++;
        } else if (posArg == 1) {
            cert = argv[i];
            posArg++;
        } else if (posArg == 2) {
            key = argv[i];
            posArg++;
        } else if (posArg == 3) {
            caFile = argv[i];
            posArg++;
        }
    }

    if (GlobalInit() != 0) {
        return 1;
    }

    struct sigaction sa = {0};
    sa.sa_handler = HandleStopSignal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int exitCode = 1;
    int listenFd = -1;
    HITLS_Config *config = BuildServerConfig(cert, key, caFile);
    if (config == NULL) {
        printf("[SERVER] Failed to build TLS config\n");
        goto CLEANUP;
    }

    listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0) {
        printf("[SERVER] socket() failed\n");
        goto CLEANUP;
    }
    int opt = 1;
    (void)setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(listenFd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        printf("[SERVER] bind(port=%u) failed\n", port);
        goto CLEANUP;
    }
    if (listen(listenFd, LISTEN_BACKLOG) != 0) {
        printf("[SERVER] listen() failed\n");
        goto CLEANUP;
    }
    printf("[SERVER] MTC TLS 1.3 server listening on https://0.0.0.0:%u/\n", port);
    printf("[SERVER] cert=%s key=%s\n", cert, key);

    exitCode = 0;
    uint32_t served = 0;
    while (!g_stop && (maxConns == 0 || served < maxConns)) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int connFd = accept(listenFd, (struct sockaddr *)&peer, &plen);
        if (connFd < 0) {
            if (errno == EINTR && g_stop) {
                break;
            }
            continue;
        }
        printf("[SERVER] Connection from %s:%u\n", inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));

        if (maxConns > 0) {
            int ret = ServeConnection(connFd, config);
            close(connFd);
            if (ret != 0) {
                exitCode = 1;
            }
            served++;
            continue;
        }

        pid_t pid = fork();
        if (pid < 0) {
            printf("[SERVER] fork() failed\n");
            close(connFd);
            continue;
        }
        if (pid == 0) {
            close(listenFd);
            int ret = ServeConnection(connFd, config);
            close(connFd);
            HITLS_CFG_FreeConfig(config);
            CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
            _exit(ret == 0 ? 0 : 1);
        }
        close(connFd);
    }

CLEANUP:
    if (listenFd >= 0) {
        close(listenFd);
    }
    HITLS_CFG_FreeConfig(config);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return exitCode;
}
