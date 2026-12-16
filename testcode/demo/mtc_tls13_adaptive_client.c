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
 * MTC TLS 1.3 adaptive test client.
 *
 * Usage:
 *   mtc_tls13_adaptive_client [--mtc | --mtc-landmark] [--host H] [--port N]
 *                             [--expect-status-page | --expect-adaptive]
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

#if defined(__has_include)
#if __has_include("hitls_build.h")
#include "hitls_build.h"
#endif
#endif
#include "bsl_sal.h"
#include "crypt_eal_init.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_cert.h"
#include "hitls_crypt_init.h"

enum { ADV_NONE, ADV_STANDALONE, ADV_LANDMARK };

#define RESP_BUF_CAP           131072u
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

/* Inner RequestedTrustAnchorList blobs: {uint8 idLen, uint8 id[idLen]}* (no u16 outer prefix).
 * CA ID = 44494.3.1.3 -> 82 db 4e 03 01 03 (6 bytes). */
static const uint8_t g_standaloneAnchorId[] = {0x06, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03};
/* Landmark group ID = caId || 2 || log=1 || landmark=42 (9 bytes). */
static const uint8_t g_landmarkAnchorId[] = {0x09, 0x82, 0xdb, 0x4e, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2a};

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    int advertise = ADV_NONE;
    const char *host = "127.0.0.1";
    uint16_t port = 14433;
    bool expectStatusPage = false;
    bool expectAdaptive = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mtc") == 0) {
            advertise = ADV_STANDALONE;
        } else if (strcmp(argv[i], "--mtc-landmark") == 0) {
            advertise = ADV_LANDMARK;
        } else if (strcmp(argv[i], "--expect-status-page") == 0) {
            expectStatusPage = true;
        } else if (strcmp(argv[i], "--expect-adaptive") == 0) {
            expectAdaptive = true;
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p <= 0 || p > 65535) {
                printf("[CLIENT] invalid port\n");
                return 1;
            }
            port = (uint16_t)p;
        } else {
            printf("[CLIENT] unknown or incomplete option: %s\n", argv[i]);
            return 1;
        }
    }

    int exitCode = 1;
    int fd = -1;
    bool handshakeOk = false;
    HITLS_Config *config = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    char *respBuf = NULL;

    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != 0 || HITLS_CertMethodInit() != HITLS_SUCCESS) {
        printf("[CLIENT] Crypto/TLS init failed\n");
        goto CLEANUP;
    }
    HITLS_CryptMethodInit();

    config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        printf("[CLIENT] NewTLS13Config failed\n");
        goto CLEANUP;
    }
    if (HITLS_CFG_SetMtcSupport(config, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetVerifyNoneSupport(config, true) != HITLS_SUCCESS) {
        printf("[CLIENT] failed to configure MTC support\n");
        goto CLEANUP;
    }

    const char *mode = "none (expect X.509)";
    if (advertise != ADV_NONE) {
        const uint8_t *ids = (advertise == ADV_LANDMARK) ? g_landmarkAnchorId : g_standaloneAnchorId;
        uint32_t idsLen = (advertise == ADV_LANDMARK) ?
            (uint32_t)sizeof(g_landmarkAnchorId) : (uint32_t)sizeof(g_standaloneAnchorId);
        if (HITLS_CFG_SetRequestedTrustAnchorIds(config, ids, idsLen) != HITLS_SUCCESS) {
            printf("[CLIENT] failed to set requested trust_anchors\n");
            goto CLEANUP;
        }
        mode = (advertise == ADV_LANDMARK) ? "landmark anchor (expect landmark MTC)"
                                           : "CA anchor (expect standalone MTC)";
    }
    printf("[CLIENT] connecting to %s:%u  advertise=%s\n", host, port, mode);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = inet_addr(host)
    };
    if (fd < 0 || addr.sin_addr.s_addr == INADDR_NONE ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        printf("[CLIENT] TCP connect failed\n");
        goto CLEANUP;
    }

    if (!SetFdNonblock(fd)) {
        printf("[CLIENT] failed to set non-blocking mode\n");
        goto CLEANUP;
    }

    ctx = HITLS_New(config);
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (ctx == NULL || uio == NULL ||
        BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != 0 ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("[CLIENT] context/UIO setup failed\n");
        goto CLEANUP;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    {
        int64_t startMs = 0;
        bool hasClock = GetMonotonicMs(&startMs);
        int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
        uint32_t fallbackIters = 0;
        for (;;) {
            int32_t cret = HITLS_Connect(ctx);
            if (cret == HITLS_SUCCESS) {
                break;
            }
            if (cret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || cret == HITLS_REC_NORMAL_IO_BUSY) {
                int w = WaitSocketIo(fd, cret, hasClock, deadlineMs, &fallbackIters);
                if (w == 0) {
                    printf("[CLIENT] HITLS_Connect timed out\n");
                    goto CLEANUP;
                }
                if (w < 0) {
                    printf("[CLIENT] handshake FAILED: errcode 0x%x\n", HITLS_GetErrorCode(ctx));
                    goto CLEANUP;
                }
                continue;
            }
            printf("[CLIENT] handshake FAILED: errcode 0x%x\n", HITLS_GetErrorCode(ctx));
            goto CLEANUP;
        }
    }
    handshakeOk = true;

    bool useMtc = false;
    bool useLandmark = false;
    if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark) != HITLS_SUCCESS) {
        printf("[CLIENT] GetMtcNegotiatedInfo failed\n");
        goto CLEANUP;
    }
    const uint8_t *peerIds = NULL;
    uint32_t peerIdsLen = 0;
    (void)HITLS_GetPeerTrustAnchorIds(ctx, &peerIds, &peerIdsLen);
    printf("[CLIENT] handshake OK; negotiated useMtc=%d useLandmark=%d peerAnchorsLen=%u\n",
        useMtc, useLandmark, peerIdsLen);
    bool expectUseMtc = (advertise != ADV_NONE);
    if (useMtc != expectUseMtc) {
        printf("[CLIENT] unexpected MTC negotiation: got useMtc=%d expected %d\n", useMtc, expectUseMtc);
        goto CLEANUP;
    }

    const char *req = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    uint32_t reqLen = (uint32_t)strlen(req);
    uint32_t reqSent = 0;
    {
        int64_t startMs = 0;
        bool hasClock = GetMonotonicMs(&startMs);
        int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
        uint32_t fallbackIters = 0;
        while (reqSent < reqLen) {
            uint32_t wl = 0;
            int32_t wret = HITLS_Write(ctx, (const uint8_t *)req + reqSent, reqLen - reqSent, &wl);
            if (wret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || wret == HITLS_REC_NORMAL_IO_BUSY) {
                if (WaitSocketIo(fd, wret, hasClock, deadlineMs, &fallbackIters) <= 0) {
                    printf("[CLIENT] HITLS_Write timed out\n");
                    goto CLEANUP;
                }
                continue;
            }
            if (wret != HITLS_SUCCESS || wl == 0 || wl > reqLen - reqSent) {
                printf("[CLIENT] HITLS_Write failed (0x%x, wl=%u)\n", wret, wl);
                goto CLEANUP;
            }
            reqSent += wl;
        }
    }

    respBuf = (char *)BSL_SAL_Calloc(1u, RESP_BUF_CAP);
    if (respBuf == NULL) {
        printf("[CLIENT] failed to allocate response buffer\n");
        goto CLEANUP;
    }
    uint32_t totalRead = 0;
    bool cleanEof = false;
    {
        int64_t startMs = 0;
        bool hasClock = GetMonotonicMs(&startMs);
        int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
        uint32_t fallbackIters = 0;
        while (totalRead + 1u < RESP_BUF_CAP) {
            uint32_t rl = 0;
            int32_t rret = HITLS_Read(ctx, (uint8_t *)respBuf + totalRead,
                RESP_BUF_CAP - 1u - totalRead, &rl);
            if (rret == HITLS_SUCCESS) {
                if (rl == 0) {
                    cleanEof = true;
                    break;
                }
                if (rl > RESP_BUF_CAP - 1u - totalRead) {
                    printf("[CLIENT] HITLS_Read returned invalid length (%u)\n", rl);
                    goto CLEANUP;
                }
                totalRead += rl;
                continue;
            }
            if (rret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || rret == HITLS_REC_NORMAL_IO_BUSY) {
                int w = WaitSocketIo(fd, rret, hasClock, deadlineMs, &fallbackIters);
                if (w == 0) {
                    printf("[CLIENT] HITLS_Read timed out waiting for response\n");
                    goto CLEANUP;
                }
                if (w < 0) {
                    printf("[CLIENT] HITLS_Read poll failed\n");
                    goto CLEANUP;
                }
                continue;
            }
            if (rret == HITLS_CM_LINK_CLOSED) {
                cleanEof = true;
                break;
            }
            printf("[CLIENT] HITLS_Read failed: 0x%x\n", rret);
            goto CLEANUP;
        }
    }
    if (!cleanEof) {
        printf("[CLIENT] HTTP response exceeded buffer capacity (%u bytes)\n", RESP_BUF_CAP - 1u);
        goto CLEANUP;
    }
    respBuf[totalRead] = '\0';
    char *body = strstr(respBuf, "\r\n\r\n");
    if (totalRead == 0 || strstr(respBuf, "HTTP/1.1 200 OK") == NULL || body == NULL) {
        printf("[CLIENT] invalid HTTP response (%u bytes)\n", totalRead);
        goto CLEANUP;
    }
    body += 4;
    size_t bodyLen = (size_t)(respBuf + totalRead - body);
    const char *clHdr = strstr(respBuf, "\r\nContent-Length:");
    if (clHdr == NULL || clHdr >= body) {
        printf("[CLIENT] missing Content-Length header\n");
        goto CLEANUP;
    }
    const char *clVal = clHdr + strlen("\r\nContent-Length:");
    while (*clVal == ' ' || *clVal == '\t') {
        clVal++;
    }
    if (*clVal < '0' || *clVal > '9') {
        printf("[CLIENT] malformed Content-Length header\n");
        goto CLEANUP;
    }
    errno = 0;
    char *clEnd = NULL;
    unsigned long expectedLen = strtoul(clVal, &clEnd, 10);
    if (errno != 0 || clEnd == clVal) {
        printf("[CLIENT] invalid Content-Length value\n");
        goto CLEANUP;
    }
    while (*clEnd == ' ' || *clEnd == '\t') {
        clEnd++;
    }
    if ((*clEnd != '\r' && *clEnd != '\n') || bodyLen != (size_t)expectedLen) {
        printf("[CLIENT] HTTP body length mismatch or trailing Content-Length garbage: received %zu bytes, expected=%lu\n",
            bodyLen, expectedLen);
        goto CLEANUP;
    }
    if (expectStatusPage) {
        const char *expectModeCell = (advertise == ADV_LANDMARK) ? "<dd class=\"mode\">Landmark MTC</dd>" :
            ((advertise == ADV_STANDALONE) ? "<dd class=\"mode\">Standalone MTC</dd>" : "<dd class=\"mode\">X.509</dd>");
#ifdef HITLS_TLS_FEATURE_INDICATOR
        const char *expectChMarker = "var CH_RAW='01";
#else
        const char *expectChMarker = "var CH_RAW='';";
#endif
        if (strstr(body, "Merkle Tree Certificates") == NULL ||
            strstr(body, expectChMarker) == NULL ||
            strstr(body, expectModeCell) == NULL ||
            strstr(body, "</html>") == NULL) {
            printf("[CLIENT] status page missing expected active mode (%s), footer, or ClientHello marker (%s)\n",
                expectModeCell, expectChMarker);
            goto CLEANUP;
        }
        printf("[CLIENT] status page verified (%zu body bytes, mode=%s)\n", bodyLen, expectModeCell);
    } else if (expectAdaptive) {
        const char *expectSent = (advertise == ADV_LANDMARK) ? "landmark-relative MTC" :
            ((advertise == ADV_STANDALONE) ? "standalone MTC" : "X.509");
        char expectBody[192];
        int elen = snprintf(expectBody, sizeof(expectBody),
            "<h1>openHiTLS MTC adaptive</h1><p>server sent: <b>%s</b></p>", expectSent);
        if (elen <= 0 || (size_t)elen >= sizeof(expectBody) ||
            bodyLen != (size_t)elen || memcmp(body, expectBody, (size_t)elen) != 0) {
            printf("[CLIENT] adaptive server body mismatch (expected %d bytes \"%s\", got %zu bytes \"%s\")\n",
                elen, expectBody, bodyLen, body);
            goto CLEANUP;
        }
        printf("[CLIENT] adaptive server verified (%s): %s\n", expectSent, body);
    } else {
        printf("[CLIENT] server said: %s\n", body);
    }
    exitCode = 0;

CLEANUP:
    BSL_SAL_FREE(respBuf);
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
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return exitCode;
}
