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
 * MTC TLS 1.3 integration demo: server + client loopback via fork().
 *
 * Usage: mtc_tls13_demo <mtc_cert.pem> <server.key> [ca.pem]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <poll.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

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
#include "hitls_pki_x509.h"

#define MTC_DEMO_TA_ID_MAX_LEN 32u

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
    printf("[SERVER] SetMtcSupport: 0x%x\n", ret);
    if (ret != HITLS_SUCCESS) {
        goto ERR;
    }

    ret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_STANDALONE,
        certFile, TLS_PARSE_FORMAT_PEM, keyFile, TLS_PARSE_FORMAT_PEM);
    printf("[SERVER] LoadMtcCertAndKeyFile: 0x%x (%s)\n", ret,
        (ret == HITLS_SUCCESS) ? "ok" :
        ((ret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
        ((ret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other")));
    if (ret != HITLS_SUCCESS) {
        goto ERR;
    }

    ret = HITLS_CFG_SetClientVerifySupport(config, false);
    if (ret != HITLS_SUCCESS) {
        goto ERR;
    }

    if (caFile != NULL) {
        ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caFile, &ca);
        if (ret != 0) {
            printf("[SERVER] Parse CA failed: 0x%x\n", ret);
            goto ERR;
        }
        ret = HITLS_CFG_AddCertToStore(config, ca, TLS_CERT_STORE_TYPE_DEFAULT, true);
        HITLS_X509_CertFree(ca);
        ca = NULL;
        if (ret != HITLS_SUCCESS) {
            printf("[SERVER] AddCertToStore failed: 0x%x\n", ret);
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

static int RunServer(int connFd, HITLS_Config *config)
{
    printf("[SERVER] Starting...\n");
    int rc = -1;
    int32_t ret;
    bool handshakeOk = false;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;

    ctx = HITLS_New(config);
    if (ctx == NULL) {
        printf("[SERVER] HITLS_New failed\n");
        goto ERR;
    }

    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (uio == NULL) {
        printf("[SERVER] BSL_UIO_New failed\n");
        goto ERR;
    }
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(connFd), &connFd);
    if (ret != 0) {
        printf("[SERVER] SET_FD failed: 0x%x\n", ret);
        goto ERR;
    }

    ret = HITLS_SetUio(ctx, uio);
    if (ret != HITLS_SUCCESS) {
        printf("[SERVER] SetUio failed: 0x%x\n", ret);
        goto ERR;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    printf("[SERVER] Accepting TLS connection...\n");
    ret = HITLS_Accept(ctx);
    if (ret != HITLS_SUCCESS) {
        printf("[SERVER] HITLS_Accept FAILED: 0x%x\n", ret);
        printf("[SERVER] ErrorCode: 0x%x\n", HITLS_GetErrorCode(ctx));
        goto ERR;
    }
    handshakeOk = true;
    printf("[SERVER] TLS handshake SUCCESS!\n");

    const uint8_t msg[] = "Hello from MTC server!";
    uint32_t sent = 0;
    while (sent < (uint32_t)sizeof(msg)) {
        uint32_t writeLen = 0;
        ret = HITLS_Write(ctx, msg + sent, (uint32_t)sizeof(msg) - sent, &writeLen);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || writeLen == 0 || writeLen > (uint32_t)sizeof(msg) - sent) {
            printf("[SERVER] HITLS_Write failed: 0x%x\n", ret);
            goto ERR;
        }
        sent += writeLen;
    }
    printf("[SERVER] Sent %u bytes\n", sent);

    const uint8_t expectReply[] = "Hello from MTC client!";
    uint8_t buf[sizeof(expectReply)] = {0};
    uint32_t got = 0;
    while (got < (uint32_t)sizeof(expectReply)) {
        uint32_t readLen = 0;
        ret = HITLS_Read(ctx, buf + got, (uint32_t)sizeof(expectReply) - got, &readLen);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || readLen == 0 || readLen > (uint32_t)sizeof(expectReply) - got) {
            printf("[SERVER] HITLS_Read failed: 0x%x\n", ret);
            goto ERR;
        }
        got += readLen;
    }
    if (memcmp(buf, expectReply, sizeof(expectReply)) != 0) {
        printf("[SERVER] Unexpected client reply\n");
        goto ERR;
    }
    printf("[SERVER] Received: %s\n", buf);
    rc = 0;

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

static bool ExtractAnchorIdFromCertFile(const char *certFile, uint8_t *out, uint32_t outCap, uint32_t *outLen)
{
    static const uint8_t rdnaOidTlv[] = {0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03};
    HITLS_X509_Cert *cert = NULL;
    if (HITLS_X509_CertParseFile(BSL_FORMAT_PEM, certFile, &cert) != 0) {
        return false;
    }
    BSL_Buffer issuerDer = {0};
    bool ok = false;
    if (HITLS_X509_CertCtrl(cert, HITLS_X509_GET_ENCODE_ISSUER_DN, &issuerDer, sizeof(BSL_Buffer *)) == 0 &&
        issuerDer.data != NULL) {
        if (issuerDer.dataLen > sizeof(rdnaOidTlv) + 2u) {
            for (uint32_t i = 0; i + sizeof(rdnaOidTlv) + 2u <= issuerDer.dataLen; i++) {
                if (memcmp(issuerDer.data + i, rdnaOidTlv, sizeof(rdnaOidTlv)) == 0 &&
                    issuerDer.data[i + sizeof(rdnaOidTlv)] == 0x0Du) {
                    uint32_t idLen = issuerDer.data[i + sizeof(rdnaOidTlv) + 1u];
                    uint32_t valOff = i + (uint32_t)sizeof(rdnaOidTlv) + 2u;
                    if (idLen > 0 && idLen <= MTC_DEMO_TA_ID_MAX_LEN &&
                        valOff + idLen <= issuerDer.dataLen && idLen + 1u <= outCap) {
                        out[0] = (uint8_t)idLen;
                        memcpy(out + 1u, issuerDer.data + valOff, idLen);
                        *outLen = idLen + 1u;
                        ok = true;
                        break;
                    }
                }
            }
        }
        BSL_SAL_FREE(issuerDer.data);
    }
    HITLS_X509_CertFree(cert);
    return ok;
}

static int RunClient(uint16_t port, const char *certFile, const char *caFile)
{
    printf("[CLIENT] Starting...\n");

    int rc = -1;
    int32_t ret;
    int fd = -1;
    bool handshakeOk = false;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_X509_Cert *ca = NULL;
    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        printf("[CLIENT] NewTLS13Config failed\n");
        return -1;
    }

    ret = HITLS_CFG_SetMtcSupport(config, true);
    printf("[CLIENT] SetMtcSupport: 0x%x\n", ret);
    if (ret != HITLS_SUCCESS) {
        goto ERR;
    }

    uint8_t anchorWire[1u + MTC_DEMO_TA_ID_MAX_LEN];
    uint32_t anchorWireLen = 0;
    if (ExtractAnchorIdFromCertFile(certFile, anchorWire, (uint32_t)sizeof(anchorWire), &anchorWireLen)) {
        ret = HITLS_CFG_SetRequestedTrustAnchorIds(config, anchorWire, anchorWireLen);
        printf("[CLIENT] SetRequestedTrustAnchorIds (%u bytes): 0x%x\n", anchorWireLen, ret);
        if (ret != HITLS_SUCCESS) {
            goto ERR;
        }
    }

    if (caFile != NULL) {
        ret = HITLS_X509_CertParseFile(BSL_FORMAT_PEM, caFile, &ca);
        printf("[CLIENT] Parse CA: 0x%x\n", ret);
        if (ret != 0) {
            goto ERR;
        }
        ret = HITLS_CFG_AddCertToStore(config, ca, TLS_CERT_STORE_TYPE_DEFAULT, true);
        HITLS_X509_CertFree(ca);
        ca = NULL;
        if (ret != HITLS_SUCCESS) {
            printf("[CLIENT] AddCertToStore failed: 0x%x\n", ret);
            goto ERR;
        }
    }

    /* For loopback selection testing, disable peer chain verification. */
    if (HITLS_CFG_SetVerifyNoneSupport(config, true) != HITLS_SUCCESS) {
        printf("[CLIENT] SetVerifyNoneSupport failed\n");
        goto ERR;
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        printf("[CLIENT] socket() failed\n");
        goto ERR;
    }
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        printf("[CLIENT] connect() failed\n");
        goto ERR;
    }
    printf("[CLIENT] TCP connected\n");

    ctx = HITLS_New(config);
    if (ctx == NULL) {
        printf("[CLIENT] HITLS_New failed\n");
        goto ERR;
    }

    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (uio == NULL) {
        printf("[CLIENT] BSL_UIO_New failed\n");
        goto ERR;
    }
    if (BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != 0 ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("[CLIENT] UIO setup failed\n");
        goto ERR;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    printf("[CLIENT] TLS connecting...\n");
    ret = HITLS_Connect(ctx);
    if (ret != HITLS_SUCCESS) {
        printf("[CLIENT] HITLS_Connect FAILED: 0x%x\n", ret);
        printf("[CLIENT] ErrorCode: 0x%x\n", HITLS_GetErrorCode(ctx));
        goto ERR;
    }
    handshakeOk = true;
    printf("[CLIENT] TLS handshake SUCCESS!\n");
    bool useMtc = false;
    bool useLandmark = false;
    if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark) != HITLS_SUCCESS) {
        printf("[CLIENT] GetMtcNegotiatedInfo failed\n");
        goto ERR;
    }
    printf("[CLIENT] Negotiated useMtc=%d useLandmark=%d\n", useMtc, useLandmark);

    const uint8_t expectMsg[] = "Hello from MTC server!";
    uint8_t buf[sizeof(expectMsg)] = {0};
    uint32_t got = 0;
    while (got < (uint32_t)sizeof(expectMsg)) {
        uint32_t readLen = 0;
        ret = HITLS_Read(ctx, buf + got, (uint32_t)sizeof(expectMsg) - got, &readLen);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || readLen == 0 || readLen > (uint32_t)sizeof(expectMsg) - got) {
            printf("[CLIENT] HITLS_Read failed: 0x%x\n", ret);
            goto ERR;
        }
        got += readLen;
    }
    if (memcmp(buf, expectMsg, sizeof(expectMsg)) != 0) {
        printf("[CLIENT] Unexpected server greeting\n");
        goto ERR;
    }
    printf("[CLIENT] Received: %s\n", buf);

    const uint8_t reply[] = "Hello from MTC client!";
    uint32_t sent = 0;
    while (sent < (uint32_t)sizeof(reply)) {
        uint32_t writeLen = 0;
        ret = HITLS_Write(ctx, reply + sent, (uint32_t)sizeof(reply) - sent, &writeLen);
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            usleep(10000);
            continue;
        }
        if (ret != HITLS_SUCCESS || writeLen == 0 || writeLen > (uint32_t)sizeof(reply) - sent) {
            printf("[CLIENT] HITLS_Write failed: 0x%x\n", ret);
            goto ERR;
        }
        sent += writeLen;
    }
    rc = 0;

ERR:
    if (ca != NULL) {
        HITLS_X509_CertFree(ca);
    }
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

int main(int argc, char *argv[])
{
    if (argc < 3) {
        printf("Usage: %s <mtc_cert.pem> <server.key> [ca.pem]\n", argv[0]);
        return 1;
    }

    const char *certFile = argv[1];
    const char *keyFile = argv[2];
    const char *caFile = (argc > 3) ? argv[3] : NULL;

    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    if (GlobalInit() != 0) {
        return 1;
    }

    HITLS_Config *serverConfig = BuildServerConfig(certFile, keyFile, caFile);
    if (serverConfig == NULL) {
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }

    int listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0) {
        printf("socket failed\n");
        HITLS_CFG_FreeConfig(serverConfig);
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }
    int opt = 1;
    (void)setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in saddr = {
        .sin_family = AF_INET,
        .sin_port = 0,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    socklen_t slen = sizeof(saddr);
    if (bind(listenFd, (struct sockaddr *)&saddr, sizeof(saddr)) != 0 ||
        listen(listenFd, 1) != 0 ||
        getsockname(listenFd, (struct sockaddr *)&saddr, &slen) != 0) {
        printf("bind/listen failed\n");
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }
    uint16_t port = ntohs(saddr.sin_port);
    printf("Listening on port %u...\n", port);

    pid_t pid = fork();
    if (pid < 0) {
        printf("fork failed\n");
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }
    if (pid == 0) {
        close(listenFd);
        HITLS_CFG_FreeConfig(serverConfig);
        int ret = RunClient(port, certFile, caFile);
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        exit(ret == 0 ? 0 : 1);
    }

    bool childReaped = false;
    int status = 0;
    int connFd = AcceptWithChildWatch(listenFd, pid, &childReaped, &status);
    close(listenFd);

    int sret = -1;
    if (connFd < 0) {
        printf("accept failed or client exited early\n");
    } else {
        printf("Client connected\n");
        sret = RunServer(connFd, serverConfig);
        close(connFd);
    }
    HITLS_CFG_FreeConfig(serverConfig);

    int cret = -1;
    if (!childReaped) {
        if (waitpid(pid, &status, 0) == pid && WIFEXITED(status)) {
            cret = WEXITSTATUS(status);
        }
    } else if (WIFEXITED(status)) {
        cret = WEXITSTATUS(status);
    }

    printf("\n=== Result ===\n");
    printf("Server: %s\n", sret == 0 ? "SUCCESS" : "FAILED");
    printf("Client: %s\n", cret == 0 ? "SUCCESS" : "FAILED");

    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return (sret == 0 && cret == 0) ? 0 : 1;
}
