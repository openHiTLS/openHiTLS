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

/* Phase 5 T5.2 dual-profile installed-SDK session & resumption tool.
 * Compiled separately against the OFF SDK and the ON SDK using ONLY installed public headers. */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bsl_errno.h"
#include "bsl_sal.h"
#include "bsl_types.h"
#include "bsl_uio.h"
#include "crypt_eal_init.h"
#include "crypt_errno.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_error.h"
#include "hitls_feature_config.h"
#include "hitls_session.h"
#include "hitls_sni.h"
#ifdef HITLS_TLS_MTC
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#endif

#define TICKET_KEY_LEN 80u
#define MAX_IO_RETRIES 10000u
#define SESS_ID_CTX    "t52-mtc-ctx"
#define HOST_NAME      "mtc.example.test"

#ifdef HITLS_TLS_MTC
#define PROFILE_TAG "ON"
#else
#define PROFILE_TAG "OFF"
#endif

static const char *LoadedTlsLibPath(void)
{
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)HITLS_SESS_Decode, &info) != 0 && info.dli_fname != NULL) {
        return info.dli_fname;
    }
    return "unknown";
}

static bool ReadAllFile(const char *path, uint8_t **out, uint32_t *outLen)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return false;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return false;
    }
    long sz = ftell(fp);
    if (sz < 0 || sz > 65536 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return false;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)(sz > 0 ? sz : 1));
    if (buf == NULL) {
        fclose(fp);
        return false;
    }
    bool ok = (sz == 0) || (fread(buf, 1, (size_t)sz, fp) == (size_t)sz);
    fclose(fp);
    if (!ok) {
        free(buf);
        return false;
    }
    *out = buf;
    *outLen = (uint32_t)sz;
    return true;
}

static bool WritePrivateFile(const char *path, const uint8_t *data, uint32_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    uint32_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) {
            close(fd);
            return false;
        }
        off += (uint32_t)n;
    }
    return close(fd) == 0;
}

static bool InitLibs(void)
{
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) {
        return false;
    }
    if (HITLS_CertMethodInit() != HITLS_SUCCESS) {
        return false;
    }
    HITLS_CryptMethodInit();
    return true;
}

static int CmdExportFixed(uint16_t version, const char *outPath)
{
    HITLS_Session *sess = HITLS_SESS_New();
    if (sess == NULL) {
        return 1;
    }
    static const uint8_t mk[48] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
                                   0xDD, 0xEE, 0xFF, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89,
                                   0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0xF0, 0x02, 0x21, 0x32, 0x43, 0x54,
                                   0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F, 0x10};
    uint8_t sid[16] = {0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8};
    uint8_t sctx[] = SESS_ID_CTX;
    uint16_t cs = (version == HITLS_VERSION_TLS13) ? 0x1301u : 0xC02Fu;
    uint32_t mkLen = (version == HITLS_VERSION_TLS13) ? 32u : 48u;
    uint8_t *enc = NULL;
    int rc = 1;

    if (HITLS_SESS_SetProtocolVersion(sess, version) != HITLS_SUCCESS ||
        HITLS_SESS_SetCipherSuite(sess, cs) != HITLS_SUCCESS ||
        HITLS_SESS_SetMasterKey(sess, mk, mkLen) != HITLS_SUCCESS ||
        HITLS_SESS_SetSessionId(sess, sid, sizeof(sid)) != HITLS_SUCCESS ||
        HITLS_SESS_SetSessionIdCtx(sess, sctx, (uint32_t)(sizeof(sctx) - 1u)) != HITLS_SUCCESS ||
        HITLS_SESS_SetHaveExtMasterSecret(sess, 1u) != HITLS_SUCCESS ||
        HITLS_SESS_SetTimeout(sess, 300u) != HITLS_SUCCESS) {
        goto CLEANUP;
    }

    uint32_t need = 0, used = 0;
    if (HITLS_SESS_Encode(sess, NULL, 0u, &need) != HITLS_SUCCESS || need == 0u) {
        goto CLEANUP;
    }
    enc = (uint8_t *)malloc(need);
    if (enc == NULL || HITLS_SESS_Encode(sess, enc, need, &used) != HITLS_SUCCESS || used != need) {
        goto CLEANUP;
    }
    if (!WritePrivateFile(outPath, enc, used)) {
        goto CLEANUP;
    }
    printf("profile=%s cmd=export-fixed len=%u lib=%s\n", PROFILE_TAG, used, LoadedTlsLibPath());
    rc = 0;

CLEANUP:
    if (enc != NULL) {
        BSL_SAL_CleanseData(enc, need);
        free(enc);
    }
    HITLS_SESS_Free(sess);
    return rc;
}

static int CmdReencode(const char *inPath, const char *outPath)
{
    uint8_t *inBuf = NULL;
    uint32_t inLen = 0;
    uint8_t *outBuf = NULL;
    uint32_t outNeed = 0, outUsed = 0;
    HITLS_Session *sess = NULL;
    int rc = 1;

    if (!ReadAllFile(inPath, &inBuf, &inLen)) {
        goto CLEANUP;
    }
    if (HITLS_SESS_Decode(&sess, inBuf, inLen) != HITLS_SUCCESS || sess == NULL) {
        fprintf(stderr, "profile=%s decode failed\n", PROFILE_TAG);
        goto CLEANUP;
    }
    if (HITLS_SESS_Encode(sess, NULL, 0u, &outNeed) != HITLS_SUCCESS || outNeed == 0u) {
        goto CLEANUP;
    }
    outBuf = (uint8_t *)malloc(outNeed);
    if (outBuf == NULL || HITLS_SESS_Encode(sess, outBuf, outNeed, &outUsed) != HITLS_SUCCESS || outUsed != outNeed) {
        goto CLEANUP;
    }
    if (!WritePrivateFile(outPath, outBuf, outUsed)) {
        goto CLEANUP;
    }
    printf("profile=%s cmd=reencode in=%u out=%u lib=%s\n", PROFILE_TAG, inLen, outUsed, LoadedTlsLibPath());
    rc = 0;

CLEANUP:
    if (inBuf != NULL) {
        BSL_SAL_CleanseData(inBuf, inLen);
        free(inBuf);
    }
    if (outBuf != NULL) {
        BSL_SAL_CleanseData(outBuf, outNeed);
        free(outBuf);
    }
    HITLS_SESS_Free(sess);
    return rc;
}

static int CmdDecodeExpectFail(const char *inPath, const char *expectKind)
{
    uint8_t *inBuf = NULL;
    uint32_t inLen = 0;
    HITLS_Session *sess = NULL;
    int rc = 1;
    int32_t expectRet = HITLS_SESS_ERR_DECODE_TICKET;
    if (strcmp(expectKind, "cert") == 0) {
        expectRet = HITLS_CERT_ERR_PARSE_MSG;
    } else if (strcmp(expectKind, "ticket") != 0) {
        fprintf(stderr, "Unknown expectKind: %s\n", expectKind);
        return 2;
    }

    if (!ReadAllFile(inPath, &inBuf, &inLen)) {
        goto CLEANUP;
    }
    int32_t ret = HITLS_SESS_Decode(&sess, inBuf, inLen);
    if (ret == expectRet && sess == NULL) {
        printf("profile=%s cmd=decode-expect-fail ret=0x%x lib=%s\n", PROFILE_TAG, (unsigned)ret, LoadedTlsLibPath());
        rc = 0;
    } else {
        fprintf(stderr, "profile=%s expected ret=0x%x with NULL sess, got ret=0x%x sess=%p\n", PROFILE_TAG,
                (unsigned)expectRet, (unsigned)ret, (void *)sess);
    }

CLEANUP:
    if (inBuf != NULL) {
        BSL_SAL_CleanseData(inBuf, inLen);
        free(inBuf);
    }
    HITLS_SESS_Free(sess);
    return rc;
}

static bool SetSockTimeout(int fd, int sec)
{
    struct timeval tv;
    tv.tv_sec = sec;
    tv.tv_usec = 0;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
}

static int CmdServer(int argc, char **argv)
{
    /* server <port_file> <ticket_key_file> <naccept> <x509_cert> <x509_key> <mtc_mode:none|both>
     *        <out_srv_sess|none> [sa_pem sa_key lm_pem lm_key] */
    if (argc < 9) {
        return 2;
    }
    const char *portFile = argv[2];
    const char *tkPath = argv[3];
    int naccept = atoi(argv[4]);
    const char *x509Cert = argv[5];
    const char *x509Key = argv[6];
    const char *mtcMode = argv[7];
    const char *outSrvSessPath = argv[8];

    uint8_t *tk = NULL;
    uint32_t tkLen = 0;
    HITLS_Config *cfg = NULL;
    int listenFd = -1;
    int rc = 1;

    if (!ReadAllFile(tkPath, &tk, &tkLen) || tkLen != TICKET_KEY_LEN) {
        fprintf(stderr, "Invalid ticket key file\n");
        goto CLEANUP;
    }
    cfg = HITLS_CFG_NewTLS13Config();
    if (cfg == NULL) {
        goto CLEANUP;
    }
    if (HITLS_CFG_SetClientVerifySupport(cfg, false) != HITLS_SUCCESS ||
        HITLS_CFG_SetTicketNums(cfg, 1u) != HITLS_SUCCESS ||
        HITLS_CFG_SetSessionIdCtx(cfg, (const uint8_t *)SESS_ID_CTX, (uint32_t)strlen(SESS_ID_CTX)) != HITLS_SUCCESS ||
        HITLS_CFG_SetSessionTicketKey(cfg, tk, tkLen) != HITLS_SUCCESS ||
        HITLS_CFG_LoadCertFile(cfg, x509Cert, TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS ||
        HITLS_CFG_LoadKeyFile(cfg, x509Key, TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS) {
        fprintf(stderr, "Server base config failed\n");
        goto CLEANUP;
    }
    if (strcmp(mtcMode, "both") == 0) {
#ifdef HITLS_TLS_MTC
        if (argc < 13) {
            goto CLEANUP;
        }
        if (HITLS_CFG_LoadMtcCertAndKeyFile(cfg, HITLS_MTC_CERT_MODE_STANDALONE, argv[9], TLS_PARSE_FORMAT_PEM,
                                            argv[10], TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS ||
            HITLS_CFG_LoadMtcCertAndKeyFile(cfg, HITLS_MTC_CERT_MODE_LANDMARK, argv[11], TLS_PARSE_FORMAT_PEM, argv[12],
                                            TLS_PARSE_FORMAT_PEM) != HITLS_SUCCESS ||
            HITLS_CFG_SetMtcSupport(cfg, true) != HITLS_SUCCESS) {
            fprintf(stderr, "Server MTC config failed\n");
            goto CLEANUP;
        }
#else
        fprintf(stderr, "MTC requested on OFF build\n");
        goto CLEANUP;
#endif
    }

    listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0) {
        goto CLEANUP;
    }
    int opt = 1;
    if (setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0 || !SetSockTimeout(listenFd, 20)) {
        fprintf(stderr, "Server listen setsockopt failed errno=%d\n", errno);
        goto CLEANUP;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(listenFd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listenFd, 4) != 0) {
        goto CLEANUP;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(listenFd, (struct sockaddr *)&addr, &alen) != 0) {
        goto CLEANUP;
    }
    char portText[16];
    int pn = snprintf(portText, sizeof(portText), "%u\n", (unsigned)ntohs(addr.sin_port));
    if (pn <= 0 || !WritePrivateFile(portFile, (const uint8_t *)portText, (uint32_t)pn)) {
        goto CLEANUP;
    }

    for (int i = 0; i < naccept; i++) {
        int fd = accept(listenFd, NULL, NULL);
        if (fd < 0) {
            fprintf(stderr, "accept failed errno=%d\n", errno);
            goto CLEANUP;
        }
        if (!SetSockTimeout(fd, 20)) {
            fprintf(stderr, "Server client-fd SetSockTimeout failed errno=%d\n", errno);
            close(fd);
            goto CLEANUP;
        }
        HITLS_Ctx *ctx = HITLS_New(cfg);
        BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
        if (ctx == NULL || uio == NULL) {
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
        if (BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != BSL_SUCCESS) {
            fprintf(stderr, "Server BSL_UIO_SET_FD failed\n");
            BSL_UIO_Free(uio);
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
        int32_t ret = HITLS_SetUio(ctx, uio);
        BSL_UIO_Free(uio);
        if (ret != HITLS_SUCCESS) {
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
        uint32_t retries = 0;
        do {
            ret = HITLS_Accept(ctx);
            retries++;
        } while ((ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) &&
                 retries < MAX_IO_RETRIES);
        if (ret != HITLS_SUCCESS) {
            fprintf(stderr, "HITLS_Accept failed ret=0x%x retries=%u\n", (unsigned)ret, retries);
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }

        uint32_t wLen = 0, rLen = 0;
        const uint8_t okMsg[2] = {'O', 'K'};
        uint8_t goMsg[2] = {0};
        retries = 0;
        do {
            ret = HITLS_Write(ctx, okMsg, sizeof(okMsg), &wLen);
            retries++;
        } while (ret == HITLS_REC_NORMAL_IO_BUSY && retries < MAX_IO_RETRIES);
        if (ret != HITLS_SUCCESS || wLen != sizeof(okMsg)) {
            fprintf(stderr, "Server HITLS_Write failed ret=0x%x\n", (unsigned)ret);
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
        retries = 0;
        do {
            ret = HITLS_Read(ctx, goMsg, sizeof(goMsg), &rLen);
            retries++;
        } while ((ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) &&
                 retries < MAX_IO_RETRIES);
        if (ret != HITLS_SUCCESS || rLen != 2u || memcmp(goMsg, "GO", 2u) != 0) {
            fprintf(stderr, "Server HITLS_Read failed ret=0x%x\n", (unsigned)ret);
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }

        bool reused = false;
        bool useMtc = false, useLm = false;
        if (HITLS_IsSessionReused(ctx, &reused) != HITLS_SUCCESS) {
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
#ifdef HITLS_TLS_MTC
        if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLm) != HITLS_SUCCESS) {
            HITLS_Free(ctx);
            close(fd);
            goto CLEANUP;
        }
#endif
        if (i == 0 && strcmp(outSrvSessPath, "none") != 0) {
            HITLS_Session *srvSess = HITLS_GetDupSession(ctx);
            uint32_t sNeed = 0, sUsed = 0;
            uint8_t *sBuf = NULL;
            bool okExport =
                (srvSess != NULL) && (HITLS_SESS_Encode(srvSess, NULL, 0u, &sNeed) == HITLS_SUCCESS) && (sNeed > 0u);
            if (okExport) {
                sBuf = (uint8_t *)malloc(sNeed);
                okExport = (sBuf != NULL) && (HITLS_SESS_Encode(srvSess, sBuf, sNeed, &sUsed) == HITLS_SUCCESS) &&
                           (sUsed == sNeed) && WritePrivateFile(outSrvSessPath, sBuf, sUsed);
            }
            if (sBuf != NULL) {
                BSL_SAL_CleanseData(sBuf, sNeed);
                free(sBuf);
            }
            HITLS_SESS_Free(srvSess);
            if (!okExport) {
                HITLS_Free(ctx);
                close(fd);
                goto CLEANUP;
            }
        }
        printf("server profile=%s conn=%d reused=%d useMtc=%d useLandmark=%d lib=%s\n", PROFILE_TAG, i, reused ? 1 : 0,
               useMtc ? 1 : 0, useLm ? 1 : 0, LoadedTlsLibPath());
        fflush(stdout);
        (void)HITLS_Close(ctx);
        HITLS_Free(ctx);
        close(fd);
    }
    rc = 0;

CLEANUP:
    if (listenFd >= 0) {
        close(listenFd);
    }
    HITLS_CFG_FreeConfig(cfg);
    if (tk != NULL) {
        BSL_SAL_CleanseData(tk, tkLen);
        free(tk);
    }
    return rc;
}

static int CmdClient(int argc, char **argv)
{
    /* client <port> <x509_ca> <mode:x509|sa|lm> <in_sess|none> <out_sess|none> [mtc_ca|none] [lm_root|none] */
    if (argc < 7) {
        return 2;
    }
    int port = atoi(argv[2]);
    const char *x509Ca = argv[3];
    const char *mode = argv[4];
    const char *inSessPath = argv[5];
    const char *outSessPath = argv[6];
    const char *mtcCaPath = (argc >= 8) ? argv[7] : "none";
    const char *lmRootPath = (argc >= 9) ? argv[8] : "none";

    HITLS_Config *cfg = NULL;
    HITLS_Ctx *ctx = NULL;
    BSL_UIO *uio = NULL;
    HITLS_Session *inSess = NULL;
    HITLS_Session *outSess = NULL;
    uint8_t *inBuf = NULL;
    uint32_t inLen = 0;
    uint8_t *outBuf = NULL;
    uint32_t outNeed = 0;
    int fd = -1;
    int rc = 1;

    cfg = HITLS_CFG_NewTLS13Config();
    if (cfg == NULL) {
        goto CLEANUP;
    }
    if (HITLS_CFG_SetVerifyNoneSupport(cfg, false) != HITLS_SUCCESS ||
        HITLS_CFG_LoadVerifyFile(cfg, x509Ca) != HITLS_SUCCESS || HITLS_CFG_SetHost(cfg, HOST_NAME) != HITLS_SUCCESS ||
        HITLS_CFG_SetServerName(cfg, (uint8_t *)HOST_NAME, (uint32_t)strlen(HOST_NAME)) != HITLS_SUCCESS) {
        fprintf(stderr, "Client base config failed\n");
        goto CLEANUP;
    }

#ifdef HITLS_TLS_MTC
    if (strcmp(mtcCaPath, "none") != 0) {
        static const uint8_t caId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
        static const uint8_t reqCa[] = {6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
        static const uint8_t reqLm[] = {9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A};
        static const uint8_t reqMiss[] = {3, 0x09, 0x09, 0x09};

        HITLS_MTC_TrustStore *store = HITLS_MTC_TrustStoreNew();
        if (store == NULL || HITLS_MTC_TrustStoreLoadCaFile(store, mtcCaPath, BSL_FORMAT_PEM) != HITLS_PKI_SUCCESS) {
            HITLS_MTC_TrustStoreFree(store);
            goto CLEANUP;
        }
        if (strcmp(lmRootPath, "none") != 0) {
            uint8_t *root = NULL;
            uint32_t rootLen = 0;
            if (!ReadAllFile(lmRootPath, &root, &rootLen) || rootLen != 32u ||
                HITLS_MTC_TrustStoreAddTrustedSubtree(store, caId, sizeof(caId), 1u, 2u, 3u, root, rootLen) !=
                    HITLS_PKI_SUCCESS) {
                free(root);
                HITLS_MTC_TrustStoreFree(store);
                goto CLEANUP;
            }
            free(root);
        }
        if (HITLS_CFG_SetMtcTrustStore(cfg, store) != HITLS_SUCCESS ||
            HITLS_CFG_SetMtcSupport(cfg, true) != HITLS_SUCCESS) {
            HITLS_MTC_TrustStoreFree(store);
            goto CLEANUP;
        }
        HITLS_MTC_TrustStoreFree(store);

        const uint8_t *req = reqMiss;
        uint32_t reqLen = sizeof(reqMiss);
        if (strcmp(mode, "sa") == 0) {
            req = reqCa;
            reqLen = sizeof(reqCa);
        } else if (strcmp(mode, "lm") == 0) {
            req = reqLm;
            reqLen = sizeof(reqLm);
        }
        if (HITLS_CFG_SetRequestedTrustAnchorIds(cfg, req, reqLen) != HITLS_SUCCESS) {
            goto CLEANUP;
        }
    }
#else
    (void)mtcCaPath;
    (void)lmRootPath;
    if (strcmp(mode, "x509") != 0) {
        fprintf(stderr, "MTC mode requested on OFF client\n");
        goto CLEANUP;
    }
#endif

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        goto CLEANUP;
    }
    if (!SetSockTimeout(fd, 20)) {
        fprintf(stderr, "Client SetSockTimeout failed errno=%d\n", errno);
        goto CLEANUP;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "connect failed errno=%d\n", errno);
        goto CLEANUP;
    }

    ctx = HITLS_New(cfg);
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (ctx == NULL || uio == NULL) {
        goto CLEANUP;
    }
    if (BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd) != BSL_SUCCESS ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    if (strcmp(inSessPath, "none") != 0) {
        if (!ReadAllFile(inSessPath, &inBuf, &inLen) || HITLS_SESS_Decode(&inSess, inBuf, inLen) != HITLS_SUCCESS ||
            inSess == NULL || HITLS_SetSession(ctx, inSess) != HITLS_SUCCESS) {
            fprintf(stderr, "Client failed to import/set session\n");
            goto CLEANUP;
        }
    }

    int32_t ret;
    uint32_t retries = 0;
    do {
        ret = HITLS_Connect(ctx);
        retries++;
    } while ((ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) && retries < MAX_IO_RETRIES);
    if (ret != HITLS_SUCCESS) {
        fprintf(stderr, "Client HITLS_Connect failed ret=0x%x retries=%u\n", (unsigned)ret, retries);
        goto CLEANUP;
    }

    /* Reading "OK" also processes server's post-handshake NewSessionTicket in TLS 1.3. */
    uint8_t okBuf[2] = {0};
    uint32_t rLen = 0, wLen = 0;
    retries = 0;
    do {
        ret = HITLS_Read(ctx, okBuf, sizeof(okBuf), &rLen);
        retries++;
    } while ((ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) && retries < MAX_IO_RETRIES);
    if (ret != HITLS_SUCCESS || rLen != 2u || memcmp(okBuf, "OK", 2u) != 0) {
        fprintf(stderr, "Client HITLS_Read failed ret=0x%x\n", (unsigned)ret);
        goto CLEANUP;
    }
    const uint8_t goMsg[2] = {'G', 'O'};
    retries = 0;
    do {
        ret = HITLS_Write(ctx, goMsg, sizeof(goMsg), &wLen);
        retries++;
    } while (ret == HITLS_REC_NORMAL_IO_BUSY && retries < MAX_IO_RETRIES);
    if (ret != HITLS_SUCCESS || wLen != sizeof(goMsg)) {
        fprintf(stderr, "Client HITLS_Write failed ret=0x%x\n", (unsigned)ret);
        goto CLEANUP;
    }

    HITLS_ERROR verifyRes = HITLS_INTERNAL_EXCEPTION;
    bool reused = false;
    bool useMtc = false, useLm = false;
    if (HITLS_GetVerifyResult(ctx, &verifyRes) != HITLS_SUCCESS ||
        HITLS_IsSessionReused(ctx, &reused) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
#ifdef HITLS_TLS_MTC
    if (HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLm) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
#endif

    if (strcmp(outSessPath, "none") != 0) {
        outSess = HITLS_GetDupSession(ctx);
        if (outSess == NULL || !HITLS_SESS_HasTicket(outSess)) {
            fprintf(stderr, "Client did not receive a session ticket\n");
            goto CLEANUP;
        }
        uint32_t outUsed = 0;
        if (HITLS_SESS_Encode(outSess, NULL, 0u, &outNeed) != HITLS_SUCCESS || outNeed == 0u) {
            goto CLEANUP;
        }
        outBuf = (uint8_t *)malloc(outNeed);
        if (outBuf == NULL || HITLS_SESS_Encode(outSess, outBuf, outNeed, &outUsed) != HITLS_SUCCESS ||
            outUsed != outNeed || !WritePrivateFile(outSessPath, outBuf, outUsed)) {
            goto CLEANUP;
        }
    }

    printf("client profile=%s reused=%d verify=%d useMtc=%d useLandmark=%d lib=%s\n", PROFILE_TAG, reused ? 1 : 0,
           (int)verifyRes, useMtc ? 1 : 0, useLm ? 1 : 0, LoadedTlsLibPath());
    fflush(stdout);
    (void)HITLS_Close(ctx);
    rc = 0;

CLEANUP:
    if (inBuf != NULL) {
        BSL_SAL_CleanseData(inBuf, inLen);
        free(inBuf);
    }
    if (outBuf != NULL) {
        BSL_SAL_CleanseData(outBuf, outNeed);
        free(outBuf);
    }
    HITLS_SESS_Free(inSess);
    HITLS_SESS_Free(outSess);
    BSL_UIO_Free(uio);
    HITLS_Free(ctx);
    HITLS_CFG_FreeConfig(cfg);
    if (fd >= 0) {
        close(fd);
    }
    return rc;
}

int main(int argc, char **argv)
{
    if (argc < 2 || !InitLibs()) {
        return 2;
    }
    if (strcmp(argv[1], "export-fixed-tls13") == 0 && argc == 3) {
        return CmdExportFixed(HITLS_VERSION_TLS13, argv[2]);
    }
    if (strcmp(argv[1], "export-fixed-tls12") == 0 && argc == 3) {
        return CmdExportFixed(HITLS_VERSION_TLS12, argv[2]);
    }
    if (strcmp(argv[1], "reencode") == 0 && argc == 4) {
        return CmdReencode(argv[2], argv[3]);
    }
    if (strcmp(argv[1], "decode-expect-fail") == 0 && argc == 4) {
        return CmdDecodeExpectFail(argv[2], argv[3]);
    }
    if (strcmp(argv[1], "server") == 0) {
        return CmdServer(argc, argv);
    }
    if (strcmp(argv[1], "client") == 0) {
        return CmdClient(argc, argv);
    }
    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    return 2;
}
