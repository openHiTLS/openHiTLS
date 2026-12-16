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

/* Phase 5 T5.1 external installed-SDK consumer: strict verification, dual verify-store paths,
 * store replacement, mixed-algorithm selection, leaf-only MTC chains, and negative verification errors.
 * Uses ONLY installed public headers and shared libraries. */

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bsl_list.h"
#include "bsl_sal.h"
#include "bsl_types.h"
#include "bsl_uio.h"
#include "crypt_algid.h"
#include "crypt_eal_init.h"
#include "crypt_errno.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_cert_init.h"
#include "hitls_cert_type.h"
#include "hitls_config.h"
#include "hitls_crypt_init.h"
#include "hitls_debug.h"
#include "hitls_error.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#include "hitls_pki_x509.h"

#define REC_TYPE_HS            22
#define HS_TYPE_CH             1
#define HS_TYPE_EE             8
#define HS_TYPE_CERT           11
#define EXT_TYPE_TRUST_ANCHORS 0xCA34u

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            goto CLEANUP;                                                     \
        }                                                                     \
    } while (0)

typedef struct {
    bool sawChTa;
    bool sawEeTa;
    bool sawCert;
    bool cert0HasTa;
    uint16_t cert0TaLen;
    uint32_t certEntryCount;
    uint8_t wireLeaf[4096];
    uint32_t wireLeafLen;
} WireProbe;

typedef struct {
    int32_t clientRet;
    int32_t serverRet;
    int32_t verifyResApiRet;
    HITLS_ERROR verifyRes;
    bool preSMtc;
    bool preSLm;
    bool preCMtc;
    bool preCLm;
    bool sMtc;
    bool sLm;
    bool cMtc;
    bool cLm;
    uint32_t peerChainCount;
    uint32_t verifiedChainCount;
    uint8_t peerLeaf[4096];
    uint32_t peerLeafLen;
    uint8_t verifiedLeaf[4096];
    uint32_t verifiedLeafLen;
    uint8_t cEeIds[128];
    uint32_t cEeIdsLen;
    uint8_t sPeerIds[128];
    uint32_t sPeerIdsLen;
    WireProbe probe;
} HandshakeRes;

static uint16_t ReadU16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t ReadU24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static void WireMsgCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType, const void *msg, uint32_t msgLen,
                      HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)ctx;
    WireProbe *probe = (WireProbe *)arg;
    const uint8_t *p = (const uint8_t *)msg;
    if (probe == NULL || p == NULL || contentType != REC_TYPE_HS || msgLen < 4u) {
        return;
    }
    uint8_t hsType = p[0];
    if (writePoint == 1 && hsType == HS_TYPE_CH) {
        uint32_t off = 4u + 2u + 32u;
        if (off >= msgLen) {
            return;
        }
        off += 1u + p[off];
        if (off + 2u > msgLen) {
            return;
        }
        off += 2u + ReadU16(p + off);
        if (off >= msgLen) {
            return;
        }
        off += 1u + p[off];
        if (off + 2u > msgLen) {
            return;
        }
        uint32_t extLen = ReadU16(p + off);
        off += 2u;
        if (extLen > msgLen - off) {
            return;
        }
        uint32_t end = off + extLen;
        while (off + 4u <= end) {
            uint16_t t = ReadU16(p + off);
            uint16_t l = ReadU16(p + off + 2u);
            off += 4u;
            if (l > end - off) {
                return;
            }
            if (t == EXT_TYPE_TRUST_ANCHORS) {
                probe->sawChTa = true;
            }
            off += l;
        }
    } else if (writePoint == 0 && hsType == HS_TYPE_EE) {
        uint32_t off = 4u;
        if (off + 2u > msgLen) {
            return;
        }
        uint32_t extLen = ReadU16(p + off);
        off += 2u;
        if (extLen > msgLen - off) {
            return;
        }
        uint32_t end = off + extLen;
        while (off + 4u <= end) {
            uint16_t t = ReadU16(p + off);
            uint16_t l = ReadU16(p + off + 2u);
            off += 4u;
            if (l > end - off) {
                return;
            }
            if (t == EXT_TYPE_TRUST_ANCHORS) {
                probe->sawEeTa = true;
            }
            off += l;
        }
    } else if (writePoint == 0 && hsType == HS_TYPE_CERT) {
        uint32_t off = 4u;
        if (off >= msgLen) {
            return;
        }
        uint8_t ctxLen = p[off++];
        if (ctxLen > msgLen - off) {
            return;
        }
        off += ctxLen;
        if (msgLen - off < 3u) {
            return;
        }
        uint32_t listLen = ReadU24(p + off);
        off += 3u;
        if (listLen > msgLen - off) {
            return;
        }
        probe->sawCert = true;
        uint32_t listEnd = off + listLen;
        uint32_t idx = 0;
        while (off + 3u <= listEnd) {
            uint32_t cLen = ReadU24(p + off);
            off += 3u;
            if (cLen > listEnd - off) {
                return;
            }
            if (idx == 0u && cLen <= sizeof(probe->wireLeaf)) {
                memcpy(probe->wireLeaf, p + off, cLen);
                probe->wireLeafLen = cLen;
            }
            off += cLen;
            if (listEnd - off < 2u) {
                return;
            }
            uint16_t extLen = ReadU16(p + off);
            off += 2u;
            if (extLen > listEnd - off) {
                return;
            }
            uint32_t extEnd = off + extLen;
            while (off + 4u <= extEnd) {
                uint16_t t = ReadU16(p + off);
                uint16_t l = ReadU16(p + off + 2u);
                off += 4u;
                if (l > extEnd - off) {
                    return;
                }
                if (idx == 0u && t == EXT_TYPE_TRUST_ANCHORS) {
                    probe->cert0HasTa = true;
                    probe->cert0TaLen = l;
                }
                off += l;
            }
            idx++;
        }
        probe->certEntryCount = idx;
    }
}

static int32_t RunPair(HITLS_Config *sCfg, HITLS_Config *cCfg, HandshakeRes *res)
{
    int fds[2] = {-1, -1};
    HITLS_Ctx *server = NULL;
    HITLS_Ctx *client = NULL;
    BSL_UIO *sUio = NULL;
    BSL_UIO *cUio = NULL;
    int32_t ret = -1;

    memset(res, 0, sizeof(*res));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return -1;
    }
    (void)fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) | O_NONBLOCK);
    (void)fcntl(fds[1], F_SETFL, fcntl(fds[1], F_GETFL, 0) | O_NONBLOCK);

    if (HITLS_CFG_SetMsgCb(cCfg, WireMsgCb) != HITLS_SUCCESS ||
        HITLS_CFG_SetMsgCbArg(cCfg, &res->probe) != HITLS_SUCCESS) {
        goto CLEANUP;
    }
    server = HITLS_New(sCfg);
    client = HITLS_New(cCfg);
    sUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    cUio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (server == NULL || client == NULL || sUio == NULL || cUio == NULL) {
        goto CLEANUP;
    }
    if (BSL_UIO_Ctrl(sUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[0]), &fds[0]) != BSL_SUCCESS ||
        BSL_UIO_Ctrl(cUio, BSL_UIO_SET_FD, (int32_t)sizeof(fds[1]), &fds[1]) != BSL_SUCCESS ||
        HITLS_SetUio(server, sUio) != HITLS_SUCCESS || HITLS_SetUio(client, cUio) != HITLS_SUCCESS) {
        goto CLEANUP;
    }

    HITLS_CERT_Store *activeStore = HITLS_GetVerifyStore(client);
    if (activeStore == NULL) {
        activeStore = HITLS_GetCertStore(client);
    }
    if (activeStore != NULL) {
        int32_t keepChain = 1;
        if (HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)activeStore, HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN,
                                    &keepChain, (uint32_t)sizeof(keepChain)) != HITLS_PKI_SUCCESS) {
            goto CLEANUP;
        }
    }

    res->preSMtc = true;
    res->preSLm = true;
    res->preCMtc = true;
    res->preCLm = true;
    if (HITLS_GetMtcNegotiatedInfo(server, &res->preSMtc, &res->preSLm) != HITLS_SUCCESS ||
        HITLS_GetMtcNegotiatedInfo(client, &res->preCMtc, &res->preCLm) != HITLS_SUCCESS) {
        goto CLEANUP;
    }

    int32_t cRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    int32_t sRet = HITLS_REC_NORMAL_RECV_BUF_EMPTY;
    for (uint32_t step = 0; step < 64u && (cRet != HITLS_SUCCESS || sRet != HITLS_SUCCESS); step++) {
        if (cRet != HITLS_SUCCESS) {
            cRet = HITLS_Connect(client);
            if (cRet != HITLS_SUCCESS && cRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY && cRet != HITLS_REC_NORMAL_IO_BUSY) {
                res->clientRet = cRet;
                break;
            }
        }
        if (sRet != HITLS_SUCCESS) {
            sRet = HITLS_Accept(server);
            if (sRet != HITLS_SUCCESS && sRet != HITLS_REC_NORMAL_RECV_BUF_EMPTY && sRet != HITLS_REC_NORMAL_IO_BUSY) {
                res->serverRet = sRet;
                (void)HITLS_Connect(client);
                break;
            }
        }
    }
    if (res->clientRet == HITLS_SUCCESS && cRet != HITLS_SUCCESS) {
        res->clientRet = cRet;
    }
    if (res->serverRet == HITLS_SUCCESS && sRet != HITLS_SUCCESS) {
        res->serverRet = sRet;
    }
    res->verifyRes = HITLS_INTERNAL_EXCEPTION;
    res->verifyResApiRet = HITLS_GetVerifyResult(client, &res->verifyRes);

    if (cRet == HITLS_SUCCESS && sRet == HITLS_SUCCESS) {
        const uint8_t *eeIds = NULL;
        uint32_t eeIdsLen = 0;
        const uint8_t *sPeerIds = NULL;
        uint32_t sPeerIdsLen = 0;
        if (HITLS_GetMtcNegotiatedInfo(server, &res->sMtc, &res->sLm) != HITLS_SUCCESS ||
            HITLS_GetMtcNegotiatedInfo(client, &res->cMtc, &res->cLm) != HITLS_SUCCESS ||
            HITLS_GetPeerTrustAnchorIds(client, &eeIds, &eeIdsLen) != HITLS_SUCCESS ||
            HITLS_GetPeerTrustAnchorIds(server, &sPeerIds, &sPeerIdsLen) != HITLS_SUCCESS) {
            goto CLEANUP;
        }
        if (eeIds != NULL && eeIdsLen <= sizeof(res->cEeIds)) {
            memcpy(res->cEeIds, eeIds, eeIdsLen);
            res->cEeIdsLen = eeIdsLen;
        }
        if (sPeerIds != NULL && sPeerIdsLen <= sizeof(res->sPeerIds)) {
            memcpy(res->sPeerIds, sPeerIds, sPeerIdsLen);
            res->sPeerIdsLen = sPeerIdsLen;
        }
        HITLS_CERT_Chain *chain = HITLS_GetPeerCertChain(client);
        res->peerChainCount = (chain != NULL) ? (uint32_t)BSL_LIST_COUNT(chain) : 0u;
        if (activeStore != NULL) {
            HITLS_X509_List *vfyChain = NULL;
            if (HITLS_X509_StoreCtxCtrl((HITLS_X509_StoreCtx *)activeStore, HITLS_X509_STORECTX_GET_CERT_CHAIN,
                                        &vfyChain, (uint32_t)sizeof(vfyChain)) == HITLS_PKI_SUCCESS &&
                vfyChain != NULL) {
                res->verifiedChainCount = (uint32_t)BSL_LIST_COUNT(vfyChain);
                HITLS_X509_Cert *vfyLeaf = (HITLS_X509_Cert *)BSL_LIST_FirstNodeData(vfyChain);
                if (vfyLeaf != NULL) {
                    BSL_Buffer vLeafDer = {0};
                    if (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, vfyLeaf, &vLeafDer) == HITLS_PKI_SUCCESS) {
                        if (vLeafDer.data != NULL && vLeafDer.dataLen <= sizeof(res->verifiedLeaf)) {
                            memcpy(res->verifiedLeaf, vLeafDer.data, vLeafDer.dataLen);
                            res->verifiedLeafLen = vLeafDer.dataLen;
                        }
                        BSL_SAL_Free(vLeafDer.data);
                    }
                }
            }
        }
        HITLS_CERT_X509 *leaf = HITLS_GetPeerCertificate(client);
        if (leaf != NULL) {
            BSL_Buffer leafDer = {0};
            if (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, (HITLS_X509_Cert *)leaf, &leafDer) == HITLS_PKI_SUCCESS) {
                if (leafDer.data != NULL && leafDer.dataLen <= sizeof(res->peerLeaf)) {
                    memcpy(res->peerLeaf, leafDer.data, leafDer.dataLen);
                    res->peerLeafLen = leafDer.dataLen;
                }
                BSL_SAL_Free(leafDer.data);
            }
            HITLS_X509_CertFree((HITLS_X509_Cert *)leaf);
        }
        ret = HITLS_SUCCESS;
    }

CLEANUP:
    BSL_UIO_Free(sUio);
    BSL_UIO_Free(cUio);
    HITLS_Free(client);
    HITLS_Free(server);
    if (fds[0] >= 0) {
        close(fds[0]);
    }
    if (fds[1] >= 0) {
        close(fds[1]);
    }
    return ret;
}

static bool ReadFileExact(const char *path, uint8_t *buf, uint32_t expectedLen)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return false;
    }
    size_t n = fread(buf, 1, expectedLen, fp);
    int extra = fgetc(fp);
    fclose(fp);
    return (n == expectedLen && extra == EOF);
}

static bool LoadCertDer(const char *path, uint8_t *out, uint32_t cap, uint32_t *outLen)
{
    HITLS_X509_Cert *cert = NULL;
    BSL_Buffer der = {0};
    if (HITLS_X509_CertParseFile(BSL_FORMAT_PEM, path, &cert) != HITLS_PKI_SUCCESS) {
        return false;
    }
    bool ok = (HITLS_X509_CertGenBuff(BSL_FORMAT_ASN1, cert, &der) == HITLS_PKI_SUCCESS) &&
              (der.data != NULL && der.dataLen > 0u && der.dataLen <= cap);
    if (ok) {
        memcpy(out, der.data, der.dataLen);
        *outLen = der.dataLen;
    }
    BSL_SAL_Free(der.data);
    HITLS_X509_CertFree(cert);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <fixture_dir>\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];

    char x509CaPath[1024], x509InterCaPath[1024], x509SrvPath[1024], x509KeyPath[1024];
    char x509InterSrvPath[1024], x509InterKeyPath[1024], x509ExtraPath[1024];
    char mtcCaPath[1024], saPemPath[1024], saKeyPath[1024], lmPemPath[1024], lmKeyPath[1024], lmRootPath[1024];
    char badSigPath[1024], badProofPath[1024], untrustedPath[1024];
    snprintf(x509CaPath, sizeof(x509CaPath), "%s/x509_ca.pem", dir);
    snprintf(x509InterCaPath, sizeof(x509InterCaPath), "%s/x509_inter_ca.pem", dir);
    snprintf(x509SrvPath, sizeof(x509SrvPath), "%s/x509_server.pem", dir);
    snprintf(x509KeyPath, sizeof(x509KeyPath), "%s/x509_server.key", dir);
    snprintf(x509InterSrvPath, sizeof(x509InterSrvPath), "%s/x509_inter_server.pem", dir);
    snprintf(x509InterKeyPath, sizeof(x509InterKeyPath), "%s/x509_inter_server.key", dir);
    snprintf(x509ExtraPath, sizeof(x509ExtraPath), "%s/x509_extra.pem", dir);
    snprintf(mtcCaPath, sizeof(mtcCaPath), "%s/mtc_ca.pem", dir);
    snprintf(saPemPath, sizeof(saPemPath), "%s/sa_mtc.pem", dir);
    snprintf(saKeyPath, sizeof(saKeyPath), "%s/sa_mtc.key", dir);
    snprintf(lmPemPath, sizeof(lmPemPath), "%s/lm_mtc.pem", dir);
    snprintf(lmKeyPath, sizeof(lmKeyPath), "%s/lm_mtc.key", dir);
    snprintf(lmRootPath, sizeof(lmRootPath), "%s/lm_root.bin", dir);
    snprintf(badSigPath, sizeof(badSigPath), "%s/bad_sig_sa_mtc.pem", dir);
    snprintf(badProofPath, sizeof(badProofPath), "%s/bad_proof_sa_mtc.pem", dir);
    snprintf(untrustedPath, sizeof(untrustedPath), "%s/untrusted_sa_mtc.pem", dir);

    static const uint8_t caId[] = {0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t reqCaOnly[] = {6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t reqLmGrp[] = {9, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01, 0x2A};
    static const uint8_t reqBoth[] = {9,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x02, 0x01,
                                      0x2A, 6,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t expectedBothEeIds[] = {9,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03, 0x01, 0x01,
                                                0x2A, 6,    0x82, 0xDB, 0x4E, 0x03, 0x01, 0x03};
    static const uint8_t reqUntrusted[] = {6, 0x82, 0xDB, 0x4E, 0x03, 0x01, 0x09};
    static const uint8_t reqMiss[] = {3, 0x09, 0x09, 0x09};
    static const uint8_t emptyMarker = 0;

    int rc = 1;
    HITLS_Config *sCfg = NULL, *sChainStoreCfg = NULL, *sNoChainCfg = NULL, *negSCfg = NULL, *cCfg = NULL;
    HITLS_X509_Cert *x509CaCert = NULL, *x509InterCaCert = NULL, *extraCert = NULL, *mtcCaCert = NULL;
    HITLS_X509_StoreCtx *chainStore = NULL, *vStore = NULL, *replStore = NULL;
    HITLS_MTC_TrustStore *mtcStore = NULL;
    uint8_t lmRoot[32], wrongRoot[32];
    uint8_t x509SrvDer[4096], x509InterSrvDer[4096], saDer[4096], lmDer[4096];
    uint8_t badSigDer[4096], badProofDer[4096], untrustedDer[4096];
    uint32_t x509SrvDerLen = 0, x509InterSrvDerLen = 0, saDerLen = 0, lmDerLen = 0;
    uint32_t badSigDerLen = 0, badProofDerLen = 0, untrustedDerLen = 0;
    HandshakeRes res;

    CHECK(CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) == CRYPT_SUCCESS);
    CHECK(HITLS_CertMethodInit() == HITLS_SUCCESS);
    HITLS_CryptMethodInit();

    CHECK(ReadFileExact(lmRootPath, lmRoot, sizeof(lmRoot)));
    CHECK(LoadCertDer(x509SrvPath, x509SrvDer, sizeof(x509SrvDer), &x509SrvDerLen));
    CHECK(LoadCertDer(x509InterSrvPath, x509InterSrvDer, sizeof(x509InterSrvDer), &x509InterSrvDerLen));
    CHECK(LoadCertDer(saPemPath, saDer, sizeof(saDer), &saDerLen));
    CHECK(LoadCertDer(lmPemPath, lmDer, sizeof(lmDer), &lmDerLen));
    CHECK(LoadCertDer(badSigPath, badSigDer, sizeof(badSigDer), &badSigDerLen));
    CHECK(LoadCertDer(badProofPath, badProofDer, sizeof(badProofDer), &badProofDerLen));
    CHECK(LoadCertDer(untrustedPath, untrustedDer, sizeof(untrustedDer), &untrustedDerLen));
    CHECK(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, x509CaPath, &x509CaCert) == HITLS_PKI_SUCCESS);
    CHECK(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, x509InterCaPath, &x509InterCaCert) == HITLS_PKI_SUCCESS);
    CHECK(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, x509ExtraPath, &extraCert) == HITLS_PKI_SUCCESS);
    CHECK(HITLS_X509_CertParseFile(BSL_FORMAT_PEM, mtcCaPath, &mtcCaCert) == HITLS_PKI_SUCCESS);

    /* Server 1 (C33 + extraChain-only, NO chainStore): verifies extraChain does not leak onto MTC */
    sCfg = HITLS_CFG_NewTLS13Config();
    CHECK(sCfg != NULL);
    CHECK(HITLS_CFG_SetClientVerifySupport(sCfg, false) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadCertFile(sCfg, x509SrvPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadKeyFile(sCfg, x509KeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_AddExtraChainCert(sCfg, extraCert) == HITLS_SUCCESS);
    extraCert = NULL; /* transferred */
    CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_STANDALONE, saPemPath, TLS_PARSE_FORMAT_PEM,
                                          saKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(sCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmPemPath, TLS_PARSE_FORMAT_PEM,
                                          lmKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_SetMtcSupport(sCfg, true) == HITLS_SUCCESS);

    /* Server 2 (chainStore-only with real intermediate CA, NO extraChain): exercises EncodeCertStore path */
    sChainStoreCfg = HITLS_CFG_NewTLS13Config();
    CHECK(sChainStoreCfg != NULL);
    CHECK(HITLS_CFG_SetClientVerifySupport(sChainStoreCfg, false) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadCertFile(sChainStoreCfg, x509InterSrvPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadKeyFile(sChainStoreCfg, x509InterKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    chainStore = HITLS_X509_StoreCtxNew();
    CHECK(chainStore != NULL);
    CHECK(HITLS_X509_StoreCtxCtrl(chainStore, HITLS_X509_STORECTX_DEEP_COPY_SET_CA, x509InterCaCert, 0) ==
          HITLS_PKI_SUCCESS);
    CHECK(HITLS_CFG_SetChainStore(sChainStoreCfg, chainStore, true) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(sChainStoreCfg, HITLS_MTC_CERT_MODE_STANDALONE, saPemPath,
                                          TLS_PARSE_FORMAT_PEM, saKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(sChainStoreCfg, HITLS_MTC_CERT_MODE_LANDMARK, lmPemPath, TLS_PARSE_FORMAT_PEM,
                                          lmKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_SetMtcSupport(sChainStoreCfg, true) == HITLS_SUCCESS);

    /* Control server with x509InterSrvPath and NO chainStore: X.509 must fail without intermediate issuer */
    sNoChainCfg = HITLS_CFG_NewTLS13Config();
    CHECK(sNoChainCfg != NULL);
    CHECK(HITLS_CFG_SetClientVerifySupport(sNoChainCfg, false) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadCertFile(sNoChainCfg, x509InterSrvPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
    CHECK(HITLS_CFG_LoadKeyFile(sNoChainCfg, x509InterKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);

    for (int path = 0; path < 2; path++) {
        cCfg = HITLS_CFG_NewTLS13Config();
        CHECK(cCfg != NULL);
        CHECK(HITLS_CFG_SetMtcSupport(cCfg, true) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetVerifyNoneSupport(cCfg, false) == HITLS_SUCCESS);

        if (path == 0) {
            CHECK(HITLS_CFG_LoadVerifyFile(cCfg, x509CaPath) == HITLS_SUCCESS);
        } else {
            vStore = HITLS_X509_StoreCtxNew();
            CHECK(vStore != NULL);
            CHECK(HITLS_CFG_SetVerifyStore(cCfg, vStore, true) == HITLS_SUCCESS);
            HITLS_X509_StoreCtxFree(vStore);
            vStore = NULL;
            CHECK(HITLS_CFG_AddCertToStore(cCfg, x509CaCert, TLS_CERT_STORE_TYPE_VERIFY, true) == HITLS_SUCCESS);
        }

        CHECK(HITLS_CFG_SetHost(cCfg, "mtc.example.test") == HITLS_SUCCESS);
        mtcStore = HITLS_MTC_TrustStoreNew();
        CHECK(mtcStore != NULL);
        if (path == 0) {
            CHECK(HITLS_MTC_TrustStoreLoadCaFile(mtcStore, mtcCaPath, BSL_FORMAT_PEM) == HITLS_PKI_SUCCESS);
        } else {
            CHECK(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert) == HITLS_PKI_SUCCESS);
        }
        CHECK(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u, lmRoot, sizeof(lmRoot)) ==
              HITLS_PKI_SUCCESS);
        CHECK(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore) == HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;

        /* 1. No trust_anchors ext -> strict X.509 */
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(!res.preSMtc && !res.preSLm && !res.preCMtc && !res.preCLm);
        CHECK(!res.sMtc && !res.sLm && !res.cMtc && !res.cLm);
        CHECK(res.cEeIdsLen == 0u && res.sPeerIdsLen == 0u);
        CHECK(res.peerChainCount == 2u && res.verifiedChainCount == 2u && res.probe.certEntryCount == 2u);
        CHECK(!res.probe.sawChTa && !res.probe.sawEeTa && !res.probe.cert0HasTa);
        CHECK(res.peerLeafLen == x509SrvDerLen && memcmp(res.peerLeaf, x509SrvDer, x509SrvDerLen) == 0);
        CHECK(res.verifiedLeafLen == x509SrvDerLen && memcmp(res.verifiedLeaf, x509SrvDer, x509SrvDerLen) == 0);

        /* 2. Empty query -> strict X.509 fallback, EE advertises complete [lm, ca] list */
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, &emptyMarker, 0u) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(!res.sMtc && !res.sLm && !res.cMtc && !res.cLm);
        CHECK(res.cEeIdsLen == sizeof(expectedBothEeIds) &&
              memcmp(res.cEeIds, expectedBothEeIds, sizeof(expectedBothEeIds)) == 0);
        CHECK(res.sPeerIdsLen == 0u);
        CHECK(res.probe.sawChTa && res.probe.sawEeTa && !res.probe.cert0HasTa);
        CHECK(res.peerChainCount == 2u && res.verifiedChainCount == 2u);

        /* 3. Non-matching ID -> strict X.509 fallback, complete EE list, no cert marker */
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(!res.sMtc && !res.cMtc);
        CHECK(res.cEeIdsLen == sizeof(expectedBothEeIds) &&
              memcmp(res.cEeIds, expectedBothEeIds, sizeof(expectedBothEeIds)) == 0);
        CHECK(res.sPeerIdsLen == sizeof(reqMiss) && memcmp(res.sPeerIds, reqMiss, sizeof(reqMiss)) == 0);
        CHECK(!res.probe.cert0HasTa && res.peerChainCount == 2u && res.verifiedChainCount == 2u);

        /* 3b. chainStore-only server vs no-chain control */
        CHECK(RunPair(sNoChainCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);
        CHECK(res.probe.wireLeafLen == x509InterSrvDerLen &&
              memcmp(res.probe.wireLeaf, x509InterSrvDer, x509InterSrvDerLen) == 0);

        CHECK(RunPair(sChainStoreCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(!res.sMtc && !res.cMtc);
        CHECK(res.peerChainCount == 2u && res.probe.certEntryCount == 2u && res.verifiedChainCount == 3u);
        CHECK(res.peerLeafLen == x509InterSrvDerLen && memcmp(res.peerLeaf, x509InterSrvDer, x509InterSrvDerLen) == 0);
        CHECK(res.verifiedLeafLen == x509InterSrvDerLen &&
              memcmp(res.verifiedLeaf, x509InterSrvDer, x509InterSrvDerLen) == 0);

        /* 4. Mixed-alg (P-256-only client requesting both) -> standalone MTC, leaf-only peer & verified chains */
        uint16_t p256Only[] = {CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256};
        CHECK(HITLS_CFG_SetSignature(cCfg, p256Only, 1u) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqBoth, sizeof(reqBoth)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(res.sMtc && !res.sLm && res.cMtc && !res.cLm);
        CHECK(res.cEeIdsLen == sizeof(reqCaOnly) && memcmp(res.cEeIds, reqCaOnly, sizeof(reqCaOnly)) == 0);
        CHECK(res.peerChainCount == 1u && res.verifiedChainCount == 1u && res.probe.certEntryCount == 1u);
        CHECK(res.probe.cert0HasTa && res.probe.cert0TaLen == 0u);
        CHECK(res.peerLeafLen == saDerLen && memcmp(res.peerLeaf, saDer, saDerLen) == 0);
        CHECK(res.verifiedLeafLen == saDerLen && memcmp(res.verifiedLeaf, saDer, saDerLen) == 0);
        CHECK(res.probe.wireLeafLen == saDerLen && memcmp(res.probe.wireLeaf, saDer, saDerLen) == 0);

        CHECK(RunPair(sChainStoreCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(res.sMtc && !res.sLm && res.cMtc && !res.cLm);
        CHECK(res.peerChainCount == 1u && res.verifiedChainCount == 1u && res.probe.certEntryCount == 1u);

        /* 5. Ed25519 + P-256 client requesting both -> landmark MTC, leaf-only, complete EE list */
        uint16_t bothAlgs[] = {CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256, CERT_SIG_SCHEME_ED25519};
        CHECK(HITLS_CFG_SetSignature(cCfg, bothAlgs, 2u) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(res.sMtc && res.sLm && res.cMtc && !res.cLm);
        CHECK(res.cEeIdsLen == sizeof(expectedBothEeIds) &&
              memcmp(res.cEeIds, expectedBothEeIds, sizeof(expectedBothEeIds)) == 0);
        CHECK(res.peerChainCount == 1u && res.verifiedChainCount == 1u && res.probe.certEntryCount == 1u);
        CHECK(res.probe.cert0HasTa && res.probe.cert0TaLen == 0u);
        CHECK(res.peerLeafLen == lmDerLen && memcmp(res.peerLeaf, lmDer, lmDerLen) == 0);
        CHECK(res.verifiedLeafLen == lmDerLen && memcmp(res.verifiedLeaf, lmDer, lmDerLen) == 0);
        CHECK(res.probe.wireLeafLen == lmDerLen && memcmp(res.probe.wireLeaf, lmDer, lmDerLen) == 0);

        CHECK(RunPair(sChainStoreCfg, cCfg, &res) == HITLS_SUCCESS);
        CHECK(res.verifyResApiRet == HITLS_SUCCESS && res.verifyRes == HITLS_SUCCESS);
        CHECK(res.sMtc && res.sLm && res.cMtc && !res.cLm);
        CHECK(res.peerChainCount == 1u && res.verifiedChainCount == 1u && res.probe.certEntryCount == 1u);

        /* Neg 1: Wrong hostname on X.509, standalone, landmark (assert exact served wire DER) */
        CHECK(HITLS_CFG_SetHost(cCfg, "wrong.example.test") == HITLS_SUCCESS);
        const struct {
            const uint8_t *req;
            uint32_t len;
            const uint8_t *expectDer;
            uint32_t expectDerLen;
        } hostCases[] = {
            {reqMiss, sizeof(reqMiss), x509SrvDer, x509SrvDerLen},
            {reqCaOnly, sizeof(reqCaOnly), saDer, saDerLen},
            {reqLmGrp, sizeof(reqLmGrp), lmDer, lmDerLen},
        };
        for (uint32_t i = 0; i < sizeof(hostCases) / sizeof(hostCases[0]); i++) {
            CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, hostCases[i].req, hostCases[i].len) == HITLS_SUCCESS);
            CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
            CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
            CHECK((int32_t)res.verifyRes == HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
            CHECK(res.probe.wireLeafLen == hostCases[i].expectDerLen &&
                  memcmp(res.probe.wireLeaf, hostCases[i].expectDer, hostCases[i].expectDerLen) == 0);
        }
        CHECK(HITLS_CFG_SetHost(cCfg, "mtc.example.test") == HITLS_SUCCESS);

        /* Neg 2: Untrusted MTC CA */
        negSCfg = HITLS_CFG_NewTLS13Config();
        CHECK(negSCfg != NULL);
        CHECK(HITLS_CFG_SetClientVerifySupport(negSCfg, false) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, untrustedPath,
                                              TLS_PARSE_FORMAT_PEM, saKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetMtcSupport(negSCfg, true) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqUntrusted, sizeof(reqUntrusted)) == HITLS_SUCCESS);
        CHECK(RunPair(negSCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        CHECK(res.probe.wireLeafLen == untrustedDerLen &&
              memcmp(res.probe.wireLeaf, untrustedDer, untrustedDerLen) == 0);
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Neg 3a: Tampered cosigner signature */
        negSCfg = HITLS_CFG_NewTLS13Config();
        CHECK(negSCfg != NULL);
        CHECK(HITLS_CFG_SetClientVerifySupport(negSCfg, false) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, badSigPath, TLS_PARSE_FORMAT_PEM,
                                              saKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetMtcSupport(negSCfg, true) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)) == HITLS_SUCCESS);
        CHECK(RunPair(negSCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        CHECK(res.probe.wireLeafLen == badSigDerLen && memcmp(res.probe.wireLeaf, badSigDer, badSigDerLen) == 0);
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Neg 3b: Tampered inclusion proof sibling hash */
        negSCfg = HITLS_CFG_NewTLS13Config();
        CHECK(negSCfg != NULL);
        CHECK(HITLS_CFG_SetClientVerifySupport(negSCfg, false) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_LoadMtcCertAndKeyFile(negSCfg, HITLS_MTC_CERT_MODE_STANDALONE, badProofPath,
                                              TLS_PARSE_FORMAT_PEM, saKeyPath, TLS_PARSE_FORMAT_PEM) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetMtcSupport(negSCfg, true) == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)) == HITLS_SUCCESS);
        CHECK(RunPair(negSCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        CHECK(res.probe.wireLeafLen == badProofDerLen && memcmp(res.probe.wireLeaf, badProofDer, badProofDerLen) == 0);
        HITLS_CFG_FreeConfig(negSCfg);
        negSCfg = NULL;

        /* Neg 4: Wrong trusted subtree root hash */
        memcpy(wrongRoot, lmRoot, sizeof(lmRoot));
        wrongRoot[0] ^= 0x55u;
        mtcStore = HITLS_MTC_TrustStoreNew();
        CHECK(mtcStore != NULL);
        CHECK(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert) == HITLS_PKI_SUCCESS);
        CHECK(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u, wrongRoot,
                                                    sizeof(wrongRoot)) == HITLS_PKI_SUCCESS);
        CHECK(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore) == HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_LANDMARK_MISMATCH);
        CHECK(res.probe.wireLeafLen == lmDerLen && memcmp(res.probe.wireLeaf, lmDer, lmDerLen) == 0);

        /* Neg 5: Missing trusted subtree for landmark */
        mtcStore = HITLS_MTC_TrustStoreNew();
        CHECK(mtcStore != NULL);
        CHECK(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert) == HITLS_PKI_SUCCESS);
        CHECK(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore) == HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;
        CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_COSIGNER_VERIFY_FAIL);
        CHECK(res.probe.wireLeafLen == lmDerLen && memcmp(res.probe.wireLeaf, lmDer, lmDerLen) == 0);

        /* D7 store replacement on BOTH path == 0 (certStore) and path == 1 (verifyStore) */
        replStore = HITLS_X509_StoreCtxNew();
        CHECK(replStore != NULL);
        if (path == 0) {
            CHECK(HITLS_CFG_SetCertStore(cCfg, replStore, true) == HITLS_SUCCESS);
        } else {
            CHECK(HITLS_CFG_SetVerifyStore(cCfg, replStore, true) == HITLS_SUCCESS);
        }
        HITLS_X509_StoreCtxFree(replStore);
        replStore = NULL;

        /* Before rebinding: standalone MTC and X.509 must both fail with exact PKI errors and wire leaf DER */
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_MTC_ERR_INVALID_PARAM);
        CHECK(res.probe.wireLeafLen == saDerLen && memcmp(res.probe.wireLeaf, saDer, saDerLen) == 0);

        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
        CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
        CHECK((int32_t)res.verifyRes == HITLS_X509_ERR_VFY_ISSUE_CERT_NOT_FOUND_LOCALLY);
        CHECK(res.probe.wireLeafLen == x509SrvDerLen && memcmp(res.probe.wireLeaf, x509SrvDer, x509SrvDerLen) == 0);

        /* Rebind CA + host + MTC trust snapshot on replaced store */
        if (path == 0) {
            CHECK(HITLS_CFG_LoadVerifyFile(cCfg, x509CaPath) == HITLS_SUCCESS);
        } else {
            CHECK(HITLS_CFG_AddCertToStore(cCfg, x509CaCert, TLS_CERT_STORE_TYPE_VERIFY, true) == HITLS_SUCCESS);
        }
        CHECK(HITLS_CFG_SetHost(cCfg, "mtc.example.test") == HITLS_SUCCESS);
        mtcStore = HITLS_MTC_TrustStoreNew();
        CHECK(mtcStore != NULL);
        CHECK(HITLS_MTC_TrustStoreAddCaCert(mtcStore, mtcCaCert) == HITLS_PKI_SUCCESS);
        CHECK(HITLS_MTC_TrustStoreAddTrustedSubtree(mtcStore, caId, sizeof(caId), 1u, 2u, 3u, lmRoot, sizeof(lmRoot)) ==
              HITLS_PKI_SUCCESS);
        CHECK(HITLS_CFG_SetMtcTrustStore(cCfg, mtcStore) == HITLS_SUCCESS);
        HITLS_MTC_TrustStoreFree(mtcStore);
        mtcStore = NULL;

        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqMiss, sizeof(reqMiss)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS &&
              res.verifyRes == HITLS_SUCCESS);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqCaOnly, sizeof(reqCaOnly)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS &&
              res.verifyRes == HITLS_SUCCESS && res.sMtc && !res.sLm);
        CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, reqLmGrp, sizeof(reqLmGrp)) == HITLS_SUCCESS);
        CHECK(RunPair(sCfg, cCfg, &res) == HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS &&
              res.verifyRes == HITLS_SUCCESS && res.sMtc && res.sLm);

        /* Wrong hostname after replacement must fail strictly on all 3 modes */
        CHECK(HITLS_CFG_SetHost(cCfg, "wrong.example.test") == HITLS_SUCCESS);
        for (uint32_t i = 0; i < sizeof(hostCases) / sizeof(hostCases[0]); i++) {
            CHECK(HITLS_CFG_SetRequestedTrustAnchorIds(cCfg, hostCases[i].req, hostCases[i].len) == HITLS_SUCCESS);
            CHECK(RunPair(sCfg, cCfg, &res) != HITLS_SUCCESS);
            CHECK(res.clientRet != HITLS_SUCCESS && res.verifyResApiRet == HITLS_SUCCESS);
            CHECK((int32_t)res.verifyRes == HITLS_X509_ERR_VFY_HOSTNAME_FAIL);
            CHECK(res.probe.wireLeafLen == hostCases[i].expectDerLen &&
                  memcmp(res.probe.wireLeaf, hostCases[i].expectDer, hostCases[i].expectDerLen) == 0);
        }

        HITLS_CFG_FreeConfig(cCfg);
        cCfg = NULL;
    }

    rc = 0;
    printf("PASS sdk_strict_verify (certStore/verifyStore, extraChain/chainStore, positive & negative)\n");

CLEANUP:
    HITLS_CFG_FreeConfig(cCfg);
    HITLS_CFG_FreeConfig(negSCfg);
    HITLS_CFG_FreeConfig(sNoChainCfg);
    HITLS_CFG_FreeConfig(sChainStoreCfg);
    HITLS_CFG_FreeConfig(sCfg);
    HITLS_MTC_TrustStoreFree(mtcStore);
    HITLS_X509_StoreCtxFree(chainStore);
    HITLS_X509_StoreCtxFree(vStore);
    HITLS_X509_StoreCtxFree(replStore);
    HITLS_X509_CertFree(x509CaCert);
    HITLS_X509_CertFree(x509InterCaCert);
    HITLS_X509_CertFree(extraCert);
    HITLS_X509_CertFree(mtcCaCert);
    return rc;
}
