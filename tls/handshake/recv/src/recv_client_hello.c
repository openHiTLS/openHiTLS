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
#include "hitls_build.h"
#ifdef HITLS_TLS_HOST_SERVER
#include "tls.h"
#include <string.h>
#include "tls_binlog_id.h"
#include "bsl_log_internal.h"
#include "bsl_log.h"
#include "bsl_sal.h"
#include "bsl_err_internal.h"
#include "hitls.h"
#include "hitls_error.h"
#include "hitls_sni.h"
#include "hitls_alpn.h"
#include "hitls_security.h"
#include "bsl_uio.h"
#include "alert.h"
#include "session_mgr.h"
#include "recv_process.h"
#include "config_check.h"
#ifdef HITLS_TLS_FEATURE_SECURITY
#include "security.h"
#endif
#include "sni.h"
#include "hs_ctx.h"
#include "hs.h"
#include "hs_common.h"
#include "hs_extensions.h"
#include "hs_verify.h"
#include "hs_cert.h"
#include "record.h"
#include "hs_cookie.h"
#include "dtls_cid.h"
#ifdef HITLS_TLS_FEATURE_SESSION
#include "session_mgr.h"
#endif
#include "bsl_bytes.h"
#include "cert_method.h"
#ifdef HITLS_TLS_FEATURE_STATUS_REQUEST
#include "status_request.h"
#endif
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
#include "quic_tls_internal.h"
#endif

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
#if defined(HITLS_TLS_FEATURE_SESSION_TICKET) || defined(HITLS_TLS_FEATURE_PSK)
#define HS_MAX_BINDER_SIZE 64
#endif
#endif
#ifdef HITLS_TLS_SUITE_KX_ECDHE
/**
* @brief Check the extension of the client hello point format.
*
* @param clientHello [IN] client hello packet
*
* @retval HITLS_SUCCESS succeeded.
* @retval HITLS_MSG_HANDLE_UNSUPPORT_POINT_FORMAT Unsupported point format
*/
static int32_t ServerCheckPointFormats(const ClientHelloMsg *clientHello)
{
    /* Point format extension not received */
    if (!clientHello->extension.flag.havePointFormats) {
        return HITLS_SUCCESS;
    }
    /* Traverse the list of point formats */
    for (uint32_t i = 0u; i < clientHello->extension.content.pointFormatsSize; i++) {
        /* The point format list contains uncompressed (0) */
        if (clientHello->extension.content.pointFormats[i] == 0u) {
            return HITLS_SUCCESS;
        }
    }

    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_POINT_FORMAT);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15210, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "the point format extension in client hello is unsupported.", 0, 0, 0, 0);
    return HITLS_MSG_HANDLE_UNSUPPORT_POINT_FORMAT;
}

/* Select group based on tuple priority for TLS 1.3 */
static void BuildTupleGroupsArray(const TLS_Ctx *ctx, uint32_t tupleStartIdx, uint32_t tupleSize, uint16_t *tupleGroups,
                                  uint32_t *tupleGroupCount)
{
    const TLS_Config *config = &ctx->config.tlsConfig;
    *tupleGroupCount = 0;

    for (uint32_t i = 0; i < tupleSize && (tupleStartIdx + i) < config->groupsSize; i++) {
        uint16_t group = config->groups[tupleStartIdx + i];
        if (!GroupConformToVersion(ctx, ctx->negotiatedInfo.version, group)) {
            continue;
        }
#ifdef HITLS_TLS_FEATURE_SM_TLS13
        if (IS_SM_TLS13(ctx->negotiatedInfo.cipherSuiteInfo.cipherSuite) && group != HITLS_EC_GROUP_SM2) {
            continue;
        }
#endif
        tupleGroups[(*tupleGroupCount)++] = group;
    }
}

static uint16_t ClientPrefSelectByTuple(const ClientHelloMsg *clientHello, const uint16_t *tupleGroups,
                                        uint32_t tupleGroupCount)
{
    KeyShare *clientKeyShares = clientHello->extension.content.keyShare;
    const uint16_t *clientSupportedGroups = clientHello->extension.content.supportedGroups;
    uint32_t clientSupportedGroupsSize = clientHello->extension.content.supportedGroupsSize;
    ListHead *node = NULL;
    ListHead *tmpNode = NULL;
    KeyShare *cur = NULL;
    uint32_t i;
    uint32_t clientIdx;
    uint16_t clientKeyshareGroup;
    uint16_t clientSupportedGroup;

    if (clientKeyShares == NULL) {
        goto CHECK_SUPPORTED_GROUP;
    }
    LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(clientKeyShares->head)) {
        cur = BSL_LIST_ENTRY(node, KeyShare, head);
        clientKeyshareGroup = cur->group;
        for (i = 0; i < tupleGroupCount; i++) {
            if (clientKeyshareGroup == tupleGroups[i]) {
                return clientKeyshareGroup;
            }
        }
    }

CHECK_SUPPORTED_GROUP:
    for (clientIdx = 0; clientIdx < clientSupportedGroupsSize; clientIdx++) {
        clientSupportedGroup = clientSupportedGroups[clientIdx];
        for (i = 0; i < tupleGroupCount; i++) {
            if (clientSupportedGroup == tupleGroups[i]) {
                return clientSupportedGroup;
            }
        }
    }

    return HITLS_NAMED_GROUP_BUTT;
}

static uint16_t ServerPrefSelectByTuple(const ClientHelloMsg *clientHello, const uint16_t *tupleGroups,
                                        uint32_t tupleGroupCount)
{
    KeyShare *clientKeyShares = clientHello->extension.content.keyShare;
    const uint16_t *clientSupportedGroups = clientHello->extension.content.supportedGroups;
    uint32_t clientSupportedGroupsSize = clientHello->extension.content.supportedGroupsSize;
    ListHead *node = NULL;
    ListHead *tmpNode = NULL;
    KeyShare *cur = NULL;
    uint32_t i;
    uint32_t clientIdx;
    uint16_t serverGroup;

    if (clientKeyShares == NULL) {
        goto CHECK_SUPPORTED_GROUP;
    }
    for (i = 0; i < tupleGroupCount; i++) {
        serverGroup = tupleGroups[i];
        LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(clientKeyShares->head)) {
            cur = BSL_LIST_ENTRY(node, KeyShare, head);
            if (cur->group == serverGroup) {
                return serverGroup;
            }
        }
    }

CHECK_SUPPORTED_GROUP:
    for (i = 0; i < tupleGroupCount; i++) {
        serverGroup = tupleGroups[i];
        for (clientIdx = 0; clientIdx < clientSupportedGroupsSize; clientIdx++) {
            if (serverGroup == clientSupportedGroups[clientIdx]) {
                return serverGroup;
            }
        }
    }

    return HITLS_NAMED_GROUP_BUTT;
}

static uint16_t ServerSelectCurveId(const TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    const TLS_Config *config = &ctx->config.tlsConfig;
    uint32_t tempTuples[1] = {config->groupsSize};
    uint32_t tempTuplesSize = 1;
    const uint32_t *tuples = config->tuples == NULL ? tempTuples : config->tuples;
    const uint32_t tupleCount = config->tuples == NULL ? tempTuplesSize : config->tuplesSize;
    uint16_t *tupleGroups = NULL;
    uint32_t tupleGroupsCapacity = 0;

    bool serverPrefer = false;
#ifdef HITLS_TLS_PROTO_DFX_SERVER_PREFER
    serverPrefer = config->isSupportServerPreference;
#endif

    uint32_t currentTupleStartIdx = 0;
    for (uint32_t tupleIdx = 0; tupleIdx < tupleCount; tupleIdx++) {
        uint32_t tupleSize = tuples[tupleIdx];
        uint32_t tupleGroupCount = 0;
        if (tupleSize > tupleGroupsCapacity) {
            uint16_t *newTupleGroups = BSL_SAL_Realloc(tupleGroups, tupleSize * sizeof(uint16_t),
                tupleGroupsCapacity * sizeof(uint16_t));
            if (newTupleGroups == NULL) {
                BSL_SAL_FREE(tupleGroups);
                return HITLS_NAMED_GROUP_BUTT;
            }
            tupleGroups = newTupleGroups;
            tupleGroupsCapacity = tupleSize;
        }
        BuildTupleGroupsArray(ctx, currentTupleStartIdx, tupleSize, tupleGroups, &tupleGroupCount);
        if (tupleGroupCount == 0) {
            currentTupleStartIdx += tupleSize;
            continue;
        }
        uint16_t selectedGroup = 0;
        if (!serverPrefer) {
            selectedGroup = ClientPrefSelectByTuple(clientHello, tupleGroups, tupleGroupCount);
        } else {
            selectedGroup = ServerPrefSelectByTuple(clientHello, tupleGroups, tupleGroupCount);
        }
        if (selectedGroup != HITLS_NAMED_GROUP_BUTT) {
            BSL_SAL_FREE(tupleGroups);
            return selectedGroup;
        }

        currentTupleStartIdx += tupleSize;
    }

    BSL_SAL_FREE(tupleGroups);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15211, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "No supported group found in tuple configuration.", 0, 0, 0, 0);
    return HITLS_NAMED_GROUP_BUTT;
}
#endif /* HITLS_TLS_SUITE_KX_ECDHE */
/**
* @brief Select a proper certificate based on the TLS cipher suite.
*
* @param ctx [IN] TLS context
* @param clientHello [IN] Client Hello packet
* @param cipherInfo [IN] TLS cipher suite
*
* @retval HITLS_SUCCESS succeeded.
* @retval HITLS_MEMALLOC_FAIL Memory application failed.
*/
static int32_t HsServerSelectCert(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, const CipherSuiteInfo *cipherInfo)
{
    uint16_t signHashAlgo = cipherInfo->signScheme;
    CERT_ExpectInfo expectCertInfo = {0};
    expectCertInfo.certType = CFG_GetCertTypeByCipherSuite(cipherInfo->cipherSuite);

    /* For TLCP1.1, ignore the signature extension of client hello */
    if (clientHello->extension.content.signatureAlgorithms != NULL &&
        (ctx->negotiatedInfo.version != HITLS_VERSION_TLCP_DTLCP11)) {
        expectCertInfo.signSchemeList = clientHello->extension.content.signatureAlgorithms;
        expectCertInfo.signSchemeNum = clientHello->extension.content.signatureAlgorithmsSize;
    } else {
        expectCertInfo.signSchemeList = &signHashAlgo;
        expectCertInfo.signSchemeNum = 1u;
    }
    /* The ECDSA certificate must match the supported_groups and ec_point_format extensions */
    expectCertInfo.ellipticCurveList = clientHello->extension.content.supportedGroups;
    expectCertInfo.ellipticCurveNum = clientHello->extension.content.supportedGroupsSize;
    /* Only the uncompressed format is supported */
    uint8_t pointFormat = HITLS_POINT_FORMAT_UNCOMPRESSED;
    expectCertInfo.ecPointFormatList = &pointFormat;
    expectCertInfo.ecPointFormatNum = 1u;

    return HS_SelectCertByInfo(ctx, &expectCertInfo);
}

#ifdef HITLS_TLS_SUITE_KX_ECDHE

#ifdef HITLS_TLS_PROTO_TLCP11
static bool CheckLocalContainCurveType(const uint16_t *groups, uint32_t groupsSize, uint16_t exp)
{
    for (uint32_t i = 0; i < groupsSize; ++i) {
        if (groups[i] == exp) {
            return true;
        }
    }
    return false;
}
#endif
/**
* @brief Process the ECDHE cipher suite.
*
* @param ctx [IN] TLS context
* @param clientHello [IN] Client Hello packet
* @param cipherSuiteInfo [OUT] Cipher suite information
*
* @retval HITLS_SUCCESS succeeded.
* @retval HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE Unsupported cipher suites
*/
static int32_t ProcessEcdheCipherSuite(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* If the curve id is not set, ECDHE cannot be used. */
    if ((ctx->config.tlsConfig.groupsSize == 0u) || (ctx->config.tlsConfig.groups == NULL)) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE, BINLOG_ID15212,
            "can not used ecdhe whitout curve id");
    }
#ifdef HITLS_TLS_PROTO_TLCP11
    if (ctx->negotiatedInfo.version == HITLS_VERSION_TLCP_DTLCP11) {
        if (CheckLocalContainCurveType(ctx->config.tlsConfig.groups,
            ctx->config.tlsConfig.groupsSize, HITLS_EC_GROUP_SM2) != true) {
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE, BINLOG_ID16231,
                "TLCP need sm2 curve");
        }
        ctx->hsCtx->kxCtx->keyExchParam.ecdh.curveParams.type = HITLS_EC_CURVE_TYPE_NAMED_CURVE;
        ctx->hsCtx->kxCtx->keyExchParam.ecdh.curveParams.param.namedcurve = HITLS_EC_GROUP_SM2;
        return HITLS_SUCCESS; /* TLCP negotiation does not focus on extended information. */
    }
#endif
    /* Check the Point format extension of the clientHello. This extension is not included in the TLCP */
    int32_t ret = ServerCheckPointFormats(clientHello);
    if (ret != HITLS_SUCCESS) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE, BINLOG_ID15213,
            "server check client hello point formats fail");
    }
    uint16_t selectedEcCurveId =
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
        (ctx->hsCtx->haveHrr && ctx->hsCtx->isHrrKeyShare) ? ctx->negotiatedInfo.negotiatedGroup :
#endif
        ServerSelectCurveId(ctx, clientHello);
    if (selectedEcCurveId == HITLS_NAMED_GROUP_BUTT) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE, BINLOG_ID15214,
            "server select curve id fail");
    }
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    if (IS_TLS13_FAMILY_CTX(ctx)) {
        ctx->hsCtx->kxCtx->keyExchParam.share.groups[0] = selectedEcCurveId;
        ctx->hsCtx->kxCtx->keyExchParam.share.count = 1;
    } else
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
    {
        ctx->hsCtx->kxCtx->keyExchParam.ecdh.curveParams.type = HITLS_EC_CURVE_TYPE_NAMED_CURVE;
        ctx->hsCtx->kxCtx->keyExchParam.ecdh.curveParams.param.namedcurve = selectedEcCurveId;
    }

    ctx->negotiatedInfo.negotiatedGroup = selectedEcCurveId;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_SUITE_KX_ECDHE */

#ifdef HITLS_TLS_CONFIG_MANUAL_DH
static bool IsDHEAvailable(TLS_Ctx *ctx)
{
    return ctx->config.tlsConfig.isSupportDhAuto || ctx->config.tlsConfig.dhTmpCb != NULL ||
        ctx->config.tlsConfig.dhTmp != NULL;
}
#endif /* HITLS_TLS_CONFIG_MANUAL_DH */

/**
* @brief Check whether the server supports the cipher suite.
*
* @param ctx [IN] TLS context
* @param clientHello [IN] client hello packet
* @param cipher [IN] cipher suite ID
*
* @retval HITLS_SUCCESS succeeded.
* @retval HITLS_MEMCPY_FAIL Memory Copy Failure
* @retval HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE Unsupported cipher suites
*/
static int32_t ServerNegotiateCipher(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, uint16_t cipher)
{
    CipherSuiteInfo cipherSuiteInfo = {0};

    int32_t ret = CFG_GetCipherSuiteInfo(cipher, &cipherSuiteInfo);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15215, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "get cipher suite info fail when processing client hello.", 0, 0, 0, 0);
        return HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE;
    }

    /* If the key exchange algorithm is not PSK, DHE_PSK, or ECDHE_PSK, select a certificate. */
    if (IsNeedCertPrepare(&cipherSuiteInfo) == true) {
        if (HsServerSelectCert(ctx, clientHello, &cipherSuiteInfo) != HITLS_SUCCESS) {
            /* No proper certificate */
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15216, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "have no suitable cert.", 0, 0, 0, 0);
            return HITLS_MSG_HANDLE_ERR_NO_SERVER_CERTIFICATE;
        }
    }

    switch (cipherSuiteInfo.kxAlg) {
#ifdef HITLS_TLS_SUITE_KX_ECDHE
        case HITLS_KEY_EXCH_ECDHE: /* the ECDHE of TLCP is also in this branch */
        case HITLS_KEY_EXCH_ECDHE_PSK:
            /* The ECC cipher suite needs to process the supported_groups and ec_point_formats extensions */
            ret = ProcessEcdheCipherSuite(ctx, clientHello);
            break;
#endif /* HITLS_TLS_SUITE_KX_ECDHE */
        case HITLS_KEY_EXCH_DHE:
        case HITLS_KEY_EXCH_DHE_PSK:
#ifdef HITLS_TLS_CONFIG_MANUAL_DH
            /* Check if DH key can be generated for DHE/DHE_PSK cipher suites */
            ret = IsDHEAvailable(ctx) ? HITLS_SUCCESS : HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE;
            break;
#endif /* HITLS_TLS_CONFIG_MANUAL_DH */
        case HITLS_KEY_EXCH_RSA:
#ifdef HITLS_TLS_PROTO_TLCP11
        case HITLS_KEY_EXCH_ECC:
#endif
        case HITLS_KEY_EXCH_PSK:
        case HITLS_KEY_EXCH_RSA_PSK:
            ret = HITLS_SUCCESS;
            break;
        default:
            ret = HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE;
    }
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15217, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "server process ecdhe cipher suite fail. kxAlg is %d", cipherSuiteInfo.kxAlg, 0, 0, 0);
        return ret;
    }

    ctx->hsCtx->kxCtx->keyExchAlgo = cipherSuiteInfo.kxAlg;
    memcpy(&ctx->negotiatedInfo.cipherSuiteInfo, &cipherSuiteInfo, sizeof(CipherSuiteInfo));
    return ret;
}
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
static int32_t Tls13ServerNegotiateCipher(TLS_Ctx *ctx, uint16_t cipher, bool preferSha256)
{
    int32_t ret = 0;
    CipherSuiteInfo cipherSuiteInfo = {0};

    ret = CFG_GetCipherSuiteInfo(cipher, &cipherSuiteInfo);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15218, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "get cipher suite info fail when processing client hello.", 0, 0, 0, 0);
        return HITLS_MSG_HANDLE_UNSUPPORT_CIPHER_SUITE;
    }

    /* If the sha256 cipher suite needs to be prioritized but is not available, select the first matching
        cipher suite. */
    if (preferSha256 && cipherSuiteInfo.hashAlg != HITLS_HASH_SHA_256) {
        return HITLS_CONFIG_NO_SUITABLE_CIPHER_SUITE;
    }
#ifdef HITLS_TLS_FEATURE_SM_TLS13
    if (IS_SM_TLS13(cipher)) {
        int32_t certKeyType = TLS_CERT_KEY_TYPE_SM2;
        CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
        if (mgrCtx == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_CONFIG_NO_SUITABLE_CIPHER_SUITE);
            return HITLS_CONFIG_NO_SUITABLE_CIPHER_SUITE;
        }
        CERT_Pair *certPair =  NULL;
        ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)certKeyType, (uintptr_t *)&certPair);
        if (ret != HITLS_SUCCESS || certPair == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSECURE_CIPHER_SUITE);
            return HITLS_MSG_HANDLE_UNSECURE_CIPHER_SUITE;
        }
        HITLS_Config *config = &ctx->config.tlsConfig;
        int32_t signAlg = 0;
        ret = SAL_CERT_X509Ctrl(config, certPair->cert, CERT_CTRL_GET_SIGN_ALGO, NULL, (void *)&signAlg);
        if (ret != HITLS_SUCCESS || signAlg != CERT_SIG_SCHEME_SM2_SM3) {
            BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_NO_SIGN_SCHEME_MATCH);
            return HITLS_CERT_ERR_NO_SIGN_SCHEME_MATCH;
        }
        bool checkUsageRec = SAL_CERT_CheckCertKeyUsage(ctx, certPair->cert, CERT_KEY_CTRL_IS_DIGITAL_SIGN_USAGE);
        if (!checkUsageRec) {
            BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_KEYUSAGE);
            return HITLS_CERT_ERR_KEYUSAGE;
        }
    }
#endif
    memcpy(&ctx->negotiatedInfo.cipherSuiteInfo, &cipherSuiteInfo, sizeof(CipherSuiteInfo));

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */

static int32_t CheckCipherSuite(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, uint16_t cipherSuite,
    bool preferSha256)
{
    (void)preferSha256;
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (!QUIC_TLS_IsCipherSuiteSupported(ctx, cipherSuite)) {
        return HITLS_CONFIG_UNSUPPORT_CIPHER_SUITE;
    }
#endif
    if (!IsCipherSuiteAllowed(ctx, cipherSuite, true)) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17046, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "No proper cipher suite", 0, 0, 0, 0);
        return HITLS_CONFIG_UNSUPPORT_CIPHER_SUITE;
    }
    int32_t ret = 0;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    if (IS_TLS13_FAMILY_CTX(ctx)) {
        ret = Tls13ServerNegotiateCipher(ctx, cipherSuite, preferSha256);
    } else
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
    {
        ret = ServerNegotiateCipher(ctx, clientHello, cipherSuite);
    }
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#if defined(HITLS_BSL_LOG) || defined(HITLS_TLS_FEATURE_SECURITY)
    /* Check the security level of ciphersuites */
    CipherSuiteInfo *cipherSuiteInfo = &ctx->negotiatedInfo.cipherSuiteInfo;
#endif
#ifdef HITLS_TLS_FEATURE_SECURITY
    ret = SECURITY_SslCheck((HITLS_Ctx *)ctx, HITLS_SECURITY_SECOP_CIPHER_SHARED, 0, 0, (void *)cipherSuiteInfo);
    if (ret != SECURITY_SUCCESS) {
        ctx->hsCtx->kxCtx->keyExchAlgo = HITLS_KEY_EXCH_NULL;
        BSL_SAL_CleanseData(&ctx->hsCtx->kxCtx->keyExchParam, sizeof(ctx->hsCtx->kxCtx->keyExchParam));
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17047, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "SslCheck fail, ret %d", ret, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSECURE_CIPHER_SUITE);
        return HITLS_MSG_HANDLE_UNSECURE_CIPHER_SUITE;
    }
#endif /* HITLS_TLS_FEATURE_SECURITY */
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15221, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN, "chosen ciphersuite 0x%04x",
        cipherSuiteInfo->cipherSuite, 0, 0, 0);
    BSL_LOG_BINLOG_VARLEN(BINLOG_ID15894, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN, "chosen ciphersuite: %s",
        cipherSuiteInfo->name);

    return HITLS_SUCCESS;
}

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
static bool Tls13HasCertificate(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    CERT_MgrCtx *certMgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (certMgrCtx == NULL) {
        return false;
    }
#ifdef HITLS_TLS_MTC
    bool allowMtc = ctx->config.tlsConfig.isMtcSupport &&
        !IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
        (clientHello == NULL || clientHello->extension.flag.haveTrustAnchors);
#else
    (void)clientHello;
#endif
    BSL_HASH_Hash *certPairs = certMgrCtx->certPairs;
    BSL_HASH_Iterator it = BSL_HASH_IterBegin(certPairs);
    while (it != BSL_HASH_IterEnd(certPairs)) {
        uint32_t keyType = (uint32_t)BSL_HASH_HashIterKey(certPairs, it);
        if (keyType == TLS_CERT_KEY_TYPE_DSA) {
             /* in TLS1.3, Do not use the DSA certificate. */
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
#ifdef HITLS_TLS_MTC
        if (!allowMtc && (keyType == (uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE ||
            keyType == (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK)) {
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
#endif
        uintptr_t ptr = BSL_HASH_IterValue(certPairs, it);
        CERT_Pair *certPair = (CERT_Pair *)ptr;
        if (certPair != NULL && certPair->cert != NULL && certPair->privateKey != NULL) {
#ifdef HITLS_TLS_MTC
            if (keyType != (uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE &&
                keyType != (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK &&
                SAL_CERT_IsMtcCertificate(&ctx->config.tlsConfig, certPair->cert)) {
                it = BSL_HASH_IterNext(certPairs, it);
                continue;
            }
#endif
            return true;
        }
        it = BSL_HASH_IterNext(certPairs, it);
    }
    return false;
}
#endif

// Select the cipher suite.
int32_t ServerSelectCipherSuite(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* Obtain server information */
    uint16_t *cfgCipherSuites = ctx->config.tlsConfig.cipherSuites;
    uint32_t cfgCipherSuitesSize = ctx->config.tlsConfig.cipherSuitesSize;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    if (IS_TLS13_FAMILY_CTX(ctx)) {
        cfgCipherSuites = ctx->config.tlsConfig.tls13CipherSuites;
        cfgCipherSuitesSize = ctx->config.tlsConfig.tls13cipherSuitesSize;
    }
#endif
    const uint16_t *preferenceCipherSuites = clientHello->cipherSuites;
    uint16_t preferenceCipherSuitesSize = clientHello->cipherSuitesSize;
    const uint16_t *normalCipherSuites = cfgCipherSuites;
    uint16_t normalCipherSuitesSize = (uint16_t)cfgCipherSuitesSize;
#ifdef HITLS_TLS_PROTO_DFX_SERVER_PREFER
    if (ctx->config.tlsConfig.isSupportServerPreference) {
        preferenceCipherSuites = cfgCipherSuites;
        preferenceCipherSuitesSize = (uint16_t)cfgCipherSuitesSize;
        normalCipherSuites = clientHello->cipherSuites;
        normalCipherSuitesSize = clientHello->cipherSuitesSize;
    }
#endif
    bool preferSha256 = false;

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    /* TLS 1.3 PSK connection establishment, prioritizing the SHA-256 cipher suite when no certificate is available. */
    if (IS_TLS13_FAMILY_CTX(ctx) && ctx->config.tlsConfig.pskServerCb != NULL) {
        preferSha256 = !Tls13HasCertificate(ctx, clientHello);
    }
#endif

    /* Select the supported cipher suite. If the cipher suite is found, return success */
    for (uint16_t i = 0u; i < preferenceCipherSuitesSize; i++) {
        for (uint32_t j = 0u; j < normalCipherSuitesSize; j++) {
            if (normalCipherSuites[j] != preferenceCipherSuites[i]) {
                continue;
            }
            if (CheckCipherSuite(ctx, clientHello, normalCipherSuites[j], preferSha256) != HITLS_SUCCESS) {
                /* An unknown exception has occurred. */
                break;
            }
            /* Found the matching cipher suite. */
            return HITLS_SUCCESS;
        }
    }

    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_CIPHER_SUITE_ERR);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15222, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "can not find a appropriate cipher suite.", 0, 0, 0, 0);
    ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
    return HITLS_MSG_HANDLE_CIPHER_SUITE_ERR;
}

#if defined(HITLS_TLS_PROTO_TLS_BASIC) || defined(HITLS_TLS_PROTO_DTLS12)
static uint32_t MapLegacyVersionToBits(const TLS_Ctx *ctx, uint16_t version)
{
    uint32_t ret = 0;
    if (version >= HITLS_VERSION_TLCP_DTLCP11 && version < HITLS_VERSION_SSL30) {
        ret = (ctx->config.tlsConfig.originVersionMask & TLCP_VERSION_BITS);
        return ret;
    }
    uint16_t versions[] = {HITLS_VERSION_DTLS12, HITLS_VERSION_TLS12};
    bool isGreater = !IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask);

    for (uint32_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        if (isGreater? version >= versions[i] : version <= versions[i]) {
            ret |= MapVersion2VersionBit(IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask), versions[i]);
        }
    }
    return ret;
}
/**
 * @brief Select the negotiation version based on the client Hello packet.
 *
 * @param ctx [IN] TLS context
 * @param clientHello [IN] client Hello packet
 *
 * @retval HITLS_SUCCESS succeeded.
 * @retval HITLS_MSG_HANDLE_UNSUPPORT_VERSION Unsupported version number
 */
static int32_t ServerSelectNegoVersion(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret = HITLS_SUCCESS;
    (void)ret;
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    ret = CheckRenegotiatedVersion(ctx);
    if (ret != HITLS_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return RETURN_ALERT_PROCESS(ctx, ret, BINLOG_ID15071,
            "The server renegotiation version is inconsistent with the initial one", ALERT_PROTOCOL_VERSION);
    }
#endif
    uint16_t legacyVersion = clientHello->version;
    uint32_t legacyVersionBits = MapLegacyVersionToBits(ctx, legacyVersion);
    uint32_t intersection = ctx->config.tlsConfig.version & legacyVersionBits;
    if (intersection == 0) {
        if (TLS_IS_FIRST_HANDSHAKE(ctx)) {
            ctx->negotiatedInfo.version = legacyVersion;
        }
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15220, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "client want a unsupported protocol version 0x%02x.", legacyVersion, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
        return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
    }
    uint16_t versions[] = {HITLS_VERSION_DTLS12, HITLS_VERSION_TLS12, HITLS_VERSION_TLCP_DTLCP11,
                           HITLS_VERSION_TLCP_DTLCP11};
    uint32_t versionBits[] = {DTLS12_VERSION_BIT, TLS12_VERSION_BIT, TLCP11_VERSION_BIT,
                              DTLCP11_VERSION_BIT};
    for (uint32_t i = 0; i < sizeof(versionBits) / sizeof(versionBits[0]); i++) {
        if (intersection & versionBits[i]) {
            ctx->negotiatedInfo.version = versions[i];
            break;
        }
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    /*
     * This path selects a legacy version from ClientHello. A regular TLS connection may negotiate TLS 1.2 when it is
     * within the configured range, but QUIC cannot fall back from TLS 1.3. Reject any legacy selection in QUIC mode.
     */
    if (QUIC_TLS_IsMode(ctx) && ctx->negotiatedInfo.version != HITLS_VERSION_TLS13) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17422, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "QUIC client offered a protocol version other than TLS 1.3.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
        return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
    }
#endif
#ifdef HITLS_TLS_FEATURE_SECURITY
    /* Version security check */
    ret = SECURITY_SslCheck((HITLS_Ctx *)ctx, HITLS_SECURITY_SECOP_VERSION, 0, ctx->negotiatedInfo.version, NULL);
    if (ret != SECURITY_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSECURE_VERSION);
        return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_UNSECURE_VERSION, BINLOG_ID17048,
            "SslCheck fail", ALERT_INSUFFICIENT_SECURITY);
    }
#endif /* HITLS_TLS_FEATURE_SECURITY */

#ifdef HITLS_TLS_CONFIG_VERSION
    if (ctx->negotiatedInfo.version == HITLS_VERSION_TLCP_DTLCP11) {
        if (IS_SUPPORT_STREAM(ctx->config.tlsConfig.version)) {
            ctx->config.tlsConfig.version &= ~TLS_VERSION_MASK;
            ctx->config.tlsConfig.originVersionMask &= ~TLS_VERSION_MASK;
        } else if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.version)) {
            ctx->config.tlsConfig.version &= ~DTLS_VERSION_MASK;
            ctx->config.tlsConfig.originVersionMask &= ~DTLS_VERSION_MASK;
        }
        ChangeMinMaxVersion(ctx->config.tlsConfig.version, ctx->config.tlsConfig.originVersionMask,
                            &ctx->config.tlsConfig.minVersion, &ctx->config.tlsConfig.maxVersion);
    } else {
        ctx->config.tlsConfig.version &= ~TLCP_VERSION_BITS;
        ctx->config.tlsConfig.originVersionMask &= ~TLCP_VERSION_BITS;
        // The tlcp version will not appear in the maximum and minimum version numbers of non tlcp protocols, so there
        // is no need to set the maximum and minimum version numbers here.
    }
#endif

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_TLS_BASIC || HITLS_TLS_PROTO_DTLS12 */

#ifdef HITLS_TLS_FEATURE_ALPN
static int32_t ServerSelectAlpnProtocol(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    uint8_t *alpnSelected = NULL;
    uint8_t alpnSelectedLen = 0u;

    /* If the callback is empty, the server does not have the ALPN processing capability. In this case, return success
     */
    if (ctx->globalConfig != NULL && ctx->globalConfig->alpnSelectCb != NULL) {
        int32_t alpnCbRet = ctx->globalConfig->alpnSelectCb(ctx, &alpnSelected, &alpnSelectedLen,
            clientHello->extension.content.alpnList, clientHello->extension.content.alpnListSize,
            ctx->globalConfig->alpnUserData);
        if (alpnCbRet == HITLS_ALPN_ERR_OK) {
            uint8_t *alpnSelectedTmp = (uint8_t *)BSL_SAL_Calloc(alpnSelectedLen + 1, sizeof(uint8_t));
            if (alpnSelectedTmp == NULL) {
                BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
                BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15227, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                    "server malloc alpn buffer failed.", 0, 0, 0, 0);
                ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
                return HITLS_MEMALLOC_FAIL;
            }
            memcpy(alpnSelectedTmp, alpnSelected, alpnSelectedLen);
            BSL_SAL_FREE(ctx->negotiatedInfo.alpnSelected);
            ctx->negotiatedInfo.alpnSelected = alpnSelectedTmp;
            ctx->negotiatedInfo.alpnSelectedSize = alpnSelectedLen;

            BSL_LOG_BINLOG_VARLEN(BINLOG_ID15228, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "select ALPN protocol: %s.", ctx->negotiatedInfo.alpnSelected);
            /* Based on RFC7301, if the server cannot match the application layer protocol in the client alpn list, it
             * sends a fatal alert to the peer end.
             * If the returned value is not HITLS_ALPN_ERR_NOACK, the system sends a fatal alert message to the peer
             */
        } else if (alpnCbRet != HITLS_ALPN_ERR_NOACK) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15229, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "server invoke alpn select cb error.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_NO_APPLICATION_PROTOCOL);
            return HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH;
        }
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_ALPN */
#ifdef HITLS_TLS_FEATURE_SNI
static int32_t ServerDealServerName(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret = 0;
    int alert = ALERT_UNRECOGNIZED_NAME;
    uint32_t serverNameSize = clientHello->extension.content.serverNameSize;

    BSL_SAL_FREE(ctx->negotiatedInfo.serverName);
    ctx->negotiatedInfo.serverNameSize = 0;
    if (clientHello->extension.flag.haveServerName == false) {
        return HITLS_SUCCESS;
    }

    ctx->negotiatedInfo.serverName = (uint8_t *)BSL_SAL_Dump(clientHello->extension.content.serverName,
        serverNameSize * sizeof(uint8_t));

    if (ctx->negotiatedInfo.serverName == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMCPY_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15230, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "server_name malloc fail when parse extensions msg.", 0, 0, 0, 0);
        return HITLS_MEMCPY_FAIL;
    }

    ctx->negotiatedInfo.serverNameSize = serverNameSize;

    /* The product does not have the registered server_name callback processing function */
    if (ctx->globalConfig == NULL || ctx->globalConfig->sniDealCb == NULL) {
        /* Rejected, but continued handshake */
        ctx->negotiatedInfo.isSniStateOK = false;
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15231, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "server did not set sni callback, but continue handshake", 0, 0, 0, 0);
        return HITLS_SUCCESS;
    }

    /* Execute the product callback function */
    ret = ctx->globalConfig->sniDealCb(ctx, &alert, ctx->globalConfig->sniArg);
    switch (ret) {
        case HITLS_ACCEPT_SNI_ERR_OK:
            ctx->negotiatedInfo.isSniStateOK = true;
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15232, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "server accept server_name from client hello msg ", 0, 0, 0, 0);
            break;
        case HITLS_ACCEPT_SNI_ERR_NOACK:
            ctx->negotiatedInfo.isSniStateOK = false;
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15233, BSL_LOG_LEVEL_WARN, BSL_LOG_BINLOG_TYPE_RUN,
                "server did not accept server_name from client hello msg, but continue handshake", 0, 0, 0, 0);
            break;
        default: // HITLS_ACCEPT_SNI_ERR_ALERT_FATAL and others
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15234, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "server did not accept server_name from client hello msg, stop handshake",
                0, 0, 0, 0);
            ctx->negotiatedInfo.isSniStateOK = false;
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, (ALERT_Description)alert);
            return  HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME;
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SNI */

#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
static int32_t ServerDealRecordSizeLimit(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    ctx->negotiatedInfo.recordSizeLimit = 0;
    ctx->negotiatedInfo.peerRecordSizeLimit = 0;
    if (clientHello->extension.flag.haveRecordSizeLimit && ctx->config.tlsConfig.recordSizeLimit != 0) {
        uint16_t upperBound =
            (IS_TLS13_FAMILY_VERSION(GET_VERSION_FROM_CTX(ctx)) ? REC_MAX_PLAIN_LENGTH + 1 : REC_MAX_PLAIN_LENGTH);
        if (clientHello->extension.content.recordSizeLimit < 64u) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_INVALID_RECORD_SIZE_LIMIT);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16245, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "The value of record size limit is invalid.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_INVALID_RECORD_SIZE_LIMIT;
        }
        ctx->negotiatedInfo.recordSizeLimit = (ctx->config.tlsConfig.recordSizeLimit <= upperBound) ?
            ctx->config.tlsConfig.recordSizeLimit : upperBound;
        ctx->negotiatedInfo.peerRecordSizeLimit = (clientHello->extension.content.recordSizeLimit <= upperBound) ?
            clientHello->extension.content.recordSizeLimit : upperBound;
    }
    return REC_RecOutBufReSet(ctx);
}
#endif

#if defined(HITLS_TLS_FEATURE_ETM) && \
    (defined(HITLS_TLS_PROTO_TLS_BASIC) || defined(HITLS_TLS_PROTO_DTLS12))
static int32_t ServerCheckEncryptThenMac(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    bool haveEncryptThenMac = clientHello->extension.flag.haveEncryptThenMac;
    bool newEncryptThenMac = ctx->config.tlsConfig.isEncryptThenMac &&
        !IS_TLS13_FAMILY_CTX(ctx) && haveEncryptThenMac;
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    bool oldEncryptThenMac = ctx->negotiatedInfo.isEncryptThenMac;
    /* Renegotiation cannot be downgraded from EncryptThenMac to MacThenEncrypt */
    if (ctx->negotiatedInfo.isRenegotiation && oldEncryptThenMac && !newEncryptThenMac &&
        ctx->negotiatedInfo.cipherSuiteInfo.cipherType == HITLS_CBC_CIPHER) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ENCRYPT_THEN_MAC_ERR);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15919, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "regotiation should not change encrypt then mac to mac then encrypt.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_ENCRYPT_THEN_MAC_ERR;
    }
#endif
    /* Keep the negotiated ETM capability across renegotiation to a non-CBC suite. */
    if (newEncryptThenMac && ctx->negotiatedInfo.cipherSuiteInfo.cipherType == HITLS_CBC_CIPHER) {
        ctx->negotiatedInfo.isEncryptThenMac = true;
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_ETM && (HITLS_TLS_PROTO_TLS_BASIC || HITLS_TLS_PROTO_DTLS12) */

static int32_t ProcessClientHelloExt(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, bool isNeedSendHrr)
{
    (void)ctx;
    (void)clientHello;
    (void)isNeedSendHrr;
    int32_t ret = HITLS_SUCCESS;
    ret = HS_CheckReceivedExtension(
        ctx, CLIENT_HELLO, clientHello->extensionTypeMask, HS_EX_TYPE_TLS_ALLOWED_OF_CLIENT_HELLO);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_DTLS_CID
    ret = DTLS_CID_ProcessClientHello(ctx, clientHello->extension.flag.haveConnectionId,
        clientHello->extension.content.connectionId, clientHello->extension.content.connectionIdLen, isNeedSendHrr);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_DTLS_CID */
#ifdef HITLS_TLS_FEATURE_ALPN
    if (clientHello->extension.flag.haveAlpn && !isNeedSendHrr && ctx->state == CM_STATE_HANDSHAKING) {
        ret = ServerSelectAlpnProtocol(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17049, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ServerSelectAlpnProtocol fail", 0, 0, 0, 0);
            /* Logs have been recorded internally */
            return ret;
        }
    }
#endif /* HITLS_TLS_FEATURE_ALPN */
#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
    if (!isNeedSendHrr) {
        ret = ServerDealRecordSizeLimit(ctx, clientHello);
    }
#endif /* HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT */
    return ret;
}

#ifdef HITLS_TLS_FEATURE_SESSION
/* Validate the session ID ctx. */
bool ServerCmpSessionIdCtx(TLS_Ctx *ctx, HITLS_Session *sess)
{
#ifdef HITLS_TLS_FEATURE_SESSION_ID
    uint8_t sessionIdCtx[HITLS_SESSION_ID_CTX_MAX_SIZE];
    uint32_t sessionIdCtxSize = HITLS_SESSION_ID_CTX_MAX_SIZE;

    if (HITLS_SESS_GetSessionIdCtx(sess, sessionIdCtx, &sessionIdCtxSize) != HITLS_SUCCESS) {
        return false;
    }

    /* The session ID ctx length is not equal to configured value. */
    if (sessionIdCtxSize != ctx->config.tlsConfig.sessionIdCtxSize) {
        return false;
    }

    /* The session ID ctx is not equal to configured value. */
    if (sessionIdCtxSize != 0 && memcmp(sessionIdCtx, ctx->config.tlsConfig.sessionIdCtx, sessionIdCtxSize) != 0) {
        return false;
    }
#endif /* HITLS_TLS_FEATURE_SESSION_ID */
    (void)ctx;
    (void)sess;
    return true;
}
#endif /* HITLS_TLS_FEATURE_SESSION */

#if defined(HITLS_TLS_PROTO_TLS_BASIC) || defined(HITLS_TLS_PROTO_DTLS12)
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
static void CheckRenegotiate(TLS_Ctx *ctx)
{
    /* For the server, sending a Hello Request message is not considered as renegotiation. The server enters the
     * renegotiation state only after receiving a Hello message from the client. A non-zero version number
     * indicates that a handshake has been performed, in which case, the client hello process enters the
     * renegotiation state again. */
    if (ctx->negotiatedInfo.version != 0u) {
        ctx->negotiatedInfo.isRenegotiation = true;  // enters the renegotiation state.
    }
}
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */
#ifdef HITLS_TLS_FEATURE_SESSION
#ifdef HITLS_TLS_FEATURE_ALPN
static int32_t DealResumeAlpnEx(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    if (clientHello->extension.flag.haveAlpn && ctx->state == CM_STATE_HANDSHAKING) {
        return ServerSelectAlpnProtocol(ctx, clientHello);
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_ALPN */
#ifdef HITLS_TLS_FEATURE_SNI
static int32_t DealResumeServerName(TLS_Ctx *ctx, const ClientHelloMsg *clientHello,
    uint32_t serverNameSize, uint8_t *serverName)
{
    /* Continue processing only when the TLS protocol version <=TLS1.2 */
    if (ctx->negotiatedInfo.version >= HITLS_VERSION_TLS13 && ctx->negotiatedInfo.version != HITLS_VERSION_DTLS12) {
        return HITLS_SUCCESS;
    }
    if (ctx->globalConfig != NULL && ctx->globalConfig->sniDealCb == NULL && serverNameSize == 0) {
        ctx->negotiatedInfo.isSniStateOK = false;
        return HITLS_SUCCESS;
    }

    if (serverName != NULL && serverNameSize != 0 && clientHello->extension.flag.haveServerName == false) {
        BSL_LOG_BINLOG_VARLEN(BINLOG_ID16119, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "during session resumption, session server name is [%s]", (char *)serverName);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16120, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "There is no server name in client hello msg.", 0, 0, 0, 0);
        ctx->negotiatedInfo.isSniStateOK = false;
        return  HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME;
    }

    /* Compare the extended value of client hello server_name and the value of server_name in the session during session
     * resumption */
    if (clientHello->extension.content.serverNameSize != serverNameSize ||
        SNI_StrcaseCmp((char *)clientHello->extension.content.serverName, (char *)serverName) != 0) {
        BSL_LOG_BINLOG_VARLEN(BINLOG_ID15235,
            BSL_LOG_LEVEL_ERR,
            BSL_LOG_BINLOG_TYPE_RUN,
            "during session resume ,session servername is [%s]",
            (char *)serverName);
        BSL_LOG_BINLOG_VARLEN(BINLOG_ID15254, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "server did not accept server_name [%s] from client hello msg",
            (char *)clientHello->extension.content.serverName);
        ctx->negotiatedInfo.isSniStateOK = false;
        return  HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME;
    }

    /* Execute the product callback function */
    if (ctx->globalConfig != NULL && ctx->globalConfig->sniDealCb != NULL && serverNameSize != 0) {
        int alert = ALERT_UNRECOGNIZED_NAME;
        int32_t ret = ctx->globalConfig->sniDealCb(ctx, &alert, ctx->globalConfig->sniArg);
        ctx->negotiatedInfo.isSniStateOK = false;
        switch (ret) {
            case HITLS_ACCEPT_SNI_ERR_OK:
                break;
            case HITLS_ACCEPT_SNI_ERR_NOACK:
                return HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME;
            default:
                ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, (ALERT_Description)alert);
                return HITLS_MSG_HANDLE_SNI_UNRECOGNIZED_NAME;
        }
    }

    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15236, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "during session resume, server accept server_name [%s] from client hello msg.", (char *)serverName, 0, 0, 0);

    return HITLS_SUCCESS;
}

static int32_t ServerCheckResumeSni(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, HITLS_Session **sess)
{
    if (*sess == NULL) {
        return HITLS_SUCCESS;
    }
    int32_t ret = HITLS_SUCCESS;
    uint8_t *serverName = NULL;
    uint32_t serverNameSize = 0;

    SESS_GetHostName(*sess, &serverNameSize, &serverName);

    /* During session recovery, the server processes the server_name extension in the ClientHello */
    ret = DealResumeServerName(ctx, clientHello, serverNameSize, serverName);
    if (ret != HITLS_SUCCESS) {
        HITLS_SESS_Free(*sess);
        *sess = NULL;
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SNI */

int32_t ServerCheckResumeCipherSuite(const ClientHelloMsg *clientHello, uint16_t cipherSuite)
{
    for (uint16_t i = 0u; i < clientHello->cipherSuitesSize; i++) {
        if (cipherSuite == clientHello->cipherSuites[i]) {
            return HITLS_SUCCESS;
        }
    }

    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15237, BSL_LOG_LEVEL_DEBUG, BSL_LOG_BINLOG_TYPE_RUN,
        "Client's cipher suites do not match resume cipher suite.", 0, 0, 0, 0);
    return HITLS_MSG_HANDLE_ILLEGAL_CIPHER_SUITE;
}

static int32_t ServerCheckResumeParam(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret = HITLS_SUCCESS;
    uint16_t version = 0;
    uint16_t cipherSuite = 0;
    HITLS_Session *sess = ctx->session;
    HITLS_SESS_GetProtocolVersion(sess, &version);
    HITLS_SESS_GetCipherSuite(sess, &cipherSuite);

    if (ServerCmpSessionIdCtx(ctx, sess) != true) {
        HITLS_SESS_Free(ctx->session);
        ctx->session = NULL;
        ctx->negotiatedInfo.isResume = false;
        return HITLS_SUCCESS;
    }

    if (ctx->negotiatedInfo.version != version) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15887, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Resuming Sessions: version is inconsistent.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
        return HITLS_MSG_HANDLE_ILLEGAL_VERSION;
    }

    ctx->peerInfo.verifyResult = SESS_GetVerifyResult(sess);
    ret = ServerCheckResumeCipherSuite(clientHello, cipherSuite);
    if (ret != HITLS_SUCCESS) {
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
        return ret;
    }

    ret = CFG_GetCipherSuiteInfo(cipherSuite, &ctx->negotiatedInfo.cipherSuiteInfo);
    if (ret != HITLS_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17050, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "GetCipherSuiteInfo fail", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_ETM
    /* Select the encryption mode (EncryptThenMac/MacThenEncrypt) */
    ret = ServerCheckEncryptThenMac(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_ETM */
#ifdef HITLS_TLS_FEATURE_ALPN
    /* During session resumption, the server processes the ALPN extension in the ClientHello message */
    ret = DealResumeAlpnEx(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_ALPN */
#ifdef HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT
    /* record_size_limit is not stored in the session, so it is negotiated again during session resumption */
    ret = ServerDealRecordSizeLimit(ctx, clientHello);
#endif /* HITLS_TLS_FEATURE_RECORD_SIZE_LIMIT */
    return ret;
}

/*
    rfc7627 5.3
    If a server receives a ClientHello for an abbreviated handshake
offering to resume a known previous session, it behaves as follows:
----------------------------------------------------------------------------------------------------------------
| original session | abbreviated handshake  |                     Server behavior                               |
| :-------------: | :--------------------: | :-----------------------------------------------------------------:|
|      true       |          true          |   agree resume (force, prefer) / full handshake no ems (forbid)    |
|      true       |         false          |                     abort handshake                                |
|      false      |          true          |   full handshake ems (force, prefer)/full handshake no ems (forbid)|
|      false      |         false          |   abort handshake (force) / agree resume (prefer, forbid)          |
*/
static int32_t ResumeCheckExtendedMasterScret(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, HITLS_Session **sess)
{
    if (*sess == NULL) {
        return HITLS_SUCCESS;
    }
    (void)clientHello;
    bool haveExtMasterSecret = false;
    HITLS_SESS_GetHaveExtMasterSecret(*sess, &haveExtMasterSecret);
    if (haveExtMasterSecret) {
        if (!clientHello->extension.flag.haveExtendedMasterSecret) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17051, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ExtendedMasterSecret err", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
            return HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET;
        }
        ctx->negotiatedInfo.isExtendedMasterSecret = ctx->config.tlsConfig.emsMode != HITLS_EMS_MODE_FORBID;
        if (ctx->config.tlsConfig.emsMode == HITLS_EMS_MODE_FORBID) {
            HITLS_SESS_Free(*sess);
            *sess = NULL;
        }
    } else {
        if (clientHello->extension.flag.haveExtendedMasterSecret) {
            HITLS_SESS_Free(*sess);
            *sess = NULL;
        } else if (ctx->config.tlsConfig.emsMode == HITLS_EMS_MODE_FORCE) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17052, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ExtendedMasterSecret err: EMS required but not received", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
            return HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET;
        }
        ctx->negotiatedInfo.isExtendedMasterSecret = ctx->config.tlsConfig.emsMode != HITLS_EMS_MODE_FORBID ?
                                                        clientHello->extension.flag.haveExtendedMasterSecret :
                                                        false;
    }
#ifdef HITLS_TLS_FEATURE_SNI
    return ServerCheckResumeSni(ctx, clientHello, sess);
#else
    return HITLS_SUCCESS;
#endif /* HITLS_TLS_FEATURE_SNI */
}
#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
static int32_t ServerCheckResumeTicket(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    TLS_SessionMgr *sessMgr = ctx->globalConfig->sessMgr;
    HITLS_Session *sess = NULL;
    uint8_t *ticketBuf = clientHello->extension.content.ticket;
    uint32_t ticketBufSize = clientHello->extension.content.ticketSize;
    bool isTicketExpect = false;
    int32_t ret = SESSMGR_DecryptSessionTicket(LIBCTX_FROM_CTX(ctx), ATTRIBUTE_FROM_CTX(ctx),
        sessMgr, &sess, ticketBuf, ticketBufSize, &isTicketExpect);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16045, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "SESSMGR_DecryptSessionTicket return fail when process client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }
    ctx->negotiatedInfo.isTicket = isTicketExpect;
    ret = ResumeCheckExtendedMasterScret(ctx, clientHello, &sess);
    if (ret != HITLS_SUCCESS) {
        HITLS_SESS_Free(sess);
        sess = NULL;
        return ret;
    }
    if (sess != NULL) {
        /* Check whether the session is valid */
        if (SESS_CheckValidity(sess, (uint64_t)BSL_SAL_CurrentSysTimeGet()) == false) {
            /* If the session is invalid, a message is returned and the session is not resume. The complete connection
             * is established */
            ctx->negotiatedInfo.isTicket = true;
            HITLS_SESS_Free(sess);
            return HITLS_SUCCESS;
        }
        HITLS_SESS_Free(ctx->session);
        ctx->session = sess;
        ctx->negotiatedInfo.isResume = true;
        /* If the session is resumed and the session ID of the clientHello is not empty, the session ID needs to be
         * filled in the serverHello and returned */
        HITLS_SESS_SetSessionId(ctx->session, clientHello->sessionId, clientHello->sessionIdSize);
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION_TICKET */
/* Check whether the resume function is supported */
static int32_t ServerCheckResume(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    ctx->negotiatedInfo.isResume = false;
    ctx->negotiatedInfo.isTicket = false;
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    /* If session resumption is not allowed in the renegotiation state, return */
    if (ctx->negotiatedInfo.isRenegotiation && !ctx->config.tlsConfig.isResumptionOnRenego) {
        return HITLS_SUCCESS;
    }
#endif
    /* Create a null session handle */
    HITLS_Session *sess = NULL;
    uint32_t ticketBufSize = clientHello->extension.content.ticketSize;
    bool supportTicket = IsTicketSupport(ctx);
    /* rfc5077 3.4 If a ticket is presented by the client, the server
    MUST NOT attempt to use the Session ID in the ClientHello for stateful
    session resumption. */
    if (ticketBufSize == 0u) {
        if (supportTicket && clientHello->extension.flag.haveTicket) {
            ctx->negotiatedInfo.isTicket = true;
        }
#ifdef HITLS_TLS_FEATURE_SESSION_ID
        /* Session storage can be enabled without Session ID resumption. */
        sess = SESSMGR_Find(ctx, clientHello->sessionId, clientHello->sessionIdSize);
#endif

        int32_t ret = ResumeCheckExtendedMasterScret(ctx, clientHello, &sess);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17053, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ResumeCheckExtendedMasterScret fail", 0, 0, 0, 0);
            HITLS_SESS_Free(sess);
            sess = NULL;
            return ret;
        }
        if (sess != NULL) {
            /* Update session handle information */
            HITLS_SESS_Free(ctx->session);
            ctx->session = sess; // has ensured that it will not fail
            sess = NULL;
            ctx->negotiatedInfo.isResume = true;
        }
        return HITLS_SUCCESS;
    }
#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
    if (supportTicket) {
        return ServerCheckResumeTicket(ctx, clientHello);
    }
#endif /* HITLS_TLS_FEATURE_SESSION_TICKET */
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION */
static int32_t ServerCheckRenegoInfoDuringFirstHandshake(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* If the peer does not support security renegotiation, the system returns */
    if (!clientHello->haveEmptyRenegoScsvCipher && !clientHello->extension.flag.haveSecRenego) {
        if (!IS_TLS13_FAMILY_CTX(ctx) && ctx->config.tlsConfig.forbidLegacyClientRenegotiate) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17412, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "Legacy Client Renegotiate is not allowed.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_RENEGOTIATION_FAIL);
            return HITLS_MSG_HANDLE_RENEGOTIATION_FAIL;
        }
        return HITLS_SUCCESS;
    }

    /* For the first handshake, if the security renegotiation information is not empty, a failure message is returned */
    if (clientHello->extension.content.secRenegoInfoSize != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_RENEGOTIATION_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15889, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "secRenegoInfoSize should be 0 in server initial handhsake.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_RENEGOTIATION_FAIL;
    }

    /* Setting the Support for Security Renegotiation */
    ctx->negotiatedInfo.isSecureRenegotiation = true;
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
static int32_t ServerCheckRenegoInfoDuringRenegotiation(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* If the renegotiation status contains the SCSV cipher suite, a failure message is returned */
    if (clientHello->haveEmptyRenegoScsvCipher) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_RENEGOTIATION_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15890, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "SCSV cipher should not be in server secure renegotiation.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_RENEGOTIATION_FAIL;
    }

    /* Verify the security renegotiation information */
    if (clientHello->extension.content.secRenegoInfoSize != ctx->negotiatedInfo.clientVerifyDataSize) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_RENEGOTIATION_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15891, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "secRenegoInfoSize verify failed during server renegotiation.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_RENEGOTIATION_FAIL;
    }
    if (memcmp(clientHello->extension.content.secRenegoInfo, ctx->negotiatedInfo.clientVerifyData,
        ctx->negotiatedInfo.clientVerifyDataSize) != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_RENEGOTIATION_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15892, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "secRenegoInfo verify failed during server renegotiation.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_RENEGOTIATION_FAIL;
    }

    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */
static int32_t ServerCheckAndProcessRenegoInfo(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* Not in the renegotiation state */
    if (!ctx->negotiatedInfo.isRenegotiation) {
        return ServerCheckRenegoInfoDuringFirstHandshake(ctx, clientHello);
    }
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    /* in the renegotiation state */
    return ServerCheckRenegoInfoDuringRenegotiation(ctx, clientHello);
#else
    return HITLS_SUCCESS;
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */
}

static int32_t ServerSelectCipherSuiteInfo(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret = ServerSelectCipherSuite(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15239, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "server select cipher suite fail.", 0, 0, 0, 0);
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_ETM
    /* Select the encryption mode (EncryptThenMac/MacThenEncrypt) */
    ret = ServerCheckEncryptThenMac(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_ETM */

    return HITLS_SUCCESS;
}

static int32_t ServerProcessClientHelloExt(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
#ifdef HITLS_TLS_FEATURE_EXTENDED_MASTER_SECRET
    int32_t ret = HITLS_SUCCESS;
    (void)ret;
    (void)clientHello;
    (void)ctx;
    /* Sets the extended master key flag */
    if (ctx->config.tlsConfig.emsMode == HITLS_EMS_MODE_FORCE &&
        !clientHello->extension.flag.haveExtendedMasterSecret) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16196, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "The peer does not support the extended master key.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_INVALID_EXTENDED_MASTER_SECRET;
    }
    if (ctx->config.tlsConfig.emsMode != HITLS_EMS_MODE_FORBID) {
        ctx->negotiatedInfo.isExtendedMasterSecret = clientHello->extension.flag.haveExtendedMasterSecret;
    } else {
        ctx->negotiatedInfo.isExtendedMasterSecret = false;
    }
#endif
    return ProcessClientHelloExt(ctx, clientHello, false);
}

static int32_t ServerCheckVersionDowngrade(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    if (!clientHello->haveFallBackScsvCipher) {
        return HITLS_SUCCESS;
    }
    if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
        !IS_SUPPORT_TLCP(ctx->config.tlsConfig.originVersionMask)) {
        if (ctx->negotiatedInfo.version > ctx->config.tlsConfig.maxVersion) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15339, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "dtls server supports a higher protocol version.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INAPPROPRIATE_FALLBACK);
            return HITLS_MSG_HANDLE_ERR_INAPPROPRIATE_FALLBACK;
        }
        return HITLS_SUCCESS;
    }

    if (ctx->negotiatedInfo.version < ctx->config.tlsConfig.maxVersion) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15335, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "server supports a higher protocol version.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INAPPROPRIATE_FALLBACK);
        return HITLS_MSG_HANDLE_ERR_INAPPROPRIATE_FALLBACK;
    }

    return HITLS_SUCCESS;
}

// Check client Hello messages
static int32_t ServerCheckAndProcessClientHello(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* Obtain the server information */
    HS_Ctx *hsCtx = (HS_Ctx *)ctx->hsCtx;

    /* Negotiated version */
    int32_t ret = ServerSelectNegoVersion(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15238, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "server select negotiated version fail.", 0, 0, 0, 0);
        return ret;
    }

    ret = ServerCheckVersionDowngrade(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* Copy random numbers */
    memcpy(hsCtx->clientRandom, clientHello->randomValue, HS_RANDOM_SIZE);
    ret = ServerCheckAndProcessRenegoInfo(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_SESSION
    ret = ServerCheckResume(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    if (ctx->negotiatedInfo.isResume) {
        return ServerCheckResumeParam(ctx, clientHello);
    }
#endif /* HITLS_TLS_FEATURE_SESSION */
#ifdef HITLS_TLS_FEATURE_SNI
    /* The message contains a server_name extension with the length greater than 0 */
    ret = ServerDealServerName(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_SNI */
    return ret;
}

#ifdef HITLS_TLS_FEATURE_CERT_CB
int32_t ProcessCertCallback(TLS_Ctx *ctx)
{
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (mgrCtx == NULL) {
        return HITLS_SUCCESS;
    }
    HITLS_CertCb certCb = mgrCtx->certCb;
    void *certCbArg = mgrCtx->certCbArg;
    if (certCb != NULL) {
        /* Call the certificate callback function */
        int32_t ret = certCb(ctx, certCbArg);
        if (ret == HITLS_CERT_CALLBACK_RETRY) {
            BSL_ERR_PUSH_ERROR(HITLS_CALLBACK_CERT_RETRY);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15243, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "certCb suspend when process client hello.", 0, 0, 0, 0);
                ctx->rwstate = HITLS_X509_LOOKUP;
            return HITLS_CALLBACK_CERT_RETRY;
        } else if (ret != HITLS_CERT_CALLBACK_SUCCESS) {
            BSL_ERR_PUSH_ERROR(HITLS_CALLBACK_CERT_ERROR);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15243, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "certCb fail when process client hello.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
            return HITLS_CALLBACK_CERT_ERROR;
        }
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_CB */

static int32_t ServerPostProcessClientHello(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret;
#ifdef HITLS_TLS_FEATURE_CERT_CB
    ret = ProcessCertCallback(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

#endif /* HITLS_TLS_FEATURE_CERT_CB */
    ret = ServerSelectCipherSuiteInfo(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_STATUS_REQUEST
    /* The certificate chain is now selected (ProcessCertCallback and the
     * cipher-suite-driven certificate selection have both run). Fetch the EE
     * OCSP response from the per-certificate callback so the ServerHello
     * acknowledgment and the CertificateStatus packing reuse the same response. */
    ret = ServerFetchStaplingEeResp(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif
    return ServerProcessClientHelloExt(ctx, clientHello);
}
#endif /* HITLS_TLS_PROTO_TLS_BASIC || HITLS_TLS_PROTO_DTLS12 */

#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
static int32_t ClientHelloCbCheck(TLS_Ctx *ctx)
{
    int32_t ret;
    int32_t alert = ALERT_INTERNAL_ERROR;
    const TLS_Config *tlsConfig = ctx->globalConfig;
    if (tlsConfig != NULL && tlsConfig->clientHelloCb != NULL) {
        ret = tlsConfig->clientHelloCb(ctx, &alert, tlsConfig->clientHelloCbArg);
        if (ret == HITLS_CLIENT_HELLO_RETRY) {
            BSL_ERR_PUSH_ERROR(HITLS_CALLBACK_CLIENT_HELLO_RETRY);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15239, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ClientHello callback error.", 0, 0, 0, 0);
            ctx->rwstate = HITLS_CLIENT_HELLO_CB;
            return HITLS_CALLBACK_CLIENT_HELLO_RETRY;
        } else if (ret != HITLS_CLIENT_HELLO_SUCCESS) {
            BSL_ERR_PUSH_ERROR(HITLS_CALLBACK_CLIENT_HELLO_ERROR);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15240, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "The result of ClientHello callback is %d, and the reason is %d.", ret, alert, 0, 0);
            if (alert >= ALERT_CLOSE_NOTIFY && alert <= ALERT_UNKNOWN) {
                ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, alert);
            }
            return HITLS_CALLBACK_CLIENT_HELLO_ERROR;
        }
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CLIENT_HELLO_CB */

#if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP)
static int32_t PrepareDtlsCookie(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    int32_t ret;
    uint8_t cookie[TLS_HS_MAX_COOKIE_SIZE] = {0};
    uint32_t cookieSize = TLS_HS_MAX_COOKIE_SIZE;
    ret = HS_CalcCookie(ctx, clientHello, cookie, &cookieSize);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15241, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "calc cookie fail when process client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }
    BSL_SAL_FREE(ctx->negotiatedInfo.cookie); // Releasing the Old Cookie
    ctx->negotiatedInfo.cookie = (uint8_t *)BSL_SAL_Dump(cookie, cookieSize);
    if (ctx->negotiatedInfo.cookie == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15242, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "malloc cookie fail when process client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MEMALLOC_FAIL;
    }
    ctx->negotiatedInfo.cookieSize = (uint32_t)cookieSize;
    return HITLS_SUCCESS;
}

int32_t DtlsServerCheckAndProcessCookie(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, bool *isCookieValid)
{
    int32_t ret = HS_CheckCookie(ctx, clientHello, isCookieValid);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15243, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "HS_CheckCookie fail when process client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }
    /* If the cookie fails to be verified, send a hello verify request */
    if (!*isCookieValid) {
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
        /* During DTLS renegotiation, if the cookie verification fails, an alert message is sent.
            If the cookie is empty, the hello verify request is sent */
        if ((clientHello->cookieLen != 0u) && (ctx->negotiatedInfo.isRenegotiation)) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_VERIFY_COOKIE_ERR);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15911, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "client hello cookie verify fail during renegotiation.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
            return HITLS_MSG_VERIFY_COOKIE_ERR;
        }
#endif
        ret = PrepareDtlsCookie(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_PROTO_DTLS12 && HITLS_BSL_UIO_UDP */

#if defined(HITLS_TLS_PROTO_TLS_BASIC) || defined(HITLS_TLS_PROTO_DTLS12)
/* Unified server client hello messages processing function of both TLS and DTLS */
int32_t ServerRecvClientHelloProcess(TLS_Ctx *ctx, const HS_Msg *msg, bool isNeedClientHelloCb)
{
    (void)isNeedClientHelloCb;
    int32_t ret;
    const ClientHelloMsg *clientHello = &msg->body.clientHello;
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    CheckRenegotiate(ctx);
#endif /* HITLS_TLS_FEATURE_RENEGOTIATION */
    if (ctx->hsCtx->readSubState == TLS_PROCESS_STATE_A) {
#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
        /* Perform the ClientHello callback. The pause handshake status is not considered */
        if (isNeedClientHelloCb) {
            ret = ClientHelloCbCheck(ctx);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
#endif /* HITLS_TLS_FEATURE_CLIENT_HELLO_CB */

        /* DTLS specific: The SCTP server does not process the cookie */
#if defined(HITLS_TLS_PROTO_DTLS12) && defined(HITLS_BSL_UIO_UDP)
        if (IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
            !BSL_UIO_GetUioChainTransportType(ctx->uio, BSL_UIO_SCTP)) {
            bool isCookieValid = false;
            ret = DtlsServerCheckAndProcessCookie(ctx, clientHello, &isCookieValid);
            if (ret == HITLS_SUCCESS && !isCookieValid) {
                return HS_ChangeState(ctx, TRY_SEND_HELLO_VERIFY_REQUEST);
            } else if (ret != HITLS_SUCCESS) {
                return ret;
            }
            ctx->hsCtx->isListenAccepted = false;
        }
#endif /* HITLS_TLS_PROTO_DTLS12 && HITLS_BSL_UIO_UDP */

        /* Process the client Hello message */
        ret = ServerCheckAndProcessClientHello(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID15244, "server process clientHello fail");
        }
        if (!ctx->negotiatedInfo.isResume) {
            ctx->hsCtx->readSubState = TLS_PROCESS_STATE_B;
        }
    }
    if (ctx->hsCtx->readSubState == TLS_PROCESS_STATE_B) {
        ret = ServerPostProcessClientHello(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID17056, "PostProcessClientHello fail");
        }
    }
#ifdef HITLS_TLS_FEATURE_RENEGOTIATION
    if (ctx->state == CM_STATE_RENEGOTIATION && !ctx->userRenego) {
        ctx->negotiatedInfo.isRenegotiation = true; /* Start renegotiation */
        ctx->negotiatedInfo.renegotiationNum++;
    }
#endif
    return HS_ChangeState(ctx, TRY_SEND_SERVER_HELLO);
}
#endif /* HITLS_TLS_PROTO_TLS_BASIC || HITLS_TLS_PROTO_DTLS12 */

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)

static uint32_t GetClientKeMode(const ExtensionContent *extension)
{
    uint32_t clientKeMode = 0;
    for (uint32_t i = 0; i < extension->keModesSize; i++) {
        /* Ignore the received keMode of other types */
        if (extension->keModes[i] == PSK_KE) {
            clientKeMode |= TLS13_KE_MODE_PSK_ONLY;
        } else if (extension->keModes[i] == PSK_DHE_KE) {
            clientKeMode |= TLS13_KE_MODE_PSK_WITH_DHE;
        }
    }
    return clientKeMode;
}

static bool CheckClientHelloKeyShareValid(const ClientHelloMsg *clientHello, uint16_t keyShareGroup)
{
    for (uint32_t i = 0; i < clientHello->extension.content.supportedGroupsSize; i++) {
        if (keyShareGroup == clientHello->extension.content.supportedGroups[i]) {
            return true;
        }
    }
    return false;
}

static int32_t ServerCheckKeyShare(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* Prerequisite. If the PSK is not negotiated or the PSK requires dhe, a handshake failure message needs to be
     * reported if the keyshare does not exist */
    if (clientHello->extension.flag.haveKeyShare == false || clientHello->extension.content.supportedGroupsSize == 0u ||
        ProcessEcdheCipherSuite(ctx, clientHello) != HITLS_SUCCESS) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16137, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "unable to negotiate a supported set of parameters.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_HANDSHAKE_FAILURE;
    }

    /* ProcessEcdheCipherSuite returns a success response. There must be a public group */
    KeyShareParam *keyShare = &ctx->hsCtx->kxCtx->keyExchParam.share;
    uint16_t selectGroup = keyShare->groups[0];
    KeyShare *cache = clientHello->extension.content.keyShare;
    /*  rfc8446 4.2.8 Otherwise, when sending the new ClientHello, the client MUST
        replace the original "key_share" extension with one containing only a
        new KeyShareEntry for the group indicated in the selected_group field
        of the triggering HelloRetryRequest. */
    if (ctx->hsCtx->haveHrr && ctx->hsCtx->isHrrKeyShare) {
        if (cache == NULL || cache->head.next != cache->head.prev || // parse must contain elements.
            BSL_LIST_ENTRY(cache->head.next, KeyShare, head)->group != selectGroup) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16164, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "hrr client hello key Share error.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP;
        }
    }
    return HITLS_SUCCESS;
}

static int32_t Tls13ServerProcessKeyShare(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, bool *isNeedSendHrr)
{
    /* Prerequisite. If the PSK is not negotiated or the PSK requires dhe, a handshake failure message needs to be
     * reported if the keyshare does not exist */
    int32_t ret = ServerCheckKeyShare(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    /* ServerCheckKeyShare returns a success response. There must be a public group */
    KeyShareParam *keyShare = &ctx->hsCtx->kxCtx->keyExchParam.share;
    uint16_t selectGroup = keyShare->groups[0];
    ListHead *node = NULL;
    ListHead *tmpNode = NULL;
    KeyShare *cur = NULL;
    KeyShare *cache = clientHello->extension.content.keyShare;
    if (cache == NULL) {
        /* According to section 4.2.8 in RFC8446, if the client requests HelloRetryRequest, keyShare can be empty */
        *isNeedSendHrr = true;
        ctx->hsCtx->isHrrKeyShare = true;
        return HITLS_SUCCESS;
    }

    LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(cache->head)) {
        cur = BSL_LIST_ENTRY(node, KeyShare, head);
        /*  rfc8446 4.2.8 Clients MUST NOT offer any KeyShareEntry values
            for groups not listed in the client's "supported_groups" extension.
            Servers MAY check for violations of these rules and abort the
            handshake with an "illegal_parameter" alert if one is violated. */
        if (!CheckClientHelloKeyShareValid(clientHello, cur->group)) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP);
            return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP, BINLOG_ID16138,
                "The group in the keyshare does not exist in the support group extension.", ALERT_ILLEGAL_PARAMETER);
        }
    }

    LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(cache->head)) {
        cur = BSL_LIST_ENTRY(node, KeyShare, head);
        if (cur->group != selectGroup) {
            continue;
        }

        *isNeedSendHrr = false;
        /* Obtain the peer public key */
        ctx->hsCtx->kxCtx->pubKeyLen = cur->keyExchangeSize;
        if (HS_GetCryptLength(ctx, HITLS_CRYPT_INFO_CMD_GET_PUBLIC_KEY_LEN, keyShare->groups[0]) !=
            ctx->hsCtx->kxCtx->pubKeyLen) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP);
            return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_ILLEGAL_SELECTED_GROUP, BINLOG_ID16189,
                "invalid keyShare length.", ALERT_ILLEGAL_PARAMETER);
        }
        BSL_SAL_FREE(ctx->hsCtx->kxCtx->peerPubkey);
        ctx->hsCtx->kxCtx->peerPubkey = BSL_SAL_Dump(cur->keyExchange, cur->keyExchangeSize);
        if (ctx->hsCtx->kxCtx->peerPubkey == NULL) {
            BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15245, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "malloc peerPubkey fail when process client key share.", 0, 0, 0, 0);
            return HITLS_MEMALLOC_FAIL;
        }

        ctx->negotiatedInfo.negotiatedGroup = selectGroup;
        return HITLS_SUCCESS;
    }

    /* If the server selects a group that does not exist in the keyshare, the server needs to send a hello retry request
     */
    *isNeedSendHrr = true;
    ctx->hsCtx->isHrrKeyShare = true;
    return HITLS_SUCCESS;
}
#if defined(HITLS_TLS_FEATURE_SESSION_TICKET) || defined(HITLS_TLS_FEATURE_PSK)

static int32_t GetPskFromSession(TLS_Ctx *ctx, HITLS_Session *pskSession, uint8_t *psk, uint32_t pskLen,
    uint32_t *usedLen)
{
    /* The session is available and the PSK is obtained */
    uint32_t tmpLen = pskLen;
    int32_t ret = HITLS_SESS_GetMasterKey(pskSession, psk, &tmpLen);
    if (ret != HITLS_SUCCESS) {
        /* An internal error occurs and cannot be continued. A failure message is returned and an alert message is sent
         */
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }

    *usedLen = tmpLen;
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_PSK
static int32_t PskFindSession(TLS_Ctx *ctx, const uint8_t *id, uint32_t idLen, HITLS_Session **pskSession)
{
    if (ctx->config.tlsConfig.pskFindSessionCb == NULL) {
        /* No callback is set */
        return HITLS_SUCCESS;
    }

    int32_t ret = ctx->config.tlsConfig.pskFindSessionCb(ctx, id, idLen, pskSession);
    if (ret != HITLS_PSK_FIND_SESSION_CB_SUCCESS) {
        /* Internal error, cannot continue */
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MSG_HANDLE_PSK_FIND_SESSION_FAIL;
    }
    return HITLS_SUCCESS;
}

static int32_t GetPskByIdentity(TLS_Ctx *ctx, const uint8_t *id, uint32_t idLen, uint8_t *psk, uint32_t *pskLen)
{
    if (ctx->config.tlsConfig.pskServerCb == NULL) {
        *pskLen = 0;
        return HITLS_SUCCESS;
    }

    uint8_t *strId = BSL_SAL_Calloc(1u, idLen + 1);
    if (strId == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17056, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Calloc fail", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MEMALLOC_FAIL;
    }
    memcpy(strId, id, idLen);
    strId[idLen] = '\0';

    uint32_t usedLen = ctx->config.tlsConfig.pskServerCb(ctx, strId, psk, *pskLen);
    BSL_SAL_FREE(strId);
    if (usedLen > HS_PSK_MAX_LEN) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17057, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "usedLen err", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MSG_HANDLE_ILLEGAL_PSK_LEN;
    }

    *pskLen = usedLen;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_PSK */

static int32_t Tls13ServerSetPskInfo(TLS_Ctx *ctx, uint8_t *psk, uint32_t pskLen, uint16_t index)
{
    PskInfo13 *pskInfo13 = &ctx->hsCtx->kxCtx->pskInfo13;
    BSL_SAL_ClearFree(pskInfo13->psk, pskInfo13->pskLen);
    pskInfo13->psk = BSL_SAL_Dump(psk, pskLen);
    if (pskInfo13->psk == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17058, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "Dump fail", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MEMALLOC_FAIL;
    }
    pskInfo13->pskLen = pskLen;
    pskInfo13->selectIndex = index;
    return HITLS_SUCCESS;
}

static bool IsPSKValid(TLS_Ctx *ctx, HITLS_Session *pskSession)
{
    uint16_t version, cipherSuite;
    uint16_t expectedVersion = ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 ?
        HITLS_VERSION_DTLS13 : HITLS_VERSION_TLS13;
    HITLS_SESS_GetProtocolVersion(pskSession, &version);
    if (version != expectedVersion) {
        return false;
    }

    HITLS_SESS_GetCipherSuite(pskSession, &cipherSuite);
    CipherSuiteInfo cipherInfo = {0};
    int32_t ret = CFG_GetCipherSuiteInfo(cipherSuite, &cipherInfo);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17059, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "GetCipherSuiteInfo fail", 0, 0, 0, 0);
        return false;
    }

    if (cipherInfo.hashAlg != ctx->negotiatedInfo.cipherSuiteInfo.hashAlg) {
        return false;
    }

#ifdef HITLS_TLS_MTC
    bool useMtc = false;
    (void)SESS_GetMtcMode(pskSession, &useMtc, NULL);
    if (useMtc && !ctx->config.tlsConfig.isMtcSupport) {
        return false;
    }
#endif

    return true;
}

#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
static int32_t TLS13ServerProcessTicket(TLS_Ctx *ctx, PreSharedKey *cur,
    uint8_t *psk, uint32_t *pskLen, bool rejectResume)
{
    const uint8_t *ticket = cur->identity;
    uint32_t ticketLen = cur->identitySize;
    bool isTicketExcept = 0;
    HITLS_Session *pskSession = NULL;

    int32_t ret = SESSMGR_DecryptSessionTicket(LIBCTX_FROM_CTX(ctx), ATTRIBUTE_FROM_CTX(ctx),
        ctx->globalConfig->sessMgr, &pskSession, ticket, ticketLen, &isTicketExcept);
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16048, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Decrypt Ticket fail when processing client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return ret;
    }

    /* Do not resume the session. TLS1.3 does not need to check isTicketExceptt */
    if (pskSession == NULL) {
        *pskLen = 0;
        return HITLS_SUCCESS;
    }

    /* RFC 9973 does not permit a resumption ticket alongside extension 33. */
#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
    if (rejectResume) {
        HITLS_SESS_Free(pskSession);
        return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_PSK_INVALID, BINLOG_ID15940,
            "RFC 9973 PSK list contains a resumption ticket", ALERT_ILLEGAL_PARAMETER);
    }
#else
    (void)rejectResume;
#endif

    /* Check whether the session is valid */
    if (!IsPSKValid(ctx, pskSession) ||
        !SESS_CheckValidity(pskSession, (uint64_t)BSL_SAL_CurrentSysTimeGet())) {
        /* Do not resume the session */
        *pskLen = 0;
        HITLS_SESS_Free(pskSession);
        return HITLS_SUCCESS;
    }

    if (ServerCmpSessionIdCtx(ctx, pskSession) != true) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16075, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "TLS1.3 Resuming Session: session id ctx is inconsistent.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
        HITLS_SESS_Free(pskSession);
        return HITLS_MSG_HANDLE_SESSION_ID_CTX_ILLEGAL;
    }

    ret = GetPskFromSession(ctx, pskSession, psk, *pskLen, pskLen);
    if (ret != HITLS_SUCCESS) {
        HITLS_SESS_Free(pskSession);
        return ret;
    }

    if (*pskLen == 0) {
        HITLS_SESS_Free(pskSession);
        return HITLS_SUCCESS;
    }

    HITLS_SESS_Free(ctx->session);
    ctx->session = pskSession;
    ctx->peerInfo.verifyResult = SESS_GetVerifyResult(pskSession);
    ctx->negotiatedInfo.isResume = true;
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_SESSION_TICKET */

static int32_t ServerFindPsk(TLS_Ctx *ctx, PreSharedKey *cur, uint8_t *psk, uint32_t *pskLen,
    bool certWithExternalPsk)
{
    int32_t ret = HITLS_SUCCESS;
    ctx->negotiatedInfo.isResume = false;
#ifndef HITLS_TLS_FEATURE_SESSION_TICKET
    (void)certWithExternalPsk;
#endif
#ifdef HITLS_TLS_FEATURE_PSK
    const uint8_t *identity = cur->identity;
    uint32_t identitySize = cur->identitySize;
    uint32_t pskSize = *pskLen;
    HITLS_Session *pskSession = NULL;
    ret = PskFindSession(ctx, identity, identitySize, &pskSession);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* TLS 1.3 processing */
    if (pskSession != NULL) {
        /* In TLS1.3, pskSession is transferred by the user. Check the corresponding version and cipher suite */
        if (IsPSKValid(ctx, pskSession) == false) {
            HITLS_SESS_Free(pskSession); /* Unsuitable sessions are released. */
            *pskLen = 0;
            return HITLS_SUCCESS;
        }

        ret = GetPskFromSession(ctx, pskSession, psk, pskSize, pskLen);
        HITLS_SESS_Free(pskSession); /* After the session is used, the session is released. */
        return ret;
    }

    /*
     * By default, the hash algorithm used by the pskSession cipher suite is SHA_256.
     * In this case, you only need to check whether the hash algorithm of the negotiated cipher suite is SHA_256.
     */
    if (ctx->negotiatedInfo.cipherSuiteInfo.hashAlg == HITLS_HASH_SHA_256) {
        ret = GetPskByIdentity(ctx, identity, identitySize, psk, &pskSize);
        if (ret != HITLS_SUCCESS) {
            /* An internal error occurs and the process cannot be continued. An error code is returned */
            return ret;
        }
        if (pskSize > 0u) {
            *pskLen = pskSize;
            return HITLS_SUCCESS;
        }
    }
#endif /* HITLS_TLS_FEATURE_PSK */
#ifdef HITLS_TLS_FEATURE_SESSION_TICKET
    /* Try to decrypt the ticket for session resumption */
    ret = TLS13ServerProcessTicket(ctx, cur, psk, pskLen, certWithExternalPsk);
#else
    if (ret == HITLS_SUCCESS && *pskLen != 0) {
        *pskLen = 0;
        return HITLS_SUCCESS;
    }
#endif
    return ret;
}

int32_t CompareBinder(TLS_Ctx *ctx, const PreSharedKey *pskNode, uint8_t *psk, uint32_t pskLen,
    uint32_t truncateHelloLen)
{
    int32_t ret;
    uint8_t *recvBinder = pskNode->binder;
    uint32_t recvBinderLen = pskNode->binderSize;
    HITLS_HashAlgo hashAlg = ctx->negotiatedInfo.cipherSuiteInfo.hashAlg;
    /* 1. Select the external or resumption binder label from the PSK lookup result. */
    bool isExternalPsk = !(ctx->negotiatedInfo.isResume);
    uint8_t computedBinder[HS_MAX_BINDER_SIZE] = {0};

    /* 2. Require the received binder length to match the negotiated cipher hash. */
    uint32_t binderLen = HS_GetBinderLen(NULL, &hashAlg);
    if (binderLen == 0 || binderLen != recvBinderLen || binderLen > HS_MAX_BINDER_SIZE) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17060, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "binderLen err", 0, 0, 0, 0);
        return HITLS_INTERNAL_EXCEPTION;
    }

    /* 3. Calculate the binder over the truncated ClientHello; the verifier includes the HRR transcript. */
    ret = VERIFY_CalcPskBinder(ctx, hashAlg, isExternalPsk, psk, pskLen, ctx->hsCtx->msgBuf, truncateHelloLen,
        computedBinder, binderLen);
    if (ret != HITLS_SUCCESS) {
        BSL_SAL_CleanseData(computedBinder, sizeof(computedBinder));
        return ret;
    }
    /* 4. Compare secret-derived bytes in constant time. ConstTimeMemcmp returns zero on mismatch. */
    ret = ConstTimeMemcmp(computedBinder, recvBinder, binderLen) == 0 ? HITLS_INTERNAL_EXCEPTION : HITLS_SUCCESS;
    BSL_SAL_CleanseData(computedBinder, sizeof(computedBinder));
    if (ret != HITLS_SUCCESS) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17061, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "memcmp fail, ret %d", ret, 0, 0, 0);
        return HITLS_INTERNAL_EXCEPTION;
    }
    return ret;
}

/* Prior to accepting PSK key establishment, the server MUST validate the corresponding binder value (see
Section 4.2.11.2 below). If this value is not present or does not validate, the server MUST abort the handshake. Servers
SHOULD NOT attempt to validate multiple binders; rather, they SHOULD select a single PSK and validate solely the binder
that corresponds to that PSK.
*/
static int32_t ServerSelectPskAndCheckBinder(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    bool certWithExternalPsk = clientHello->extension.flag.haveCertWithExternalPsk;
    int32_t ret = HITLS_SUCCESS;
    uint16_t index = 0;
    /* 1. Clear the previous selection, including one made before HRR. */
    PskInfo13 *pskInfo = &ctx->hsCtx->kxCtx->pskInfo13;
    BSL_SAL_ClearFree(pskInfo->psk, pskInfo->pskLen);
    pskInfo->psk = NULL;
    pskInfo->pskLen = 0;

    uint8_t psk[HS_PSK_MAX_LEN] = {0};

    ListHead *node = NULL;
    ListHead *tmpNode = NULL;
    PreSharedKey *cur = NULL;
    PreSharedKey *offeredPsks = clientHello->extension.content.preSharedKey;

    LIST_FOR_EACH_ITEM_SAFE(node, tmpNode, &(offeredPsks->pskNode))
    {
        uint32_t pskLen = HS_PSK_MAX_LEN;
        cur = BSL_LIST_ENTRY(node, PreSharedKey, pskNode);

        /* 2. Use one lookup path and the already-selected cipher hash for both PSK types. */
        ret = ServerFindPsk(ctx, cur, psk, &pskLen, clientHello->extension.flag.haveCertWithExternalPsk);
        if (ret != HITLS_SUCCESS) {
            BSL_SAL_CleanseData(psk, HS_PSK_MAX_LEN);
            return ret;
        }

        if (pskLen == 0) {
            index++;
            /* The corresponding psk cannot be found. Search for the next psk */
            continue;
        }
        /* 3. Store the selected PSK and verify its binder through the shared path. */
        ret = Tls13ServerSetPskInfo(ctx, psk, pskLen, index);
        if (ret != HITLS_SUCCESS) {
            BSL_SAL_CleanseData(psk, HS_PSK_MAX_LEN); /* Clear sensitive memory */
            return ret;
        }
        ret = CompareBinder(ctx, cur, psk, pskLen, clientHello->truncateHelloLen);
        BSL_SAL_CleanseData(psk, HS_PSK_MAX_LEN); /* Clear sensitive memory */
        if (ret != HITLS_SUCCESS) {
            /* RFC8446 Section 6.2:decrypt_error:  A handshake (not record layer) cryptographic
                operation failed, including being unable to correctly verify a
                signature or validate a Finished message or a PSK binder. */
            /* 4. RFC 9973 uses illegal_parameter; other PSK handshakes use decrypt_error. */
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL,
                                  certWithExternalPsk ? ALERT_ILLEGAL_PARAMETER : ALERT_DECRYPT_ERROR);
            return ret;
        }
        cur->isValid = true;
        break;
    }
    return ret;
}
#endif
static int32_t Tls13ServerSetSessionId(TLS_Ctx *ctx, const uint8_t *sessionId, uint32_t sessionIdSize)
{
    if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 || sessionIdSize == 0) {
        BSL_SAL_FREE(ctx->hsCtx->sessionId);
        ctx->hsCtx->sessionIdSize = 0;
        return HITLS_SUCCESS;
    }

    uint8_t *tmpSession = BSL_SAL_Dump(sessionId, sessionIdSize);
    if (tmpSession == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15248, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "malloc sessionId fail when process client hello.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_MEMALLOC_FAIL;
    }
    BSL_SAL_FREE(ctx->hsCtx->sessionId); // Clearing old memory
    ctx->hsCtx->sessionId = tmpSession;
    ctx->hsCtx->sessionIdSize = sessionIdSize;
    return HITLS_SUCCESS;
}

#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
/* Validate RFC 9973 requirements after the shared extension dependency checks. */
static int32_t Tls13ServerCheckCertWithExternalPsk(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    /* 1. Apply these checks only when the client sends extension 33. */
    if (!clientHello->extension.flag.haveCertWithExternalPsk) {
        return HITLS_SUCCESS;
    }

    /* 2. Require key_share and pre_shared_key (RFC 9973 Section 4).
     * The caller already checked key_share/supported_groups pairing and the PSK/modes dependency.
     * These presence checks also reject an absent DHE pair or a certificate-only offer.
     */
    if (!clientHello->extension.flag.haveKeyShare || !clientHello->extension.flag.havePreShareKey) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_MISSING_EXTENSION);
        return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_MISSING_EXTENSION, BINLOG_ID16139,
                                    "RFC 9973 ClientHello is missing a companion extension", ALERT_MISSING_EXTENSION);
    }

    /* 3. Extension 33 requires TLS 1.3 and must not accompany early_data (RFC 9973 Section 4). */
    if (clientHello->extension.flag.haveEarlyData) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);
        return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE, BINLOG_ID16139,
                                    "RFC 9973 extension used outside an initial TLS 1.3 handshake",
                                    ALERT_ILLEGAL_PARAMETER);
    }

    /* 4. Convert the ClientHello modes to internal bits and require psk_dhe_ke.
     * Certificate authentication with an external PSK also requires DHE (RFC 9973 Section 5.1).
     */
    if ((GetClientKeMode(&clientHello->extension.content) & TLS13_KE_MODE_PSK_WITH_DHE) == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);
        return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE, BINLOG_ID16139,
                                    "RFC 9973 ClientHello does not offer psk_dhe_ke", ALERT_ILLEGAL_PARAMETER);
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK */

static int32_t Tls13ServerCheckClientHelloExtension(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    do {
        /* If not containing a "pre_shared_key" extension, it MUST contain
        both a "signature_algorithms" extension and a "supported_groups"
        extension. */
        if ((!clientHello->extension.flag.havePreShareKey) && (!clientHello->extension.flag.haveSignatureAlgorithms ||
            !clientHello->extension.flag.haveSupportedGroups)) {
            break;
        }

        /* If containing a "supported_groups" extension, it MUST also contain
        a "key_share" extension, and vice versa. */
        if ((clientHello->extension.flag.haveSupportedGroups && !clientHello->extension.flag.haveKeyShare) ||
            (!clientHello->extension.flag.haveSupportedGroups && clientHello->extension.flag.haveKeyShare)) {
            break;
        }

        /* A client MUST provide a "psk_key_exchange_modes" extension if it
            offers a "pre_shared_key" extension. */
        if (clientHello->extension.flag.havePreShareKey && !clientHello->extension.flag.havePskExMode) {
            break;
        }

#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
        /* 1. Reuse the shared dependency checks above, then apply the extension 33 requirements.
         * 2. The helper sends the fatal alert itself; return its error without sending another alert.
         */
        int32_t ret = Tls13ServerCheckCertWithExternalPsk(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
#endif

        /* RFC 8446 §4.2.10: If the client opts to send early_data,
           it MUST supply both "pre_shared_key" and "early_data" extensions. */
        if (clientHello->extension.flag.haveEarlyData && !clientHello->extension.flag.havePreShareKey) {
            break;
        }

        /* RFC 8446 §4.2.10: A client MUST NOT include the "early_data" extension in its followup ClientHello after a
         * HelloRetryRequest. */
        if (ctx->hsCtx->haveHrr && clientHello->extension.flag.haveEarlyData) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ILLEGAL_EARLY_DATA);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16139, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "invalid client hello: early_data in second client hello.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_ILLEGAL_EARLY_DATA;
        }

        /* Sync the per-message flag into the handshake context (read back by
         * GetExtensionFlagValue) and arm the record-layer 0-RTT discard mode: the record layer
         * silently drops records that fail trial decryption (RFC 8446 section 4.2.10,
         * behaviour 1). */
        ctx->hsCtx->extFlag.haveEarlyData = clientHello->extension.flag.haveEarlyData;
        REC_SetEarlyDataDiscard(ctx, clientHello->extension.flag.haveEarlyData);

        // with psk && psk mode is dhe && without keyshare
        uint32_t clientKeMode = GetClientKeMode(&clientHello->extension.content);
        if (clientHello->extension.flag.havePreShareKey &&
            (clientKeMode & TLS13_KE_MODE_PSK_WITH_DHE) == TLS13_KE_MODE_PSK_WITH_DHE &&
            !clientHello->extension.flag.haveKeyShare) {
            break;
        }
        return HITLS_SUCCESS;
    } while (false);
    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_MISSING_EXTENSION);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16139, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "invalid client hello: missing extension.", 0, 0, 0, 0);
    ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_MISSING_EXTENSION);
    return HITLS_MSG_HANDLE_MISSING_EXTENSION;
}

static int32_t Tls13ServerCheckSecondClientHello(TLS_Ctx *ctx, ClientHelloMsg *clientHello)
{
    if (ctx->hsCtx->haveHrr) {
        if (ctx->hsCtx->firstClientHello == NULL) {
            return HITLS_SUCCESS;
        }
        if (ctx->hsCtx->firstClientHello->cipherSuitesSize != clientHello->cipherSuitesSize ||
            memcmp(ctx->hsCtx->firstClientHello->cipherSuites, clientHello->cipherSuites,
            clientHello->cipherSuitesSize * sizeof(uint16_t)) != 0) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17062, BSL_LOG_LEVEL_DEBUG, BSL_LOG_BINLOG_TYPE_RUN,
                "Server's cipher suites do not match client's cipher suite.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_ILLEGAL_CIPHER_SUITE;
        }
#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
        /* 1. Compare extension 33 presence in both ClientHellos.
         * 2. Reject either addition or removal after HRR; it is not an allowed ClientHello2 change. */
        if (ctx->hsCtx->firstClientHello->extension.flag.haveCertWithExternalPsk !=
            clientHello->extension.flag.haveCertWithExternalPsk) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);
            return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE, BINLOG_ID17062,
                "RFC 9973 extension changed after HelloRetryRequest", ALERT_ILLEGAL_PARAMETER);
        }
#endif
#ifdef HITLS_TLS_FEATURE_DTLS_CID
        const ClientHelloMsg *firstClientHello = ctx->hsCtx->firstClientHello;
        if (firstClientHello->extension.flag.haveConnectionId != clientHello->extension.flag.haveConnectionId ||
            !DTLS_CID_IsEq(firstClientHello->extension.content.connectionId,
                           firstClientHello->extension.content.connectionIdLen,
                           clientHello->extension.content.connectionId,
                           clientHello->extension.content.connectionIdLen)) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17062, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ClientHello CID changed after HRR.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_HANDSHAKE_FAILURE;
        }
#endif /* HITLS_TLS_FEATURE_DTLS_CID */
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
        const ClientHelloMsg *firstQuicClientHello = ctx->hsCtx->firstClientHello;
        const uint8_t *firstParams = firstQuicClientHello->extension.content.quicTransportParams;
        uint32_t firstParamsLen = firstQuicClientHello->extension.content.quicTransportParamsLen;
        /* RFC 9001 Section 8.2 requires a missing QUIC TP extension to produce missing_extension. Compare values only
         * when CH2 contains the extension; QuicTlsCheckClientHelloExts reports its absence during post-processing. */
        if (QUIC_TLS_IsMode(ctx) &&
            clientHello->extension.flag.haveQuicTlsTransportParams &&
            (!firstQuicClientHello->extension.flag.haveQuicTlsTransportParams ||
                firstParamsLen != clientHello->extension.content.quicTransportParamsLen ||
                (firstParamsLen != 0 &&
                memcmp(firstParams, clientHello->extension.content.quicTransportParams, firstParamsLen) != 0))) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17062, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ClientHello QUIC transport parameters changed after HRR.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_HANDSHAKE_FAILURE;
        }
#endif /* HITLS_TLS_FEATURE_QUIC_TLS */
#ifdef HITLS_TLS_MTC
        const ClientHelloMsg *firstMtcClientHello = ctx->hsCtx->firstClientHello;
        const ExtensionContent *firstMtcExt = &firstMtcClientHello->extension.content;
        const ExtensionContent *curMtcExt = &clientHello->extension.content;
        if (firstMtcClientHello->extension.flag.haveTrustAnchors != clientHello->extension.flag.haveTrustAnchors ||
            firstMtcExt->trustAnchorIdsLen != curMtcExt->trustAnchorIdsLen ||
            (firstMtcExt->trustAnchorIdsLen != 0 &&
             (firstMtcExt->trustAnchorIds == NULL || curMtcExt->trustAnchorIds == NULL ||
              memcmp(firstMtcExt->trustAnchorIds, curMtcExt->trustAnchorIds,
                     firstMtcExt->trustAnchorIdsLen) != 0))) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_HANDSHAKE_FAILURE);
            return RETURN_ALERT_PROCESS(ctx, HITLS_MSG_HANDLE_HANDSHAKE_FAILURE, BINLOG_ID17062,
                "trust_anchors changed after HelloRetryRequest", ALERT_ILLEGAL_PARAMETER);
        }
#endif /* HITLS_TLS_MTC */
        return HITLS_SUCCESS;
    }
    if (ctx->hsCtx->firstClientHello != NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17063, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "internal exception occurs", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
        return HITLS_INTERNAL_EXCEPTION;
    }
    ctx->hsCtx->firstClientHello = (ClientHelloMsg *)BSL_SAL_Dump(clientHello, sizeof(ClientHelloMsg));
    if (ctx->hsCtx->firstClientHello == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16147, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "clientHello malloc fail.", 0,
            0, 0, 0);
        return HITLS_MEMALLOC_FAIL;
    }
    clientHello->refCnt = 1;
    return HITLS_SUCCESS;
}
static int32_t Tls13ServerCheckCompressionMethods(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    if (clientHello->compressionMethodsSize != 1u) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_INVALID_COMPRESSION_METHOD);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16162, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "the compression length of client hello is incorrect.", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
        return HITLS_MSG_HANDLE_INVALID_COMPRESSION_METHOD;
    }

    /* If the compression method list contains no compression, return success */
    // If the compression method contains no compression (0), a parsing success message is returne
    if (clientHello->compressionMethods[0] == 0u) {
        return HITLS_SUCCESS;
    }
    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_INVALID_COMPRESSION_METHOD);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16163, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "can not find a appropriate compression method in client hello.", 0, 0, 0, 0);
    ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
    return HITLS_MSG_HANDLE_INVALID_COMPRESSION_METHOD;
}

static int32_t Dtls13ServerCheckLegacyCookie(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    if (clientHello->version != HITLS_VERSION_DTLS13 || clientHello->cookieLen == 0u) {
        return HITLS_SUCCESS;
    }

    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_COOKIE_ERR);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17384, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "(d)tls1.3 client hello legacy cookie is not empty.", 0, 0, 0, 0);
    ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
    return HITLS_MSG_HANDLE_COOKIE_ERR;
}

#if defined(HITLS_TLS_PROTO_DTLS13) && defined(HITLS_BSL_UIO_UDP)
static bool Dtls13ServerNeedCookieExchange(const TLS_Ctx *ctx)
{
    return ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13 &&
        IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask) &&
        (ctx->config.tlsConfig.isSupportDtlsCookieExchange || ctx->isDtlsListen);
}

#ifdef HITLS_TLS_FEATURE_DEFAULT_COOKIE

static int32_t Dtls13ServerProcessClientHelloCookie(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    if (ctx == NULL || ctx->hsCtx == NULL || clientHello == NULL) {
        return HITLS_NULL_INPUT;
    }
    if (!clientHello->extension.flag.haveCookie) {
        if (ctx->hsCtx->haveHrr && Dtls13ServerNeedCookieExchange(ctx)) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_COOKIE_ERR);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17411, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "(d)tls1.3 second client hello misses cookie after hello retry request.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_COOKIE_ERR;
        }
        return HITLS_SUCCESS;
    }

    /*
     * openHiTLS does not support DTLS1.3 stateless server-cookie restore yet. Cookie verification is stateful:
     * the connection must already have sent HRR and preserved the HRR/transcript state before it accepts Cookie2.
     */
    if (!ctx->hsCtx->haveHrr) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17411, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "(d)tls1.3 first client hello carries cookie.", 0, 0, 0, 0);
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_COOKIE_ERR);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
        return HITLS_MSG_HANDLE_COOKIE_ERR;
    }

    bool isCookieValid = false;
    int32_t ret = HS_Dtls13ProcessCookie(ctx, clientHello, &isCookieValid);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if (!isCookieValid) {
        return HITLS_MSG_HANDLE_COOKIE_ERR;
    }
    return HITLS_SUCCESS;
}
#endif /* HITLS_TLS_FEATURE_DEFAULT_COOKIE */

#endif /* HITLS_TLS_PROTO_DTLS13 && HITLS_BSL_UIO_UDP */

static int32_t Tls13ServerBasicCheckClientHello(TLS_Ctx *ctx, ClientHelloMsg *clientHello)
{
    int32_t ret = Tls13ServerCheckSecondClientHello(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* Set the negotiated version number */
    ctx->negotiatedInfo.version = clientHello->version;

#ifdef HITLS_TLS_CONFIG_VERSION
    /* TLS 1.3 path does not go through ServerSelectNegoVersion, so the TLCP bits
     * are not cleared. Clear them here so that TLCP-only record dispatch checks
     * do not apply on a non-TLCP connection. */
    ctx->config.tlsConfig.version &= ~TLCP_VERSION_BITS;
    ctx->config.tlsConfig.originVersionMask &= ~TLCP_VERSION_BITS;
#endif

    ret = Dtls13ServerCheckLegacyCookie(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    ret = Tls13ServerCheckCompressionMethods(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    /* Copy random numbers */
    memcpy(ctx->hsCtx->clientRandom, clientHello->randomValue, HS_RANDOM_SIZE);

    /* Copy the session ID */
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    /* RFC 9001 s8.4: QUIC requires legacy_session_id to be empty. */
    if (QUIC_TLS_IsMode(ctx) && clientHello->sessionIdSize != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_QUIC_TLS_PROTOCOL_VIOLATION);
        return HITLS_QUIC_TLS_PROTOCOL_VIOLATION;
    }
#endif
    ret = Tls13ServerSetSessionId(ctx, clientHello->sessionId, clientHello->sessionIdSize);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    return ServerSelectCipherSuite(ctx, clientHello);
}

#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
static bool Tls13ServerCanUseCertWithExternalPsk(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    return clientHello->extension.flag.haveCertWithExternalPsk &&
        (ctx->config.tlsConfig.keyExchMode & TLS13_CERT_AUTH_WITH_EXTERNAL_PSK) != 0 &&
        ctx->hsCtx->kxCtx->pskInfo13.psk != NULL && Tls13HasCertificate(ctx, clientHello);
}
#endif

static int32_t Tls13ServerSelectCert(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
    if (ctx->hsCtx->kxCtx->pskInfo13.psk != NULL &&
        !((ctx->config.tlsConfig.keyExchMode & TLS13_CERT_AUTH_WITH_EXTERNAL_PSK) != 0 &&
            clientHello->extension.flag.haveCertWithExternalPsk && Tls13HasCertificate(ctx, clientHello))) {
#else
    if (ctx->hsCtx->kxCtx->pskInfo13.psk != NULL) {
#endif
        return HITLS_SUCCESS;
    }

    /* rfc 8446 4.2.3. If the client does not provide the signature algorithm extension, an alert message must be sent.
     */
    if (clientHello->extension.content.signatureAlgorithms == NULL) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17065, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "miss signatureAlgorithms extension", 0, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_MISSING_EXTENSION);
        return HITLS_MSG_HANDLE_MISSING_EXTENSION;
    }

    CERT_ExpectInfo expectCertInfo = {0};
    expectCertInfo.certType = CERT_TYPE_UNKNOWN; /* Do not specify the certificate type */
    expectCertInfo.signSchemeList = clientHello->extension.content.signatureAlgorithms;
    expectCertInfo.signSchemeNum = clientHello->extension.content.signatureAlgorithmsSize;

    /* Only the uncompressed format is supported */
    uint8_t pointFormat = HITLS_POINT_FORMAT_UNCOMPRESSED;
    expectCertInfo.ecPointFormatList = &pointFormat;
    expectCertInfo.ecPointFormatNum = 1u;

    int32_t ret =  HS_SelectCertByInfo(ctx, &expectCertInfo);
    if (ret != HITLS_SUCCESS) {
        /* No proper certificate */
        BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_SELECT_CERTIFICATE);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15219, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "have no suitable cert. ret %d", ret, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
        return HITLS_MSG_HANDLE_ERR_NO_SERVER_CERTIFICATE;
    }
    return HITLS_SUCCESS;
}

static int32_t Tls13ServerCheckClientHello(TLS_Ctx *ctx, ClientHelloMsg *clientHello, bool *isNeedSendHrr)
{
    uint32_t selectKeMode = 0;

    int32_t ret = Tls13ServerBasicCheckClientHello(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    /* rfc8446 9.2.  Mandatory-to-Implement Extensions */
    ret = Tls13ServerCheckClientHelloExtension(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    uint32_t clientKeMode = GetClientKeMode(&clientHello->extension.content);
    selectKeMode = clientKeMode & ctx->config.tlsConfig.keyExchMode;
#if defined(HITLS_TLS_FEATURE_SESSION_TICKET) || defined(HITLS_TLS_FEATURE_PSK)
    if (clientHello->extension.flag.havePreShareKey && selectKeMode != 0) {
        /* Select one PSK and validate one binder through the existing shared path. */
        ret = ServerSelectPskAndCheckBinder(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_PSK_INVALID);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15940, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "ServerSelectPskAndCheckBinder failed. ret %d", ret, 0, 0, 0);
            return HITLS_MSG_HANDLE_PSK_INVALID;
        }
    }
#endif
    if (ctx->hsCtx->kxCtx->pskInfo13.psk == NULL ||
        (selectKeMode & TLS13_KE_MODE_PSK_WITH_DHE) == TLS13_KE_MODE_PSK_WITH_DHE) {
        ret = Tls13ServerProcessKeyShare(ctx, clientHello, isNeedSendHrr);
        /* The group has been selected during the cipher suite selection. Therefore, the keyshare can be processed here
         */
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
#ifdef HITLS_TLS_FEATURE_SNI
    /* The message contains a server_name extension with the length greater than 0 */
    ret = ServerDealServerName(ctx, clientHello);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_SNI */
#if defined(HITLS_TLS_PROTO_DTLS13) && defined(HITLS_BSL_UIO_UDP)
    if (Dtls13ServerNeedCookieExchange(ctx) && !clientHello->extension.flag.haveCookie) {
        if (ctx->hsCtx->haveHrr) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_COOKIE_ERR);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17411, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "(d)tls1.3 second client hello misses cookie after hello retry request.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
            return HITLS_MSG_HANDLE_COOKIE_ERR;
        }
        ret = HS_Dtls13GenerateCookie(ctx);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15241, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "calc dtls13 cookie fail when process client hello.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_INTERNAL_ERROR);
            return ret;
        }
        *isNeedSendHrr = true;
    }
#endif /* HITLS_TLS_PROTO_DTLS13 && HITLS_BSL_UIO_UDP */
    return ret;
}
static int32_t Tls13ServerPostCheckClientHello(TLS_Ctx *ctx, ClientHelloMsg *clientHello, bool *isNeedSendHrr)
{
    int32_t ret;
#ifdef HITLS_TLS_FEATURE_CERT_CB
    ret = ProcessCertCallback(ctx);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#endif /* HITLS_TLS_FEATURE_CERT_CB */
    ret = ProcessClientHelloExt(ctx, clientHello, (*isNeedSendHrr));
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    if (QUIC_TLS_IsMode(ctx)) {
        /* RFC 9001: the client must send QUIC transport parameters and offer ALPN. */
        if (!clientHello->extension.flag.haveQuicTlsTransportParams) {
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_MISSING_EXTENSION);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17418, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "QUIC extension check failed; reason (1=local TP, 2=local ALPN, 3=peer TP, 4=peer ALPN)=%u, error=%d.",
                3u, HITLS_MSG_HANDLE_MISSING_EXTENSION, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_MISSING_EXTENSION);
            return HITLS_MSG_HANDLE_MISSING_EXTENSION;
        }
        if (!clientHello->extension.flag.haveAlpn ||
            (!(*isNeedSendHrr) &&
            (ctx->negotiatedInfo.alpnSelected == NULL || ctx->negotiatedInfo.alpnSelectedSize == 0))) {
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_NO_APPLICATION_PROTOCOL);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17418, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "QUIC extension check failed; reason (1=local TP, 2=local ALPN, 3=peer TP, 4=peer ALPN)=%u, error=%d.",
                4u, HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH, 0, 0);
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH);
            return HITLS_MSG_HANDLE_ALPN_PROTOCOL_NO_MATCH;
        }
    }
#endif
    return Tls13ServerSelectCert(ctx, clientHello);
}

static int32_t CheckSupportVersion(TLS_Ctx *ctx, uint16_t version, uint16_t *selectVersion)
{
    if (version >= HITLS_VERSION_TLS13 && !IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        version = HITLS_VERSION_TLS12;
    }
    if (version <= HITLS_VERSION_DTLS13 && version != HITLS_VERSION_TLCP_DTLCP11 && IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask)) {
        version = HITLS_VERSION_DTLS12;
    }
    uint32_t versionBits = MapVersion2VersionBit(IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask), version);
    bool isVersionSupported = true;
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
    isVersionSupported = !QUIC_TLS_IsMode(ctx) || version == HITLS_VERSION_TLS13;
#endif
    if (isVersionSupported && (versionBits & ctx->config.tlsConfig.version) == versionBits && (versionBits != 0)) {
        *selectVersion = version;
        return HITLS_SUCCESS;
    }
    BSL_LOG_BINLOG_FIXLEN(
        BINLOG_ID17066, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN, "negotiate version fail", 0, 0, 0, 0);
    return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
}

bool IsTls13KeyExchAvailable(TLS_Ctx *ctx)
{
#ifdef HITLS_TLS_FEATURE_PSK
    TLS_Config *config = &ctx->config.tlsConfig;
    if (config->pskServerCb != NULL) {
        return true;
    }

    if (config->pskFindSessionCb != NULL) {
        return true;
    }
#endif /* HITLS_TLS_FEATURE_PSK */
    /* The PSK is not used. The certificate must be set */
    return Tls13HasCertificate(ctx, NULL);
}

/* Step 1: Negotiate legacy_version when ClientHello omits the supported_versions extension.
 * Step 2: Otherwise validate legacy_version before selecting a version from the extension.
 * needSelectFromList is set to true when the caller must continue with the server version list. */
static int32_t ServerCheckClientHelloLegacyVersion(TLS_Ctx *ctx, const ClientHelloMsg *clientHello,
    uint16_t *selectVersion, bool *needSelectFromList)
{
    int32_t ret;
    uint16_t clientVer = clientHello->version;
    bool isDatagram = IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask);
    *needSelectFromList = false;

    /**
     * According to rfc8446 section 4.2.1 if the ClientHello does not have the supportedVersions extension,
     * Then the server must negotiate TLS 1.2 or earlier as specified in rfc5246.
     */
    if (clientHello->extension.content.supportedVersionsCount == 0) {
        ret = CheckSupportVersion(ctx, clientVer, selectVersion);
        if (ret != HITLS_SUCCESS) {
            BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16134, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "server cannot negotiate a version.", 0, 0, 0, 0);
            ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
        }
        return ret;
    }

    /* If the received message is not an earlier version, the version byte in the tls1.3 must be 0x0303 according to
     * section 4.1.2 in RFC 8446 */
    if (clientVer != (isDatagram ? HITLS_VERSION_DTLS12 : HITLS_VERSION_TLS12)) {
        BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15249, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "illegal client legacy_version(0x%02x).", clientVer, 0, 0, 0);
        ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
        return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
    }
    *needSelectFromList = true;
    return HITLS_SUCCESS;
}

static int32_t SelectVersion(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, uint16_t *selectVersion)
{
    bool needSelectFromList = false;
    int32_t ret = ServerCheckClientHelloLegacyVersion(ctx, clientHello, selectVersion, &needSelectFromList);
    if (ret != HITLS_SUCCESS || !needSelectFromList) {
        return ret;
    }
    uint32_t versionBits;
    uint16_t version;
    /* Iterate server-preferred versions in descending priority */
    uint16_t versions[] = {HITLS_VERSION_DTLS13, HITLS_VERSION_DTLS12, HITLS_VERSION_TLS13,
                           HITLS_VERSION_TLS12, HITLS_VERSION_TLCP_DTLCP11};
    /* Find the supported version in the extended field supportedVersions. */
    for (uint32_t j = 0; j < sizeof(versions) / sizeof(uint16_t); j++) {
        version = versions[j];
#ifdef HITLS_TLS_FEATURE_QUIC_TLS
        if (QUIC_TLS_IsMode(ctx) && version != HITLS_VERSION_TLS13) {
            continue;
        }
#endif
         /* Check whether the version is supported */
        for (int i = 0; i < clientHello->extension.content.supportedVersionsCount; i++) {
            versionBits = MapVersion2VersionBit(IS_SUPPORT_DATAGRAM(ctx->config.tlsConfig.originVersionMask), version);
            if (clientHello->extension.content.supportedVersions[i] != version ||
                (versionBits & ctx->config.tlsConfig.version) == 0) {
                continue;
            }
            if (IS_TLS13_FAMILY_VERSION(version) && !IsTls13KeyExchAvailable(ctx)) {
                /* TLS1.3 must have an available PSK or certificate, and TLS1.3 cannot negotiate SSL versions earlier
                 * than SSL3.0. */
                BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
                BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17380, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                    "(d)tls1.3 handshake state error: must have an available PSK or certificate", 0, 0, 0, 0);
                ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_HANDSHAKE_FAILURE);
                return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
            }
            /* rfc8446 4.2.1 The server must be ready to receive ClientHello that contains the supportedVersions
             * extension but does not contain 0x0304 in the version list, Therefore, if a matching version is found,
             * even if the version is an earlier version, the system directly returns */
            *selectVersion = version;
            return HITLS_SUCCESS;
        }
    }

    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15250, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "server cannot negotiate a version.", 0, 0, 0, 0);
    ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_PROTOCOL_VERSION);
    return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
}

static int32_t UpdateServerBaseKeyExMode(TLS_Ctx *ctx, const ClientHelloMsg *clientHello)
{
    uint32_t tls13BasicKeyExMode = 0;
    KeyExchCtx *kxCtx = ctx->hsCtx->kxCtx;
    /* Mode 8 requires the validated external PSK and the client extension. */
#ifdef HITLS_TLS_FEATURE_CERT_WITH_EXTERNAL_PSK
    if (Tls13ServerCanUseCertWithExternalPsk(ctx, clientHello)) {
        tls13BasicKeyExMode = TLS13_CERT_AUTH_WITH_EXTERNAL_PSK;
    } else if (kxCtx->pskInfo13.psk != NULL && kxCtx->peerPubkey != NULL) {
#else
    (void)clientHello;
    if (kxCtx->pskInfo13.psk != NULL && kxCtx->peerPubkey != NULL) {
#endif
        tls13BasicKeyExMode = TLS13_KE_MODE_PSK_WITH_DHE;
    } else if (kxCtx->pskInfo13.psk != NULL) {
        tls13BasicKeyExMode = TLS13_KE_MODE_PSK_ONLY;
    } else if (kxCtx->peerPubkey != NULL) {
        tls13BasicKeyExMode = TLS13_CERT_AUTH_WITH_DHE;
    } else {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17067, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "psk and peerPubkey are null", 0, 0, 0, 0);
        // kxCtx->pskInfo13.psk == NULL && kxCtx->peerPubkey == NULL 由Tls13ServerCheckClientHello保证不会在此出现
        BSL_ERR_PUSH_ERROR(HITLS_INTERNAL_EXCEPTION);
        return HITLS_INTERNAL_EXCEPTION;
    }
    ctx->negotiatedInfo.tls13BasicKeyExMode = tls13BasicKeyExMode;
    return HITLS_SUCCESS;
}

static int32_t Tls13ServerProcessClientHello(TLS_Ctx *ctx, HS_Msg *msg)
{
    int32_t ret = HITLS_SUCCESS;
    ClientHelloMsg *clientHello = &msg->body.clientHello;

    /* An unencrypted CCS may be received after sending or receiving the first ClientHello according to RFC 8446 */
    ctx->method.ctrlCCS(ctx, CCS_CMD_RECV_READY);

    bool isNeedSendHrr = false;
    /* Processing Client Hello Packets */
    if (ctx->hsCtx->readSubState == TLS_PROCESS_STATE_A) {
        ret = Tls13ServerCheckClientHello(ctx, clientHello, &isNeedSendHrr);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        ctx->hsCtx->readSubState = TLS_PROCESS_STATE_B;
    }

    if (ctx->hsCtx->readSubState == TLS_PROCESS_STATE_B) {
#ifdef HITLS_TLS_MTC
        BSL_SAL_FREE(ctx->negotiatedInfo.peerTrustAnchorIds);
        ctx->negotiatedInfo.peerTrustAnchorIdsLen = 0;
        ctx->negotiatedInfo.peerTrustAnchors = false;
        ctx->negotiatedInfo.useMtc = false;
        ctx->negotiatedInfo.useLandmark = false;
        ctx->hsCtx->mtcUsableSlotMask = 0;
        ctx->hsCtx->mtcTrustAnchorMatched = false;
        if (ctx->negotiatedInfo.version == HITLS_VERSION_TLS13 &&
            ctx->config.tlsConfig.isMtcSupport && clientHello->extension.flag.haveTrustAnchors) {
            /*
             * Record the client's trust anchor IDs for certificate selection and peer query.
             * Whether any local MTC candidate path is actually eligible is decided in SelectMtcCert.
             */
            const uint8_t *ids = clientHello->extension.content.trustAnchorIds;
            uint32_t idsLen = clientHello->extension.content.trustAnchorIdsLen;
            if (ids != NULL && idsLen > 0) {
                ctx->negotiatedInfo.peerTrustAnchorIds = (uint8_t *)BSL_SAL_Dump(ids, idsLen);
                if (ctx->negotiatedInfo.peerTrustAnchorIds == NULL) {
                    BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
                    return HITLS_MEMALLOC_FAIL;
                }
                ctx->negotiatedInfo.peerTrustAnchorIdsLen = idsLen;
            }
            ctx->negotiatedInfo.peerTrustAnchors = true;
        }
#endif /* HITLS_TLS_MTC */
        ret = Tls13ServerPostCheckClientHello(ctx, clientHello, &isNeedSendHrr);
        if (ret != HITLS_SUCCESS) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17056, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                "PostProcessClientHello fail.", 0, 0, 0, 0);
            return ret;
        }
        if (isNeedSendHrr) {
            return HS_ChangeState(ctx, TRY_SEND_HELLO_RETRY_REQUEST);
        }
        ret = UpdateServerBaseKeyExMode(ctx, clientHello);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }
#if defined(HITLS_TLS_FEATURE_PHA) && defined(HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY)
    TLS_Config *tlsConfig = &ctx->config.tlsConfig;
    if (ctx->phaState == PHA_NONE && tlsConfig->isSupportClientVerify &&
        msg->body.clientHello.extension.flag.havePostHsAuth) {
        ctx->phaState = PHA_EXTENSION;
    }
#endif /* HITLS_TLS_FEATURE_PHA && HITLS_TLS_FEATURE_CERT_MODE_CLIENT_VERIFY */
    return HS_ChangeState(ctx, TRY_SEND_SERVER_HELLO);
}

int32_t Tls13ServerRecvClientHelloProcess(TLS_Ctx *ctx, HS_Msg *msg)
{
    int32_t ret = 0;
    uint16_t selectedVersion = 0;
    ClientHelloMsg *clientHello = &msg->body.clientHello;
    if (ctx->hsCtx->readSubState == TLS_PROCESS_STATE_A) {
#ifdef HITLS_TLS_FEATURE_CLIENT_HELLO_CB
    /* Perform the ClientHello callback. The pause handshake status is not considered */
        ret = ClientHelloCbCheck(ctx);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
#endif /* HITLS_TLS_FEATURE_CLIENT_HELLO_CB */
        ret = SelectVersion(ctx, clientHello, &selectedVersion);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }

        if (ctx->hsCtx->haveHrr) {
            if (selectedVersion != ctx->negotiatedInfo.version) {
                BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
                ctx->method.sendAlert(ctx, ALERT_LEVEL_FATAL, ALERT_ILLEGAL_PARAMETER);
                return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
            }
        }

    /* If the TLS version is earlier than 1.3, the ServerHello.version parameter must be set on the server and the
     * supported_versions extension cannot be sent */
        clientHello->version = selectedVersion;
#if defined(HITLS_TLS_PROTO_DTLS13) && defined(HITLS_BSL_UIO_UDP) && defined(HITLS_TLS_FEATURE_DEFAULT_COOKIE)
        if (selectedVersion == HITLS_VERSION_DTLS13) {
            ret = Dtls13ServerProcessClientHelloCookie(ctx, clientHello);
            if (ret != HITLS_SUCCESS) {
                return ret;
            }
        }
#endif
    }
    switch (clientHello->version) {
#ifdef HITLS_TLS_PROTO_TLS_BASIC
        case HITLS_VERSION_TLCP_DTLCP11:
        case HITLS_VERSION_TLS12:
        case HITLS_VERSION_DTLS12:
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15251, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "(d)tls1.3 server receive a 0x%x clientHello.", clientHello->version, 0, 0, 0);
            return ServerRecvClientHelloProcess(ctx, msg, false);
#endif /* HITLS_TLS_PROTO_TLS_BASIC */
        case HITLS_VERSION_TLS13:
        case HITLS_VERSION_DTLS13:
            ret = Tls13ServerProcessClientHello(ctx, msg);
            return ret;
        default:
            break;
    }
    BSL_ERR_PUSH_ERROR(HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15252, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "server select an unsupported version.", 0, 0, 0, 0);
    return HITLS_MSG_HANDLE_UNSUPPORT_VERSION;
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
#endif /* HITLS_TLS_HOST_SERVER */
