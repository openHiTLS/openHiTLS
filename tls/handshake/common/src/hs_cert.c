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

#include "bsl_err_internal.h"
#include "bsl_hash.h"
#include "bsl_list.h"
#include "bsl_sal.h"

#include "tls_binlog_id.h"
#include "tls_config.h"
#include "hitls_error.h"
#include "cipher_suite.h"
#include "config_type.h"
#include "cert_method.h"
#include "cert.h"
#include "cert_mgr.h"
#include "security.h"
#include "hs_ctx.h"
#include "hs_common.h"
#include "hs_cert.h"

CERT_Type CertKeyType2CertType(HITLS_CERT_KeyType keyType)
{
    switch (keyType) {
        case TLS_CERT_KEY_TYPE_RSA:
        case TLS_CERT_KEY_TYPE_RSA_PSS:
            return CERT_TYPE_RSA_SIGN;
        case TLS_CERT_KEY_TYPE_DSA:
            return CERT_TYPE_DSS_SIGN;
        case TLS_CERT_KEY_TYPE_SM2:
        case TLS_CERT_KEY_TYPE_ECDSA:
        case TLS_CERT_KEY_TYPE_ED25519:
            return CERT_TYPE_ECDSA_SIGN;
        default:
            return CERT_TYPE_UNKNOWN;
    }
}

static int32_t CheckCertType(CERT_Type expectCertType, HITLS_CERT_KeyType checkedKeyType)
{
    if (expectCertType == CERT_TYPE_UNKNOWN) {
        /* The certificate type is not specified. This check is not required. */
        return HITLS_SUCCESS;
    }
    /* Convert the key type to the certificate type. */
    CERT_Type checkedCertType = CertKeyType2CertType(checkedKeyType);
    if (expectCertType != checkedCertType) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15034, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
            "unexpect cert: expect cert type = %u, checked key type = %u.", expectCertType, checkedKeyType, 0, 0);
        return HITLS_MSG_HANDLE_UNSUPPORT_CERT;
    }

    return HITLS_SUCCESS;
}

typedef struct {
    uint32_t baseSignAlgorithmsSize;
    const uint16_t *baseSignAlgorithms;
    uint32_t selectSignAlgorithmsSize;
    const uint16_t *selectSignAlgorithms;
} SelectSignAlgorithms;

static int32_t CheckSelectSignAlgorithms(TLS_Ctx *ctx, const SelectSignAlgorithms *select,
    HITLS_CERT_KeyType checkedKeyType, HITLS_CERT_Key *pubkey, bool isNegotiateSignAlgo)
{
    uint32_t baseSignAlgorithmsSize = select->baseSignAlgorithmsSize;
    const uint16_t *baseSignAlgorithms = select->baseSignAlgorithms;
    uint32_t selectSignAlgorithmsSize = select->selectSignAlgorithmsSize;
    const uint16_t *selectSignAlgorithms = select->selectSignAlgorithms;
    const TLS_SigSchemeInfo *info = NULL;
    (void)pubkey;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    int32_t paraId = 0;
    (void)SAL_CERT_KeyCtrl(&ctx->config.tlsConfig, pubkey, CERT_KEY_CTRL_GET_PARAM_ID, NULL, (void *)&paraId);
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
    for (uint32_t i = 0; i < baseSignAlgorithmsSize; i++) {
        info = ConfigGetSignatureSchemeInfo(&ctx->config.tlsConfig, baseSignAlgorithms[i]);
        if (info == NULL || info->keyType != (int32_t)checkedKeyType) {
            continue;
        }
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
        if (IS_TLS13_FAMILY_VERSION(ctx->negotiatedInfo.version) && info->paraId != 0 && info->paraId != paraId) {
            continue;
        }
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
        // Check algorithm in allow list, protocol version and security policy restrictions
        if (!SAL_CERT_IsSignAlgorithmAllowed(ctx, baseSignAlgorithms[i],
            selectSignAlgorithms, selectSignAlgorithmsSize, false)) {
            continue;
        }
        if (info->keyType == TLS_CERT_KEY_TYPE_RSA_PSS) {
            int32_t hashAlgId = HITLS_HASH_BUTT;
            (void)SAL_CERT_KeyCtrl(&ctx->config.tlsConfig, pubkey, CERT_KEY_CTRL_GET_PSS_MD, NULL, (void *)&hashAlgId);
            if (hashAlgId != (int32_t)HITLS_HASH_BUTT && hashAlgId != info->hashAlgId) {
                continue;
            }
        }
        if (!isNegotiateSignAlgo) {
            /* Only the signature algorithm in the certificate is checked.
               The signature algorithm in the handshake message is not negotiated. */
            return HITLS_SUCCESS;
        }

        ctx->negotiatedInfo.signScheme = baseSignAlgorithms[i];
        return HITLS_SUCCESS;
    }
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15981, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "unexpect cert: no available signature scheme, key type = %u.", checkedKeyType, 0, 0, 0);
    return HITLS_CERT_ERR_NO_SIGN_SCHEME_MATCH;
}

static int32_t CheckSignScheme(TLS_Ctx *ctx, const uint16_t *signSchemeList, uint32_t signSchemeNum,
    HITLS_CERT_KeyType checkedKeyType, HITLS_CERT_Key *pubkey, bool isNegotiateSignAlgo)
{
    if (signSchemeList == NULL) {
        if (!isNegotiateSignAlgo) {
            /* Do not save the signature algorithm used for sending handshake messages. */
            return HITLS_SUCCESS;
        }
        /* No signature algorithm is specified.
           The default signature algorithm is used when handshake messages are sent. */
        HITLS_SignHashAlgo signScheme = SAL_CERT_GetDefaultSignHashAlgo(checkedKeyType);
        if (signScheme == CERT_SIG_SCHEME_UNKNOWN
#ifdef HITLS_TLS_FEATURE_SECURITY
            || SECURITY_SslCheck(ctx, HITLS_SECURITY_SECOP_SIGALG_CHECK, 0, signScheme, NULL) != SECURITY_SUCCESS
#endif
            ) {
            BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16074, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
                "unexpect key type: no available signature scheme, key type = %u.", checkedKeyType, 0, 0, 0);
            return HITLS_CERT_ERR_NO_SIGN_SCHEME_MATCH;
        }
        ctx->negotiatedInfo.signScheme = signScheme;
        return HITLS_SUCCESS;
    }

    SelectSignAlgorithms select = { 0 };
    bool supportServer = ctx->config.tlsConfig.isSupportServerPreference;
    select.baseSignAlgorithmsSize = supportServer ? ctx->config.tlsConfig.signAlgorithmsSize : signSchemeNum;
    select.baseSignAlgorithms = supportServer ? ctx->config.tlsConfig.signAlgorithms : signSchemeList;
    select.selectSignAlgorithmsSize = supportServer ? signSchemeNum : ctx->config.tlsConfig.signAlgorithmsSize;
    select.selectSignAlgorithms = supportServer ? signSchemeList : ctx->config.tlsConfig.signAlgorithms;

    return CheckSelectSignAlgorithms(ctx, &select, checkedKeyType, pubkey, isNegotiateSignAlgo);
}

static int32_t CheckCurveName(HITLS_Config *config, const uint16_t *curveList, uint32_t curveNum,
    HITLS_CERT_Key *pubkey)
{
    uint32_t curveName = HITLS_NAMED_GROUP_BUTT;
    (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_CURVE_NAME, NULL, (void *)&curveName);
    for (uint32_t i = 0; i < curveNum; i++) {
        if (curveName == curveList[i]) {
            return HITLS_SUCCESS;
        }
    }
    BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_NO_CURVE_MATCH);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15037, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "unexpect cert: no curve match, which used %u.", curveName, 0, 0, 0);
    return HITLS_CERT_ERR_NO_CURVE_MATCH;
}

static int32_t CheckPointFormat(HITLS_Config *config, const uint8_t *ecPointFormatList, uint32_t listSize,
    HITLS_CERT_Key *pubkey)
{
    uint32_t ecPointFormat = HITLS_POINT_FORMAT_BUTT;
    (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_POINT_FORMAT, NULL, (void *)&ecPointFormat);
    for (uint32_t i = 0; i < listSize; i++) {
        if (ecPointFormat == ecPointFormatList[i]) {
            return HITLS_SUCCESS;
        }
    }
    BSL_ERR_PUSH_ERROR(HITLS_CERT_ERR_NO_POINT_FORMAT_MATCH);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15039, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "unexpect cert: no point format match, which used %u.", ecPointFormat, 0, 0, 0);
    return HITLS_CERT_ERR_NO_POINT_FORMAT_MATCH;
}

static int32_t IsEcParamCompatible(HITLS_Config *config, const CERT_ExpectInfo *info, HITLS_CERT_Key *pubkey)
{
    int32_t ret;

    /* If the client has used a Supported Elliptic Curves Extension, the public key in the server's certificate MUST
        respect the client's choice of elliptic curves */
    if (info->ellipticCurveNum != 0) {
        ret = CheckCurveName(config, info->ellipticCurveList, info->ellipticCurveNum, pubkey);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }

    if (info->ecPointFormatNum != 0) {
        ret = CheckPointFormat(config, info->ecPointFormatList, info->ecPointFormatNum, pubkey);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }

    return HITLS_SUCCESS;
}

static int32_t CheckCertTypeAndSignScheme(HITLS_Ctx *ctx, const CERT_ExpectInfo *expectCertInfo, HITLS_CERT_Key *pubkey,
    bool isNegotiateSignAlgo, bool signCheck)
{
    HITLS_Config *config = &ctx->config.tlsConfig;
    uint32_t keyType = TLS_CERT_KEY_TYPE_UNKNOWN;
    (void)SAL_CERT_KeyCtrl(config, pubkey, CERT_KEY_CTRL_GET_TYPE, NULL, (void *)&keyType);
    /* Check the certificate type. */
    int32_t ret = CheckCertType(expectCertInfo->certType, keyType);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }

    if (signCheck == true) {
        ret = CheckSignScheme(ctx, expectCertInfo->signSchemeList, expectCertInfo->signSchemeNum,
            keyType, pubkey, isNegotiateSignAlgo);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    }

    /* ECDSA certificate. The curve ID and point format must be checked.
        TLS_CERT_KEY_TYPE_SM2 does not check the curve ID and point format.
        TLCP curves is sm2 and is not compressed. */
    if (keyType == TLS_CERT_KEY_TYPE_ECDSA && !IS_TLS13_FAMILY_VERSION(ctx->negotiatedInfo.version)) {
        ret = IsEcParamCompatible(config, expectCertInfo, pubkey);
    }

    return ret;
}

#ifdef HITLS_TLS_FEATURE_SECURITY
static int32_t CheckCertKeySecbits(HITLS_Ctx *ctx, HITLS_CERT_X509 *cert, HITLS_CERT_Key *key, bool sendAlert)
{
    if (sendAlert) {
        return SAL_CERT_CheckKeySecbits(ctx, cert, key);
    }
    int32_t secBits = 0;
    HITLS_Config *config = &ctx->config.tlsConfig;
#ifdef HITLS_TLS_MTC
    int32_t ret = SAL_CERT_KeyCtrlSilent(config, key, CERT_KEY_CTRL_GET_SECBITS, NULL, (void *)&secBits);
#else
    int32_t ret = SAL_CERT_KeyCtrl(config, key, CERT_KEY_CTRL_GET_SECBITS, NULL, (void *)&secBits);
#endif
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    if (SECURITY_CfgCheck(config, HITLS_SECURITY_SECOP_EE_KEY, secBits, 0, cert) != SECURITY_SUCCESS) {
        return HITLS_CERT_ERR_EE_KEY_WITH_INSECURE_SECBITS;
    }
    return HITLS_SUCCESS;
}
#endif

static int32_t CheckCertInfoInternal(HITLS_Ctx *ctx, const CERT_ExpectInfo *expectCertInfo, HITLS_CERT_X509 *cert,
    bool isNegotiateSignAlgo, bool signCheck, bool sendSecAlert)
{
    (void)sendSecAlert;
    HITLS_Config *config = &ctx->config.tlsConfig;
    CERT_MgrCtx *mgrCtx = config->certMgrCtx;
    HITLS_CERT_Key *pubkey = NULL;
    int32_t ret;
#ifdef HITLS_TLS_MTC
    if (!sendSecAlert) {
        ret = SAL_CERT_X509CtrlSilent(config, cert, CERT_CTRL_GET_PUB_KEY, NULL, (void *)&pubkey);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
    } else
#endif
    {
        ret = SAL_CERT_X509Ctrl(config, cert, CERT_CTRL_GET_PUB_KEY, NULL, (void *)&pubkey);
        if (ret != HITLS_SUCCESS) {
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID15040, "get pubkey fail");
        }
    }

    do {
#ifdef HITLS_TLS_FEATURE_SECURITY
        ret = CheckCertKeySecbits(ctx, cert, pubkey, sendSecAlert);
        if (ret != HITLS_SUCCESS) {
            if (sendSecAlert) {
                BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16307, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
                    "CheckKeySecbits fail", 0, 0, 0, 0);
            }
            break;
        }
#endif

        ret = CheckCertTypeAndSignScheme(ctx, expectCertInfo, pubkey, isNegotiateSignAlgo, signCheck);
        if (ret != HITLS_SUCCESS) {
            break;
        }
    } while (false);

    SAL_CERT_KeyFree(mgrCtx, pubkey);
    return ret;
}

int32_t HS_CheckCertInfo(HITLS_Ctx *ctx, const CERT_ExpectInfo *expectCertInfo, HITLS_CERT_X509 *cert,
    bool isNegotiateSignAlgo, bool signCheck)
{
    return CheckCertInfoInternal(ctx, expectCertInfo, cert, isNegotiateSignAlgo, signCheck, true);
}

static int32_t CheckLocalChainSigAlg(HITLS_Ctx *ctx, HITLS_CERT_X509 *eeCert,
    HITLS_CERT_Chain *chain, const uint16_t *allowList, uint32_t allowListSize)
{
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (chain == NULL || BSL_LIST_COUNT(chain) == 0) {
        chain = mgrCtx->extraChain;
    }
    if (chain != NULL && BSL_LIST_COUNT(chain) > 0) {
        return SAL_CERT_CheckChainSigAlg(ctx, eeCert, chain, allowList, allowListSize);
    }
    HITLS_CERT_Store *store = (mgrCtx->chainStore != NULL) ? mgrCtx->chainStore : mgrCtx->certStore;
    if (store == NULL) {
        return SAL_CERT_CheckChainSigAlg(ctx, eeCert, NULL, allowList, allowListSize);
    }
    HITLS_CERT_X509 *certList[TLS_DEFAULT_VERIFY_DEPTH] = {0};
    uint32_t certNum = TLS_DEFAULT_VERIFY_DEPTH;
    HITLS_Config *config = &ctx->config.tlsConfig;
    int32_t ret = SAL_CERT_BuildChain(config, store, eeCert, certList, &certNum);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    for (uint32_t i = 0; i < certNum; i++) {
#ifdef HITLS_TLS_MTC
        if (i > 0 && SAL_CERT_IsMtcCertificate(config, certList[i])) {
            ret = HITLS_CERT_ERR_CHAIN_SIG_ALG_MISMATCH;
            break;
        }
#endif
        ret = SAL_CERT_CheckChainSigAlg(ctx, certList[i], NULL, allowList, allowListSize);
        if (ret != HITLS_SUCCESS) {
            break;
        }
    }
    for (uint32_t index = 0; index < certNum; index++) {
        SAL_CERT_X509Free(certList[index]);
    }
    return ret;
}

/*
 * Server: Currently, two certificates are required for either of the two cipher suites supported.
 * If the ECDHE cipher suite is used, the client needs to obtain the encrypted certificate to generate the premaster key
 * and the signature certificate authenticates the identity.
 * If the ECC cipher suite is used, the server public key is required to encrypt the premaster key
 * and the signature certificate authentication is required.
 * Client: Only the ECDHE cipher suite requires the client encryption certificate.
 * In this case, the value of isNeedClientCert is true and may not be two-way authentication. (The specific value
 * depends on the server configuration.)
 * Therefore, the client does not verify any certificate and only sets the index.
 * */
#ifdef HITLS_TLS_PROTO_TLCP11
static int32_t TlcpSelectCertByInfo(HITLS_Ctx *ctx, CERT_ExpectInfo *info)
{
    int32_t encCertKeyType = TLS_CERT_KEY_TYPE_SM2;
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    CERT_Pair *certPair =  NULL;
    int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)encCertKeyType, (uintptr_t *)&certPair);
    if (ret != HITLS_SUCCESS || certPair == NULL) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_CERT_ERR_SELECT_CERTIFICATE, BINLOG_ID17336,
            "The certificate required by TLCP is not loaded");
    }
    HITLS_CERT_X509 *cert = certPair->cert;
    HITLS_CERT_X509 *encCert = certPair->encCert;
    if (ctx->isClient == false || ctx->negotiatedInfo.cipherSuiteInfo.kxAlg == HITLS_KEY_EXCH_ECDHE) {
        if (cert == NULL || encCert == NULL) {
            return RETURN_ERROR_NUMBER_PROCESS(HITLS_CERT_ERR_SELECT_CERTIFICATE, BINLOG_ID15042,
                "The certificate required by TLCP is not loaded");
        }

        ret = HS_CheckCertInfo(ctx, info, cert, true, true);
        if (ret != HITLS_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16308, "CheckCertInfo fail");
        }

        ret = HS_CheckCertInfo(ctx, info, encCert, true, false);
        if (ret != HITLS_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16309, "CheckCertInfo fail");
        }
    } else {
        /* Check whether the certificate is missing when the client sends the certificate
           or sends it to the server for processing. Check whether the authentication-related signature certificate
           or derived encryption certificate exists when the client uses the certificate. */
        if (cert != NULL) {
            ret = HS_CheckCertInfo(ctx, info, cert, true, true);
            if (ret != HITLS_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16310, "CheckCertInfo fail");
            }
        }
        if (encCert != NULL) {
            ret = HS_CheckCertInfo(ctx, info, encCert, true, false);
            if (ret != HITLS_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return RETURN_ERROR_NUMBER_PROCESS(ret, BINLOG_ID16311, "CheckCertInfo fail");
            }
        }
    }
    mgrCtx->currentCertKeyType = TLS_CERT_KEY_TYPE_SM2;
    return HITLS_SUCCESS;
}
#endif

static int32_t SelectCertBySignScheme(HITLS_Ctx *ctx, CERT_ExpectInfo *info)
{
    bool supportServer = ctx->config.tlsConfig.isSupportServerPreference;
    uint32_t baseSignAlgorithmsSize = supportServer ? ctx->config.tlsConfig.signAlgorithmsSize : info->signSchemeNum;
    const uint16_t *baseSignAlgorithms = supportServer ? ctx->config.tlsConfig.signAlgorithms : info->signSchemeList;
    uint32_t selectSignAlgorithmsSize = supportServer ? info->signSchemeNum : ctx->config.tlsConfig.signAlgorithmsSize;
    const uint16_t *selectSignAlgorithms = supportServer ? info->signSchemeList : ctx->config.tlsConfig.signAlgorithms;
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    for (uint32_t i = 0; i < baseSignAlgorithmsSize; i++) {
        const TLS_SigSchemeInfo *signInfo = ConfigGetSignatureSchemeInfo(&ctx->config.tlsConfig, baseSignAlgorithms[i]);
        if (signInfo == NULL || CheckCertType(info->certType, signInfo->keyType) != HITLS_SUCCESS) {
            continue;
        }
        if (!SAL_CERT_IsSignAlgorithmAllowed(ctx, baseSignAlgorithms[i],
            selectSignAlgorithms, selectSignAlgorithmsSize, false)) {
            continue;
        }
        CERT_Pair *certPair = NULL;
        int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)signInfo->keyType, (uintptr_t *)&certPair);
        if (ret != HITLS_SUCCESS || certPair == NULL || certPair->cert == NULL || certPair->privateKey == NULL) {
            continue;
        }
#ifdef HITLS_TLS_MTC
        if ((!ctx->isClient || ctx->negotiatedInfo.version != HITLS_VERSION_TLS13 ||
            !ctx->config.tlsConfig.isMtcSupport) &&
            SAL_CERT_IsMtcCertificate(&ctx->config.tlsConfig, certPair->cert)) {
            continue;
        }
#endif
        uint16_t *tmpsignSchemeList = info->signSchemeList;
        uint32_t tmpSignSchemeNum = info->signSchemeNum;
        uint16_t signScheme = baseSignAlgorithms[i];
        info->signSchemeNum = 1;
        info->signSchemeList = &signScheme;
        ret = HS_CheckCertInfo(ctx, info, certPair->cert, true, true);
        info->signSchemeNum = tmpSignSchemeNum;
        info->signSchemeList = tmpsignSchemeList;
        if (ret != HITLS_SUCCESS) {
            continue;
        }
        if (ctx->config.tlsConfig.needCheckChainSigAlg && info->signSchemeList != NULL &&
            info->signSchemeNum != 0) {
            ret = CheckLocalChainSigAlg(ctx, certPair->cert, certPair->chain,
                info->signSchemeList, info->signSchemeNum);
            if (ret != HITLS_SUCCESS) {
                continue;
            }
        }
        mgrCtx->currentCertKeyType = (uint32_t)signInfo->keyType;
        return HITLS_SUCCESS;
    }
    return HITLS_CERT_ERR_SELECT_CERTIFICATE;
}

static int32_t SelectCertByInfo(HITLS_Ctx *ctx, CERT_ExpectInfo *info)
{
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (mgrCtx == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_UNREGISTERED_CALLBACK);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16312, "unregistered callback");
    }

    int32_t ret = SelectCertBySignScheme(ctx, info);
    if (ret == HITLS_SUCCESS) {
        return ret;
    }

    BSL_HASH_Hash *certPairs = mgrCtx->certPairs;
    BSL_HASH_Iterator it = BSL_HASH_IterBegin(certPairs);
    while (it != BSL_HASH_IterEnd(certPairs)) {
        uint32_t keyType = (uint32_t)BSL_HASH_HashIterKey(certPairs, it);
        uintptr_t ptr = BSL_HASH_IterValue(certPairs, it);
        CERT_Pair *certPair = (CERT_Pair *)ptr;
#ifdef HITLS_TLS_MTC
        /*
         * MTC certs live in synthetic keyType slots and must only be chosen via the MTC
         * negotiation path (SelectMtcCert). Skip them here so this generic fallback never
         * presents an MTC certificate as if it were a plain X.509 cert.
         */
        if (keyType == (uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE ||
            keyType == (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK) {
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
#endif
        if (certPair == NULL || certPair->cert == NULL || certPair->privateKey == NULL ||
            CheckCertType(info->certType, keyType) != HITLS_SUCCESS) {
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
#ifdef HITLS_TLS_MTC
        if ((!ctx->isClient || ctx->negotiatedInfo.version != HITLS_VERSION_TLS13 ||
            !ctx->config.tlsConfig.isMtcSupport) &&
            SAL_CERT_IsMtcCertificate(&ctx->config.tlsConfig, certPair->cert)) {
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
#endif
        ret = HS_CheckCertInfo(ctx, info, certPair->cert, true, true);
        if (ret != HITLS_SUCCESS) {
            it = BSL_HASH_IterNext(certPairs, it);
            continue;
        }
        if (ctx->config.tlsConfig.needCheckChainSigAlg && info->signSchemeList != NULL &&
            info->signSchemeNum != 0) {
            ret = CheckLocalChainSigAlg(ctx, certPair->cert, certPair->chain,
                info->signSchemeList, info->signSchemeNum);
            if (ret != HITLS_SUCCESS) {
                it = BSL_HASH_IterNext(certPairs, it);
                continue;
            }
        }
        /* Find a proper certificate and record the corresponding subscript. */
        mgrCtx->currentCertKeyType = keyType;
        return HITLS_SUCCESS;
    }
    return HITLS_CERT_ERR_SELECT_CERTIFICATE;
}

#ifdef HITLS_TLS_MTC
HITLS_MTC_LOCAL bool HS_IsMtcTrustAnchorMatched(const HITLS_Ctx *ctx)
{
    return (ctx != NULL && ctx->hsCtx != NULL && ctx->hsCtx->mtcTrustAnchorMatched);
}

static uint32_t ProbeUsableMtcSlots(HITLS_Ctx *ctx, CERT_MgrCtx *mgrCtx, const CERT_ExpectInfo *info)
{
    static const struct {
        uint32_t keyType;
        uint32_t slotBit;
    } kSlots[] = {
        {(uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK, TLS_MTC_SLOT_BIT_LANDMARK},
        {(uint32_t)TLS_CERT_KEY_TYPE_MTC_STANDALONE, TLS_MTC_SLOT_BIT_STANDALONE},
    };
    uint32_t mask = 0;
    for (uint32_t i = 0; i < sizeof(kSlots) / sizeof(kSlots[0]); i++) {
        CERT_Pair *pair = NULL;
        if (BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)kSlots[i].keyType, (uintptr_t *)&pair) != HITLS_SUCCESS ||
            pair == NULL || pair->cert == NULL || pair->privateKey == NULL) {
            continue;
        }
        SAL_CERT_ErrSnapshot errSnap;
        SAL_CERT_ErrStackSave(&errSnap);
#ifdef HITLS_TLS_FEATURE_SECURITY
        if (CheckCertKeySecbits(ctx, pair->cert, pair->privateKey, false) != HITLS_SUCCESS) {
            SAL_CERT_ErrStackRestore(&errSnap);
            continue;
        }
#endif
        if (CheckCertInfoInternal(ctx, info, pair->cert, false, true, false) == HITLS_SUCCESS) {
            mask |= kSlots[i].slotBit;
        }
        SAL_CERT_ErrStackRestore(&errSnap);
    }
    return mask;
}

/*
 * Server-side certificate selection when client offered trust_anchors and MTC is enabled.
 * Computes usable MTC slots for this handshake once (shared with PackServerTrustAnchors),
 * selects landmark or standalone if matched, or falls back to X.509 while preserving
 * peerTrustAnchorIds and mtcUsableSlotMask.
 */
static int32_t SelectMtcCert(HITLS_Ctx *ctx, CERT_MgrCtx *mgrCtx, CERT_ExpectInfo *info)
{
    uint32_t usableMask = ProbeUsableMtcSlots(ctx, mgrCtx, info);
    if (ctx->hsCtx != NULL) {
        ctx->hsCtx->mtcUsableSlotMask = usableMask;
        ctx->hsCtx->mtcTrustAnchorMatched = false;
    }

    uint32_t want = SAL_CERT_MtcSelectSlot(mgrCtx, usableMask,
        ctx->negotiatedInfo.peerTrustAnchorIds, ctx->negotiatedInfo.peerTrustAnchorIdsLen);
    if (want != 0) {
        CERT_Pair *certPair = NULL;
        int32_t ret = BSL_HASH_At(mgrCtx->certPairs, (uintptr_t)want, (uintptr_t *)&certPair);
        if (ret == HITLS_SUCCESS && certPair != NULL && certPair->cert != NULL && certPair->privateKey != NULL) {
            SAL_CERT_ErrSnapshot errSnap;
            SAL_CERT_ErrStackSave(&errSnap);
            ret = CheckCertInfoInternal(ctx, info, certPair->cert, true, true, false);
            SAL_CERT_ErrStackRestore(&errSnap);
            if (ret == HITLS_SUCCESS) {
                mgrCtx->currentCertKeyType = want;
                ctx->negotiatedInfo.useMtc = true;
                ctx->negotiatedInfo.useLandmark = (want == (uint32_t)TLS_CERT_KEY_TYPE_MTC_LANDMARK);
                if (ctx->hsCtx != NULL) {
                    ctx->hsCtx->mtcTrustAnchorMatched = true;
                }
                return HITLS_SUCCESS;
            }
        }
    }

    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID17447, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "Client trust anchors do not overlap any usable MTC candidate path; falling back to X.509.",
        0, 0, 0, 0);
    ctx->negotiatedInfo.useMtc = false;
    ctx->negotiatedInfo.useLandmark = false;
    if (ctx->hsCtx != NULL) {
        ctx->hsCtx->mtcTrustAnchorMatched = false;
    }
    return HITLS_CERT_ERR_SELECT_CERTIFICATE;
}
#endif /* HITLS_TLS_MTC */

int32_t HS_SelectCertByInfo(HITLS_Ctx *ctx, CERT_ExpectInfo *info)
{
    int32_t ret = HITLS_SUCCESS;
    CERT_MgrCtx *mgrCtx = ctx->config.tlsConfig.certMgrCtx;
    if (mgrCtx == NULL) {
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_UNREGISTERED_CALLBACK, BINLOG_ID16313, "unregistered callback");
    }
#ifdef HITLS_TLS_MTC
    if (ctx->isClient == false) {
        ctx->negotiatedInfo.useMtc = false;
        ctx->negotiatedInfo.useLandmark = false;
        if (ctx->hsCtx != NULL) {
            ctx->hsCtx->mtcUsableSlotMask = 0;
            ctx->hsCtx->mtcTrustAnchorMatched = false;
        }
        if (ctx->negotiatedInfo.version == HITLS_VERSION_TLS13 &&
            ctx->config.tlsConfig.isMtcSupport && ctx->negotiatedInfo.peerTrustAnchors) {
            if (SelectMtcCert(ctx, mgrCtx, info) == HITLS_SUCCESS) {
                return HITLS_SUCCESS;
            }
            /* fall through to standard X.509 selection below */
        }
    }
#endif /* HITLS_TLS_MTC */
#ifdef HITLS_TLS_PROTO_TLCP11
    if (ctx->negotiatedInfo.version == HITLS_VERSION_TLCP_DTLCP11) {
        ret = TlcpSelectCertByInfo(ctx, info);
    } else
#endif
    {
        ret = SelectCertByInfo(ctx, info);
    }
    if (ret == HITLS_SUCCESS) {
#ifdef HITLS_TLS_MTC
        if (!ctx->isClient) {
            ctx->negotiatedInfo.useMtc = false;
            ctx->negotiatedInfo.useLandmark = false;
            if (ctx->hsCtx != NULL) {
                ctx->hsCtx->mtcTrustAnchorMatched = false;
            }
        }
#endif
        return ret;
    }
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16151, BSL_LOG_LEVEL_INFO, BSL_LOG_BINLOG_TYPE_RUN,
        "select certificate fail. ret %d", ret, 0, 0, 0);
    mgrCtx->currentCertKeyType = TLS_CERT_KEY_TYPE_UNKNOWN;
    return HITLS_CERT_ERR_SELECT_CERTIFICATE;
}
