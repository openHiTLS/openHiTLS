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
#ifdef HITLS_PKI_X509_VFY_HOSTNAME
#include <string.h>
#include <ctype.h>
#include "hitls_pki_errno.h"
#include "securec.h"
#include "bsl_sal.h"
#include "hitls_pki_types.h"
#include "bsl_list.h"
#include "hitls_x509_local.h"
#include "hitls_pki_cert.h"
#include "bsl_err_internal.h"
#include "crypt_errno.h"
#include "hitls_pki_x509.h"

/**
 *  Matches a string against a pattern containing exactly one wildcard ('*').
 *  The wildcard matches zero or more characters.
*/
static int32_t WildcardMatchLabel(const char *pattern, size_t pLen, const char *text, size_t tLen)
{
    const char *star = (const char *)memchr(pattern, '*', pLen);
    if (star == NULL) {
        return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }
    size_t prefixLen = star - pattern;
    size_t suffixLen = pLen - prefixLen - 1;
    if (tLen < prefixLen + suffixLen) {
        return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }

    // Match prefix from the beginning
    for (size_t i = 0; i < prefixLen; i++) {
        if (tolower((unsigned char)pattern[i]) != tolower((unsigned char)text[i])) {
            return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
        }
    }

    // Match suffix from the end
    const char *pSuffix = star + 1;
    for (size_t i = 0; i < suffixLen; i++) {
        if (tolower((unsigned char)pSuffix[suffixLen - 1 - i]) != tolower((unsigned char)text[tLen - 1 - i])) {
            return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
        }
    }

    return HITLS_PKI_SUCCESS;
}

static int32_t MatchWildcardName(const char *pattern, const char *hostname, bool allowPartial)
{
    const char *star = strchr(pattern, '*');
    if (star == NULL) {
        return BSL_SAL_StrcaseCmp(pattern, hostname) == 0 ?
            HITLS_PKI_SUCCESS : HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }

    const char *pDot = strchr(pattern, '.');
    const char *hDot = strchr(hostname, '.');
    if (pDot == NULL || hDot == NULL || star > pDot || strchr(star + 1, '*') != NULL) {
        return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }

    // Only the first label can vary. Compare the entire fixed suffix once.
    const char *suffix = pDot + 1;
    if (*suffix == '\0' || *suffix == '.' || strstr(suffix, "..") != NULL ||
        BSL_SAL_StrcaseCmp(suffix, hDot + 1) != 0) {
        return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }

    size_t pLen = (size_t)(pDot - pattern);
    if (pLen == 1) {
        // A trailing root dot does not count as a second suffix label.
        const char *dot = strchr(suffix, '.');
        return (dot != NULL && dot[1] != '\0') ? HITLS_PKI_SUCCESS : HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }

    // RFC 6125 section 6.4.3 discourages partial wildcards inside A-labels.
    if (!allowPartial || (pLen >= 4 && tolower((unsigned char)pattern[0]) == 'x' &&
        tolower((unsigned char)pattern[1]) == 'n' && pattern[2] == '-' && pattern[3] == '-')) {
        return HITLS_X509_ERR_VFY_HOSTNAME_FAIL;
    }
    return WildcardMatchLabel(pattern, pLen, hostname, (size_t)(hDot - hostname));
}

static int32_t MatchWithSingleWildcard(const char *pattern, const char *hostname)
{
    return MatchWildcardName(pattern, hostname, false);
}

static int32_t MatchWithPartialWildcard(const char *pattern, const char *hostname)
{
    return MatchWildcardName(pattern, hostname, true);
}

int32_t X509_VerifyHostnameWithSan(HITLS_X509_Cert *cert, const char *hostname,
    int32_t (*MatchCb)(const char *pattern, const char *hostname))
{
    HITLS_X509_ExtSan san = {0};
    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_EXT_GET_SAN, &san, sizeof(san));
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    ret = HITLS_X509_ERR_EXT_NOT_FOUND;
    for (BslListNode *nameNode = BSL_LIST_FirstNode(san.names); nameNode != NULL;
        nameNode = BSL_LIST_GetNextNode(san.names, nameNode)) {
        HITLS_X509_GeneralName *gn = (HITLS_X509_GeneralName *)BSL_LIST_GetData(nameNode);
        if (gn == NULL || gn->type != HITLS_X509_GN_DNS) {
            continue;
        }

        char *dnsName = (char *)BSL_SAL_Malloc(gn->value.dataLen + 1);
        if (dnsName == NULL) {
            HITLS_X509_ClearSubjectAltName(&san);
            return BSL_MALLOC_FAIL;
        }
        (void)memcpy_s(dnsName, gn->value.dataLen + 1, gn->value.data, gn->value.dataLen);
        dnsName[gn->value.dataLen] = '\0';
        ret = MatchCb(dnsName, hostname);
        BSL_SAL_Free(dnsName);
        if (ret == HITLS_PKI_SUCCESS) {
            break;
        }
    }

    BSL_LIST_FREE(san.names, NULL);
    return ret;
}

int32_t X509_VerifyHostnameWithCn(HITLS_X509_Cert *cert, const char *hostname,
    int32_t (*MatchCb)(const char *pattern, const char *hostname))
{
    BSL_Buffer cnName = {0};
    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_GET_SUBJECT_CN_STR, &cnName, sizeof(cnName));
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = MatchCb((const char *)cnName.data, hostname);
    BSL_SAL_Free(cnName.data);
    return ret;
}
 
int32_t HITLS_X509_VerifyIdentity(HITLS_X509_Cert *cert, uint32_t flags, uint32_t type, const char *hostname,
    uint32_t hostnameLen)
{
    if (cert == NULL || hostname == NULL || hostnameLen == 0 || type != HITLS_GEN_DNS) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    if (hostnameLen != (uint32_t)strlen(hostname)) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    // according to flag to select match function callback
    int32_t (*MatchCb)(const char *pattern, const char *hostname);
    if ((flags & HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD) != 0) {
        MatchCb = MatchWithPartialWildcard; // ref RFC6125
    } else {
        MatchCb = MatchWithSingleWildcard; // ref RFC9525
    }

    int32_t ret = X509_VerifyHostnameWithSan(cert, hostname, MatchCb);
    // For compatibility with RFC6125, if SAN is not present, fall back to checking CN.
    if (ret == HITLS_X509_ERR_EXT_NOT_FOUND) {
        return X509_VerifyHostnameWithCn(cert, hostname, MatchCb);
    }
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

int32_t HITLS_X509_CheckKey(HITLS_X509_Cert *cert, CRYPT_EAL_PkeyCtx *prvKey)
{
    if (cert == NULL || prvKey == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }

    CRYPT_EAL_PkeyCtx *pubKey = NULL;
    int32_t ret = HITLS_X509_CertCtrl(cert, HITLS_X509_GET_PUBKEY, &pubKey, sizeof(CRYPT_EAL_PkeyCtx *));
    if (ret != HITLS_PKI_SUCCESS || pubKey == NULL) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    ret = CRYPT_EAL_PkeyPairCheck(pubKey, prvKey);
    CRYPT_EAL_PkeyFreeCtx(pubKey);
    if (ret != CRYPT_SUCCESS ) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_CERT_NOT_MATCH_KEY);
        return HITLS_X509_ERR_CERT_NOT_MATCH_KEY;
    }
    return HITLS_PKI_SUCCESS;
}
#endif // HITLS_PKI_X509_VFY_HOSTNAME
