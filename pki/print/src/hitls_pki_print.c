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
#ifdef HITLS_PKI_INFO
#include <string.h>
#include <inttypes.h>
#include "bsl_sal.h"
#include "bsl_list.h"
#include "bsl_asn1_internal.h"
#include "bsl_obj_internal.h"
#include "bsl_err_internal.h"
#include "bsl_print.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_md.h"
#include "crypt_errno.h"
#include "crypt_codecskey.h"
#include "crypt_utils.h"
#include "hitls_pki_errno.h"
#include "hitls_x509_local.h"
#ifdef HITLS_PKI_INFO_CRT
#include "hitls_cert_local.h"
#endif
#ifdef HITLS_PKI_INFO_CSR
#include "hitls_csr_local.h"
#include "hitls_pki_csr.h"
#endif
#ifdef HITLS_PKI_INFO_CRL
#include "hitls_crl_local.h"
#include "hitls_pki_crl.h"
#endif
#ifdef HITLS_PKI_INFO_OCSP
#include "hitls_ocsp_local.h"
#include "hitls_pki_ocsp.h"
#endif
#include "hitls_pki_utils.h"
#include "hitls_print_local.h"

#define HITLS_X509_IPV4_LEN 4
#define HITLS_X509_IPV6_LEN 16

#define HITLS_X509_UNKNOWN        "Unknown\n"
#define HITLS_X509_UNSUPPORT      "<unsupported>"
#define HITLS_X509_UNSUPPORT_N    "<unsupported>\n"
#define HITLS_X509_V3_EXT         "X509V3 extensions:\n"
#define HITLS_X509_UNSUPPORT_EXT  "<Unsupported extension>\n"
#define HITLS_X509_PRINT_NEW_LINE "\n"
typedef struct {
    uint32_t type;
    const char *name;
} HITLS_X509_TypeNameMap;

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR)

static HITLS_X509_TypeNameMap g_keyUsageNameMap[] = {
    {HITLS_X509_EXT_KU_DIGITAL_SIGN, "Digital Signature"},
    {HITLS_X509_EXT_KU_NON_REPUDIATION, "Non Repudiation"},
    {HITLS_X509_EXT_KU_KEY_ENCIPHERMENT, "Key Encipherment"},
    {HITLS_X509_EXT_KU_DATA_ENCIPHERMENT, "Data Encipherment"},
    {HITLS_X509_EXT_KU_KEY_AGREEMENT, "Key Agreement"},
    {HITLS_X509_EXT_KU_KEY_CERT_SIGN, "Certificate Sign"},
    {HITLS_X509_EXT_KU_CRL_SIGN, "CRL Sign"},
    {HITLS_X509_EXT_KU_ENCIPHER_ONLY, "Encipher Only"},
    {HITLS_X509_EXT_KU_DECIPHER_ONLY, "Decipher Only"},
};
#define HITLS_X509_KU_CNT (sizeof(g_keyUsageNameMap) / sizeof(g_keyUsageNameMap[0]))
#endif // HITLS_PKI_INFO_CRT || HITLS_PKI_INFO_CSR

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR) || defined(HITLS_PKI_INFO_CRL)
static HITLS_X509_TypeNameMap g_gnNameMap[] = {
    {HITLS_X509_GN_OTHER, "OtherName"},
    {HITLS_X509_GN_EMAIL, "Email"},
    {HITLS_X509_GN_DNS, "DNS"},
    {HITLS_X509_GN_X400, "X400Name"},
    {HITLS_X509_GN_DNNAME, "DirName"},
    {HITLS_X509_GN_EDI, "EdiPartyName"},
    {HITLS_X509_GN_URI, "URI"},
    {HITLS_X509_GN_IP, "IP Address"},
    {HITLS_X509_GN_SRV, "SRVName"},
    {HITLS_X509_GN_RID, "Registered ID"},
};

#define HITLS_X509_GN_NAME_CNT (sizeof(g_gnNameMap) / sizeof(g_gnNameMap[0]))
#endif // HITLS_PKI_INFO_CRT || HITLS_PKI_INFO_CSR || HITLS_PKI_INFO_CRL

#if defined(HITLS_PKI_INFO_CRL)
static HITLS_X509_TypeNameMap g_revokedReasonNameMap[] = {
    {HITLS_X509_REVOKED_REASON_UNSPECIFIED, "Unspecified"},
    {HITLS_X509_REVOKED_REASON_KEY_COMPROMISE, "Key Compromise"},
    {HITLS_X509_REVOKED_REASON_CA_COMPROMISE, "CA Compromise"},
    {HITLS_X509_REVOKED_REASON_AFFILIATION_CHANGED, "Affiliation Changed"},
    {HITLS_X509_REVOKED_REASON_SUPERSEDED, "Superseded"},
    {HITLS_X509_REVOKED_REASON_CESSATION_OF_OPERATION, "Cessation Of Operation"},
    {HITLS_X509_REVOKED_REASON_CERTIFICATE_HOLD, "Certificate Hold"},
    {HITLS_X509_REVOKED_REASON_REMOVE_FROM_CRL, "Remove From Crl"},
    {HITLS_X509_REVOKED_REASON_PRIVILEGE_WITHDRAWN, "Privilege Withdrawn"},
    {HITLS_X509_REVOKED_REASON_AA_COMPROMISE, "AA Compromise"},
};

#define HITLS_X509_REVOKED_REASN_NAME_CNT (sizeof(g_revokedReasonNameMap) / sizeof(g_revokedReasonNameMap[0]))
#endif

static int32_t g_nameFlag = HITLS_PKI_PRINT_DN_RFC2253;

static char g_rfc2253Ecsape[] = {',', '+', '"', '\\', '<', '>', ';'};

#define RFC2253_ESCAPE_CHAR_CNT (sizeof(g_rfc2253Ecsape) / sizeof(char))

#ifdef HITLS_PKI_INFO_DN_CONF
int32_t HITLS_PKI_SetPrintFlag(int32_t val)
{
    g_nameFlag = val;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_PKI_GetPrintFlag(void)
{
    return g_nameFlag;
}
#endif

static const char *GetNameByOid(BslOidString *oid)
{
    const char *res = NULL;
    if (g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253) {
        BslCid cid = BSL_OBJ_GetCID(oid);
        const BslAsn1DnInfo *dnInfo = BSL_OBJ_GetDnInfoFromCid(cid);
        if (dnInfo != NULL) {
            res = dnInfo->shortName;
        }
        if (res == NULL) {
            res = BSL_OBJ_GetOidNameFromOid(oid);
        }
    } else {
        res = BSL_OBJ_GetOidNameFromOid(oid);
    }
    return res == NULL ? "Unknown" : res;
}

static bool NeedQuote(BSL_ASN1_Buffer *value)
{
    if (g_nameFlag != HITLS_PKI_PRINT_DN_ONELINE) {
        return false;
    }
    for (uint32_t i = 0; i < value->len; i++) {
        if (i == 0 && (value->buff[i] == '#' || value->buff[i] == ' ')) {
            return true;
        }
        if (value->buff[i] == ',' || value->buff[i] == '<' || value->buff[i] == '>') {
            return true;
        }
    }
    return false;
}

static bool CharInList(char c, char *list, uint32_t listSize)
{
    for (uint32_t i = 0; i < listSize; i++) {
        if (c == list[i]) {
            return true;
        }
    }
    return false;
}

/*
 * RFC2253: section 2.4
 * The following characters need to be escaped"
 * (1) a space or "#" character occurring at the beginning of the string
 * (2) a space character occurring at the end of the string
 * (3) one of the characters ",", "+", """, "\", "<", ">" or ";"
 */
static bool Rfc2253Escape(uint8_t *cur, uint64_t c, uint8_t *begin, uint8_t *end)
{
    return g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253 &&               // RFC 2253
           ((cur == begin && (c == ' ' || c == '#')) ||               // (1)
           (cur + 1 == end && c == ' ') ||                            // (2)
           CharInList((char)c, g_rfc2253Ecsape, RFC2253_ESCAPE_CHAR_CNT));  // (3)
}

static int32_t PrintDnNameValue(BSL_ASN1_Buffer *value, BSL_UIO *uio)
{
    uint8_t *cur = value->buff;
    uint8_t *end = value->buff + value->len;
    uint64_t c;
    char quote = '"';
    bool needQuote = NeedQuote(value);
    if (needQuote && BSL_PRINT_Buff(0, uio, &quote, 1) != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_DNNAME_VALUE);
        return HITLS_PRINT_ERR_DNNAME_VALUE;
    }
    char *fmt;
    int32_t ret;
    char tmpC;
    while (cur != end) {
        c = *cur;
        fmt = NULL;
        tmpC = 0;
        if (c < ' ' || c > '~') {  // control character
            fmt = "\\%02"PRIX64"";
        } else if (Rfc2253Escape(cur, c, value->buff, end) == true) {
            fmt = "\\%c";
            tmpC = (char)c;
        } else if (needQuote && c == '"') {
            fmt = "\\\"";
        }
        if (tmpC != 0) {
            ret = fmt == NULL ? BSL_PRINT_Buff(0, uio, &tmpC, 1) : BSL_PRINT_Fmt(0, uio, fmt, tmpC);
        } else {
            tmpC = (char)c;
            ret = fmt == NULL ? BSL_PRINT_Buff(0, uio, &tmpC, 1) : BSL_PRINT_Fmt(0, uio, fmt, c);
        }
        if (ret != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_DNNAME_VALUE);
            return HITLS_PRINT_ERR_DNNAME_VALUE;
        }
        cur++;
    }

    if (needQuote && BSL_PRINT_Buff(0, uio, &quote, 1) != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_DNNAME_VALUE);
        return HITLS_PRINT_ERR_DNNAME_VALUE;
    }
    return HITLS_PKI_SUCCESS;
}

#ifdef HITLS_PKI_INFO_DN_CONF
static char *GetPrefixFmt(bool preLayerIs2, bool isFirst)
{
    if (preLayerIs2) {
        if (g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253) {
            return "+%s=";
        }
        return " + %s = ";  // multiline or oneline
    }
    if (g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253) {
        return isFirst ? "%s=" : ",%s=";
    }
    if (g_nameFlag == HITLS_PKI_PRINT_DN_ONELINE) {
        return isFirst ? "%s = " : ", %s = ";
    }
    return "%s = ";  // multiline
}
#else
static char *GetPrefixFmt(bool preLayerIs2, bool isFirst)
{
    if (preLayerIs2 == true) {
        return "+%s=";
    }
    return isFirst ? "%s=" : ",%s=";
}
#endif

int32_t HITLS_PKI_PrintDnName(uint32_t layer, BslList *list, bool newLine, BSL_UIO *uio)
{
    BslOidString oid = {0};
    const char *oidName = NULL;
    bool preLayerIs2 = false;
    int8_t namePosFlag = -1;  // -1: not start; 0: first; 1: others
    int32_t ret = HITLS_PKI_SUCCESS;

    BSL_ERR_SET_MARK();
    for (BslListNode *nameNode = g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253 ? BSL_LIST_LastNode(list) :
        BSL_LIST_FirstNode(list); nameNode != NULL;
        nameNode = g_nameFlag == HITLS_PKI_PRINT_DN_RFC2253 ? BSL_LIST_GetPrevNode(nameNode) :
        BSL_LIST_GetNextNode(list, nameNode)) {
        HITLS_X509_NameNode *name = (HITLS_X509_NameNode *)BSL_LIST_GetData(nameNode);
        if (name->layer == 1) {
            preLayerIs2 = false;
            continue;
        }
        namePosFlag = namePosFlag == -1 ? 0 : 1;
        oid.octs = (char *)name->nameType.buff;
        oid.octetLen = name->nameType.len;
        oidName = GetNameByOid(&oid);
        /* prefix: name */
        if (g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE) {
            if (namePosFlag == 0) {  // first: Only indent
                ret = BSL_PRINT_Buff(layer, uio, NULL, 0);
            } else if (!preLayerIs2) {  // not first or multi: Line wrap and indent
                ret = BSL_PRINT_Fmt(0, uio, "\n") != 0 || BSL_PRINT_Buff(layer, uio, NULL, 0) != 0;
            }
            if (ret != 0) {
                BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_DNNAME);
                return HITLS_PRINT_ERR_DNNAME;
            }
        }
        if (BSL_PRINT_Fmt(0, uio, GetPrefixFmt(preLayerIs2, namePosFlag == 0), oidName) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_DNNAME);
            return HITLS_PRINT_ERR_DNNAME;
        }
        /* value */
        if (name->nameValue.buff != NULL && name->nameValue.len != 0) {
            if (PrintDnNameValue(&name->nameValue, uio) != 0) {
                return HITLS_PRINT_ERR_DNNAME_VALUE;
            }
        }
        preLayerIs2 = name->layer != 1;
    }
    BSL_ERR_POP_TO_MARK();
    if (newLine) {
        return BSL_PRINT_Buff(0, uio, HITLS_X509_PRINT_NEW_LINE, strlen(HITLS_X509_PRINT_NEW_LINE)) == 0
                   ? HITLS_PKI_SUCCESS
                   : HITLS_PRINT_ERR_DNNAME;
    }

    return HITLS_PKI_SUCCESS;
}

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR) || defined(HITLS_PKI_INFO_CRL)

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR)
static int32_t PrintBCons(HITLS_X509_CertExt *certExt, uint32_t layer, BSL_UIO *uio)
{
    if (certExt == NULL) {
        return HITLS_PKI_SUCCESS;
    }
    if (certExt->maxPathLen >= 0) {
        return BSL_PRINT_Fmt(layer, uio, "CA:%s, pathlen:%d\n", certExt->isCa ? "TRUE" : "FALSE",
            certExt->maxPathLen);
    } else {
        return BSL_PRINT_Fmt(layer, uio, "CA:%s\n", certExt->isCa ? "TRUE" : "FALSE");
    }
}

static int32_t PrintKeyUsage(HITLS_X509_CertExt *certExt, uint32_t layer, BSL_UIO *uio)
{
    if (certExt == NULL) {
        return HITLS_PKI_SUCCESS;
    }
    uint32_t cnt = 0;
    char *fmt = NULL;
    for (uint32_t i = 0; i < HITLS_X509_KU_CNT; i++) {
        if ((certExt->keyUsage & g_keyUsageNameMap[i].type) == 0) {
            continue;
        }
        fmt = cnt == 0 ? "%s" : ", %s";
        (void)BSL_PRINT_Fmt(cnt == 0 ? layer : 0, uio, fmt, g_keyUsageNameMap[i].name);
        cnt++;
    }
    if (cnt == 0) {
        return HITLS_PKI_SUCCESS;
    }
    return BSL_PRINT_Buff(0, uio, HITLS_X509_PRINT_NEW_LINE, strlen(HITLS_X509_PRINT_NEW_LINE)) == 0
               ? HITLS_PKI_SUCCESS
               : HITLS_PRINT_ERR_EXT_KU;
}
#endif

static int32_t PrintIpAddress(BSL_Buffer *ip, uint32_t layer, BSL_UIO *uio)
{
    if (ip->dataLen == HITLS_X509_IPV4_LEN) {
        return BSL_PRINT_Fmt(layer, uio, "%d.%d.%d.%d", ip->data[0], ip->data[1],
            ip->data[2], ip->data[3]); // 0,1,2,3: Displays the decimal number of each byte of the IP address.
    } else if (ip->dataLen == HITLS_X509_IPV6_LEN) {
        int32_t ret;
        for (uint32_t i = 0; i < HITLS_X509_IPV6_LEN; i += 2) { // Print 2 bytes at a time.
            ret = BSL_PRINT_Fmt(
                layer, uio, (i + 2) == HITLS_X509_IPV6_LEN ? "%X" : "%X:", // Print 2 bytes at a time.
                ip->data[i] << 8 | ip->data[i + 1]); // left shift 8 bits
            if (ret != 0) {
                BSL_ERR_PUSH_ERROR(ret);
                return ret;
            }
        }
        return HITLS_PKI_SUCCESS;
    } else {
        return BSL_PRINT_Fmt(layer, uio, "<invalid length=%d>", ip->dataLen);
    }
}

static int32_t PrintGeneralName(HITLS_X509_GeneralName *gn, bool first, uint32_t layer, BSL_UIO *uio)
{
    const char *name = NULL;
    for (uint32_t i = 0; i < HITLS_X509_GN_NAME_CNT; i++) {
        if (g_gnNameMap[i].type == gn->type) {
            name = g_gnNameMap[i].name;
            break;
        }
    }
    if (name == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_GNNAME_UNKNOWN);
        return HITLS_PRINT_ERR_GNNAME_UNKNOWN;
    }
    int32_t ret = BSL_PRINT_Fmt(layer, uio, first ? "%s:" : ", %s:", name);
    if (ret != 0) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    switch (gn->type) {
        case HITLS_X509_GN_EMAIL:
        case HITLS_X509_GN_DNS:
        case HITLS_X509_GN_URI:
        case HITLS_X509_GN_SRV:
            return BSL_PRINT_Buff(0, uio, gn->value.data, gn->value.dataLen);
        case HITLS_X509_GN_IP:
            return PrintIpAddress(&gn->value, 0, uio);
        case HITLS_X509_GN_DNNAME:
            return HITLS_PKI_PrintDnName(0, (BslList *)(uintptr_t)gn->value.data, false, uio);
        default:
            return BSL_PRINT_Buff(0, uio, HITLS_X509_UNSUPPORT, strlen(HITLS_X509_UNSUPPORT));
    }
}

static int32_t PrintGeneralNames(BslList *list, uint32_t layer, BSL_UIO *uio)
{
    uint32_t cnt = 0;
    int32_t ret;
    for (BslListNode *nameNode = BSL_LIST_FirstNode(list); nameNode != NULL;
        nameNode = BSL_LIST_GetNextNode(list, nameNode)) {
        HITLS_X509_GeneralName *gn = (HITLS_X509_GeneralName *)BSL_LIST_GetData(nameNode);
        ret = PrintGeneralName(gn, cnt == 0, cnt == 0 ? layer : 0, uio);
        if (ret != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_GNNAME);
            return HITLS_PRINT_ERR_GNNAME;
        }
        cnt++;
    }
    if (cnt == 0) {
        return HITLS_PKI_SUCCESS;
    }
    return BSL_PRINT_Buff(0, uio, HITLS_X509_PRINT_NEW_LINE, strlen(HITLS_X509_PRINT_NEW_LINE)) == 0
               ? HITLS_PKI_SUCCESS
               : HITLS_PRINT_ERR_GNNAME;
}

static int32_t PrintAki(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_ExtAki aki = {0};
    int32_t ret = HITLS_X509_ParseAuthorityKeyId(entry, &aki);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    if (aki.kid.data != NULL) {
        (void)BSL_PRINT_Fmt(layer, uio, "Keyid: ");
        if (BSL_PRINT_Hex(0, true, aki.kid.data, aki.kid.dataLen, uio) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_AKI_KID);
            ret = HITLS_PRINT_ERR_EXT_AKI_KID;
            goto EXIT;
        }
    }
    if (aki.issuerName != NULL) {
        if (PrintGeneralNames(aki.issuerName, layer, uio) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_AKI_ISSUER);
            ret = HITLS_PRINT_ERR_EXT_AKI_ISSUER;
            goto EXIT;
        }
    }
    if (aki.serialNum.data != NULL) {
        (void)BSL_PRINT_Fmt(layer, uio, "Serial: ");
        if (BSL_PRINT_Hex(0, true, aki.serialNum.data, aki.serialNum.dataLen, uio) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_AKI_SERIAL);
            ret = HITLS_PRINT_ERR_EXT_AKI_SERIAL;
            goto EXIT;
        }
    }
EXIT:
    HITLS_X509_ClearAuthorityKeyId(&aki);
    return ret;
}

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR)
static int32_t PrintSki(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_ExtSki ski = {0};
    int32_t ret = HITLS_X509_ParseSubjectKeyId(entry, &ski);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (ski.kid.data != NULL) {
        if (BSL_PRINT_Hex(layer, true, ski.kid.data, ski.kid.dataLen, uio) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_SKI);
            return HITLS_PRINT_ERR_EXT_SKI;
        }
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintSan(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_ExtSan san = {0};
    int32_t ret = HITLS_X509_ParseSubjectAltName(entry, &san);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (BSL_LIST_COUNT(san.names) != 0) {
        ret = PrintGeneralNames(san.names, layer, uio);
    }
    HITLS_X509_ClearSubjectAltName(&san);
    return ret;
}

static int32_t PrintExtendedKeyUsage(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_ExtExKeyUsage exKu = {0};
    int32_t ret = HITLS_X509_ParseExtendedKeyUsage(entry, &exKu);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint32_t cnt = 0;
    char *fmt = NULL;
    const char *name = NULL;
    for (BslListNode *oidNode = BSL_LIST_FirstNode(exKu.oidList); oidNode != NULL;
        oidNode = BSL_LIST_GetNextNode(exKu.oidList, oidNode)) {
        BSL_Buffer *oid = (BSL_Buffer *)BSL_LIST_GetData(oidNode);
        fmt = cnt == 0 ? "%s" : ", %s";
        name = BSL_OBJ_GetOidNameFromOidBuff(oid->data, oid->dataLen);
        if (BSL_PRINT_Fmt(cnt == 0 ? layer : 0, uio, fmt, name == NULL ? HITLS_X509_UNKNOWN : name) != 0) {
            HITLS_X509_ClearExtendedKeyUsage(&exKu);
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_EXTKU);
            return HITLS_PRINT_ERR_EXT_EXTKU;
        }
        cnt++;
    }
    HITLS_X509_ClearExtendedKeyUsage(&exKu);
    if (cnt == 0) {
        return HITLS_PKI_SUCCESS;
    }
    return BSL_PRINT_Buff(0, uio, HITLS_X509_PRINT_NEW_LINE, strlen(HITLS_X509_PRINT_NEW_LINE)) == 0
               ? HITLS_PKI_SUCCESS
               : HITLS_PRINT_ERR_EXT_EXTKU;
}
#endif

#ifdef HITLS_PKI_INFO_CRL
static int32_t PrintCrlNumber(HITLS_X509_Ext *ext, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_ExtCrlNumber number = {0};
    int32_t ret = X509_ExtCtrl(ext, HITLS_X509_EXT_GET_CRLNUMBER, &number, sizeof(HITLS_X509_ExtCrlNumber));
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return BSL_PRINT_Number(layer, NULL, number.crlNumber.data, number.crlNumber.dataLen, uio);
}
#endif

#ifdef HITLS_PKI_INFO_OCSP
static int32_t PrintOcspNonce(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    uint8_t *temp = entry->extnValue.buff;
    uint32_t tempLen = entry->extnValue.len;
    uint32_t nonceLen = 0;
    int32_t ret = BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_OCTETSTRING, &temp, &tempLen, &nonceLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (tempLen != nonceLen) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_NO_ENOUGH);
        return HITLS_X509_ERR_PARSE_NO_ENOUGH;
    }
    if (nonceLen == 0 || nonceLen > HITLS_OCSP_NONCE_MAX_LEN) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_EXT_OCSP_NONCE_LEN);
        return HITLS_X509_ERR_EXT_OCSP_NONCE_LEN;
    }
    return BSL_PRINT_Hex(layer, false, temp, nonceLen, uio) == 0 ? HITLS_PKI_SUCCESS : HITLS_PRINT_ERR_EXT;
}
#endif

static int32_t PrintExt(HITLS_X509_Ext *ext, HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    switch (entry->cid) {
        case BSL_CID_CE_AUTHORITYKEYIDENTIFIER:
            return PrintAki(entry, layer, uio);
#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR)
        case BSL_CID_CE_BASICCONSTRAINTS:
            return PrintBCons(ext->extData, layer, uio);
        case BSL_CID_CE_KEYUSAGE:
            return PrintKeyUsage(ext->extData, layer, uio);
        case BSL_CID_CE_SUBJECTKEYIDENTIFIER:
            return PrintSki(entry, layer, uio);
        case BSL_CID_CE_SUBJECTALTNAME:
            return PrintSan(entry, layer, uio);
        case BSL_CID_CE_EXTKEYUSAGE:
            return PrintExtendedKeyUsage(entry, layer, uio);
#endif
#ifdef HITLS_PKI_INFO_CRL
        case BSL_CID_CE_CRLNUMBER:
            return PrintCrlNumber(ext, layer, uio);
#endif
#ifdef HITLS_PKI_INFO_OCSP
        case BSL_CID_PKIX_OCSP_NONCE:
            return PrintOcspNonce(entry, layer, uio);
#endif
        default:
            return BSL_PRINT_Buff(layer, uio, HITLS_X509_UNSUPPORT_N, strlen(HITLS_X509_UNSUPPORT_N)) == 0
                       ? HITLS_PKI_SUCCESS
                       : HITLS_PRINT_ERR_EXT;
    }
}

static int32_t PrintUnknownExtName(HITLS_X509_ExtEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    char *tmpName = BSL_OBJ_GetOidNumericString(entry->extnId.buff, entry->extnId.len);
    if (tmpName != NULL) {
        int32_t ret = BSL_PRINT_Fmt(layer, uio, "%s\n", tmpName);
        BSL_SAL_Free(tmpName);
        if (ret != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_NAME);
            return HITLS_PRINT_ERR_EXT_NAME;
        }
        return HITLS_PKI_SUCCESS;
    }
    if (BSL_PRINT_Buff(layer, uio, HITLS_X509_UNSUPPORT_EXT, strlen(HITLS_X509_UNSUPPORT_EXT)) != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_NAME);
        return HITLS_PRINT_ERR_EXT_NAME;
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintExtList(HITLS_X509_Ext *ext, BslCid extCid, uint32_t layer, BSL_UIO *uio, bool printAll)
{
    /* Initial ret is also the result when nothing is printed:
     * printAll with an empty list succeeds; a filtered list without a match reports EXT_NOT_FOUND. */
    int32_t ret = printAll ? HITLS_PKI_SUCCESS : HITLS_X509_ERR_EXT_NOT_FOUND;
    const char *extName = NULL;
#ifdef HITLS_PKI_INFO_DN_CONF
    int32_t tmpNameFlag = g_nameFlag;
    g_nameFlag = HITLS_PKI_PRINT_DN_RFC2253; /* The ext content must be printed in one line. Therefore, the format of
                                                 dirname is RFC2253. */
#endif
    for (BslListNode *extNode = BSL_LIST_FirstNode(ext->extList); extNode != NULL;
        extNode = BSL_LIST_GetNextNode(ext->extList, extNode)) {
        HITLS_X509_ExtEntry *entry = (HITLS_X509_ExtEntry *)BSL_LIST_GetData(extNode);
        if (!printAll && entry->cid != extCid) {
            continue;
        }
        extName = BSL_OBJ_GetOidNameFromCID(entry->cid);
        if (extName == NULL) {
            ret = PrintUnknownExtName(entry, layer, uio);
            if (ret != HITLS_PKI_SUCCESS) {
                goto EXIT;
            }
            continue;
        }
        if (BSL_PRINT_Fmt(layer, uio, "%s:%s\n", extName, entry->critical ? " critical" : "") != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_NAME);
            ret = HITLS_PRINT_ERR_EXT_NAME;
            goto EXIT;
        }

        ret = PrintExt(ext, entry, layer + 1, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            goto EXIT;
        }
    }
EXIT:
#ifdef HITLS_PKI_INFO_DN_CONF
    g_nameFlag = tmpNameFlag;
#endif
    return ret;
}

static int32_t PrintX509Ext(HITLS_X509_Ext *ext, bool isCertExt, uint32_t layer, BSL_UIO *uio)
{
    int32_t count = BSL_LIST_COUNT(ext->extList);
    if (count == 0) {
        return HITLS_PKI_SUCCESS;
    }
    if (isCertExt) {
        if (BSL_PRINT_Buff(layer, uio, HITLS_X509_V3_EXT, strlen(HITLS_X509_V3_EXT)) != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_NAME);
            return HITLS_PRINT_ERR_EXT_NAME;
        }
    }

    return PrintExtList(ext, 0, layer + 1, uio, true);
}

#ifdef HITLS_PKI_INFO_CRT
int32_t HITLS_X509_PrintCertExtension(HITLS_X509_Cert *cert, BslCid extCid, uint32_t layer, BSL_UIO *uio)
{
    if (cert == NULL || uio == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    return PrintExtList(&cert->tbs.ext, extCid, layer, uio, false);
}
#endif

#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR)
static const char *GetPkeyAlgName(CRYPT_EAL_PkeyCtx *pkey)
{
    int32_t padType = 0;
    int32_t ret;
    switch (CRYPT_EAL_PkeyGetId(pkey)) {
        case CRYPT_PKEY_RSA: {
            ret = CRYPT_EAL_PkeyCtrl(pkey, CRYPT_CTRL_GET_RSA_PADDING, &padType, sizeof(padType));
            if (ret != CRYPT_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return HITLS_X509_UNSUPPORT;
            }
            const char *name = BSL_OBJ_GetOidNameFromCID(padType == CRYPT_EMSA_PSS ? BSL_CID_RSASSAPSS : BSL_CID_RSA);
            return name == NULL ? HITLS_X509_UNSUPPORT : name;
        }
        case CRYPT_PKEY_DSA: {
            const char *name = BSL_OBJ_GetOidNameFromCID(BSL_CID_DSA);
            return name == NULL ? HITLS_X509_UNSUPPORT : name;
        }
        case CRYPT_PKEY_ECDSA:
        case CRYPT_PKEY_SM2: {
            const char *name = BSL_OBJ_GetOidNameFromCID(BSL_CID_EC_PUBLICKEY);
            return name == NULL ? HITLS_X509_UNSUPPORT : name;
        }
        default:
            return HITLS_X509_UNSUPPORT;
    }
}

static int32_t PrintPubKey(uint32_t layer, CRYPT_EAL_PkeyCtx *pkey, BSL_UIO *uio)
{
    const char *name = GetPkeyAlgName(pkey);
    (void)BSL_PRINT_Fmt(layer, uio, "Subject Public Key Info:\n");
    (void)BSL_PRINT_Fmt(layer + 1, uio, "Public Key Algorithm: %s\n", name);
    return CRYPT_EAL_PrintPubkey(layer + 1 + 1, pkey, uio);
}
#endif

static int32_t PrintSignAlgInfo(uint32_t layer, HITLS_X509_Asn1AlgId *algId, BSL_UIO *uio)
{
    const char *name = BSL_OBJ_GetOidNameFromCID(algId->algId);
    if (name == NULL) {
        name = HITLS_X509_UNKNOWN;
    }
    (void)BSL_PRINT_Fmt(layer, uio, "Signature Algorithm: %s\n", name);

    if (algId->algId == BSL_CID_RSASSAPSS) {
#ifdef HITLS_CRYPTO_RSA
        return CRYPT_EAL_PrintRsaPssPara(layer + 1, &algId->rsaPssParam, uio);
#else
        return HITLS_PRINT_ERR_SIGN_ALG_UNSUPPORT;
#endif
    }
    return HITLS_PKI_SUCCESS;
}
#endif

#ifdef HITLS_PKI_INFO_CRT
static int32_t PrintCertTbs(uint32_t layer, HITLS_X509_CertTbs *tbs, BSL_UIO *uio)
{
    /* version */
    (void)BSL_PRINT_Fmt(layer, uio, "Version: %"PRIu32" (0x%02"PRIx32")\n",
        (uint32_t)tbs->version + 1U, (uint32_t)tbs->version);
    /* serial number */
    RETURN_RET_IF(
        BSL_PRINT_Number(layer, "Serial Number", tbs->serialNum.buff, tbs->serialNum.len, uio) != 0,
        HITLS_PRINT_ERR_CERT_TBS);
    /* signature algorithm */
    int32_t ret = PrintSignAlgInfo(layer, &tbs->signAlgId, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    /* issuer */
    (void)BSL_PRINT_Fmt(layer, uio, g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE ? "Issuer: \n" : "Issuer: ");
    ret = HITLS_PKI_PrintDnName(layer + 1, tbs->issuerName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* validity */
    (void)BSL_PRINT_Fmt(layer, uio, "Validity:\n");
    (void)BSL_PRINT_Fmt(layer + 1, uio, "Not Before: ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.start, uio) != 0, HITLS_PRINT_ERR_CERT_TBS);
    (void)BSL_PRINT_Fmt(layer + 1, uio, "Not After : ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.end, uio) != 0, HITLS_PRINT_ERR_CERT_TBS);

    /* subject */
    (void)BSL_PRINT_Fmt(layer, uio, g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE ? "Subject: \n" : "Subject: ");
    ret = HITLS_PKI_PrintDnName(layer + 1, tbs->subjectName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* pubkey info */
    ret = PrintPubKey(layer, tbs->ealPubKey, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    /* extensions */
    return PrintX509Ext(&tbs->ext, true, layer, uio);
}

static int32_t PrintCertBrief(HITLS_X509_Cert *cert, BSL_UIO *uio)
{
    HITLS_X509_CertTbs *tbs = &cert->tbs;
    uint32_t layer = 0;
    int32_t ret;

    /* Version */
    (void)BSL_PRINT_Fmt(layer, uio, "Version: %"PRIu32"\n", (uint32_t)tbs->version + 1U);

    /* Serial Number */
    (void)BSL_PRINT_Fmt(layer, uio, "Serial Number: ");
    RETURN_RET_IF(BSL_PRINT_Number(layer, NULL, tbs->serialNum.buff, tbs->serialNum.len, uio) != 0,
        HITLS_PRINT_ERR_CERT_TBS);

    /* Issuer */
    (void)BSL_PRINT_Fmt(layer, uio, "Issuer: ");
    ret = HITLS_PKI_PrintDnName(0, tbs->issuerName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* Subject */
    (void)BSL_PRINT_Fmt(layer, uio, "Subject: ");
    ret = HITLS_PKI_PrintDnName(0, tbs->subjectName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    /* Validity */
    (void)BSL_PRINT_Fmt(layer, uio, "Not Before: ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.start, uio) != 0, HITLS_PRINT_ERR_CERT_TBS);
    (void)BSL_PRINT_Fmt(layer, uio, "Not After : ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.end, uio) != 0, HITLS_PRINT_ERR_CERT_TBS);

    /* Signature Algorithm */
    const char *name = BSL_OBJ_GetOidNameFromCID(tbs->signAlgId.algId);
    (void)BSL_PRINT_Fmt(layer, uio, "Signature Algorithm: %s\n", name ? name : HITLS_X509_UNKNOWN);

    /* Public Key size */
    CRYPT_EAL_PkeyCtx *pubKey = (CRYPT_EAL_PkeyCtx *)tbs->ealPubKey;
    int32_t id = CRYPT_EAL_PkeyGetId(pubKey);
    uint32_t keyBits = 0;
    if (id == CRYPT_PKEY_ECDSA || id == CRYPT_PKEY_SM2) {
        (void)CRYPT_EAL_PkeyCtrl(pubKey, CRYPT_CTRL_GET_ECC_ORDER_BITS, &keyBits, sizeof(uint32_t));
    } else {
        keyBits = CRYPT_EAL_PkeyGetKeyBits(pubKey);
    }
    (void)BSL_PRINT_Fmt(layer, uio, "Public Key size: %u bits\n", keyBits);

    return HITLS_PKI_SUCCESS;
}

static int32_t PrintCert(HITLS_X509_Cert *cert, uint32_t valLen, bool brief, uint32_t layer, BSL_UIO *uio)
{
    if (valLen != sizeof(HITLS_X509_Cert *)) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    if (brief) {
        return PrintCertBrief(cert, uio);
    }
    (void)BSL_PRINT_Fmt(layer++, uio, "Certificate:\n");
    (void)BSL_PRINT_Fmt(layer, uio, "Data:\n");

    int32_t ret = PrintCertTbs(layer + 1, &cert->tbs, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = PrintSignAlgInfo(layer, &cert->signAlgId, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return BSL_PRINT_Number(layer, "Signature Value", cert->signature.buff, cert->signature.len, uio);
}
#endif

#ifdef HITLS_PKI_INFO_CSR
static int32_t PrintReqExtension(BSL_ASN1_Buffer *reqExtension, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_Ext *ext = HITLS_X509_ExtNew(HITLS_X509_EXT_TYPE_CSR);
    if (ext == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    int32_t ret = HITLS_X509_ParseExt(reqExtension, ext);
    if (ret != BSL_SUCCESS) {
        HITLS_X509_ExtFree(ext);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = PrintX509Ext(ext, false, layer, uio);
    HITLS_X509_ExtFree(ext);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
    }
    return ret;
}

static int32_t PrintAttr(HITLS_X509_AttrEntry *entry, uint32_t layer, BSL_UIO *uio)
{
    switch (entry->cid) {
        case BSL_CID_EXTENSIONREQUEST:
            (void)BSL_PRINT_Fmt(layer, uio, "Requested Extensions:\n");
            return PrintReqExtension(&entry->attrValue, layer, uio);
        default: {
            char *tmpName = BSL_OBJ_GetOidNumericString(entry->attrId.buff, entry->attrId.len);
            if (tmpName != NULL) {
                if (BSL_PRINT_Fmt(layer, uio, "%s\n", tmpName) != 0) {
                    BSL_SAL_Free(tmpName);
                    BSL_ERR_PUSH_ERROR(HITLS_PRINT_ERR_EXT_NAME);
                    return HITLS_PRINT_ERR_EXT_NAME;
                }
                BSL_SAL_Free(tmpName);
                return HITLS_PKI_SUCCESS;
            }
            return HITLS_X509_ERR_ATTR_UNSUPPORT;
        }
    }
}

static int32_t PrintAttrs(BslList *attrs, uint32_t layer, BSL_UIO *uio)
{
    (void)BSL_PRINT_Fmt(layer, uio, "Attributes:\n");

    int32_t count = BSL_LIST_COUNT(attrs);
    if (count == 0) {
        (void)BSL_PRINT_Fmt(layer + 1, uio, "(none)\n");
        return HITLS_PKI_SUCCESS;
    }
    int32_t ret;
    for (BslListNode *attrNode = BSL_LIST_FirstNode(attrs); attrNode != NULL;
        attrNode = BSL_LIST_GetNextNode(attrs, attrNode)) {
        HITLS_X509_AttrEntry *entry = (HITLS_X509_AttrEntry *)BSL_LIST_GetData(attrNode);
        ret = PrintAttr(entry, layer + 1, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintCsrReqInfo(uint32_t layer, HITLS_X509_ReqInfo *reqInfo, BSL_UIO *uio)
{
    /* version */
    (void)BSL_PRINT_Fmt(layer, uio, "Version: %"PRIu32" (0x%02"PRIx32")\n",
        (uint32_t)reqInfo->version + 1U, (uint32_t)reqInfo->version);

    /* subject name */
    (void)BSL_PRINT_Fmt(layer, uio, g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE ? "Subject: \n" : "Subject: ");
    int32_t ret = HITLS_PKI_PrintDnName(layer + 1, reqInfo->subjectName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    /* pubkey info */
    ret = PrintPubKey(layer, reqInfo->ealPubKey, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    return PrintAttrs(reqInfo->attributes->list, layer, uio);
}

static int32_t PrintCsr(void *val, BSL_UIO *uio)
{
    uint32_t layer = 0;
    HITLS_X509_Csr *csr = (HITLS_X509_Csr *)val;

    (void)BSL_PRINT_Fmt(layer++, uio, "Certificate Request:\n");
    (void)BSL_PRINT_Fmt(layer, uio, "Data:\n");
    int32_t ret = PrintCsrReqInfo(layer + 1, &csr->reqInfo, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    ret = PrintSignAlgInfo(layer, &csr->signAlgId, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return BSL_PRINT_Number(layer, "Signature Value", csr->signature.buff, csr->signature.len, uio);
}
#endif

#ifdef HITLS_PKI_INFO_CRL
static int32_t CmpExtByCid(const void *pExt, const void *pCid)
{
    const HITLS_X509_ExtEntry *ext = pExt;
    return ext->cid == *(const BslCid *)pCid ? 0 : 1;
}

static int32_t PrintCrlReason(HITLS_X509_ExtEntry *extEntry, uint32_t layer, BSL_UIO *uio)
{
    int32_t reason = -1;
    int32_t ret = HITLS_ParseCrlExtReason(extEntry, &reason);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    const char *name = NULL;
    for (uint32_t i = 0; i < HITLS_X509_REVOKED_REASN_NAME_CNT; i++) {
        if ((int32_t)g_revokedReasonNameMap[i].type == reason) {
            name = g_revokedReasonNameMap[i].name;
            break;
        }
    }

    RETURN_RET_IF(BSL_PRINT_Fmt(layer, uio, "X509v3 CRL Reason Code: %s\n", extEntry->critical ? "critical" : "") != 0,
        HITLS_PRINT_ERR_CRL_TBS);
    if (name == NULL) {
        RETURN_RET_IF(BSL_PRINT_Fmt(layer + 1, uio, "%d\n", reason) != 0, HITLS_PRINT_ERR_CRL_TBS);
    } else {
        RETURN_RET_IF(BSL_PRINT_Fmt(layer + 1, uio, "%s\n", name) != 0, HITLS_PRINT_ERR_CRL_TBS);
    }

    return HITLS_PKI_SUCCESS;
}

static int32_t PrintInvalidTime(HITLS_X509_ExtEntry *extEntry, uint32_t layer, BSL_UIO *uio)
{
    BSL_TIME time = {0};
    int32_t ret = HITLS_ParseCrlExtInvalidTime(extEntry, &time);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    (void)BSL_PRINT_Fmt(layer, uio, "Invalidity Date: %s\n", extEntry->critical ? "critical" : "");
    RETURN_RET_IF(BSL_PRINT_Time(layer + 1, &time, uio) != 0, HITLS_PRINT_ERR_CRL_TBS);

    return HITLS_PKI_SUCCESS;
}

static int32_t PrintCertificateIssuer(HITLS_X509_ExtEntry *extEntry, uint32_t layer, BSL_UIO *uio)
{
    HITLS_X509_RevokeExtCertIssuer issuer = {0};
    int32_t ret = HITLS_X509_ParseSubjectAltName(extEntry, (HITLS_X509_ExtSan *)&issuer);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (BSL_LIST_COUNT(issuer.issuerName) == 0) {
        HITLS_X509_ClearSubjectAltName((HITLS_X509_ExtSan *)&issuer);
        return HITLS_PKI_SUCCESS;
    }

    (void)BSL_PRINT_Fmt(layer, uio, "X509v3 Certificate Issuer: %s\n", extEntry->critical ? "critical" : "");
    ret = PrintGeneralNames(issuer.issuerName, layer + 1, uio);
    HITLS_X509_ClearSubjectAltName((HITLS_X509_ExtSan *)&issuer);
    return ret;
}

static int32_t PrintCrlEntry(uint32_t layer, HITLS_X509_CrlEntry *crlEntry, BSL_UIO *uio)
{
    int32_t ret;
    BslCid cid = BSL_CID_CE_CRLREASONS;
    HITLS_X509_ExtEntry *extEntry = BSL_LIST_SearchDataConst(crlEntry->extList, &cid, CmpExtByCid, NULL);
    if (extEntry != NULL) {
        ret = PrintCrlReason(extEntry, layer, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    cid = BSL_CID_CE_INVALIDITYDATE;
    extEntry = BSL_LIST_SearchDataConst(crlEntry->extList, &cid, CmpExtByCid, NULL);
    if (extEntry != NULL) {
        ret = PrintInvalidTime(extEntry, layer, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    cid = BSL_CID_CE_CERTIFICATEISSUER;
    extEntry = BSL_LIST_SearchDataConst(crlEntry->extList, &cid, CmpExtByCid, NULL);
    if (extEntry != NULL) {
        ret = PrintCertificateIssuer(extEntry, layer, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
    }

    return HITLS_PKI_SUCCESS;
}

static int32_t PrintRevokedCertificates(uint32_t layer, BSL_ASN1_List *revokedCerts, BSL_UIO *uio)
{
    int32_t ret;
    for (BslListNode *entryNode = BSL_LIST_FirstNode(revokedCerts); entryNode != NULL;
        entryNode = BSL_LIST_GetNextNode(revokedCerts, entryNode)) {
        HITLS_X509_CrlEntry *crlEntry = (HITLS_X509_CrlEntry *)BSL_LIST_GetData(entryNode);
        /* serial number */
        RETURN_RET_IF(BSL_PRINT_Number(
            layer, "Serial Number", crlEntry->serialNumber.buff, crlEntry->serialNumber.len, uio) != 0,
            HITLS_PRINT_ERR_CRL_TBS);
        (void)BSL_PRINT_Fmt(layer, uio, "Revocation Date: ");
        RETURN_RET_IF(BSL_PRINT_Time(0, &crlEntry->time, uio) != 0, HITLS_PRINT_ERR_CRL_TBS);
        if (crlEntry->extList != NULL) {
            (void)BSL_PRINT_Fmt(layer, uio, "CRL entry extensions:\n");
            ret = PrintCrlEntry(layer + 1, crlEntry, uio);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
        }
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintCrlTbs(uint32_t layer, HITLS_X509_CrlTbs *tbs, BSL_UIO *uio)
{
    /* version */
    (void)BSL_PRINT_Fmt(layer, uio, "Version: %"PRIu32" (0x%02"PRIx32")\n",
        (uint32_t)tbs->version + 1U, (uint32_t)tbs->version);
    /* signature algorithm */
    int32_t ret = PrintSignAlgInfo(layer, &tbs->signAlgId, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    /* issuer */
    (void)BSL_PRINT_Fmt(layer, uio, g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE ? "Issuer: \n" : "Issuer: ");
    ret = HITLS_PKI_PrintDnName(layer + 1, tbs->issuerName, true, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    (void)BSL_PRINT_Fmt(layer, uio, "Last Update: ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.start, uio) != 0, HITLS_PRINT_ERR_CRL_TBS);
    (void)BSL_PRINT_Fmt(layer, uio, "Next Update: ");
    RETURN_RET_IF(BSL_PRINT_Time(0, &tbs->validTime.end, uio) != 0, HITLS_PRINT_ERR_CRL_TBS);

    if (tbs->revokedCerts != NULL) {
        RETURN_RET_IF(BSL_PRINT_Fmt(layer, uio, "Revoked Certificates:\n") != 0, HITLS_PRINT_ERR_CRL_TBS);
        ret = PrintRevokedCertificates(layer + 1, tbs->revokedCerts, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }

    /* CRL extensions */
    ret = PrintX509Ext(&tbs->crlExt, true, layer, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    /* signature algorithm */
    ret = PrintSignAlgInfo(layer, &tbs->signAlgId, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    return HITLS_PKI_SUCCESS;
}

static int32_t PrintCrl(void *val, BSL_UIO *uio)
{
    uint32_t layer = 0;
    HITLS_X509_Crl *crl = (HITLS_X509_Crl *)val;
    (void)BSL_PRINT_Fmt(layer, uio, "Certificate Revocation List (CRL):\n");
    int32_t ret = PrintCrlTbs(layer + 1, &crl->tbs, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    return BSL_PRINT_Number(layer + 1, "Signature Value", crl->signature.buff, crl->signature.len, uio);
}
#endif

#ifdef HITLS_PKI_INFO_DN_HASH
static int32_t PrintDnNameHash(uint32_t layer, BslList *list, BSL_UIO *uio)
{
    BSL_ASN1_Buffer name = {0};
    uint32_t nameHash = 0;
    uint8_t md[20] = {0};  // 20: CRYPT_SHA1_DIGESTSIZE
    uint32_t mdLen = 20;   // 20: CRYPT_SHA1_DIGESTSIZE

    int32_t ret = HITLS_X509_EncodeCanonNameList(list, &name);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }

    // Need to support provider
    ret = CRYPT_EAL_Md(CRYPT_MD_SHA1, name.buff, name.len, md, &mdLen);
    BSL_SAL_Free(name.buff);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    nameHash = (((uint32_t)md[0]) |        // 1st byte
                ((uint32_t)md[1] << 8) |   // 2(1+1)nd byte, shift left by 8 bits.
                ((uint32_t)md[2] << 16) |  // 3(2+1)rd byte, shift left by 16 bits.
                ((uint32_t)md[3] << 24));  // 4(3+1)th byte, shift left by 24 bits.

    return BSL_PRINT_Fmt(layer, uio, "%08x\n", nameHash) == 0 ? HITLS_PKI_SUCCESS : HITLS_PRINT_ERR_DNNAME_HASH;
}
#endif

#ifdef HITLS_PKI_INFO_OCSP
static int32_t PrintOcspCertId(const HITLS_OCSP_CertId *certId, uint32_t layer, BSL_UIO *uio)
{
    CRYPT_MD_AlgId hashAlg = 0;
    BSL_Buffer issuerNameHash = {0};
    BSL_Buffer issuerKeyHash = {0};
    BSL_Buffer serialNumber = {0};
    int32_t ret = HITLS_OCSP_CertIdGetInfo(certId, &hashAlg, &issuerNameHash, &issuerKeyHash, &serialNumber);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    (void)BSL_PRINT_Fmt(layer, uio, "Certificate ID:\n");
    layer++;
    const char *algName = "unknown";
    switch (hashAlg) {
        case CRYPT_MD_SHA1:
            algName = "SHA1";
            break;
        case CRYPT_MD_SHA224:
            algName = "SHA224";
            break;
        case CRYPT_MD_SHA256:
            algName = "SHA256";
            break;
        case CRYPT_MD_SHA384:
            algName = "SHA384";
            break;
        case CRYPT_MD_SHA512:
            algName = "SHA512";
            break;
        default:
            break;
    }
    (void)BSL_PRINT_Fmt(layer, uio, "Hash Algorithm: %s\n", algName);
    RETURN_RET_IF(BSL_PRINT_Number(layer, "Issuer Name Hash", issuerNameHash.data, issuerNameHash.dataLen, uio) != 0,
                  HITLS_PRINT_ERR_EXT);
    RETURN_RET_IF(BSL_PRINT_Number(layer, "Issuer Key Hash", issuerKeyHash.data, issuerKeyHash.dataLen, uio) != 0,
                  HITLS_PRINT_ERR_EXT);
    return BSL_PRINT_Number(layer, "Serial Number", serialNumber.data, serialNumber.dataLen, uio) == 0
               ? HITLS_PKI_SUCCESS
               : HITLS_PRINT_ERR_EXT;
}

static int32_t PrintOcspReq(const HITLS_OCSP_Req *req, uint32_t layer, BSL_UIO *uio)
{
    (void)BSL_PRINT_Fmt(layer, uio, "OCSP Request:\n");
    const HITLS_OCSP_Req_Internal *internal = (const HITLS_OCSP_Req_Internal *)req;
    (void)BSL_PRINT_Fmt(layer + 1, uio, "TBS Request:\n");
    (void)BSL_PRINT_Fmt(layer + 2, uio, "Version: 1 (0x0)\n");
    int32_t ret = HITLS_PKI_SUCCESS;
#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR) || defined(HITLS_PKI_INFO_CRL)
    if (internal->requestorName.data != NULL && internal->requestorName.dataLen != 0) {
        BslList *gnList = NULL;
        ret = HITLS_X509_ParseGeneralNames(internal->requestorName.data, internal->requestorName.dataLen, &gnList);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        (void)BSL_PRINT_Fmt(layer + 2, uio, "Requestor Name: ");
        ret = PrintGeneralNames(gnList, 0, uio);
        HITLS_X509_FreeGeneralNames(gnList);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
#endif
    uint32_t count = 0;
    ret = HITLS_OCSP_ReqGetSingleReqCount(req, &count);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    for (uint32_t i = 0; i < count; i++) {
        HITLS_OCSP_SingleReq *singleReq = NULL;
        ret = HITLS_OCSP_ReqGetSingleReqByIndex(req, i, &singleReq);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        (void)BSL_PRINT_Fmt(layer + 2, uio, "Request [%u]:\n", i);
        HITLS_OCSP_CertId *certId = NULL;
        ret = HITLS_OCSP_SingleReqGetCertId(singleReq, &certId);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        ret = PrintOcspCertId(certId, layer + 3, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        /* singleRequestExtensions [0] EXPLICIT (RFC 6960 Request optional field) */
        HITLS_OCSP_SingleReq_Internal *srInternal = (HITLS_OCSP_SingleReq_Internal *)singleReq;
        if (srInternal->ext != NULL && BSL_LIST_COUNT(srInternal->ext->extList) > 0) {
            (void)BSL_PRINT_Fmt(layer + 3, uio, "Single Request Extensions:\n");
            ret = PrintX509Ext(srInternal->ext, false, layer + 3, uio);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
        }
    }
    if (internal->ext != NULL && BSL_LIST_COUNT(internal->ext->extList) > 0) {
        (void)BSL_PRINT_Fmt(layer + 2, uio, "Request Extensions:\n");
        ret = PrintX509Ext(internal->ext, false, layer + 2, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
    if (internal->signature.buff != NULL && internal->signature.len != 0) {
#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR) || defined(HITLS_PKI_INFO_CRL)
        ret = PrintSignAlgInfo(layer + 1, (HITLS_X509_Asn1AlgId *)(uintptr_t)&internal->signAlgId, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
#endif
        (void)BSL_PRINT_Number(layer + 1, "Signature Value", internal->signature.buff, internal->signature.len, uio);
    }
#ifdef HITLS_PKI_INFO_CRT
    if (internal->certs != NULL) {
        for (BslListNode *node = BSL_LIST_FirstNode(internal->certs); node != NULL;
             node = BSL_LIST_GetNextNode(internal->certs, node)) {
            ret =
                PrintCert((HITLS_X509_Cert *)BSL_LIST_GetData(node), sizeof(HITLS_X509_Cert *), false, layer + 1, uio);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
        }
    }
#endif
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintOcspSingleResp(const HITLS_OCSP_SingleResp *single, uint32_t layer, BSL_UIO *uio)
{
    const HITLS_OCSP_SingleResp_Internal *sr = (const HITLS_OCSP_SingleResp_Internal *)single;
    int32_t ret = PrintOcspCertId(sr->certId, layer, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    const char *status = HITLS_OCSP_CertStatusToStr(sr->certStatus);
    (void)BSL_PRINT_Fmt(layer, uio, "Cert Status: %s\n", status != NULL ? status : "unknown");
    if (sr->hasRevocationTime) {
        (void)BSL_PRINT_Fmt(layer + 1, uio, "Revocation Time: ");
        (void)BSL_PRINT_Time(0, &sr->revocationTime, uio);
        const char *reason = NULL;
        if (sr->hasRevocationReason) {
            reason = HITLS_OCSP_RevocationReasonToStr(sr->revocationReason);
        }
        (void)BSL_PRINT_Fmt(layer + 1, uio, "Revocation Reason: %s\n", reason != NULL ? reason : "N/A");
    }
    (void)BSL_PRINT_Fmt(layer, uio, "This Update: ");
    (void)BSL_PRINT_Time(0, &sr->thisUpdate, uio);
    if (sr->hasNextUpdate) {
        (void)BSL_PRINT_Fmt(layer, uio, "Next Update: ");
        (void)BSL_PRINT_Time(0, &sr->nextUpdate, uio);
    }
    /* singleExtensions [1] EXPLICIT (RFC 6960 SingleResponse optional field) */
    if (sr->ext != NULL && BSL_LIST_COUNT(sr->ext->extList) > 0) {
        (void)BSL_PRINT_Fmt(layer, uio, "Single Response Extensions:\n");
        ret = PrintX509Ext(sr->ext, false, layer, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
    return HITLS_PKI_SUCCESS;
}

static int32_t PrintOcspResponderId(const HITLS_OCSP_ResponderId *responderId, uint32_t layer, BSL_UIO *uio)
{
    (void)BSL_PRINT_Fmt(layer, uio, "Responder Id: ");
    if (responderId == NULL) {
        (void)BSL_PRINT_Buff(0, uio, HITLS_X509_UNSUPPORT_N, strlen(HITLS_X509_UNSUPPORT_N));
        return HITLS_PKI_SUCCESS;
    }
    if (responderId->type == HITLS_OCSP_RESPONDERID_BY_KEY) {
        (void)BSL_PRINT_Hex(0, true, responderId->value.byKey.data, responderId->value.byKey.dataLen, uio);
        return HITLS_PKI_SUCCESS;
    }
    uint8_t *nameBuff = responderId->value.byName.data;
    uint32_t remain = responderId->value.byName.dataLen;
    uint32_t valueLen = 0;
    int32_t ret =
        BSL_ASN1_DecodeTagLen(BSL_ASN1_TAG_CONSTRUCTED | BSL_ASN1_TAG_SEQUENCE, &nameBuff, &remain, &valueLen);
    if (ret != BSL_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (remain != valueLen) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_PARSE_NO_ENOUGH);
        return HITLS_X509_ERR_PARSE_NO_ENOUGH;
    }
    BSL_ASN1_List *dnList = BSL_LIST_New(sizeof(HITLS_X509_NameNode));
    if (dnList == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_MALLOC_FAIL);
        return BSL_MALLOC_FAIL;
    }
    BSL_ASN1_Buffer nameAsn = {.buff = nameBuff, .len = valueLen};
    ret = HITLS_X509_ParseNameList(&nameAsn, dnList);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_LIST_FREE(dnList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
        return ret;
    }
    ret = HITLS_PKI_PrintDnName(layer + 1, dnList, true, uio);
    BSL_LIST_FREE(dnList, (BSL_LIST_PFUNC_FREE)HITLS_X509_FreeParsedNameNode);
    return ret;
}

static int32_t PrintOcspResp(const HITLS_OCSP_Resp *resp, uint32_t layer, BSL_UIO *uio)
{
    (void)BSL_PRINT_Fmt(layer, uio, "OCSP Response:\n");
    const HITLS_OCSP_Resp_Internal *internal = (const HITLS_OCSP_Resp_Internal *)resp;
    const char *status = HITLS_OCSP_RespStatusToStr((HITLS_OCSP_RespStatus)internal->status);
    (void)BSL_PRINT_Fmt(layer + 1, uio, "Response Status: %s\n", status != NULL ? status : "unknown");
    if (internal->basicResp == NULL) {
        return HITLS_PKI_SUCCESS;
    }
    const HITLS_OCSP_BasicResp_Internal *bs = (const HITLS_OCSP_BasicResp_Internal *)internal->basicResp;
    (void)BSL_PRINT_Fmt(layer + 1, uio, "Basic OCSP Response:\n");
    (void)BSL_PRINT_Fmt(layer + 2, uio, "Response Data:\n");
    (void)BSL_PRINT_Fmt(layer + 3, uio, "Version: 1 (0x0)\n");
    int32_t ret = PrintOcspResponderId(bs->responderId, layer + 3, uio);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    (void)BSL_PRINT_Fmt(layer + 3, uio, "Produced At: ");
    (void)BSL_PRINT_Time(0, &bs->producedAt, uio);
    uint32_t count = 0;
    ret = HITLS_OCSP_BasicRespGetRespCount((HITLS_OCSP_BasicResp *)internal->basicResp, &count);
    if (ret != HITLS_PKI_SUCCESS) {
        return ret;
    }
    for (uint32_t i = 0; i < count; i++) {
        HITLS_OCSP_SingleResp *single = NULL;
        ret = HITLS_OCSP_BasicRespGetRespByIndex((HITLS_OCSP_BasicResp *)internal->basicResp, i, &single);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        (void)BSL_PRINT_Fmt(layer + 3, uio, "Single Response [%u]:\n", i);
        ret = PrintOcspSingleResp(single, layer + 4, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
    if (bs->ext != NULL && BSL_LIST_COUNT(bs->ext->extList) > 0) {
        (void)BSL_PRINT_Fmt(layer + 3, uio, "Response Extensions:\n");
        ret = PrintX509Ext(bs->ext, false, layer + 3, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
    }
    if (bs->signature.buff != NULL && bs->signature.len != 0) {
#if defined(HITLS_PKI_INFO_CRT) || defined(HITLS_PKI_INFO_CSR) || defined(HITLS_PKI_INFO_CRL)
        ret = PrintSignAlgInfo(layer + 2, (HITLS_X509_Asn1AlgId *)(uintptr_t)&bs->signAlgId, uio);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
#endif
        (void)BSL_PRINT_Number(layer + 2, "Signature Value", bs->signature.buff, bs->signature.len, uio);
    }
#ifdef HITLS_PKI_INFO_CRT
    if (bs->certs != NULL) {
        for (BslListNode *node = BSL_LIST_FirstNode(bs->certs); node != NULL;
             node = BSL_LIST_GetNextNode(bs->certs, node)) {
            ret =
                PrintCert((HITLS_X509_Cert *)BSL_LIST_GetData(node), sizeof(HITLS_X509_Cert *), false, layer + 2, uio);
            if (ret != HITLS_PKI_SUCCESS) {
                return ret;
            }
        }
    }
#endif
    return HITLS_PKI_SUCCESS;
}
#endif

int32_t HITLS_PKI_PrintCtrl(int32_t cmd, void *val, uint32_t valLen, BSL_UIO *uio)
{
#ifdef HITLS_PKI_INFO_DN_CONF
    if (cmd == HITLS_PKI_SET_PRINT_FLAG) {
        return (val != NULL && valLen == sizeof(int32_t)) ? HITLS_PKI_SetPrintFlag(*(int32_t *)val)
                                                          : HITLS_X509_ERR_INVALID_PARAM;
    }
#endif
    if (val == NULL || uio == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
        return HITLS_X509_ERR_INVALID_PARAM;
    }
    switch (cmd) {
        case HITLS_PKI_PRINT_DNNAME:
            if (valLen != sizeof(BslList)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return HITLS_PKI_PrintDnName(g_nameFlag == HITLS_PKI_PRINT_DN_MULTILINE ? 1 : 0, val, true, uio);
#ifdef HITLS_PKI_INFO_DN_HASH
        case HITLS_PKI_PRINT_DNNAME_HASH:
            if (valLen != sizeof(BslList)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return PrintDnNameHash(0, val, uio);
#endif
        case HITLS_PKI_PRINT_NEXTUPDATE:
            if (valLen != sizeof(BSL_TIME)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return BSL_PRINT_Time(0, val, uio);
#ifdef HITLS_PKI_INFO_CRT
        case HITLS_PKI_PRINT_CERT:
            return PrintCert(val, valLen, false, 0, uio);
        case HITLS_PKI_PRINT_CERT_BRIEF:
            return PrintCert(val, valLen, true, 0, uio);
#endif
#ifdef HITLS_PKI_INFO_CSR
        case HITLS_PKI_PRINT_CSR:
            if (valLen != sizeof(HITLS_X509_Csr *)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return PrintCsr(val, uio);
#endif
#ifdef HITLS_PKI_INFO_CRL
        case HITLS_PKI_PRINT_CRL:
            if (valLen != sizeof(HITLS_X509_Crl *)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return PrintCrl(val, uio);
#endif
#ifdef HITLS_PKI_INFO_OCSP
        case HITLS_PKI_PRINT_OCSP_REQ:
            if (valLen != sizeof(HITLS_OCSP_Req *)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return PrintOcspReq((const HITLS_OCSP_Req *)val, 0, uio);
        case HITLS_PKI_PRINT_OCSP_RESP:
            if (valLen != sizeof(HITLS_OCSP_Resp *)) {
                BSL_ERR_PUSH_ERROR(HITLS_X509_ERR_INVALID_PARAM);
                return HITLS_X509_ERR_INVALID_PARAM;
            }
            return PrintOcspResp((const HITLS_OCSP_Resp *)val, 0, uio);
#endif
        default:
            return HITLS_X509_ERR_INVALID_PARAM;
    }
}
#endif // HITLS_PKI_INFO
