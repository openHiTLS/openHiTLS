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
#if defined(HITLS_TLS_CALLBACK_CERT) || defined(HITLS_TLS_FEATURE_PROVIDER)
#include <stdint.h>
#include <string.h>
#include "bsl_err_internal.h"
#include "crypt_errno.h"
#include "hitls_cert_type.h"
#include "hitls_type.h"
#include "hitls_pki_x509.h"
#ifdef HITLS_TLS_CONFIG_CERT_CRL
#include "hitls_pki_crl.h"
#endif
#if defined(HITLS_TLS_MTC) && defined(HITLS_PKI_MTC)
#include "hitls_pki_mtc.h"
#endif
#include "hitls_cert_local.h"
#include "hitls_error.h"
#include "hitls_x509_adapt.h"
#include "cert.h"

HITLS_CERT_Store *HITLS_X509_Adapt_StoreDup(HITLS_CERT_Store *store)
{
    return (HITLS_CERT_Store *)HITLS_X509_StoreCtxDup((HITLS_X509_StoreCtx *)store);
}
#ifdef HITLS_TLS_CONFIG_CERT_CRL
static int32_t AddCrlList(HITLS_CERT_Store *store, void *input)
{
    /* Input is a HITLS_CERT_CRLList (BSL_LIST), need to iterate and add each CRL */
    HITLS_CERT_CRLList *crlList = (HITLS_CERT_CRLList *)input;
    if (crlList == NULL) {
        return HITLS_CERT_STORE_CTRL_ERR_ADD_CRL_LIST;
    }
    for (BslListNode *crlNode = BSL_LIST_FirstNode(crlList); crlNode != NULL;
        crlNode = BSL_LIST_GetNextNode(crlList, crlNode)) {
        HITLS_X509_Crl *tempCrl = (HITLS_X509_Crl *)BSL_LIST_GetData(crlNode);
        int32_t ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_CRL, tempCrl, 0);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
    }

    return HITLS_SUCCESS;
}
#endif

int32_t HITLS_X509_Adapt_StoreCtrl(HITLS_Config *config, HITLS_CERT_Store *store, HITLS_CERT_CtrlCmd cmd,
    void *input, void *output)
{
    (void)config;
    (void)output;
    int32_t value1 = 0;
    uint64_t value2 = 0;
    int32_t ret = 0;
    switch (cmd) {
        case CERT_STORE_CTRL_SET_VERIFY_DEPTH:
            if (*(int64_t *)input > INT32_MAX) {
                return HITLS_CERT_STORE_CTRL_ERR_SET_VERIFY_DEPTH;
            }
            value1 = *(int64_t *)input;
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_DEPTH, &value1, sizeof(int32_t));
        case CERT_STORE_CTRL_GET_VERIFY_DEPTH:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PARAM_DEPTH, output, sizeof(int32_t));
        case CERT_STORE_CTRL_SET_VERIFY_FLAGS:
            if (*(int64_t *)input > UINT32_MAX || *(int64_t *)input < 0) {
                return HITLS_CERT_STORE_CTRL_ERR_SET_VERIFY_FLAGS;
            }
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_PARAM_FLAGS, (int64_t *)input,
                sizeof(uint64_t));
        case CERT_STORE_CTRL_GET_VERIFY_FLAGS:
            ret = HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PARAM_FLAGS, &value2, sizeof(uint64_t));
            *(uint32_t *)output = (uint32_t)value2;
            return ret;
        case CERT_STORE_CTRL_ADD_CERT_LIST:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SHALLOW_COPY_SET_CA, input, 0);
        case CERT_STORE_CTRL_ADD_CA_PATH:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_CA_PATH, input, strlen(input));
#ifdef HITLS_TLS_CONFIG_CERT_CRL
        case CERT_STORE_CTRL_ADD_CRL_LIST:
            return AddCrlList(store, input);
        case CERT_STORE_CTRL_CLEAR_CRL_LIST:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_CLEAR_CRL, NULL, 0);
#endif
		case CERT_STORE_CTRL_SET_DEFAULT_PATH:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_DEFAULT_PATH, NULL, 0);
#ifdef HITLS_PKI_X509_VFY_IDENTITY
        case CERT_STORE_CTRL_SET_HOST_FLAG:
            if (*(int64_t *)input > UINT32_MAX || *(int64_t *)input < 0) {
                return HITLS_CERT_STORE_CTRL_ERR_SET_HOST_FLAG;
            }
            value1 = *(int64_t *)input;
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST_FLAG, &value1, sizeof(uint32_t));
        case CERT_STORE_CTRL_SET_HOST:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_HOST, input, 0);
        case CERT_STORE_CTRL_ADD_HOST:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_HOST, input, 0);
        case CERT_STORE_CTRL_SET_URI_ID:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_URI_ID, input, 0);
        case CERT_STORE_CTRL_ADD_URI_ID:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_URI_ID, input, 0);
        case CERT_STORE_CTRL_SET_SRV_ID:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_SRV_ID, input, 0);
        case CERT_STORE_CTRL_ADD_SRV_ID:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_SRV_ID, input, 0);
        case CERT_STORE_CTRL_GET_PEERNAME:
            return HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_GET_PEERNAME, output, 0);
#endif
#if defined(HITLS_TLS_MTC) && defined(HITLS_PKI_MTC)
        case CERT_STORE_CTRL_SET_MTC_TRUST_STORE:
            return HITLS_MTC_StoreCtxSetTrustStore((HITLS_X509_StoreCtx *)store,
                (const HITLS_MTC_TrustStore *)input);
#endif
        default:
            return HITLS_CERT_SELF_ADAPT_ERR;
    }
}
#endif /* defined(HITLS_TLS_CALLBACK_CERT) || defined(HITLS_TLS_FEATURE_PROVIDER) */
