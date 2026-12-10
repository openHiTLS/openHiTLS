/*
 * This file is part of the openHiTLS project.
 * Licensed under the Mulan PSL v2. See LICENSE in the project root.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "bsl_list.h"
#include "bsl_types.h"
#include "crypt_eal_init.h"
#include "crypt_errno.h"
#include "hitls_pki_cert.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_x509.h"

/* Probe the installed SDK using only public APIs. The caller controls whether
 * the fixture's hashed issuer is present in the configured default directory.
 * Exit 1 means verification rejected the chain, 2 means probe setup failed. */
int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "Usage: %s leaf.pem [additional-hashed-ca-directory]\n", argv[0]);
        return 2;
    }
    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != CRYPT_SUCCESS) {
        return 2;
    }
    int result = 2;
    int64_t when = INT64_C(1798761600); /* 2027-01-01, inside the fixture's validity interval. */
    HITLS_X509_StoreCtx *store = HITLS_X509_ProviderStoreCtxNew(NULL, NULL);
    HITLS_X509_List *chain = BSL_LIST_New(sizeof(HITLS_X509_Cert *));
    HITLS_X509_Cert *leaf = NULL;
    if (store != NULL && chain != NULL &&
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_DEFAULT_PATH, NULL, 0) == HITLS_PKI_SUCCESS &&
        (argc == 2 || HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_ADD_CA_PATH, argv[2],
                                              (uint32_t)strlen(argv[2])) == HITLS_PKI_SUCCESS) &&
        HITLS_X509_StoreCtxCtrl(store, HITLS_X509_STORECTX_SET_TIME, &when, sizeof(when)) == HITLS_PKI_SUCCESS &&
        HITLS_X509_ProviderCertParseFile(NULL, NULL, "PEM", argv[1], &leaf) == HITLS_PKI_SUCCESS &&
        BSL_LIST_AddElement(chain, leaf, BSL_LIST_POS_END) == 0) {
        leaf = NULL; /* owned by the list */
        int32_t ret = HITLS_X509_CertVerify(store, chain);
        printf("default CA verification: 0x%x\n", (unsigned int)ret);
        result = (ret == HITLS_PKI_SUCCESS) ? 0 : 1;
    }
    HITLS_X509_CertFree(leaf);
    BSL_LIST_FREE(chain, (BSL_LIST_PFUNC_FREE)HITLS_X509_CertFree);
    HITLS_X509_StoreCtxFree(store);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return result;
}
