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

#ifndef HITLS_APP_CLIENT_H
#define HITLS_APP_CLIENT_H
#include "app_provider.h"
#include "app_sm.h"
#include "bsl_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Client parameters structure */
typedef struct {
    /* Connection parameters */
    char *host;
    char *connectHost;      /* TCP/UDP target; overrides host for the connection */
    char *verifyHost;       /* Certificate verification hostname */
    int port;
    int connectTimeout;
    
    /* Protocol parameters */
    char *protocol;
    char *cipherSuites;
    char *pskIdentity;
    char *pskHex;
    uint8_t *psk;
    uint32_t pskLen;
    
    /* Certificate parameters */
    char *caFile;
    char *caChain;
    char *cert;
    char *key;
    int verifyDepth;
    bool verifyNone;
    
    /* TLCP parameters */
    char *tlcpEncCert;
    char *tlcpEncKey;
    char *tlcpSignCert;
    char *tlcpSignKey;

    /* Output parameters */
    bool quiet;
    bool state;
    bool showMsg;
    bool prexit;
    
    /* Format parameters */
    BSL_ParseFormat certFormat;
    BSL_ParseFormat keyFormat;
    AppProvider *provider;
#ifdef HITLS_APP_SM_MODE
    HITLS_APP_SM_Param *smParam;
#endif
#ifdef HITLS_TLS_MTC
    bool mtcMode;
    char *mtcCaPubKeyFile;   /* CA public key for MTC verification */
    char *mtcCertFile;       /* Client MTC certificate file */
    char *mtcKeyFile;        /* Client MTC private key file */
    char *mtcTrustedSubtreeFile;  /* Trusted subtree JSON for landmark verification */
    char *mtcAnchorId;       /* Trust anchor ID (hex) for trust_anchors extension */
    char *mtcCaId;           /* CA ID (hex relative-OID) for MTC verification */
#endif
} HITLS_ClientParams;

/**
 * @brief Main entry point for s_client tool
 * @param argc Number of command line arguments
 * @param argv Array of command line arguments
 * @return Application exit code
 */
int HITLS_ClientMain(int argc, char *argv[]);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_APP_CLIENT_H */
