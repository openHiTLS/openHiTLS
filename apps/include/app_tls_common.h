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

#ifndef HITLS_APP_TLS_COMMON_H
#define HITLS_APP_TLS_COMMON_H

#include <stdint.h>
#include <stdbool.h>
#include "bsl_types.h"
#include "bsl_uio.h"
#include "hitls_config.h"
#include "hitls_pki_cert.h"
#include "hitls.h"
#include "hitls_cert.h"
#include "hitls_debug.h"
#include "crypt_eal_pkey.h"
#include "app_provider.h"
#include "app_sm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define APP_HEARTBEAT_LEN 17
#define DEFAULT_DTLCP_PORT 54000
#define HTTP_BUF_MAXLEN (18 * 1024) /* 18KB */

/* Protocol types */
typedef enum {
    APP_PROTOCOL_TLS,      // International standard TLS protocol (default)
    APP_PROTOCOL_TLS12,
    APP_PROTOCOL_TLS13,
    APP_PROTOCOL_TLCP,
    APP_PROTOCOL_DTLCP,
} APP_ProtocolType;

/* Network address structure */
typedef struct {
    char *host;
    int port;
} APP_NetworkAddr;

/* Certificate configuration structure */
typedef struct {
    char *keyPass;
    char *caFile;
    char *caChain;
    char *cert;
    char *key;
    BSL_ParseFormat certFormat;
    BSL_ParseFormat keyFormat;
    
    /* TLCP specific certificates */
    char *tlcpEncCert;
    char *tlcpEncKey;
    char *tlcpSignCert;
    char *tlcpSignKey;
    AppProvider *provider;
#ifdef HITLS_APP_SM_MODE
    HITLS_APP_SM_Param *smParam;
#endif
} APP_CertConfig;

/**
 * @brief Parse protocol type from string
 * @param protocolStr Protocol string (tls, tls1_2, tls1_3, tlcp, dtlcp)
 * @return Protocol type
 */
APP_ProtocolType ParseProtocolType(const char *protocolStr);

/**
 * @brief Create TLS configuration based on protocol type
 * @param protocol Protocol type
 * @return HITLS configuration or NULL on error
 */
HITLS_Config *CreateProtocolConfig(APP_ProtocolType protocol, AppProvider *provider);

/**
 * @brief Configure cipher suites
 * @param config TLS configuration
 * @param cipherStr Cipher suite string
 * @param protocol Selected protocol
 * @return Success or error code
 */
int ConfigureCipherSuites(HITLS_Config *config, const char *cipherStr, APP_ProtocolType protocol);

/**
 * @brief Load certificate from file
 * @param certFile Certificate file path
 * @param format Certificate format
 * @param provider Provider configuration
 * @return Certificate object or NULL on error
 */
HITLS_X509_Cert *LoadCertFromFile(const char *certFile, BSL_ParseFormat format, AppProvider *provider);

/**
 * @brief Configure certificate verification
 * @param config TLS configuration
 * @param certConfig Certificate configuration
 * @param verifyPeer Whether to verify peer certificate
 * @param verifyDepth Certificate chain verification depth
 * @return Success or error code
 */
int ConfCertVerification(HITLS_Config *config, APP_CertConfig *certConfig,
    bool verifyPeer, int verifyDepth);

/**
 * @brief Configure TLCP certificates (dual certificates)
 * @param config TLS configuration
 * @param certConfig Certificate configuration
 * @return Success or error code
 */
int ConfigureTLCPCertificates(HITLS_Config *config, APP_CertConfig *certConfig);

/**
 * @brief Configure the local certificate and private key for a protocol
 * @param config TLS configuration
 * @param certConfig Certificate configuration
 * @param protocol Selected protocol
 * @return Success or error code
 */
int ConfigureProtocolCertificates(HITLS_Config *config, APP_CertConfig *certConfig, APP_ProtocolType protocol);

/**
 * @brief Create TCP socket and connect to server
 * @param addr Network address
 * @param timeout Connection timeout in seconds
 * @return Socket file descriptor or -1 on error
 */
int CreateTCPSocket(APP_NetworkAddr *addr, int timeout);

/**
 * @brief Create UDP socket and connect to server
 * @param addr Network address
 * @param timeout Connection timeout in seconds
 * @return Socket file descriptor or -1 on error
 */
int CreateUDPSocket(APP_NetworkAddr *addr, int timeout);

/**
 * @brief Create TCP listening socket
 * @param addr Network address
 * @param backlog Listen backlog
 * @return Socket file descriptor or -1 on error
 */
int CreateTCPListenSocket(APP_NetworkAddr *addr, int backlog);

/**
 * @brief Create UDP listening socket
 * @param addr Network address
 * @return Socket file descriptor or -1 on error
 */
int CreateUDPListenSocket(APP_NetworkAddr *addr, int timeout);

/**
 * @brief Accept TCP connection
 * @param listenFd Listening socket
 * @return Client socket file descriptor or -1 on error
 */
int AcceptTCPConnection(int listenFd);

/**
 * @brief Print TLS connection information
 * @param ctx TLS context
 * @param showState Whether to show handshake state
 */
void PrintConnectionInfo(HITLS_Ctx *ctx, bool showState);

/**
 * @brief Print certificate chain
 * @param ctx TLS context
 */
void PrintCertificateChain(HITLS_Ctx *ctx);

/**
 * @brief Print handshake state
 * @param ctx TLS context
 */
void PrintHandshakeState(HITLS_Ctx *ctx);

/**
 * @brief Parse host:port string
 * @param connectStr Connection string in format "host:port"
 * @param addr Output network address
 * @return Success or error code
 */
int ParseConnectString(const char *connectStr, APP_NetworkAddr *addr);

int32_t GetHeartBeat(uint8_t *buffer, uint32_t *len);

int32_t ParseHeartBeat(uint8_t *buffer, uint32_t len);

#ifdef HITLS_TLS_MTC
/**
 * @brief Server MTC certificate configuration.
 *
 * In single-cert mode, --mtc_cert loads the standalone slot by default or the
 * landmark slot with --mtc_landmark. In adaptive mode, --mtc_landmark_cert and
 * --mtc_x509_cert configure separate landmark and X.509 slots.
 *
 * In both modes, TLS 1.3 selects only usable MTC certificates matching a requested
 * trust anchor, preferring landmark over standalone. An absent or empty request,
 * or no usable match, falls back to X.509. Selection fails if no fallback is usable.
 */
typedef struct {
    const char *standaloneCert;  /* --mtc_cert: standalone or, with --mtc_landmark, single landmark cert */
    const char *landmarkCert;    /* --mtc_landmark_cert: landmark-relative MTC cert (optional) */
    const char *x509Cert;        /* --mtc_x509_cert: X.509 fallback cert (optional) */
    const char *mtcKey;          /* --mtc_key: private key for the MTC cert(s) */
    const char *x509Key;         /* --mtc_x509_key: X.509 key (optional; falls back to mtcKey) */
    const char *anchorId;        /* --mtc_anchor_id hex trust anchor ID (optional, for CLI pattern override) */
    const char *landmarkPattern; /* --mtc_landmark_pattern hex TrustAnchorIDPattern (optional) */
    bool forceLandmark;          /* --mtc_landmark: load --mtc_cert into landmark slot (not with --mtc_landmark_cert) */
} HITLS_MtcServerCfg;

/**
 * @brief Configure MTC mode for server (draft-ietf-plants), single-cert or three-way adaptive.
 * @param config TLS configuration
 * @param mtc    Server MTC certificate configuration
 * @return 0 on success, error code otherwise
 */
int32_t ConfigureMtcServer(HITLS_Config *config, const HITLS_MtcServerCfg *mtc);

/**
 * @brief Configure MTC mode for client (draft-ietf-plants-merkle-tree-certs-09)
 * @param config             TLS configuration
 * @param caFile             MTC CA certificate file, X.509 CA cert, or raw cosigner pubkey PEM
 * @param certFile           Client certificate file (NULL if no client auth)
 * @param keyFile            Client private key file (NULL if no client auth)
 * @param caIdHex            Hex-encoded CA ID relative-OID (used with raw pubkey PEM or landmark-only)
 * @param trustedSubtreeFile Path to trusted subtree JSON file (optional)
 * @return 0 on success, error code otherwise
 */
int32_t ConfigureMtcClient(HITLS_Config *config, const char *caFile, const char *certFile, const char *keyFile,
    const char *caIdHex, const char *trustedSubtreeFile);
#endif

/**
 * @brief Message callback for detailed TLS handshake message tracing
 * @param writePoint Message direction (1 = sent, 0 = received)
 * @param tlsVersion TLS version
 * @param contentType Content type of the message
 * @param msg Message data
 * @param msgLen Message length
 * @param ctx TLS context
 * @param arg User data (side name string, e.g. "Server" or "Client")
 */
void APP_MsgCallback(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
                     const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg);

/**
 * @brief Info callback for TLS event tracing
 * @param ctx TLS context
 * @param eventType Event type flags
 * @param value Event value
 */
void APP_InfoCallback(const HITLS_Ctx *ctx, int32_t eventType, int32_t value);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_APP_TLS_COMMON_H */
