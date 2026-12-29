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

/** @defgroup tls tls */

#ifndef HITLS_H
#define HITLS_H

#include <stdint.h>
#include <stddef.h>
#include "hitls_type.h"
#include "hitls_config.h"
#include "hitls_cert_type.h"
#include "bsl_uio.h"
#include "bsl_sal.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @ingroup tls
 * @brief   Create a TLS object and deep copy the HITLS_Config to the HITLS_Ctx.
 * @details This is the main TLS structure, which starts to establish a secure link through the client or server
 * on the basis that the link has been established at the network layer.
 *
 * @attention The HITLS_Config can be released after the creation is successful.
 * @param   config [IN] Config context
 * @return  HITLS_Ctx pointer. If the operation fails, a null value is returned.
 */
HITLS_Ctx *HITLS_New(HITLS_Config *config);

/**
 * @ingroup tls
 * @brief   Release the TLS connection.
 *
 * @param   ctx [IN] TLS connection handle.
 * @return  void
 */
void HITLS_Free(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Reset the TLS handle to allow it to be used for another connection.
 * @param   ctx [IN] TLS connection handle.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Clear(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Set the UIO object for the HiTLS context.
 * @details Bind the HiTLS context to the UIO object, through which the TLS object sends data, reads data,
 * and controls the connection status at the network layer.
 * After successfully setting, the number of times the UIO object is referenced increases by 1.
 * BSL_UIO_Free is called to release the association between the HiTLS and UIO when HITLS_Free is called.
 *
 * @attention After a HiTLS context is bound to a UIO object, the UIO object cannot be bound to other HiTLS contexts.
 * This function must be called before HITLS_Connect and HITLS_Accept.
 * @param   ctx [OUT] TLS connection handle.
 * @param   uio [IN] UIO object.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetUio(HITLS_Ctx *ctx, BSL_UIO *uio);

/**
 * @ingroup tls
 * @brief   Read UIO for the HiTLS context.
 * @attention Must be called before HITLS_Connect and HITLS_Accept and released after HITLS_Free.
 * If this function has been called, you must call BSL_UIO_Free to release the UIO.
 * @param   ctx [OUT] TLS connection handle.
 * @param   uio [IN] UIO object.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetReadUio(HITLS_Ctx *ctx, BSL_UIO *uio);

/**
 * @ingroup tls
 * @brief   Obtain the UIO object from the HiTLS context.
 *
 * @param   ctx [IN] TLS object.
 * @return  UIO object.
 */
BSL_UIO *HITLS_GetUio(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the UIO object of the read data.
 *
 * @param   ctx [IN] TLS object
 * @return  UIO object
 */
BSL_UIO *HITLS_GetReadUio(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   The client starts the handshake with the TLS server.
 * @details Starting the handshake with the TLS server using HITLS_Connect.
 * The UIO object must be created and bound to the HiTLS context.
 * HITLS_Connect is designed as a non-blocking interface. If the handshake cannot be continued,
 * the returned value will not be HITLS_SUCCESS.
  If the return value is HITLS_REC_NORMAL_RECV_BUF_EMPTY or HITLS_REC_NORMAL_IO_BUSY,
 * no fatal error occurs. Problems such as network congestion or network delay may occur.
 * You can continue to call HITLS_Connect. Note that if UIO is blocked, HITLS_Connect will also block,
 * but the return value is processed in the same way.
 * @attention Only clients can call this interface.
 * @param   ctx [IN] TLS connection handle.
 * @retval  HITLS_SUCCESS
 * @retval HITLS_REC_NORMAL_RECV_BUF_EMPTY, record The receiving buffer is NULL and the handshake can be continued.
 * @retval  HITLS_REC_NORMAL_IO_BUSY, the network I/O is busy and needs to wait for the next sending.
 * You can continue the handshake.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Connect(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Set the initial status of the connection.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isClient [IN] Set the current client or server.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetEndPoint(HITLS_Ctx *ctx, bool isClient);

/**
 * @ingroup tls
 * @brief   The server waits for the client to start handshake.
 * @details The server waits for the client to initiate the handshake.
 * The UIO object must be created and bound to the HiTLS context.\n
 * HITLS_Accept is designed for non-blocking interfaces.
 * If the handshake cannot be continued, the system returns. The return value is not success.
 * If the return value is HITLS_REC_NORMAL_RECV_BUF_EMPTY or HITLS_REC_NORMAL_IO_BUSY, no fatal error occurs.
 * Problems such as network congestion or network delay may occur. You can continue to call HITLS_Accept.
 * Note that if the UIO is blocked, the HITLS_Accept will also be blocked, but the processing
 * of the returned value is the same.
 *
 * @attention Only the server calls this API.
 * @param   ctx [IN] TLS connection handle.
 * @retval  HITLS_SUCCESS, the handshake is successful.
 * @retval  HITLS_REC_NORMAL_RECV_BUF_EMPTY, record The receiving buffer is NULL and the handshake can continue.
 * @retval  HITLS_REC_NORMAL_IO_BUSY, the network I/O is busy and needs to wait for the next sending.
 * You can continue the handshake.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Accept(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   The server statelessly listens for new incoming DTLS connections.
 * @details If a ClientHello is received that does not contain a cookie,
 *          then server respond with a Hello Verify Request for a new ClientHello that does contain a cookie.
 *          If a ClientHello is received with a cookie that is verified,
 *          then the function returns in order to enable the handshake to be completed for HITLS_Accept.
 * @attention Only the DTLS 1.2 / DTLCP server over UDP calls this API.
 *            DTLS 1.2 or DTLCP must be enabled. DTLS 1.3 is disabled on the connection if also enabled.
 *            The first ClientHello fragment must contain the complete fields used for cookie verification,
 *            including the cipher suites. The application must deliver the remaining fragments
 *            from the verified peer to HITLS_Accept on the same context.
 *            HITLS_Accept verifies the complete ClientHello again, even when unfragmented.
 *            Cookie verification callbacks must allow repeated checks of the same cookie.
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   clientAddr [IN/OUT] BSL_SOCKADDR_STORAGE pointed to by peer that sent the ClientHello.
 * @retval  HITLS_SUCCESS, peer address verified. Call HITLS_Accept to complete the handshake.
 * @retval  HITLS_REC_NORMAL_RECV_BUF_EMPTY, call HITLS_Listen again when data arrives.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Listen(HITLS_Ctx *ctx, BSL_SAL_SockAddr clientAddr);

/**
 * @ingroup tls
 * @brief   Read application data
 *
 * @attention Only the application data decrypted by one record can be read by HiTLS at a time
 * HiTLS copies the application data to the input cache.
 * If the cache size is less than 16 KB, the maximum size of the application message decrypted
 * by a single record is 16 KB. This will result in a partial copy of the application data
 * You can call HITLS_GetReadPendingBytes to obtain the size of the remaining readable application data
 * in the current record. This is useful in DTLS scenarios.
 * @param   ctx [IN] TLS context
 * @param   data [OUT] Read data
 * @param   bufSize [IN] Size of the buffer
 * @param   readLen [OUT] Read length
 * @retval  HITLS_SUCCESS, if successful
 * @retval  HITLS_REC_NORMAL_RECV_BUF_EMPTY, record The receiving buffer is NULL and can be read again.
 * @retval  HITLS_REC_NORMAL_IO_BUSY, the network I/O is busy and needs to wait for the next sending
 * You can continue to read the I/O.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Read(HITLS_Ctx *ctx, uint8_t *data, uint32_t bufSize, uint32_t *readLen);

/**
 * @ingroup tls
 * @brief   read application data from a TLS/SSL connection
 * @attention HITLS_Peek() is identical to HITLS_Read() except no bytes are actually
              removed from the underlying BIO during the read
 * @param   ctx [IN] TLS context
 * @param   data [OUT] data buffer
 * @param   bufSize [IN] data buffer size
 * @param   readLen [OUT] store the number of bytes actually read in *readLen
 * @retval  HITLS_SUCCESS
 * @retval  HITLS_REC_NORMAL_RECV_BUF_EMPTY, read buffer is empty, more bytes can be read.
 * @retval  HITLS_REC_NORMAL_IO_BUSY, IO budy, waiting for next calling to read more.
 * @retval  Refer to hitls_error.h for more
 */
int32_t HITLS_Peek(HITLS_Ctx *ctx, uint8_t *data, uint32_t bufSize, uint32_t *readLen);

/**
 * @ingroup tls
 * @brief   Write data.
 * @details: Encrypts and packs data into records and sends them. Which is done depends on
 *           HITLS_MODE_ENABLE_PARTIAL_WRITE, which is enabled by default:
 *           - Enabled: a single record is packed per call, so at most HITLS_GetMaxWriteSize() bytes are
 *             written and *writeLen returns the length of that record. The remaining data is left to the
 *             caller, which must continue with a new buffer.
 *           - Disabled, stream protocols: all of dataLen is written before the call returns, *writeLen ==
 *             dataLen, and the progress is kept inside the context when the I/O blocks.
 *           - Datagram protocols (DTLS/DTLCP) always pack at most one record per call, whatever this bit is.
 *             *writeLen tells how much was written, so the caller must not assume dataLen was consumed.
 * @attention When HITLS_REC_NORMAL_IO_BUSY is returned, *writeLen is 0 and the call must be repeated with the
 *            same data pointer (unless HITLS_MODE_ACCEPT_MOVING_WRITE_BUFFER is set).
 *            With HITLS_MODE_ENABLE_PARTIAL_WRITE enabled (the default) the retry must pass the same dataLen.
 *            With it disabled, dataLen on the retry must cover both the bytes already sent and the pending
 *            record, and may be larger to append further data. An invalid retry terminates the connection
 *            with a fatal alert and HITLS_APP_ERR_WRITE_BAD_RETRY is returned.
 * @param   ctx [IN] TLS context
 * @param   data [IN] Data to be written
 * @param   dataLen [IN] Length to be written
 * @param   writeLen [OUT] Length of Successful Writes
 * @retval  HITLS_SUCCESS is sent successfully.
 * @retval  HITLS_REC_NORMAL_RECV_BUF_EMPTY, record If the receiving buffer is NULL, the message can be sent again.
 * @retval  HITLS_REC_NORMAL_IO_BUSY, The network I/O is busy and needs to wait for the next sending.
 *                                   You can continue sending the I/O.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Write(HITLS_Ctx *ctx, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen);

/**
 * @ingroup tls
 * @brief   Obtain the maximum writable (plaintext) length.
 *
 * @param   ctx [OUT] TLS connection handle.
 * @param   len [OUT] Maximum writable plaintext length (within 16 KB)
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_GetMaxWriteSize(const HITLS_Ctx *ctx, uint32_t *len);

/**
 * @ingroup tls
 * @brief   Obtain user data from the HiTLS context. This interface is called
 * in the callback registered with the HiTLS.
 * @attention must be called before HITLS_Connect and HITLS_Accept.
 *            The life cycle of the user data pointer must be longer than the life cycle of the TLS object.
 * @param   ctx [OUT] TLS connection handle.
 * @return  HITLS_SUCCESS, if successful.
 * @return  HITLS_NULL_INPUT, the TLS object pointer of the input parameter is null.
 */
void *HITLS_GetUserData(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Save the user data in the HiTLS context, which can be obtained from the callback registered with the HiTLS.
 *
 * @attention must be called before HITLS_Connect and HITLS_Accept.
 * The life cycle of the user data pointer must be greater than the life cycle of the TLS object.\n
 * If the user data needs to be cleared, the HITLS_SetUserData(ctx, NULL) interface can be called directly.
 * The Clean interface is not provided separately.
 * @param   ctx [OUT] TLS connection handle.
 * @param   userData [IN] Pointer to the user data.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the TLS object pointer of the input parameter is null.
 */
int32_t HITLS_SetUserData(HITLS_Ctx *ctx, void *userData);

/**
 * @ingroup tls
 * @brief   Close the TLS connection.
 * @par Description:
 * If the peer end is not closed, the system sends a closed notify message to the peer end.
 * HITLS_Close must not be called if a fatal error has occurred on the link.
 * @param   ctx [IN] TLS connection handle.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_Close(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Set the shutdown status of the TLS link.
 * @par Description:
 * In HITLS_Close, if the peer end is not closed, a closed notification message is sent to the peer end.
 * When the local end sends a closed notify message, the HiTLS sets the HITLS_SENT_SHUTDOWN flag bit.
 * When the local end receives the closed notify message, the HiTLS sets the HITLS_RECEIVED_SHUTDOWN flag bit.
 * By default, the HiTLS needs to send and receive closed notifications.
 * The actual condition for properly closing a session is HITLS_SENT_SHUTDOWN. (According to the TLS RFC,
 * it is acceptable to send only close_notify alerts without waiting for a reply from the peer.)
 * If HITLS_RECEIVED_SHUTDOWN is set, it indicates that the peer end does not need to wait for the closed notification.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   mode [IN] TLS shutdown status: HITLS_SENT_SHUTDOWN / HITLS_RECEIVED_SHUTDOWN.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetShutdownState(HITLS_Ctx *ctx, uint32_t mode);

/**
 * @ingroup tls
 * @brief   Obtain the shutdown status of the TLS link.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   mode [OUT] TLS shutdown status: HITLS_SENT_SHUTDOWN / HITLS_RECEIVED_SHUTDOWN.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
*/
int32_t HITLS_GetShutdownState(const HITLS_Ctx *ctx, uint32_t *mode);

/**
 * @ingroup tls
 * @brief   Obtain the HiTLS negotiation version.
 *
 * @param   ctx [IN] TLS object
 * @param   version [OUT] Negotiated version
 * @return  HITLS_SUCCESS, obtained successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetNegotiatedVersion(const HITLS_Ctx *ctx, uint16_t *version);

/**
 * @ingroup tls
 * @brief   Obtain the latest protocol version.
 *
 * @param   ctx [IN] TLS object
 * @param   minVersion [OUT] Latest protocol version supported
 * @return  HITLS_SUCCESS, obtained successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetMaxProtoVersion(const HITLS_Ctx *ctx, uint16_t *maxVersion);

/**
 * @ingroup tls
 * @brief   Obtain the latest protocol version.
 *
 * @param   ctx [IN] TLS object
 * @param   maxVersion [OUT] Latest protocol version supported
 * @return  HITLS_SUCCESS, obtained successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetMinProtoVersion(const HITLS_Ctx *ctx, uint16_t *minVersion);

/**
 * @ingroup tls
 * @brief   Set the minimum protocol version based on the specified version.
 * @param   ctx [OUT] TLS object
 * @param   version [IN] The given version
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS. Currently,
 * only DTLS 1.2 is supported. This interface is used together with the full configuration interfaces,
 * such as HITLS_CFG_NewDTLSConfig and HITLS_CFG_NewTLSConfig.
 * If the TLS full configuration is configured, only the TLS version can be set.
 * If full DTLS configuration is configured, only the DTLS version can be set.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetMinProtoVersion(HITLS_Ctx *ctx, uint16_t version);

/**
 * @ingroup tls
 * @brief   Set the maximum protocol version that is supported based on the specified version.
 * @param   ctx [OUT] TLS object
 * @param   version [IN] The given version
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS. Currently,
 * only DTLS 1.2 is supported. This function is used together with the full configuration interfaces,
 * such as HITLS_CFG_NewDTLSConfig and HITLS_CFG_NewTLSConfig.
 * If the TLS full configuration is configured, only the TLS version can be set.
 * If full DTLS configuration is configured, only the DTLS version can be set.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetMaxProtoVersion(HITLS_Ctx *ctx, uint16_t version);

/**
 * @ingroup tls
 * @brief   Obtain whether to use the AEAD algorithm.
 *
 * @param   ctx [IN] TLS object
 * @param   isAead [OUT] Indicates whether to use the AEAD algorithm.
 * @return  HITLS_SUCCESS, obtained successfully.
 *          HITLS_NULL_INPUT, The input parameter pointer is null.
 */
int32_t HITLS_IsAead(const HITLS_Ctx *ctx, bool *isAead);

/**
 * @ingroup tls
 * @brief   Check whether DTLS is used.
 *
 * @param   ctx [IN] TLS object
 * @param   isDtls [OUT] Indicates whether to use DTLS.
 * @return  HITLS_SUCCESS, is obtained successfully.
 *          HITLS_NULL_INPUT, The input parameter pointer is null.
 */
int32_t HITLS_IsDtls(const HITLS_Ctx *ctx, bool *isDtls);

/**
 * @ingroup tls
 * @brief   Record the error value of the HiTLS link.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   errorCode [IN] Error value
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetErrorCode(HITLS_Ctx *ctx, int32_t errorCode);

/**
 * @ingroup tls
 * @brief   Obtain the error value of the HiTLS link.
 *
 * @param   ctx [OUT] TLS connection handle
 * @retval  Link error value
 */
int32_t HITLS_GetErrorCode(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the information about whether the handshake is complete.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   isDone [IN] Indicates whether the handshake is complete.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_IsHandShakeDone(const HITLS_Ctx *ctx, uint8_t *isDone);

/**
 * @ingroup tls
 * @brief   Indicates whether the HiTLS object functions as the server.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   isServer [IN] Indicates whether to function as the server.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_IsServer(const HITLS_Ctx *ctx, bool *isServer);

/**
 * @ingroup tls
 * @brief   Check the HiTLS object in the read cache.
 * (including processed and unprocessed data, excluding the network layer) Whether there is data
 *
 * @param   ctx [IN] TLS connection handle
 * @param   isPending [OUT] Whether there is data. The options are as follows: 1: yes; 0: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_ReadHasPending(const HITLS_Ctx *ctx, bool *isPending);

/**
 * @ingroup tls
 * @brief   Obtain the number of bytes of application data to be read from the current record from the HiTLS object.
 * @attention When the HiTLS works in data packet transmission (DTLS), the HITLS_Read may
 * copy part of the application packet because the input buffer is not large enough.
 * This function is used to obtain the remaining size of the application packet.
 * This is useful for transport over DTLS.
 * @param   ctx [IN] TLS connection handle
 * @retval  Number of bytes of application data that can be read.
 */
uint32_t HITLS_GetReadPendingBytes(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the signature hash algorithm used by the peer end.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   peerSignScheme [OUT] Peer signature hash algorithm
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_GetPeerSignScheme(const HITLS_Ctx *ctx, HITLS_SignHashAlgo *peerSignScheme);

/**
 * @ingroup tls
 * @brief   Obtain the signature hash algorithm used by the local end.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   localSignScheme [OUT] Local signature hash algorithm
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_GetLocalSignScheme(const HITLS_Ctx *ctx, HITLS_SignHashAlgo *localSignScheme);

/**
 * @ingroup tls
 * @brief   Get shared signature algorithms (negotiated)
 *
 * This function returns the list of signature algorithms supported by both client and server.
 * The algorithms are sorted according to the configured priority policy:
 * - If server preference is enabled (isSupportServerPreference), sorted by server configuration order
 * - Otherwise sorted by peer's sending order
 *
 * @attention
 * - Must be called after peer sends signature_algorithms extension
 * - Only supports TLS 1.2 and above
 * - Server side: after receiving ClientHello
 * - Client side: after receiving CertificateRequest
 *
 * @param   ctx [IN] TLS connection handle
 * @param   idx [IN] Index of algorithm to query (starting from 0)
 *               - idx >= 0: return information for the specified index
 *               - idx < 0: only return total count, do not fill output parameters
 * @param   signatureScheme [OUT] IANA-defined signature scheme value (uint16_t), can be NULL
 * @param   keyType [OUT] Certificate key type (HITLS_CERT_KeyType), can be NULL
 * @param   paraId [OUT] Key parameter ID (CRYPT_PKEY_ParaId), can be NULL
 *
 * @retval  > 0 Total number of shared signature algorithms
 * @retval  0 Failed (no shared algorithms/idx out of range/version not supported/parameter is NULL)
 */
int32_t HITLS_GetSharedSigAlgs(const HITLS_Ctx *ctx, int32_t idx, uint16_t *signatureScheme, int32_t *keyType,
    int32_t *paraId);

/**
 * @ingroup tls
 * @brief Set the group supported by the hitls object.
 *
 * @param ctx [OUT] hitls context
 * @param lst [IN] group list
 * @param groupSize [IN] List length
 * @return HITLS_SUCCESS is set successfully.
 * For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetEcGroups(HITLS_Ctx *ctx, uint16_t *lst, uint32_t groupSize);

/**
 * @ingroup tls
 * @brief   Set the group supported during key exchange, the group supported by HiTLS can be queried in
 * HITLS_NamedGroup.
 * @attention If a group is not supported, an error will be reported during configuration check.
 * @param   ctx [OUT] HiTLS context
 * @param   groups [IN] Key exchange group. Separate with colons, for example, "HITLS_EC_GROUP_SECP256R1:
 * HITLS_EC_GROUP_SECP384R1"
 * @param   groupNamesLen [IN] Key exchange group string length
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetGroupList(HITLS_Ctx *ctx, const char *groups, uint32_t groupNamesLen);

/**
 * @ingroup tls
 * @brief   Set the signature algorithm supported by the hitls object.
 *
 * @param   ctx [OUT] hitls context.
 * @param   signAlgs [IN] List of supported signature algorithms.
 * @param   signAlgsSize [IN] Length of the signature algorithm list.
 * @return  HITLS_SUCCESS, set successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetSigalgsList(HITLS_Ctx *ctx, const uint16_t *signAlgs, uint16_t signAlgsSize);

/**
 * @ingroup tls
 * @brief   Set the EC point format of the hitls.
 * @attention Currently, the value can only be HITLS_ECPOINTFORMAT_UNCOMPRESSED.
 * @param   ctx [OUT] hitls context.
 * @param   pointFormats [IN] ec point format, corresponding to the HITLS_ECPointFormat enumerated value.
 * @param   pointFormatsSize [IN] Length of the ec point format
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetEcPointFormats(HITLS_Ctx *ctx, const uint8_t *pointFormats, uint32_t pointFormatsSize);

/**
 * @ingroup tls
 * @brief   Set whether to verify the client certificate.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   support [IN] Indicates whether to verify the client certificate, the options are
 * as follows: true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetClientVerifySupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Set whether to support the function without the client certificate, Takes effect only when the client
 * certificate is verified.
            Client: This setting has no impact
            Server: When an NULL certificate is received from the client, indicates whether the certificate passes
                    the verification, the verification passes by default.
 * @param   ctx [OUT] TLS connection handle
 * @param   support [IN] Indicates whether the authentication is successful when there is no client certificate.
            true: If the certificate sent by the client is NULL, the server still passes the verification.
            false: If the certificate sent by the client is NULL, the server fails the verification.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetNoClientCertSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Set whether to support post-handshake AUTH.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   support [IN] true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 * @retval  HITLS_CONFIG_UNSUPPORT, if support is true on a QUIC connection.
 */
int32_t HITLS_SetPostHandshakeAuthSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Set whether to support do not proceed dual-ended verification.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   support [IN] true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetVerifyNoneSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Set whether the client certificate can be requested only once.
 *
 * @param   ctx [OUT] TLS connection handle
 * @param   support [IN] true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetClientOnceVerifySupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Obtain the value of hitlsConfig.
 *
 * @param   ctx [IN] TLS connection handle
 * @return  NULL, The input parameter pointer is null.
 * @return  hitlsConfig in ctx.
 */
const HITLS_Config *HITLS_GetConfig(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the point of GlobalConfig
 * @param   ctx [IN] TLS connection handle
 * @return  NULL The input parameter pointer is null
 * @return  GlobalConfig in ctx
 */
HITLS_Config *HITLS_GetGlobalConfig(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Clears the configured TLS1.3 cipher suite.
 *
 * @param   ctx [IN] TLS connection handle.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClearTLS13CipherSuites(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief    Set the supported cipher suites.
 * The sequence of the cipher suites affects the priority of the selected cipher suites.
 * The cipher suites with the highest priority are selected first.
 * @attention Do not check the cipher suite to meet the changes in the supported version.
 * @param   ctx [OUT] TLS connection handle.
 * @param   cipherSuites [IN] Key suite array, corresponding to the HITLS_CipherSuite enumerated value.
 * @param   cipherSuitesSize [IN] Key suite array length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetCipherSuites(HITLS_Ctx *ctx, const uint16_t *cipherSuites, uint32_t cipherSuitesSize);

/**
 * @ingroup tls
 * @brief  Get the supported cipher suites array.
 * @param   ctx [IN] TLS connection handle.
 * @param   data [OUT] Array for storing cipher suites.
 * @param   dataLen [IN] Array length.
 * @param   cipherSuitesSize [OUT] cipher suite array length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetCipherSuites(HITLS_Ctx *ctx, uint16_t *data, uint32_t dataLen, uint32_t *cipherSuitesSize);

/**
 * @ingroup tls
 * @brief  Get the received cipher suites array from the client.
 * @param   ctx [IN] TLS connection handle.
 * @param   data [OUT] Array for storing cipher suites.
 * @param   dataLen [IN] Array length.
 * @param   cipherSuitesSize [OUT] cipher suite array length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetClientCipherSuites(HITLS_Ctx *ctx, uint16_t *data, uint32_t dataLen, uint32_t *cipherSuitesSize);

/**
 * @ingroup tls
 * @brief   Obtain the negotiated cipher suite pointer.
 *
 * @param   ctx  [IN] TLS connection handle
 * @return  Pointer to the negotiated cipher suite.
 *          NULL, the input parameter pointer is null.
 */
const HITLS_Cipher *HITLS_GetCurrentCipher(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the supported cipher suites list for HITLS_Ctx.
 * @param   ctx [IN] TLS connection handle
 * @return  Pointer to the supported cipher suites list
 *          NULL
 */
HITLS_CIPHER_List *HITLS_GetSupportedCiphers(const HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the random number of the client and server during the handshake.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   out  [OUT] Random number obtained
 * @param   outlen  [OUT] Length of the input parameter out.
 *                        If the length is greater than the maximum random number length, the value will be changed.
 * @param   isClient  [IN] True, obtain the random number of the client.
 *                         False, obtain the random number of the server.
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetHsRandom(const HITLS_Ctx *ctx, uint8_t *out, uint32_t *outlen, bool isClient);

/**
 * @ingroup tls
 * @brief   Obtain the current handshake status.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   state  [OUT] Current handshake status
 * @return  HITLS_SUCCESS, Obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetHandShakeState(const HITLS_Ctx *ctx, uint32_t *state);

/**
 * @ingroup tls
 * @brief   Obtain the handshake status character string.
 *
 * @param   state [IN] Handshake status
 *
 * @return  Character string corresponding to the handshake status
 */
const char *HITLS_GetStateString(uint32_t state);

/**
 * @ingroup tls
 * @brief   Check whether a handshake is being performed.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   isHandShaking  [OUT] Indicates whether the handshake is in progress.
 * @return  HITLS_SUCCESS, Obtaining the status succeeded.
 *          For other error codes, see hitls_error.h.
 */
int32_t HITLS_IsHandShaking(const HITLS_Ctx *ctx, bool *isHandShaking);

/**
 * @ingroup tls
 * @brief   Obtain whether renegotiation is supported.
 *
 * @param   ctx [IN] hitls Context
 * @param   isSupportRenegotiation [OUT] Whether to support renegotiation
 * @return  HITLS_SUCCESS, obtain successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetRenegotiationSupport(const HITLS_Ctx *ctx, bool *isSupportRenegotiation);

/**
 * @ingroup tls
 * @brief   Check whether the handshake has not been performed.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   isBefore [OUT] Indicates whether the handshake has not been performed.
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          For other error codes, see hitls_error.h.
 */
int32_t HITLS_IsBeforeHandShake(const HITLS_Ctx *ctx, bool *isBefore);

/**
 * @ingroup tls
 * @brief   Set the MTU of Data Link layer.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   linkMtu  [IN] MTU of Data Link layer.
 * @retval  HITLS_SUCCESS, set the mtu succeeded.
 * @retval  HITLS_CONFIG_INVALID_LENGTH, the mtu is invalid
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetLinkMtu(HITLS_Ctx *ctx, uint16_t linkMtu);

/**
 * @ingroup tls
 * @brief   Set the MTU of a path.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   mtu  [IN] Set the MTU.
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          HITLS_CONFIG_INVALID_LENGTH, the mtu is invalid
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetMtu(HITLS_Ctx *ctx, uint16_t mtu);

/**
 * @ingroup tls
 * @brief   Set the option that don't query mtu from the bio.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   noQueryMtu  [IN] whether not to query the mtu from the bio.
 * @retval  HITLS_SUCCESS, set the option succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetNoQueryMtu(HITLS_Ctx *ctx, bool noQueryMtu);

/**
 * @ingroup tls
 * @brief   Get the connection's DTLS MTU query setting.
 * @param   ctx [IN] TLS connection handle.
 * @param   noQueryMtu [OUT] True if automatic MTU queries are disabled.
 * @retval  HITLS_SUCCESS on success, HITLS_NULL_INPUT for a null argument.
 */
int32_t HITLS_GetNoQueryMtu(const HITLS_Ctx *ctx, bool *noQueryMtu);

/**
 * @ingroup tls
 * @brief   Querying whether the EMSGSIZE error occur and mtu need be modified
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   needQueryMtu [IN] Indicates whether the EMSGSIZE error occur and mtu need be modified
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetNeedQueryMtu(HITLS_Ctx *ctx, bool *needQueryMtu);

/**
 * @ingroup tls
 * @brief   Obtain the version number set by the client in ClientHello.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   clientVersion [OUT] Obtained version number
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetClientVersion(const HITLS_Ctx *ctx, uint16_t *clientVersion);

/**
 * @ingroup tls
 * @attention In the IDLE state, the HITLS_SetEndPoint must be called first.
 * @brief   The client/server starts handshake.
 * @param   ctx  [IN] TLS connection handle
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_DoHandShake(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Check whether the current end is client.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   isClient  [OUT] Client or not.
 * @return  HITLS_SUCCESS, obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_IsClient(const HITLS_Ctx *ctx, bool *isClient);

/**
 * @ingroup tls
 * @brief   Set the keyupdate type of the current context and send the keyupdate message.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   updateType [IN] keyupdate type
 * @return  HITLS_SUCCESS, if successful.
 *          For other error codes, see hitls_error.h.
 */
int32_t HITLS_KeyUpdate(HITLS_Ctx *ctx, uint32_t updateType);

/**
 * @ingroup tls
 * @brief   Return the keyupdate type of the current context.
 *          In DTLS 1.3, while a KeyUpdate reply is deferred waiting for the retransmit
 *          queue to drain, this returns HITLS_UPDATE_NOT_REQUESTED.
 *
 * @param   ctx  [IN] TLS connection handle
 * @retval  KeyUpdateType in ctx
 * @retval  NULL, the input parameter pointer is null.
 */
int32_t HITLS_GetKeyUpdateType(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the supported peer group or the number of supported peer groups of the nth match.
 * nmatch Value range: - 1 or a positive integer
 * This function can be called only after negotiation and can be called only by the server.
 * If nmatch is a positive integer, check the intersection of groups on the client and server,
 * and return the nmatch group in the intersection by groupId.
 * If the value of nmatch is - 1, the number of intersection groups on the client and server is
 * returned based on groupId.
 *
 * @param   ctx  [IN] TLS connection handle.
 * @param   nmatch  [IN] Sequence number of the group to be obtained, -1 Return the number of supported peer groups.
 * @param   groupId  [OUT] Returned result.
 * @return  HITLS_SUCCESS, Obtaining the status succeeded.
 *          For details about other error codes, see hitls_error.h.
 *
 */
int32_t HITLS_GetSharedGroup(const HITLS_Ctx *ctx, int32_t nmatch, uint16_t *groupId);

/**
 * @ingroup tls
 * @brief   Set the DTLS timeout interval callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   cb [IN] DTLS obtaining timeout interval callback.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetDtlsTimerCb(HITLS_Ctx *ctx, HITLS_DtlsTimerCb cb);

/**
 * @ingroup tls
 * @brief   Obtain the supported version number.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   version [OUT] Supported version number.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_GetVersionSupport(const HITLS_Ctx *ctx, uint32_t *version);

/**
 * @ingroup tls
 * @brief   Set the supported version number.
 * @param   ctx  [OUT] TLS connection handle
 * @param   version [IN] Supported version number.
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS. Currently,
 * only DTLS 1.2 is supported. This function is used together with the full configuration interfaces,
 * such as HITLS_CFG_NewDTLSConfig and HITLS_CFG_NewTLSConfig.
 *     If the TLS full configuration is configured, only the TLS version can be set. If full DTLS configuration
 * is configured, only the DTLS version can be set.
 *     The versions must be consecutive. By default, the minimum and maximum versions are supported.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetVersionSupport(HITLS_Ctx *ctx, uint32_t version);

/**
 * @ingroup tls
 * @brief   Set the supported version number range.
 * @param   ctx  [OUT] TLS connection handle
 * @param   minVersion [IN] Minimum version number supported.
 * @param   maxVersion [IN] Maximum version number supported.
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS.
 *     Currently, only DTLS 1.2 is supported. This function is used together with the full configuration interfaces,
 * such as HITLS_CFG_NewDTLSConfig and HITLS_CFG_NewTLSConfig.
 *     If the TLS full configuration is configured, only the TLS version can be set. If full DTLS configuration is
 * configured, only the DTLS version can be set.
 * @retval HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetVersion(HITLS_Ctx *ctx, uint32_t minVersion, uint32_t maxVersion);

/**
 * @ingroup tls
 * @brief   Set the version number to be disabled.
 *
 * @param   ctx  [OUT] TLS connection handle
 * @param   noVersion [IN] Disabled version number.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetVersionForbid(HITLS_Ctx *ctx, uint32_t noVersion);

/**
 * @ingroup tls
 * @brief   Sets whether to verify the version in the premaster secret.
 * @param   ctx  [OUT] TLS Connection Handle.
 * @param   needCheck [IN] Indicates whether to perform check.
 * @attention   This parameter is valid for versions earlier than TLS1.1.
 *     true indicates that verification is supported, and false indicates that verification is not supported. In
 * this case, rollback attacks may occur. For versions later than TLS1.1, forcible verification is supported.
 * This interface takes effect on the server.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_SetNeedCheckPmsVersion(HITLS_Ctx *ctx, bool needCheck);

/**
 * @ingroup tls
 * @brief   Set the silent disconnection mode.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   mode [IN] Mode type. The value 0 indicates that the quiet disconnection mode is disabled, and the value 1
 * indicates that the quiet disconnection mode is enabled.
 * @return  HITLS_SUCCESS, if successful.
 * For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetQuietShutdown(HITLS_Ctx *ctx, int32_t mode);

/**
 * @ingroup tls
 * @brief   Obtain the current silent disconnection mode.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   mode [OUT] Mode type.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetQuietShutdown(const HITLS_Ctx *ctx, int32_t *mode);

/**
 * @ingroup tls
 * @brief   Sets whether to support the function of automatically selecting DH parameters.
 * If the value is true, the DH parameter is automatically selected based on the length of the certificate private key.
 * If the value is false, the DH parameter needs to be set.
 *
 * @param   ctx  [IN/OUT] hitls context.
 * @param   support [IN] Whether to support. The options are as follows: true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_SetDhAutoSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Set the DH parameter specified by the user.
 *
 * @param   ctx [IN/OUT] hitls context.
 * @param   dhPkey [IN] User-specified DH key.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT ctx or dhPkey field is NULL
 */
int32_t HITLS_SetTmpDh(HITLS_Ctx *ctx, HITLS_CRYPT_Key *dhPkey);

/**
 * @ingroup tls
 * @brief   Set the TmpDh callback function.
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   callback [IN] Set the TmpDh callback.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetTmpDhCb(HITLS_Ctx *ctx, HITLS_DhTmpCb callback);

/**
 * @ingroup tls
 * @brief   Sets the RecordPadding callback.
 *
 * @param   ctx [IN/OUT] TLS Connection Handle
 * @param   callback [IN] Sets the RecordPadding callback.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetRecordPaddingCb(HITLS_Ctx *ctx, HITLS_RecordPaddingCb callback);

/**
 * @ingroup tls
 * @brief   Obtains the RecordPadding callback function.
 *
 * @param   ctx [IN/OUT] TLS Connection Handle
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
HITLS_RecordPaddingCb HITLS_GetRecordPaddingCb(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Sets the parameters arg required by the RecordPadding callback function.
 *
 * @param   ctx [IN/OUT] TLS Connection Handle
 * @param   arg [IN] Related Parameter arg
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetRecordPaddingCbArg(HITLS_Ctx *ctx, void *arg);

/**
 * @ingroup tls
 * @brief   Obtains the parameter arg required by the RecordPadding callback function.
 *
 * @param   ctx [IN/OUT] TLS Connection Handle
 * @return  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @return  HITLS_SUCCESS, if successful.
 */
void *HITLS_GetRecordPaddingCbArg(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the verification data and length of the peer end based on the received finished message.
 *
 * @param   ctx [IN] TLS context
 * @param   buf [OUT] verify data
 * @param   bufLen [IN] Length of the buffer to be obtained
 * @param   dataLen [OUT] Actual length of the buf
 *
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetPeerFinishVerifyData(const HITLS_Ctx *ctx, void *buf, uint32_t bufLen, uint32_t *dataLen);

/**
 * @ingroup tls
 * @brief   Disables the verification of keyusage in the certificate. This function is enabled by default.
 *
 * @param   ctx [OUT] config context
 * @param   isCheck [IN] Sets whether to check key usage.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetCheckKeyUsage(HITLS_Ctx *ctx, bool isCheck);

/**
 * @ingroup tls
 * @brief   Enable or disable strict chain certificate signature algorithm check.
 *          When enabled, all certificates in the chain (except TLS1.3 self-signed
 *          trust anchors) must be signed by an algorithm in the intersection of
 *          the peer's signature_algorithms extension and the local signAlgorithms config.
 *
 * @param   ctx [IN] TLS context
 * @param   isCheck [IN] true to enable, false to disable (default: false)
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetChainSigAlgCheck(HITLS_Ctx *ctx, bool isCheck);

/**
 * @ingroup tls
 * @brief   Get whether strict chain certificate signature algorithm check is enabled.
 *
 * @param   ctx [IN] TLS context
 * @param   isCheck [OUT] true if enabled, false if disabled
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetChainSigAlgCheck(const HITLS_Ctx *ctx, bool *isCheck);

/**
 * @ingroup tls
 * @brief   Obtain the verification data and length of the local end based on the sent finished message.
 *
 * @param   ctx [IN] TLS context
 * @param   buf [OUT] verify data
 * @param   bufLen [IN] Length of the buffer to be obtained
 * @param   dataLen [OUT] Indicates the actual length of the buffer
 *
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetFinishVerifyData(const HITLS_Ctx *ctx, void *buf, uint32_t bufLen, uint32_t *dataLen);

/**
 * @ingroup tls
 * @brief   Obtains whether security renegotiation is supported.
 *
 * @param   ctx [IN] hitls context.
 * @param   isSecureRenegotiation [OUT] Whether to support security renegotiation
 * @return  HITLS_SUCCESS, obtained successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetSecureRenegotiationSupport(const HITLS_Ctx *ctx, bool *isSecureRenegotiation);

/**
 * @ingroup tls
 * @brief Perform renegotiation.
 *
 * @attention 1. After this interface is called, the user needs to call one of the
 *               HITLS_Connect / HITLS_Accept / HITLS_Read / HITLS_Write interfaces again,
 *               The HITLS_Renegotiate interface is used only for setting and initialization of renegotiation,
 *               The renegotiation process is performed when the user calls the
 *               HITLS_Connect / HITLS_Accept / HITLS_Read / HITLS_Write.
 *            2. You are advised to use the HITLS_Connect / HITLS_Accept interface for renegotiation.
 *               After the negotiation is complete, call the HITLS_Read / HITLS_Write interface.
 *            3. If the user uses HITLS_Read to perform renegotiation,
 *               the user may receive the app message from the peer end during the renegotiation.
 *               (1) If the renegotiation has not started, the HiTLS will return the message to the user.
 *               (2) If the renegotiation is in progress, no app message is received in this scenario,
 *                   and the HiTLS sends an alert message to disconnect the link.
 *            4. If the user uses the HITLS_Connect / HITLS_Accept / HITLS_Write for renegotiation,
 *               the user may receive the app message from the peer end during the renegotiation,
 *               HiTLS caches the message, the message is returned when a user calls HITLS_Read.
 *               Maximum of 50 app messages can be cached, if the cache is full, subsequent app messages will be
 *               ignored.
 * @param   ctx  [IN] TLS Connection Handle
 *
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_Renegotiate(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Obtain the current is whether in the renegotiation state.
 *
 * @attention For the server, it has entered the renegotiation state after sending the hello request message.
 *
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   isRenegotiationState  [OUT] Indicates whether the renegotiation is in the renegotiation state.
 * true: in the renegotiation state; false: not in the renegotiation state.
 *
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetRenegotiationState(const HITLS_Ctx *ctx, bool *isRenegotiationState);


/**
 * @ingroup tls
 * @brief   Obtain the current internal status.
 *
 * @param   ctx  [IN] TLS connection Handle.
 * @param   rwstate  [OUT] Current internal status information.
 *
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_GetRwstate(const HITLS_Ctx *ctx, uint8_t *rwstate);

/**
 * @ingroup tls
 * @brief   Check whether the client certificate can be verified.
 *
 * @param   ctx  [IN] TLS connection Handle.
 * @param   isSupport   [OUT] Indicates whether to verify the client certificate.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetClientVerifySupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Check whether no client certificate is supported, This command is valid only when client certificate
 * verification is enabled.
 *
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   isSupport   [OUT] Whether no client certificate is supported.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetNoClientCertSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Query whether post-handshake AUTH is supported
 *
 * @param   ctx  [IN] TLS connection Handle.
 * @param   isSupport   [OUT] indicates whether to support post-handshake AUTH.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetPostHandshakeAuthSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Query if support is available for not performing dual-end verification.
 *
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   isSupport   [OUT] if support is available for not performing dual-end verification.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetVerifyNoneSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Query whether the client certificate can be requested only once.
 *
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   isSupport   [OUT] Indicates whether the client certificate can be requested only once.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetClientOnceVerifySupport(HITLS_Ctx *ctx, bool *isSupport);


/**
 * @ingroup tls
 * @brief   Clears the renegotiation count.
 *
 * @param   ctx [IN] hitls context.
 * @param   renegotiationNum [OUT] Number of incoming renegotiations.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClearRenegotiationNum(HITLS_Ctx *ctx, uint32_t *renegotiationNum);

/**
 * @ingroup tls
 * @brief   Obtain the negotiated group information.
 *
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   group   [OUT] Negotiated group information.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetNegotiateGroup(const HITLS_Ctx *ctx, uint16_t *group);

/**
 * @ingroup tls
 * @brief   Set the function to support the specified feature.
 * @param   ctx  [OUT] TLS connection handle.
 * @param   mode  [IN] features to be enabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null
 */
int32_t HITLS_SetModeSupport(HITLS_Ctx *ctx, uint32_t mode);

/**
 * @ingroup tls
 * @brief   Function to clear the specified feature.
 *
 * @param   ctx [OUT] TLS Connection Handle
 * @param   mode [IN] Mode features to clear.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_ClearModeSupport(HITLS_Ctx *ctx, uint32_t mode);

/**
 * @ingroup tls
 * @brief   Obtains the functional characteristics mode in the config.
 * @param   ctx  [IN] TLS Connection Handle.
 * @param   mode  [OUT] Output parameter for obtaining the mode.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetModeSupport(const HITLS_Ctx *ctx, uint32_t *mode);

/**
 * @ingroup tls
 * @brief   Setting the Encrypt-Then-Mac mode.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   encryptThenMacType [IN] Current Encrypt-Then-Mac mode.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetEncryptThenMac(HITLS_Ctx *ctx, bool encryptThenMacType);

/**
 * @ingroup tls
 * @brief   Obtains the Encrypt-Then-Mac type
 *
 * @param   ctx [IN] TLS connection Handle.
 * @param   encryptThenMacType [OUT] Current Encrypt-Then-Mac mode.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetEncryptThenMac(const HITLS_Ctx *ctx, bool *encryptThenMacType);

/**
 * @ingroup tls
 * @brief   Setting the value of server_name.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   serverName  [IN] serverName.
 * @param   serverNameStrlen [IN] serverName length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_SetServerName(HITLS_Ctx *ctx, uint8_t *serverName, uint32_t serverNameStrlen);

/**
 * @ingroup tls
 * @brief   The algorithm suite can be preferentially selected from the algorithm list supported by the server.
 *
 * @param   ctx [IN] TLS Connection Handle.
 * @param   isSupport [IN] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetCipherServerPreference(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Obtains whether the current cipher suite supports preferential selection
 * from the list of algorithms supported by the server.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isSupport [OUT] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetCipherServerPreference(const HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Sets whether to support renegotiation.
 *
 * @param   ctx   [IN/OUT] TLS connection handle.
 * @param   isSupport  [IN] Support or Not，true: yes; false: no.
 * @attention If you enable this feature, it is recommended to also set HITLS_CFG_SetLegacyRenegotiateSupport
 *            to false and HITLS_CFG_GetExtendedMasterSecretMode to HITLS_EMS_MODE_FORCE, otherwise renegotiation
 *            attacks and triple handshake attacks may be possible.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetRenegotiationSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Set whether to automatically perform KeyUpdate near the record key usage limit.
 *
 * @param   ctx   [IN/OUT] TLS connection handle.
 * @param   isSupport  [IN] Support or Not, true: yes; false: no.
 * @attention This setting takes effect only for TLS 1.3 and future DTLS 1.3 implementations.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetAutoKeyUpdateSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Query whether automatic KeyUpdate is enabled.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isSupport [OUT] Support or Not.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_GetAutoKeyUpdateSupport(const HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Set whether to allow a renegotiate request from the client
 * @param   ctx   [IN/OUT] TLS connection handle.
 * @param   isSupport  [IN] Support or Not，true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetClientRenegotiateSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Set whether to abort handshake when server doesn't support SecRenegotiation
 * @param   ctx   [IN/OUT] TLS connection handle.
 * @param   isSupport  [IN] Support or Not，true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetLegacyRenegotiateSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Set whether to abort handshake when client doesn't support SecRenegotiation
 * @param   ctx   [IN/OUT] TLS connection handle.
 * @param   forbid  [IN] Whether to forbid the function，true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetForbidLegacyClientRenegotiate(HITLS_Ctx *ctx, bool forbid);

/**
 * @ingroup tls
 * @brief   Get whether to abort handshake when client doesn't support SecRenegotiation
 * @param   ctx   [IN] TLS connection handle.
 * @param   isForbid  [OUT] Whether to forbid the function，true: yes; false: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_GetForbidLegacyClientRenegotiate(HITLS_Ctx *ctx, bool *isForbid);

/**
 * @ingroup tls
 * @brief   Sets whether to support session tickets.
 *
 * @param   ctx  [IN/OUT] TLS connection handle.
 * @param   isSupport [IN] whether to support session tickets, true: yes; false: no
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_SetSessionTicketSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Check whether the session ticket is supported.
 *
 * @param   ctx  [IN] TLS connection handle.
 * @param   isSupport [OUT] whether to support session tickets, true: yes; false: no
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_GetSessionTicketSupport(const HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Sets whether to perform cookie exchange in the dtls.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isSupport [IN] Indicates whether to perform cookie exchange
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetDtlsCookieExangeSupport(HITLS_Ctx *ctx, bool isSupport);

/**
 * @ingroup tls
 * @brief   Querying whether the DTLS performs cookie exchange.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isSupport [IN] Indicates whether to perform cookie exchange.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetDtlsCookieExangeSupport(const HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Sets whether to send handshake messages by flight distance.
 *
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   isEnable [IN] Indicates whether to enable handshake information sending by flight distance.
 * The value 0 indicates disable, other values indicate enable.
 * @attention Enabling is rejected with HITLS_CONFIG_UNSUPPORT on a QUIC-TLS connection: QUIC
 *            transmits handshake bytes through the registered callbacks, and the buffered
 *            flight-transmit path must stay off for the connection lifetime.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_CONFIG_UNSUPPORT, enabling was requested on a QUIC-TLS connection.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetFlightTransmitSwitch(HITLS_Ctx *ctx, bool isEnable);

/**
 * @ingroup tls
 * @brief   Obtains the status of whether to send handshake information according to the flight distance.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isEnable [OUT] Indicates whether to send handshake information by flight distance
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetFlightTransmitSwitch(const HITLS_Ctx *ctx, bool *isEnable);

/**
 * @ingroup tls
 * @brief   set the max empty records number can be received
 *
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   emptyNum [IN] Indicates the max number of empty records can be received
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetEmptyRecordsNum(HITLS_Ctx *ctx, uint32_t emptyNum);

/**
 * @ingroup tls
 * @brief   set the max send fragment to restrict the amount of plaintext bytes in any record
 *
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   maxSendFragment [IN] Indicates the max send fragment
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_CONFIG_INVALID_LENGTH, the maxSendFragment is less than 64 or greater than 16384.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetMaxSendFragment(HITLS_Ctx *ctx, uint16_t maxSendFragment);

/**
 * @ingroup tls
 * @brief   Obtain the max send fragment to restrict the amount of plaintext bytes in any record
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   maxSendFragment [OUT] Indicates the max send fragment
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.

 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetMaxSendFragment(const HITLS_Ctx *ctx, uint16_t *maxSendFragment);

/**
 * @ingroup tls
 * @brief   Set the rec inbuffer inital size
 *
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   recInbufferSize [IN] Indicates the rec inbuffer inital size
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_CONFIG_INVALID_LENGTH, the recInbufferSize is less than 512 or greater than 18432.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetRecInbufferSize(HITLS_Ctx *ctx, uint32_t recInbufferSize);

/**
 * @ingroup tls
 * @brief   Obtain the rec inbuffer inital size
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   recInbufferSize [OUT] Indicates the rec inbuffer inital size
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetRecInbufferSize(const HITLS_Ctx *ctx, uint32_t *recInbufferSize);

/**
 * @ingroup tls
 * @brief   Obtain the max empty records number can be received
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   emptyNum [OUT] Indicates the max number of empty records can be received
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetEmptyRecordsNum(const HITLS_Ctx *ctx, uint32_t *emptyNum);

/**
 * @ingroup tls
 * @brief   Sets the maximum size of the certificate chain that can be sent from the peer end.
 *
 * @param   ctx [IN/OUT] TLS connection handle.
 * @param   maxSize [IN] Sets the maximum size of the certificate chain that can be sent from the peer end.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetMaxCertList(HITLS_Ctx *ctx, uint32_t maxSize);

/**
 * @ingroup tls
 * @brief   Obtains the maximum size of the certificate chain that can be sent by the peer end.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   maxSize [OUT] Maximum size of the certificate chain that can be sent from the peer end.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetMaxCertList(const HITLS_Ctx *ctx, uint32_t *maxSize);

/**
 * @ingroup tls
 * @brief This API is designed for upper layer applications to export key materials based on
 * RFC5705 (version < tls1.2) or RFC8446 (tls1.3).
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   out [OUT] Cache for receiving the exported key.
 * @param   outLen [IN/OUT] Length of the exported key.
 * @param   label [IN] Key export parameter.
 * @param   labelLen [IN] Length of the key export parameter.
 * @param   context [IN] Key export parameter.
 * @param   contextLen [IN] Length of the key export parameter.
 * @param   useContext [IN] Whether to use the context field.
 * @retval  HITLS_INVALID_INPUT, invalid input parameter.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ExportKeyingMaterial(HITLS_Ctx *ctx, uint8_t *out, size_t outLen, const char *label, size_t labelLen,
    const uint8_t *context, size_t contextLen, int32_t useContext);

/**
 * @ingroup tls
 * @brief   This interface is valid only on the server. After the handshake completes, if the peer sent the
 *          post_handshake_auth extension during the handshake, the server can call this interface to initiate
 *          post-handshake client authentication.
 *
 * @param   ctx [IN] TLS Connection Handle
 * @retval  HITLS_INVALID_INPUT, invalid input parameter.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_CONFIG_UNSUPPORT, QUIC mode does not support post-handshake client authentication.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_VerifyClientPostHandshake(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Set whether to save the peer certificate.
 * @param   ctx [IN] TLS connection handle.
 * @param   isKeepPeerCert [IN] Set whether to save the peer certificate.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetKeepPeerCertificate(HITLS_Ctx *ctx, bool isKeepPeerCert);

/**
 * @ingroup tls
 * @brief   The default record size limit is 0 to unsupport the record size limit extension (RFC 8449).
 *          If negotiated, it is used only to limit the size of records sent by the peer in the receive direction.
 *          However, the record size sent to the peer is limited by the record size limit value of the peer.
 * @param   ctx [OUT] Hitls config
 * @param   recordSize [IN] Set the default record size limit value to be negotiated (64 to 16385)
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_SetRecordSizeLimit(HITLS_Ctx *ctx, uint16_t recordSize);

/**
 * @ingroup tls
 * @brief   Obtains the record size limit value of ctx.
 *
 * @param   ctx [OUT] Hitls ctx
 * @param   recordSize [IN] the currently in ctx configured record size limit value
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_GetRecordSizeLimit(HITLS_Ctx *ctx, uint16_t *recordSize);

/**
 * @ingroup tls
 * @brief   Obtain the legacy version from client hello.
 * @attention This interface is valid only in client hello callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   version [OUT] Pointer to the output buffer for legacy version.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClientHelloGetLegacyVersion(HITLS_Ctx *ctx, uint16_t *version);

/**
 * @ingroup tls
 * @brief   Obtain the random value from client hello.
 *
 * @attention This interface is valid only in client hello callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   out [OUT] Pointer to the output buffer for random value.
 * @param   outlen [IN] Length of the output buffer.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClientHelloGetRandom(HITLS_Ctx *ctx, uint8_t **out, uint8_t *outlen);

/**
 * @ingroup tls
 * @brief   Obtain the session ID from client hello.
 *
 * @attention This interface is valid only in client hello callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   out [OUT] Pointer to the output buffer for session ID.
 * @param   outlen [OUT] Length of the output buffer.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClientHelloGetSessionID(HITLS_Ctx *ctx, uint8_t **out, uint8_t *outlen);

/**
 * @ingroup tls
 * @brief   Obtain the cipher suites from client hello.
 *
 * @attention This interface is valid only in client hello callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   out [OUT] Pointer to the output buffer for cipher suites.
 * @param   outlen [OUT] Length of the output buffer.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClientHelloGetCiphers(HITLS_Ctx *ctx, uint16_t **out, uint16_t *outlen);

/**
* @ingroup tls
* @brief   Obtain the all extension types from client hello.
*
* @attention This interface is valid only in client hello callback.
* @attention the caller must release the storage allocated for *out using BSL_SAL_FREE().
* @param   ctx [IN] TLS connection handle.
* @param   out [OUT] Pointer to the output buffer for all extensions.
* @param   outlen [OUT] Length of the output buffer.
* @retval  HITLS_SUCCESS, if successful.
*          For details about other error codes, see hitls_error.h.
    */
int32_t HITLS_ClientHelloGetExtensionsPresent(HITLS_Ctx *ctx, uint16_t **out, uint32_t *outlen);

/**
 * @ingroup tls
 * @brief   Obtain a specific extension from client hello.
 *
 * @attention This interface is valid only in client hello callback.
 * @param   ctx [IN] TLS connection handle.
 * @param   type [IN] Type of the extension to be obtained.
 * @param   out [OUT] Pointer to the output buffer for the extension.
 * @param   outlen [OUT] Length of the output buffer.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_ClientHelloGetExtension(HITLS_Ctx *ctx, uint16_t type, uint8_t **out, uint32_t *outlen);

/**
 * @ingroup tls
 * @brief   Handle the timeout of sending and receiving DTLS messages.
 *
 * @param   ctx [IN] TLS Connection Handle
 * @retval  HITLS_SUCCESS, if retransmit the message successful.
 * @retval  HITLS_MSG_HANDLE_DTLS_RETRANSMIT_NOT_TIMEOUT, It hasn't timed out yet.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_DtlsProcessTimeout(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Get the remaining timeout time for timeout retransmission.
 *
 * @param   ctx [IN] TLS Connection Handle
 * @param   remainTimeOut [OUT] remaining timeout time for timeout retransmission, unit: us
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_MSG_HANDLE_ERR_WITHOUT_TIMEOUT_ACTION, Indicates non UDP links or absence of timeout behavior.
 * @retval  For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_DtlsGetTimeout(HITLS_Ctx *ctx, uint64_t *remainTimeOut);

/**
 * @ingroup tls
 * @brief   Sets whether to support middle box compat mode.
 *
 * @param   ctx [IN] TLS Connection Handle.
 * @param   isMiddleBox [IN] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_SetMiddleBoxCompat(HITLS_Ctx *ctx, bool isMiddleBox);

/**
 * @ingroup tls
 * @brief   Obtain whether middle box compat mode is supported.
 *
 * @param   ctx [IN] TLS connection handle.
 * @param   isMiddleBox [OUT] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetMiddleBoxCompat(HITLS_Ctx *ctx, bool *isMiddleBox);

/**
 * @ingroup tls
 * @brief   Obtain the record out buffer remaining size
 *
 * @param   ctx [IN] TLS connection handle
 * @param   size [OUT] record out buffer remaining size
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_GetOutPendingSize(const HITLS_Ctx *ctx, uint32_t *size);

/**
 * @ingroup tls
 * @brief   Flush the record out buffer
 * @details On stream connections, flush is available only in the transporting state.
 *          Retry the interrupted operation during a handshake or renegotiation.
 *          Sends out the record that has already been encrypted and is pending in the output buffer.
 *          No new record is encrypted, and no length is reported.
 * @attention Only available when HITLS_MODE_ENABLE_PARTIAL_WRITE is set, which is the default. In that
 *            mode, a successful flush means the pending record has been sent, so the caller must advance
 *            its buffer by the record length before writing again. When the mode is cleared (full write)
 *            on a stream connection, HITLS_CONFIG_UNSUPPORT is returned and the caller must retry
 *            HITLS_Write instead. Datagram connections (DTLS/DTLCP) are exempt: flush stays available and
 *            is a no-op, because they always keep the single record semantics.
 *
 * @param   ctx [IN] TLS connection handle
 *
 * @retval  HITLS_SUCCESS Out buffer is empty or flush success
 * @retval  HITLS_REC_NORMAL_IO_BUSY Out buffer is not empty, but the IO operation is busy
 * @retval  HITLS_CONFIG_UNSUPPORT The connection is not in partial write mode
 * @retval  HITLS_MSG_HANDLE_STATE_ILLEGAL The stream connection is not in the transporting state
 * @retval  HITLS_ASYNC_ERR_OPERATION_BUSY An async task is outstanding
 */
int32_t HITLS_Flush(HITLS_Ctx *ctx);

/**
 * @ingroup tls
 * @brief   Sets whether to forcibly support extended master keys.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   support [IN] Indicates whether to forcibly support extended master keys.
                         The options are as follows: True: yes; False: no. The default value is true.
 * @retval  HITLS_SUCCESS.
 * @retval  HITLS_NULL_INPUT, ctx is NULL.
 */
int32_t HITLS_SetExtendedMasterSecretSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Query whether extended master keys are supported.
 *
 * @param   ctx [IN] TLS connection handle
 * @param   isSupport   [OUT] Indicates whether to support the extended master key.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is NULL.
 */
int32_t HITLS_GetExtendedMasterSecretSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Set extended master secret mode.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   mode [IN] EMS mode. See HITLS_EMS_MODE_*.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, if ctx is NULL.
 */
int32_t HITLS_SetExtendedMasterSecretMode(HITLS_Ctx *ctx, int32_t mode);

/**
 * @ingroup tls
 * @brief   Get extended master secret mode.
 *
 * @param   ctx  [IN] TLS connection handle
 * @param   mode [OUT] EMS mode. See HITLS_EMS_MODE_*.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, if ctx or mode is NULL.
 */
int32_t HITLS_GetExtendedMasterSecretMode(HITLS_Ctx *ctx, int32_t *mode);

/**
 * @ingroup tls
 * @brief   Set whether to support session restoration during renegotiation.
 * By default, session restoration is not supported.
 * @param   ctx [IN] TLS connection handle
 * @param   support  [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_SetResumptionOnRenegoSupport(HITLS_Ctx *ctx, bool support);

/**
 * @ingroup tls
 * @brief   Get whether to support session restoration during renegotiation.
 * By default, session restoration is not supported.
 * @param   ctx [IN] TLS connection handle
 * @param   isSupport  [OUT] Indicates whether to support session restoration during renegotiation.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, ctx is null.
 */
int32_t HITLS_GetResumptionOnRenegoSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Get whether to allow a renegotiate request from the client
 * @param   ctx   [IN] TLS connection handle.
 * @param   isSupport  [OUT] Indicates whether to allow a renegotiate request from the client
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_GetClientRenegotiateSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Get whether to abort handshake when server doesn't support SecRenegotiation
 * @param   ctx   [IN] TLS connection handle.
 * @param   isSupport  [OUT] Indicates whether to abort handshake when server doesn't support SecRenegotiation
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 */
int32_t HITLS_GetLegacyRenegotiateSupport(HITLS_Ctx *ctx, bool *isSupport);

/**
 * @ingroup tls
 * @brief   Write data with a user-defined record type. The type must not be a standard REC_Type value
 *          (20=CCS, 21=Alert, 22=Handshake, 23=App) or 0. Only supported in TLCP1.1 protocol.
 *
 * @param   ctx [IN] TLS context
 * @param   type [IN] User-defined record type byte
 * @param   data [IN] Data to be written
 * @param   dataLen [IN] Length to be written
 * @param   writeLen [OUT] Length of successful writes
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_REC_ERR_INVALID_CUSTOM_TYPE, type is a standard REC_Type value or 0.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_REC_Write(HITLS_Ctx *ctx, uint8_t type, const uint8_t *data, uint32_t dataLen, uint32_t *writeLen);

#define HITLS_REC_READ_CB_SUCCESS 0
#define HITLS_REC_READ_CB_FAIL (-1)

/**
 * @ingroup tls
 * @brief   Callback for reading user-defined record type messages. Only supported in TLCP1.1 protocol.
 *          When a non-standard REC_Type message is received, this callback is invoked
 *          through the unexpected message handling logic instead of sending a fatal alert.
 *
 * @param   ctx [IN] TLS context
 * @param   type [IN] Record type of the received message
 * @param   data [IN] Pointer to the received message data
 * @param   dataLen [IN] Length of the received message data
 * @param   arg [IN] User data pointer passed via HITLS_REC_SetReadCb
 * @retval  HITLS_REC_READ_CB_SUCCESS, callback processed successfully.
 * @retval  HITLS_REC_READ_CB_FAIL, internal read operation failed in callback.
 * @retval  For other error codes, see hitls_error.h.
 */
typedef int32_t (*HITLS_REC_ReadCb)(HITLS_Ctx *ctx, uint8_t type, const uint8_t *data, uint32_t dataLen, void *arg);

/**
 * @ingroup tls
 * @brief   Set the callback for reading user-defined record type messages. Only supported in TLCP1.1 protocol.
 *          When a non-standard REC_Type message is received, this callback is invoked
 *          through the unexpected message handling logic instead of sending a fatal alert.
 *
 * @param   ctx [IN] TLS context
 * @param   callback [IN] Read callback function
 * @param   arg [IN] User data pointer passed to the callback context
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_REC_SetReadCb(HITLS_Ctx *ctx, HITLS_REC_ReadCb callback, void *arg);

/**
 * @ingroup tls
 * @brief   Configure the client's requested trust_anchors list on a specific TLS connection
 *          (draft-ietf-tls-trust-anchor-ids).
 * @details Client-only setting; ignored on servers. Input uses the inner list encoding
 *          `{uint8 idLen, uint8 id[idLen]}*` without the outer 2-byte list length prefix.
 *          The 65529-byte limit reserves space for the extension header and list length.
 *          Each ID must be a 1..32-byte canonical relative-OID per draft-ietf-tls-trust-anchor-ids.
 *          Invalid input or allocation failure leaves the existing connection setting unchanged.
 *          - ids == NULL && idsLen == 0: clear setting (ClientHello omits trust_anchors extension).
 *          - ids != NULL && idsLen == 0: send empty trust_anchors extension to query server anchors.
 *          - ids != NULL && idsLen > 0: validate and send the requested trust anchor ID list.
 *
 * @param   ctx    [IN/OUT] TLS connection handle
 * @param   ids    [IN]     Inner wire-format trust anchor ID list (copied internally)
 * @param   idsLen [IN]     Length of ids in bytes (0..65529)
 * @retval  HITLS_SUCCESS on success
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_SetRequestedTrustAnchorIds(HITLS_Ctx *ctx, const uint8_t *ids, uint32_t idsLen);

/**
 * @ingroup tls
 * @brief   Query the negotiated MTC certificate status for this connection.
 * @details Call after HITLS_Connect / HITLS_Accept completes (returns false before handshake completion).
 *          - Server (full TLS 1.3 handshake): useMtc is true when an MTC server certificate was
 *            selected; useLandmark is true iff the landmark-relative slot was selected.
 *          - Client (full TLS 1.3 handshake): useMtc is true when the peer's leaf certificate carries
 *            id-alg-mtcProof; useLandmark is always false. Certificate verification results are
 *            queried via HITLS_GetVerifyResult.
 *          - Resumed TLS 1.3 sessions: restores the original session's (useMtc, useLandmark) on the
 *            server and (useMtc, false) on the client.
 *          - TLS <= 1.2 / DTLS / X.509 fallback: both outputs are false.
 *
 * @param   ctx         [IN]  TLS connection handle
 * @param   useMtc      [OUT] true if MTC certificate was negotiated
 * @param   useLandmark [OUT] true if server selected landmark-relative MTC (may be NULL)
 * @retval  HITLS_SUCCESS on success
 * @retval  HITLS_NULL_INPUT if ctx or useMtc is NULL
 */
int32_t HITLS_GetMtcNegotiatedInfo(const HITLS_Ctx *ctx, bool *useMtc, bool *useLandmark);

/**
 * @ingroup tls
 * @brief   Query the peer's trust_anchors extension list received during the handshake.
 * @details Returns a borrowed read-only pointer valid for the lifetime of ctx until the next
 *          handshake or HITLS_Free (caller must not free *ids). Encoded in inner list format
 *          `{uint8 idLen, uint8 id[idLen]}*` without the outer 2-byte list length prefix.
 *          - On client: server's AvailableTrustAnchorList from EncryptedExtensions.
 *          - On server: client's RequestedTrustAnchorList from ClientHello.
 *          If the peer omitted trust_anchors or sent an empty list, sets *ids = NULL, *idsLen = 0.
 *
 * @param   ctx    [IN]  TLS connection handle
 * @param   ids    [OUT] Borrowed pointer to inner wire-format trust anchor ID list (or NULL)
 * @param   idsLen [OUT] Byte length of *ids (0 if absent or empty)
 * @retval  HITLS_SUCCESS on success
 * @retval  HITLS_NULL_INPUT if ctx, ids, or idsLen is NULL
 */
int32_t HITLS_GetPeerTrustAnchorIds(const HITLS_Ctx *ctx, const uint8_t **ids, uint32_t *idsLen);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_H */
