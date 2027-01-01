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

/* BEGIN_HEADER */
#include "bsl_bytes.h"
#include "hs_cookie.h"
#include "hs.h"
#include "hs_msg.h"
#include "record.h"
#include "sal_time.h"
#include "sal_timeimpl.h"
#include "alert.h"
#include "bsl_module_list.h"
#include "common_func.h"
int32_t HS_ReassAppend(TLS_Ctx *ctx, HS_MsgInfo *msgInfo);
/* INCLUDE_BASE test_suite_sdv_frame_dtls12_consistency */
/* END_HEADER */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_UNEXPETED_REORD_TYPE_TC001
* @spec -
* @titleThe client and server receive the client Hello message after the connection establishment is complete.
* @precon nan
* @brief
* 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. A DTLS over SCTP connection is established between the client and server. Expected result 2.
* 3. Construct a Client Hello message and send it to the client. Check the client status. Expected result 3.
* 4. Construct a Client Hello message and send it to the server. Check the server status. Expected result 4.
* @expect
* 1. The initialization is successful.
* 2. The connection is set up successfully.
* 3. The client status is CM_STATE_TRANSPORTING.
* 4. The server is in the CM_STATE_TRANSPORTING state.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_UNEXPETED_REORD_TYPE_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = HS_STATE_BUTT;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType, &frameMsg) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    uint8_t data[1024] = {0};
    uint32_t dataSize = 0;
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    HITLS_Read(testInfo.server->ssl, data, sizeof(data), &dataSize);
    ASSERT_TRUE(testInfo.server->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(dataSize == 0);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    dataSize = 0 ;
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    HITLS_Read(testInfo.client->ssl, data, sizeof(data), &dataSize);
    ASSERT_TRUE(testInfo.client->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(dataSize == 0);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC001
* @spec -
* @title Check whether the seq number of the record layer complies with the RFC specifications during the handshake.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a connection establishment request. When the client sends a CLIENT_HELLO message, the client checks the sequence number at the Reocrd layer. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The sequence number is 0.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(parseLen == recvLen);
    ASSERT_TRUE(frameMsg.body.hsMsg.sequence.data == 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC002
* @spec -
* @title Check whether the sequence number of the record layer during the handshake complies with the RFC specification.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The server continuously establishes a connection. After receiving the client Hello message, the server sends a Server Hello message and checks the sequence number at the Record layer. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The sequence number is 0.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC002(int uioType)
{
    RegDefaultMemCallback();
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(parseLen == recvLen);
    ASSERT_TRUE(frameMsg.body.hsMsg.sequence.data == 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC003
* @spec -
* @title Check whether the sequence number at the record layer complies with the RFC specification during the handshake.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client sends a FINISH message during continuous connection establishment, check whether the sequence number in the record header is. Expected result 2.
3. When the server sends a FINISH message during continuous connection establishment, check the sequence number in the message. Expected result 3.
* @expect 1. The initialization is successful.
* 2. The sequence number is 0.
3. The sequence number is 0.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SEQ_NUMBER_TC003(int uioType)
{
    RegDefaultMemCallback();
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.state = TRY_RECV_FINISH;
    testInfo.isClient = false;
    ASSERT_EQ(DefaultCfgStatusPark(&testInfo, uioType), HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsgHeader(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(parseLen == PARSEMSGHEADER_LEN);
    ASSERT_TRUE(frameMsg.body.hsMsg.sequence.data == 0);
    ASSERT_TRUE(FRAME_CreateConnection(testInfo.client, testInfo.server, true, TRY_RECV_FINISH) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData_1 = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf_1 = ioUserData_1->recMsg.msg;
    uint32_t recvLen_1 = ioUserData_1->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen_1 = 0;
    FRAME_Msg frameMsg_1 = {0};
    FRAME_Type frameType_1 = {0};
    frameType_1.versionType = HITLS_VERSION_DTLS12;
    frameType_1.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType_1.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsgHeader(&frameType_1, recvBuf_1, recvLen_1, &frameMsg_1, &parseLen_1) == HITLS_SUCCESS);
    ASSERT_TRUE(parseLen_1 == PARSEMSGHEADER_LEN);
    ASSERT_TRUE(frameMsg_1.body.hsMsg.sequence.data == 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    FRAME_CleanMsg(&frameType_1, &frameMsg_1);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC001
* @spec -
* @titleThe client sends a Client Certificate message with the length of 2 ^ 14 + 1 byte.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS connection creation request. When the client needs to send a Client Certificate message, the two fields are modified as follows:
Certificates Length is 2 ^ 14 + 1
Certificates are changed to 2 ^ 14 + 1 byte buffer.
After the modification is complete, send the modification to the server. Expected result 2.
3. When the server receives the Client Certificate message, check the value returned by the HITLS_Accept interface. Expected result 3.
* @expect 1. The initialization is successful.
* 2. The field is successfully modified and sent to the client.
3. The return value of the HITLS_Accept interface is HITLS_REC_NORMAL_RECV_BUF_EMPTY.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_CERTIFICATE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    testInfo.isSupportClientVerify = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CERTIFICATE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    uint8_t *certDataTemp = (uint8_t *)BSL_SAL_Calloc(1, (uint32_t)BUF_TOOLONG_LEN);
    ASSERT_TRUE(certDataTemp != NULL);
    BSL_SAL_FREE(frameMsg.body.hsMsg.body.certificate.certItem->cert.data);
    frameMsg.body.hsMsg.body.certificate.certItem->cert.data = certDataTemp;
    frameMsg.body.hsMsg.body.certificate.certItem->cert.size = BUF_TOOLONG_LEN;
    frameMsg.body.hsMsg.body.certificate.certItem->cert.state = ASSIGNED_FIELD;
    frameMsg.body.hsMsg.body.certificate.certItem->certLen.data = BUF_TOOLONG_LEN;
    frameMsg.body.hsMsg.body.certificate.certItem->certLen.state = ASSIGNED_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(testInfo.server->ssl->hsCtx->state == TRY_RECV_CERTIFICATE);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC002
* @spec -
* @title The server sends a Server Certificate message with the length of 2 ^ 14 + 1 byte.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS connection creation request. When the server needs to send a Server Certificate message, the server modifies the following two fields:
Certificates Length is 2 ^ 14 + 1
Certificates are changed to 2 ^ 14 + 1 byte buffer.
After the modification is complete, send the modification to the server. Expected result 2.
3. When the client receives the Server Certificate message, check the value returned by the HITLS_Connect interface. Expected result 3.
* @expect 1. The initialization is successful.
* 2. The field is successfully modified and sent to the client.
3. The return value of the HITLS_Connect interface is HITLS_REC_NORMAL_RECV_BUF_EMPTY.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC002(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_CERTIFICATE;
    testInfo.isClient = true;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isSupportClientVerify = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CERTIFICATE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    uint8_t *certDataTemp = (uint8_t *)BSL_SAL_Calloc(1, (uint32_t)BUF_TOOLONG_LEN);
    ASSERT_TRUE(certDataTemp != NULL);
    BSL_SAL_FREE(frameMsg.body.hsMsg.body.certificate.certItem->cert.data);
    frameMsg.body.hsMsg.body.certificate.certItem->cert.data = certDataTemp;
    frameMsg.body.hsMsg.body.certificate.certItem->cert.size = BUF_TOOLONG_LEN;
    frameMsg.body.hsMsg.body.certificate.certItem->cert.state = ASSIGNED_FIELD;
    frameMsg.body.hsMsg.body.certificate.certItem->certLen.data = BUF_TOOLONG_LEN;
    frameMsg.body.hsMsg.body.certificate.certItem->certLen.state = ASSIGNED_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(testInfo.client->ssl->hsCtx->state == TRY_RECV_CERTIFICATE);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC003
* @spec -
* @titleThe client sends a Change Cipher Spec message with the length of 2 ^ 14 + 1 byte.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS connection establishment request and sends a Change Cipher Spec message, the client modifies one field as follows:
Length is 2 ^ 14 + 1. After the modification is complete, send the modification to the server. Expected result 2.
3. When the server receives the Change Cipher Spec message, check the value returned by the HITLS_Accept interface. Expected result 3.
* @expect 1. The initialization is successful.
* 2. The field is successfully modified and sent to the client.
3. The return value of the HITLS_Accept interface is HITLS_REC_NORMAL_RECV_BUF_EMPTY.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_TOOLONG_TC003(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_CLIENT_KEY_EXCHANGE;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isSupportClientVerify = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_CHANGE_CIPHER_SPEC;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType, &frameMsg) == HITLS_SUCCESS);
    uint8_t *certDataTemp = (uint8_t *)BSL_SAL_Calloc(1, (uint32_t)BUF_TOOLONG_LEN);
    ASSERT_TRUE(certDataTemp != NULL);
    BSL_SAL_FREE(frameMsg.body.ccsMsg.extra.data);
    frameMsg.body.ccsMsg.extra.data = certDataTemp;
    frameMsg.body.ccsMsg.extra.size = BUF_TOOLONG_LEN;
    frameMsg.body.ccsMsg.extra.state = ASSIGNED_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(testInfo.server->ssl->hsCtx->state == TRY_RECV_CERTIFICATE_VERIFY);
    bool isCcsRecv = testInfo.server->ssl->method.isRecvCCS(testInfo.server->ssl);
    ASSERT_TRUE(isCcsRecv == false);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC001
* @spec -
* @title The server receives a Client Hello message with a length of zero.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request, constructs a Client Hello message with zero length, and sends the message to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends the ALERT message. The level is ALERT_ LEVEL_FATAL, and the description is ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    clientMsg->extensionState = MISSING_FIELD;
    clientMsg->version.state = MISSING_FIELD;
    clientMsg->randomValue.state = MISSING_FIELD;
    clientMsg->sessionIdSize.state = MISSING_FIELD;
    clientMsg->sessionId.state = MISSING_FIELD;
    clientMsg->cookiedLen.state = MISSING_FIELD;
    clientMsg->cookie.state = MISSING_FIELD;
    clientMsg->cipherSuitesSize.state = MISSING_FIELD;
    clientMsg->cipherSuites.state = MISSING_FIELD;
    clientMsg->compressionMethodsLen.state = MISSING_FIELD;
    clientMsg->compressionMethods.state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_DECODE_ERROR);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC002
* @spec -
* @titleThe client receives a Server Hello message with a length of zero.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After sending a Client Hello message, the client constructs a zero-length Server Hello message and sends it to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends an ALERT message with the level of ALERT_Level_FATAL and description of ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC002(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->version.state = MISSING_FIELD;
    serverMsg->randomValue.state = MISSING_FIELD;
    serverMsg->sessionIdSize.state = MISSING_FIELD;
    serverMsg->sessionId.state = MISSING_FIELD;
    serverMsg->cipherSuite.state = MISSING_FIELD;
    serverMsg->compressionMethod.state = MISSING_FIELD;
    serverMsg->extensionLen.state = MISSING_FIELD;
    serverMsg->pointFormats.exState = MISSING_FIELD;
    serverMsg->extendedMasterSecret.exState = MISSING_FIELD;
    serverMsg->secRenego.exState = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_DECODE_ERROR);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC003
* @spec -
* @titleThe client receives a Certificate message with zero length.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After receiving the Server Hello message, the client constructs a zero-length Certificate message and sends it to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends the ALERT message. The level is ALERT_ LEVEL_FATAL and the description is ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC003(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CERTIFICATE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CERTIFICATE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_CertificateMsg *certifiMsg = &frameMsg.body.hsMsg.body.certificate;
    certifiMsg->certsLen.state = MISSING_FIELD;
    certifiMsg->certItem->state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_DECODE_ERROR);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC004
* @spec -
* @titleThe client receives a Server Key Exchange message whose length is zero.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After receiving the Certificate message, the client constructs a Server Key Exchange message with zero length and sends the message to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends an ALERT message with the level of ALERT_Level_FATAL and description of ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC004(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_KEY_EXCHANGE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_KEY_EXCHANGE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerKeyExchangeMsg *serverKeyExMsg = &frameMsg.body.hsMsg.body.serverKeyExchange;
    serverKeyExMsg->keyEx.ecdh.curveType.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.namedcurve.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.pubKeySize.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.pubKey.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.signAlgorithm.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.signSize.state = MISSING_FIELD;
    serverKeyExMsg->keyEx.ecdh.signData.state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_DECODE_ERROR);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC005
* @spec -
* @titleThe server receives a Client Key Exchange message with zero length.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After the server sends a Server Hello Done message, the server constructs a Client Key Exchange message with zero length and sends the message to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends an ALERT message. The level is ALERT_Level_FATAL and the description is ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC005(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_KEY_EXCHANGE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_KEY_EXCHANGE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientKeyExchangeMsg *clientKeyExMsg = &frameMsg.body.hsMsg.body.clientKeyExchange;
    clientKeyExMsg->pubKey.state = MISSING_FIELD;
    clientKeyExMsg->pubKeySize.state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_DECODE_ERROR);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC006
* @spec -
* @title The server receives a Change Cipher Spec message with zero length.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After receiving the Client Key Exchange message, the server constructs a Change Cipher Spec message with zero length and sends it to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server receives the message, which is HITLS_REC_NORMAL_RECV_BUF_EMPTY.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC006(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_CLIENT_KEY_EXCHANGE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    FRAME_Msg frameMsg1 = {0};
    FRAME_Type frameType1 = {0};
    frameType1.versionType = HITLS_VERSION_DTLS12;
    frameType1.recordType = REC_TYPE_CHANGE_CIPHER_SPEC;
    frameType1.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType1, &frameMsg1) == HITLS_SUCCESS);
    FRAME_CcsMsg *CcsMidMsg = &frameMsg1.body.ccsMsg;
    CcsMidMsg->ccsType.state = MISSING_FIELD;
    CcsMidMsg->extra.state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType1, &frameMsg1, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData1 = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData1->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

EXIT:

    FRAME_CleanMsg(&frameType1, &frameMsg1);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC007
* @spec -
* @titleThe client receives a Change Cipher Spec message with zero length.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS over SCTP connection request. After the client sends a Finish message, it constructs a Change Cipher Spec message with zero length and sends the message to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client receives the message, which is HITLS_REC_NORMAL_RECV_BUF_EMPTY.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_MSGLENGTH_ZERO_TC007(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_SEND_FINISH;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    FRAME_Msg frameMsg1 = {0};
    FRAME_Type frameType1 = {0};
    frameType1.versionType = HITLS_VERSION_DTLS12;
    frameType1.recordType = REC_TYPE_CHANGE_CIPHER_SPEC;
    frameType1.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType1, &frameMsg1) == HITLS_SUCCESS);
    FRAME_CcsMsg *CcsMidMsg = &frameMsg1.body.ccsMsg;
    CcsMidMsg->ccsType.state = MISSING_FIELD;
    CcsMidMsg->extra.state = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType1, &frameMsg1, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData1 = BSL_UIO_GetUserData(testInfo.client->io);
    ioUserData1->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

EXIT:

    FRAME_CleanMsg(&frameType1, &frameMsg1);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_COMPRESSED_TC001
* @spec -
* @titleThe server receives a Client Hello message in which the compression field is set to 1.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the server expects to receive the Client Hello packet, the server constructs the Client Hello packet with the compressed field value being 1. Check the behavior of the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends an ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_COMPRESSED_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    *(clientMsg->compressionMethods.data) = 1;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_INVALID_COMPRESSION_METHOD);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.handshakeType = SERVER_HELLO;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_DECODE_ERROR);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_COMPRESSED_TC002
* @spec -
* @titleThe client receives a Server Hello message in which the compressed field value is 1.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. After sending the Client Hello packet, the client constructs a Server Hello packet with the compressed field value being 1. Check the behavior of the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends the ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_ILLEGAL_PARAMETER.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_COMPRESSED_TC002(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->compressionMethod.data = 1;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_COMPRESSION_METHOD_ERR);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_ILLEGAL_PARAMETER);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_CIPHER_TC001
* @spec -
* @title Check whether the cipher suite selected on the server complies with the RFC.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection application, the server modifies the algorithm suite field in the Client Hello packet when the server expects to receive the Client Hello packet,
Change the value to 0x00b6, 0x00b7, 0xffff, or 0xc030, and send the modification to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends the Server Hello message, and the algorithm suite field is 0xc030.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_CIPHER_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    uint16_t suite[] = {0x00B6, 0x00B7, ILLEGAL_VALUE, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384};
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    ASSERT_TRUE(FRAME_ModifyMsgArray16(suite, sizeof(suite)/sizeof(uint16_t),
    &(clientMsg->cipherSuites), &(clientMsg->cipherSuitesSize)) == HITLS_SUCCESS);
      uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    // Error stack exists
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_IO_BUSY);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.handshakeType = SERVER_HELLO;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_EQ(frameMsg.body.hsMsg.body.serverHello.cipherSuite.data, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_CIPHER_TC002
* @spec -
* @titleHow to handle unexpected cipher suites received by the client?
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection request, the client constructs a Server Hello packet after sending the Client Hello message,
Change the value of the cipher suite field to 0xff and send the modified value to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends an ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_ILLEGAL_PARAMETER.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_CIPHER_TC002(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->cipherSuite.data = ILLEGAL_VALUE;
      uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_MSG_HANDLE_CIPHER_SUITE_ERR);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_ILLEGAL_PARAMETER);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC001
* @spec -
* @title The server receives a Client Hello packet without the Signature Algorithms field.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection request and the server expects to receive the Client Hello packet,
Delete the signature field from the Client Hello packet and send the packet to the server after the packet is modified. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends the Server Hello message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isSupportClientVerify = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.body.hsMsg.type.data == CLIENT_HELLO);
    frameMsg.body.hsMsg.body.clientHello.signatureAlgorithms.exState = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_IO_BUSY);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_EQ(frameMsg.recType.data, REC_TYPE_HANDSHAKE);
    ASSERT_EQ(frameMsg.body.hsMsg.type.data, SERVER_HELLO);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC002
* @spec -
* @titleThe client receives the Server Hello packet carrying the Signature Algorithms field.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection application, the client constructs a Server Hello packet after sending the Client Hello message,
Add the Signature Algorithms field and set its value to 0x0403. Modify the field and send it to the client. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends the ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_UNSUPPORTED_EXTENSION.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC002(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->secRenego.exState = INITIAL_FIELD;
    ASSERT_TRUE(FRAME_ModifyMsgInteger(HS_EX_TYPE_SIGNATURE_ALGORITHMS,
    &(serverMsg->secRenego.exType)) == HITLS_SUCCESS);
    serverMsg->secRenego.exLen.state = INITIAL_FIELD;
    uint8_t Signature[] = {SIGNATURE_ALGORITHMS};
    ASSERT_TRUE(FRAME_ModifyMsgArray8(Signature, sizeof(Signature),
    &(serverMsg->secRenego.exData), &(serverMsg->secRenego.exDataLen)) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_UNSUPPORTED_EXTENSION);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_UNSUPPORTED_EXTENSION);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC003
* @spec -
* @titleThe server receives a client Hello message with abnormal signature hash fields.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a connection request, constructs an abnormal Client Hello packet, that is, the signature hash field is not in pairs, and sends the packet to the server.
* @expect 1. The initialization is successful.
* 2. After the server receives the Client Hello message, the HiTLS_ACCEPT interface returns a failure message and the server sends an ALERT message. The ALERT level is ALERT_ LEVEL_FATAL and the description is ALERT_DECODE_ERROR.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC003(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    clientMsg->signatureAlgorithms.exDataLen.data = HASH_EXDATA_LEN_ERROR ;
      uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_PARSE_INVALID_MSG_LEN);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.handshakeType = SERVER_HELLO;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_DECODE_ERROR);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC004
* @spec -
* @title The server receives the Client Hello packet carrying the Signature Algorithms field.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection request, after the client sends the Client Hello message,
Modify the signature algorithm field by adding an invalid field value and observe the client behavior. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends the ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_HANDSHAKE_FAILURE.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC004(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    uint16_t Signature[] = {ILLEGAL_VALUE};
    ASSERT_TRUE(FRAME_ModifyMsgArray16(Signature, sizeof(Signature)/sizeof(uint16_t),
    &(clientMsg->signatureAlgorithms.exData), &(clientMsg->signatureAlgorithms.exDataLen)) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_CIPHER_SUITE_ERR);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data ==  ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_HANDSHAKE_FAILURE);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC005
* @spec -
* @titleThe client receives the Server Hello packet carrying the Signature Algorithms field.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the client initiates a DTLS over SCTP connection application, the client constructs a Server Hello packet after sending the Client Hello message,
Modify the signature algorithm field by adding an invalid field value and observe the client behavior. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client sends the ALERT message. The ALERT level is ALERT_LEVEL_FATAL and the description is ALERT_UNSUPPORTED_EXTENSION.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC005(void)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->secRenego.exState = INITIAL_FIELD;
    ASSERT_TRUE(FRAME_ModifyMsgInteger(HS_EX_TYPE_SIGNATURE_ALGORITHMS,
    &(serverMsg->secRenego.exType)) == HITLS_SUCCESS);
    serverMsg->secRenego.exLen.state = INITIAL_FIELD;
    uint8_t Signature[] = {ILLEGAL_VALUE};
    ASSERT_TRUE(FRAME_ModifyMsgArray8(Signature, sizeof(Signature),
    &(serverMsg->secRenego.exData), &(serverMsg->secRenego.exDataLen)) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_PARSE_UNSUPPORTED_EXTENSION);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_UNSUPPORTED_EXTENSION);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC007
* @spec -
* @titleThe client sends a Client Hello message in which the signature field is removed.
* @precon nan
* @brief 1. Use the default initialization mode on the client and server. Expected result 1.
* 2. The client initiates a connection establishment request, deletes the signature field in the client Hello message, and sends the message to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server continues to establish a connection. The connection is successfully established.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_SIGNATURE_TC007(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    clientMsg->signatureAlgorithms.exState = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_IO_BUSY);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.handshakeType = SERVER_HELLO;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_HANDSHAKE);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_CERTIFICATE_TC003
* @spec -
* @title The server receives an unexpected Client Certificate message.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. The client initiates a DTLS connection application. After sending the Server Hello Done message, the server constructs a Client Certificate message and sends it to the server. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends the ALERT message. The ALERT level is ALERT_ LEVEL_FATAL and the description is ALERT_UNEXPECTED_MESSAGE.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_CERTIFICATE_TC003(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_KEY_EXCHANGE;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isSupportClientVerify = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CERTIFICATE;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType, &frameMsg) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    uint32_t parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_UNEXPECTED_MESSAGE);
EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_VERSION_TC001
* @spec -
* @titleThe server receives the client hello message of DTLS1.0.
* @precon nan
* @brief 1. Retain the default configuration on the client and server, and enable peer verification on the server. Expected result 1.
* 2. When the server is in the TRY_RECV_CLIENT_HELLO state, change the negotiated version number field in the client hello message to DTLS1.0. Then, check the server behavior.
* @expect 1. The initialization is successful.
* 2. The server sends a FATAL ALERT, and the description of the ALERT is ALERT_PROTOCOL_VERSION.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_VERSION_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    clientMsg->version.data = HITLS_VERSION_DTLS10;
    clientMsg->version.state = ASSIGNED_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_UNSUPPORT_VERSION);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.handshakeType = SERVER_HELLO;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertMsg->alertDescription.data, ALERT_PROTOCOL_VERSION);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC001
* @spec -
* @titleThe client receives a Hello Request message during startup.
* @precon nan
* @brief 1. Use the default configuration on the client and server, and enable peer verification on the server. Expected result 1.
* 2. When the client starts, the client receives a Hello Request message. Expected result 2.
3. Continue to complete connection establishment and send and receive messages. (Expected result 3)
* @expect 1. The initialization is successful.
* 2. The client can process the packet normally.
3. The message is sent and received successfully.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TLS_IDLE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    FRAME_Init();
    testInfo.config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(testInfo.config != NULL);
    uint16_t cipherSuits[] = {HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384};
    HITLS_CFG_SetCipherSuites(testInfo.config, cipherSuits, sizeof(cipherSuits) / sizeof(uint16_t));
    testInfo.config->emsMode = testInfo.emsMode;
    testInfo.config->isSupportClientVerify = testInfo.isSupportClientVerify;
    testInfo.config->isSupportNoClientCert = testInfo.isSupportNoClientCert;
    testInfo.client = FRAME_CreateLink(testInfo.config, uioType);
    ASSERT_TRUE(testInfo.client != NULL);
    testInfo.server = FRAME_CreateLink(testInfo.config, uioType);
    ASSERT_TRUE(testInfo.server != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.server->ssl, 0) == HITLS_SUCCESS);
    testInfo.server->ssl->hsCtx->nextSendSeq++;
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(FRAME_CreateConnection(testInfo.client, testInfo.server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(testInfo.client);
    ASSERT_EQ(clientTlsCtx->state, CM_STATE_TRANSPORTING);
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint32_t sendNum;
    ASSERT_EQ(HITLS_Write(testInfo.server->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC002
* @spec -
* @titleThe client receives a Hello Request message after sending a Client Hello message.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 11.
* 2. After the client sends a Client Hello message, the client receives a Hello Request message. Expected result 2.
3. Continue to establish a connection and send and receive messages. (Expected result 3)
* @expect 1. The initialization is successful.
* 2. The client can process the packet normally.
3. The message is sent and received successfully.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC002(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_SEND_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, uioType) == HITLS_SUCCESS);
    CONN_Deinit(testInfo.client->ssl);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.server->ssl, 0) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(testInfo.client);
    ASSERT_EQ(clientTlsCtx->state, CM_STATE_HANDSHAKING);
    ASSERT_EQ(clientTlsCtx->hsCtx->state, TRY_RECV_SERVER_HELLO);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:

    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC003
* @spec -
* @titleThe server receives a Hello Request message after sending a Server Hello Done message.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 11.
* 2. After sending a Server Hello Done message, the server receives a Hello Request message. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends an ALERT message with the description of ALERT_UNEXPECTED_MESSAGE.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC003(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TRY_SEND_SERVER_HELLO_DONE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, uioType) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.client->ssl, 1) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    uint32_t parseLen = 0;
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_ALERT;
    frameType.transportType = uioType;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data ==  ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_UNEXPECTED_MESSAGE);

EXIT:

    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC004
* @spec -
* @titleThe client receives a Hello Request message after sending a FINISH message.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 11.
* 2. After the client sends a FINISH message, the client receives a Hello Request message. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client can process the packet normally.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC004(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_SEND_FINISH;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, uioType) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.server->ssl, 4) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(testInfo.client);
    ASSERT_EQ(clientTlsCtx->state, CM_STATE_HANDSHAKING);
    ASSERT_EQ(clientTlsCtx->hsCtx->state, TRY_RECV_NEW_SESSION_TICKET);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:

    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC005
* @spec -
* @titleThe server receives a Hello Request message after sending a FINISH message.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 11.
* 2. After the server sends a FINISH message, the server receives a Hello Request message. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server can process the packet normally.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC005(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_SEND_FINISH;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, uioType) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.client->ssl, 1) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_SUCCESS);
    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(testInfo.server->ssl, readBuf, READ_BUF_SIZE, &readLen), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(testInfo.server);
    ASSERT_EQ(serverTlsCtx->state, CM_STATE_ALERTED);

EXIT:

    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC006
* @spec -
* @titleThe client receives the Hello Request message after the connection establishment is complete.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 11.
* 2. After the connection is established on the client, the client receives a Hello Request message. Expected result 2.
3. The server writes a message and the client receives the message. (Expected result 3)
* @expect 1. The initialization is successful.
* 2. The server can process the packet normally.
3. The client receives the message correctly.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC006(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = HS_STATE_BUTT;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, uioType) == HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.server->ssl, 1) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client) == HITLS_SUCCESS);
    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readBuf, READ_BUF_SIZE, &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    readLen = MAX_RECORD_LENTH;
    uint32_t sendNum;
    ASSERT_EQ(HITLS_Write(testInfo.server->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:

    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC007
* @spec -
* @titleThe server receives a Hello Request message during startup.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. When the server starts, the Hello Request message is received. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The server sends an ALERT. The description is ALERT_UNEXPECTED_MESSAGE.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_HELLO_REQUEST_TC007(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.state = TLS_IDLE;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    HandshakeTestInfo testInfo1 = {0};
    testInfo1.state = TLS_IDLE;
    FRAME_Init();
    testInfo.config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(testInfo.config != NULL);
    uint16_t cipherSuits[] = {HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384};
    HITLS_CFG_SetCipherSuites(testInfo.config, cipherSuits, sizeof(cipherSuits) / sizeof(uint16_t));
    testInfo.config->emsMode = testInfo.emsMode;
    testInfo.config->isSupportClientVerify = testInfo.isSupportClientVerify;
    testInfo.config->isSupportNoClientCert = testInfo.isSupportNoClientCert;
    testInfo.client = FRAME_CreateLink(testInfo.config, uioType);
    ASSERT_TRUE(testInfo.client != NULL);
    testInfo.server = FRAME_CreateLink(testInfo.config, uioType);
    ASSERT_TRUE(testInfo.server != NULL);
    testInfo1.server = FRAME_CreateLink(testInfo.config, uioType);
    ASSERT_TRUE(testInfo1.server != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo1.server) == HITLS_SUCCESS);
    ASSERT_TRUE(SendHelloReqWithIndex(testInfo.client->ssl, 0) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);
    ASSERT_TRUE(testInfo.server->ssl->state == CM_STATE_ALERTED);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    HITLS_CFG_FreeConfig(testInfo1.config);
    FRAME_FreeLink(testInfo1.server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC001
* @spec -
* @titleThe client receives a FINISH message and the CCS message is out of order.
* @precon nan
* @brief 1. Initialize the client and server based on the default configuration. Expected result 1.
* 2. The client initiates a connection request and constructs the scenario where the FINISH message and CCS message are out of order. That is, the client processes the FINISH message and then processes the CCS message. After the processing, the client continues to establish a connection. Expected result 2 is displayed.
* @expect 1: The initialization is successful.
* 2: The client waits to receive the FINISH message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = false;
    testInfo.state = TRY_SEND_CHANGE_CIPHER_SPEC;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderServerFinished(testInfo.server, data, len, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, data, len) == HITLS_SUCCESS);
    (void)HITLS_Connect(testInfo.client->ssl);
    ASSERT_EQ(testInfo.client->ssl->state, CM_STATE_TRANSPORTING);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC002
* @spec -
* @titleThe server receives a FINISH message and the CCS message is out of order.
* @precon nan
* @brief 1. Initialize the client and server based on the default configuration. Expected result 1.
* 2. The client initiates a connection request and constructs the scenario where the FINISH message and CCS message are out of order. That is, the server processes the FINISH message and then processes the CCS message. After the processing, the server continues to establish a connection. Expected result 2 is displayed.
* @expect 1: The initialization is successful.
* 2: The server is waiting to receive the FINISH message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC002(void)
{
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = true;
    testInfo.state = TRY_SEND_CLIENT_KEY_EXCHANGE;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderClientFinished(testInfo.client, data, len, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, data, len) == HITLS_SUCCESS);
    (void)HITLS_Accept(testInfo.server->ssl);
    ASSERT_EQ(testInfo.server->ssl->state, CM_STATE_HANDSHAKING);
    ASSERT_EQ(testInfo.server->ssl->hsCtx->state, TRY_SEND_CHANGE_CIPHER_SPEC);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC003
* @spec -
* @titleThe client receives a FINISH message and the APP message is out of order.
* @precon nan
* @brief 1. Initialize the client and server using the default configuration. Expected result 1.
* 2. The client initiates a connection request and constructs the scenario where the FINISH message and APP message are out of order. That is, the client processes the APP message first, processes the FINISH message, and then continues to establish a connection. Expected result 2.
* @expect 1: Initialization succeeded.
* 2: The connection between the client and server is successfully established.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC003(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = false;
    testInfo.state = TRY_SEND_CHANGE_CIPHER_SPEC;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderServerFinish_AppData(testInfo.server, data, len, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, data, len) == HITLS_SUCCESS);
    (void)HITLS_Connect(testInfo.client->ssl);
    ASSERT_TRUE(testInfo.client->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(HITLS_Read(testInfo.client->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC004
* @spec -
* @titleThe server receives a FINISH message and the APP message is out of order.
* @precon nan
* @brief 1. Initialize the client and server using the default configuration. Expected result 1.
* 2. The client initiates a connection request and constructs the scenario where the FINISH message and APP message are out of order. That is, the server processes the APP message first, processes the FINISH message, and then continues to establish a connection. Expected result 2 is displayed.
* 3. After the connection is established, the client sends data to the server, and the server receives the data. (Expected result 3)
* @expect 1: Initialization succeeded.
* 2: The connection between the client and server is successfully established.
* 3: Data received by the server is consistent with data sent by the client.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_FINISH_TC004(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = true;
    testInfo.state = TRY_SEND_FINISH;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, uioType) == HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderClientFinished_AppData(testInfo.client, data, len, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, data, len) == HITLS_SUCCESS);
    (void)HITLS_Accept(testInfo.server->ssl);
    ASSERT_EQ(testInfo.server->ssl->state, CM_STATE_HANDSHAKING);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    (void)HITLS_Connect(testInfo.client->ssl);
    (void)HITLS_Accept(testInfo.server->ssl);
    ASSERT_EQ(testInfo.server->ssl->state, CM_STATE_HANDSHAKING);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    (void)HITLS_Connect(testInfo.client->ssl);
    FRAME_RegCryptMethod();
    if (uioType == BSL_UIO_UDP) {
        // anti-replay
        ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    } else {
        ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_SUCCESS);
    }
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    (void)HITLS_Connect(testInfo.client->ssl);
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint32_t sendNum;
    ASSERT_EQ(HITLS_Write(testInfo.server->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_DISORDER_TC001
* @spec -
* @titleThe server receives out-of-order APP messages.
* @precon nan
* @brief 1. Initialize the configuration on the client and server. Expected result 1.
* 2. Initiate a connection application by using DTLS. Expected result 2.
* 3. Construct an app message whose SN is 2 and send it to the server. When the server invokes HiTLS_Read, expected result 3.
* 4. Construct an app message whose SN is 1 and send it to the server. When the server invokes HiTLS_Read, expected result 4.
* @expect 1: Initializing the configuration succeeded.
* 2: The DTLS connection is successfully created.
* 3: The interface returns a success response.
* 4: The interface returns a success response.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_DISORDER_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = true;
    testInfo.state = HS_STATE_BUTT;
    ASSERT_EQ(DefaultCfgStatusPark1(&testInfo, uioType), HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderApp(testInfo.client, data, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, data, len) == HITLS_SUCCESS);
    uint8_t app1Data[MAX_RECORD_LENTH] = {0};
    uint32_t app1Len = MAX_RECORD_LENTH;
    ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, app1Data, MAX_RECORD_LENTH, &app1Len) == HITLS_SUCCESS);
    uint8_t app2Data[MAX_RECORD_LENTH] = {0};
    uint32_t app2Len = MAX_RECORD_LENTH;
    ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, app2Data, MAX_RECORD_LENTH, &app2Len) == HITLS_SUCCESS);
    ASSERT_EQ(app1Len, app2Len);
    ASSERT_EQ(memcmp(app1Data, app2Data, app2Len), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_DISORDER_TC002
* @spec -
* @titleThe client receives out-of-order APP messages.
* @precon nan
* @brief 1. Initialize the configuration on the client and server. Expected result 1.
* 2. Initiate a connection request using DTLS. Expected result 2.
* 3. Construct an app message whose sequence number is 2 and send it to the client. When the client invokes HiTLS_Read, expected result 3.
* 4. Construct an app message whose sequence number is 1 and send it to the client. When the client invokes HiTLS_Read, expected result 4.
* @expect 1: Initializing the configuration succeeded.
* 2: The DTLS connection is successfully created.
* 3: The interface returns a success response.
* 4: The interface returns a success response.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_DISORDER_TC002(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = false;
    testInfo.state = HS_STATE_BUTT;
    ASSERT_EQ(DefaultCfgStatusPark1(&testInfo, uioType), HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetDisorderApp(testInfo.server, data, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, data, len) == HITLS_SUCCESS);
    uint8_t app1Data[MAX_RECORD_LENTH] = {0};
    uint32_t app1Len = MAX_RECORD_LENTH;
    ASSERT_TRUE(HITLS_Read(testInfo.client->ssl, app1Data, MAX_RECORD_LENTH, &app1Len) == HITLS_SUCCESS);
    uint8_t app2Data[MAX_RECORD_LENTH] = {0};
    uint32_t app2Len = MAX_RECORD_LENTH;
    ASSERT_TRUE(HITLS_Read(testInfo.client->ssl, app2Data, MAX_RECORD_LENTH, &app2Len) == HITLS_SUCCESS);
    ASSERT_EQ(app1Len, app2Len);
    ASSERT_EQ(memcmp(app1Data, app2Data, app1Len), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_APPDATA_TC001
* @spec -
* @title The server receives duplicate APP messages.
* @precon nan
* @brief 1. Initialize the configuration on the client and server. Expected result 1.
* 2. Initiate a connection application by using DTLS. Expected result 2.
* 3. Construct an app message whose SN is 1 and send it to the server. When the server invokes HiTLS_Read, expected result 3.
* 4. Construct the app message whose SN is 1 and send it to the server. When the server invokes HiTLS_Read, expected result 4.
* 5. The server constructs data and sends it to the client. When the client invokes HiTLS_Read, expected result 5.
* @expect 1: Initializing the configuration succeeded.
* 2: The DTLS connection is successfully created.
* 3: The interface returns a success response.
* 4: The interface returns a success response.
* 5: The interface returns a success response.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_APPDATA_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = true;
    testInfo.state = HS_STATE_BUTT;
    ASSERT_EQ(DefaultCfgStatusPark1(&testInfo, uioType), HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetRepeatsApp(testInfo.client, data, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, data, len) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_SUCCESS);
    if (uioType == BSL_UIO_UDP) {
        // anti-replay
        ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    } else {
        ASSERT_TRUE(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_SUCCESS);
    }
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint8_t tmpData[MAX_RECORD_LENTH];
    uint32_t tmpLen;
    uint32_t sendNum;
    ASSERT_TRUE(HITLS_Write(testInfo.server->ssl, writeData, writeLen, &sendNum) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportSendMsg(testInfo.server->io, tmpData, MAX_RECORD_LENTH, &tmpLen) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, tmpData, tmpLen) == HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_APPDATA_TC002
* @spec -
* @titleThe client receives duplicate APP messages.
* @precon nan
* @brief 1. Initialize the configuration on the client and server. Expected result 1.
* 2. Initiate a connection application by using DTLS. Expected result 2.
* 3. Construct an app message whose sequence number is 1 and send the message to the client. When the client invokes HiTLS_Read, expected result 3.
* 4. Construct an app message with the sequence number being 1 and send it to the client. When the client invokes HiTLS_Read, expected result 4.
* 5. The server constructs data and sends it to the client. When the client invokes HiTLS_Read, expected result 5.
* @expect 1: Initializing the configuration succeeded.
* 2: The DTLS connection is successfully created.
* 3: The interface returns a success response.
* 4: The interface returns a success response.
* 5: The interface returns a success response.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_APPDATA_TC002(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.isClient = false;
    testInfo.state = HS_STATE_BUTT;
    ASSERT_EQ(DefaultCfgStatusPark1(&testInfo, uioType), HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(GetRepeatsApp(testInfo.server, data, &len) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    ASSERT_TRUE(ioUserData->recMsg.len == 0);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, data, len) == HITLS_SUCCESS);
    ASSERT_TRUE(HITLS_Read(testInfo.client->ssl, data, MAX_RECORD_LENTH, &len) == HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, data, MAX_RECORD_LENTH, &len), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint8_t tmpData[MAX_RECORD_LENTH];
    uint32_t tmpLen;
    uint32_t sendNum;
    ASSERT_TRUE(HITLS_Write(testInfo.server->ssl, writeData, writeLen, &sendNum) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportSendMsg(testInfo.server->io, tmpData, MAX_RECORD_LENTH, &tmpLen) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, tmpData, tmpLen) == HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.client->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_CLIENT_HELLO_TC001
* @spec -
* @title The server receives a Client Hello packet after the connection is established.
* @precon nan
* @brief 1. Initialize the client and server based on the default configuration. Expected result 1.
* 2. The client initiates a connection request. Expected result 2.
* 3. Construct a Client Hello packet and send it to the server. The server invokes HiTLS_Read to receive the packet. Expected result 3.
* 4. The client invokes HiTLS_Write to send data to the server, and the server invokes HiTLS_Read to read data. (Expected result 4)
* @expect 1: Initialization succeeded.
* 2: The connection between the client and server is successfully established.
* 3: The HiTLS_Read returns an error code, indicating that the receiving buffer is empty.
* 4: The data read by the server is consistent with the data sent by the client.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_CLIENT_HELLO_TC001(int uioType)
{
    HandshakeTestInfo testInfo = {0};
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    testInfo.isClient = true;
    testInfo.state = HS_STATE_BUTT;
    ASSERT_EQ(DefaultCfgStatusPark1(&testInfo, uioType), HITLS_SUCCESS);
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_GetDefaultMsg(&frameType, &frameMsg) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ASSERT_TRUE(REC_Write(testInfo.client->ssl, REC_TYPE_HANDSHAKE,
        &sendBuf[REC_DTLS_RECORD_HEADER_LEN], sendLen - REC_DTLS_RECORD_HEADER_LEN) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TrasferMsgBetweenLink(testInfo.client, testInfo.server) == HITLS_SUCCESS);
    uint8_t data[MAX_RECORD_LENTH] = {0};
    uint32_t len = MAX_RECORD_LENTH;
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Read(testInfo.server->ssl, data, MAX_RECORD_LENTH, &len), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint8_t tmpData[MAX_RECORD_LENTH];
    uint32_t tmpLen;
    uint32_t sendNum;
    ASSERT_EQ(HITLS_Write(testInfo.client->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportSendMsg(testInfo.client->io, tmpData, MAX_RECORD_LENTH, &tmpLen) == HITLS_SUCCESS);
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, tmpData, tmpLen) == HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(testInfo.server->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_CleanMsg(&frameType, &frameMsg);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

static bool cookie_generate_success = true;
#define DTLS_COOKIE_LEN 255
static int32_t UT_CookieGenerateCb(HITLS_Ctx *ctx, uint8_t *cookie, uint32_t *cookie_len)
{
    (void)ctx;
    (void)cookie;
    if (cookie_generate_success) {
        *cookie_len = DTLS_COOKIE_LEN;
    }
    return cookie_generate_success;
}

static bool cookie_valid = true;
static int32_t UT_CookieVerifyCb(HITLS_Ctx *ctx, const uint8_t *cookie, uint32_t cookie_len)
{
    (void)ctx;
    (void)cookie;
    (void)cookie_len;
    return cookie_valid;
}

static const uint8_t g_dtls12AppCookie[] = {0x64, 0x74, 0x6c, 0x73, 0x31, 0x32, 0x63, 0x62};
static uint32_t g_dtls12AppCookieGenCnt = 0;
static uint32_t g_dtls12AppCookieVerifyCnt = 0;

static void ResetDtls12AppCookieCnt(void)
{
    g_dtls12AppCookieGenCnt = 0;
    g_dtls12AppCookieVerifyCnt = 0;
}

static int32_t UT_Dtls12AppCookieGenerateCb(HITLS_Ctx *ctx, uint8_t *cookie, uint32_t *cookieLen)
{
    (void)ctx;
    if (cookie == NULL || cookieLen == NULL || *cookieLen < sizeof(g_dtls12AppCookie)) {
        return HITLS_COOKIE_GENERATE_ERROR;
    }
    memcpy(cookie, g_dtls12AppCookie, sizeof(g_dtls12AppCookie));
    *cookieLen = sizeof(g_dtls12AppCookie);
    g_dtls12AppCookieGenCnt++;
    return HITLS_COOKIE_GENERATE_SUCCESS;
}

static int32_t UT_Dtls12AppCookieVerifyCb(HITLS_Ctx *ctx, const uint8_t *cookie, uint32_t cookieLen)
{
    (void)ctx;
    g_dtls12AppCookieVerifyCnt++;
    if (cookieLen == sizeof(g_dtls12AppCookie) &&
        memcmp(cookie, g_dtls12AppCookie, sizeof(g_dtls12AppCookie)) == 0) {
        return HITLS_COOKIE_VERIFY_SUCCESS;
    }
    return HITLS_COOKIE_VERIFY_ERROR;
}

int32_t HS_CheckCookie_Custom(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, bool *isCookieValid)
{
    *isCookieValid = false;

    /* If the client does not send the cookie, the verification is not required */
    if (clientHello->cookie == NULL) {
        return HITLS_SUCCESS;
    }
    if (ctx->globalConfig->appVerifyCookieCb == NULL) {
        return HITLS_UNREGISTERED_CALLBACK;
    }

    HITLS_AppVerifyCookieCb cookieCb = ctx->globalConfig->appVerifyCookieCb;
    int32_t isValid = cookieCb(ctx, clientHello->cookie, clientHello->cookieLen);
    if (isValid != HITLS_COOKIE_VERIFY_ERROR) {
        *isCookieValid = true;
    }
    return HITLS_SUCCESS;
}

int32_t HS_CalcCookie_Custom(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, uint8_t *cookie, uint32_t *cookieLen)
{
    (void)clientHello;
    if (ctx->globalConfig->appGenCookieCb == NULL) {
        return HITLS_UNREGISTERED_CALLBACK;
    }
    int32_t returnVal = ctx->globalConfig->appGenCookieCb(ctx, cookie, cookieLen);
    if (returnVal == HITLS_COOKIE_GENERATE_ERROR) {
        return HITLS_MSG_HANDLE_COOKIE_ERR;
    }
    return HITLS_SUCCESS;
}

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC001
* @spec -
* @title The server doesn't set appGenCookieCb or appVerifyCookieCb.
* @precon nan
* @brief 1. Configure option isSupportDtlsCookieExchange is on. Leave appGenCookieCb or appVerifyCookieCb blank.
            Check whether server and client can handshake successfully. Expected result 1.
* @expect 1. The link fails to be set up.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC001(int setGenerateCb, int setVerifyCb)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);

    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    serverTlsCtx->config.tlsConfig.isSupportDtlsCookieExchange = true;
    if (setGenerateCb) {
        serverTlsCtx->globalConfig->appGenCookieCb = UT_CookieGenerateCb;
        STUB_REPLACE(HS_CheckCookie, HS_CheckCookie_Custom);
    }
    if (setVerifyCb) {
        serverTlsCtx->globalConfig->appVerifyCookieCb = UT_CookieVerifyCb;
        STUB_REPLACE(HS_CalcCookie, HS_CalcCookie_Custom);
    }

    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_UNREGISTERED_CALLBACK);

EXIT:
    STUB_RESTORE(HS_CheckCookie); STUB_RESTORE(HS_CalcCookie);
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC002
* @spec -
* @title The server fails to generate cookie.
* @precon nan
* @brief 1. Configure option isSupportDtlsCookieExchange is on. Configure appGenCookieCb and appVerifyCookieCb.
            appGenCookieCb always return false.
            Check whether server and client can handshake successfully. Expected result 1.
* @expect 1. The link fails to be set up.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC002(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);

    serverTlsCtx->config.tlsConfig.isSupportDtlsCookieExchange = true;
    serverTlsCtx->globalConfig->appGenCookieCb = UT_CookieGenerateCb;
    serverTlsCtx->globalConfig->appVerifyCookieCb = UT_CookieVerifyCb;
    cookie_generate_success = false;

    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_MSG_HANDLE_COOKIE_ERR);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC003
* @spec -
* @title The server receives a Client Hello packet with invalid cookie when isSupportDtlsCookieExchange is on.
* @precon nan
* @brief 1. Configure option isSupportDtlsCookieExchange is on. Configure appGenCookieCb and appVerifyCookieCb.
            appGenCookieCb always return true and appVerifyCookieCb always return false.
            Check whether server and client can handshake successfully. Expected result 1.
* @expect 1: The link fails to be set up.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC003(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);

    serverTlsCtx->config.tlsConfig.isSupportDtlsCookieExchange = true;
    serverTlsCtx->globalConfig->appGenCookieCb = UT_CookieGenerateCb;
    serverTlsCtx->globalConfig->appVerifyCookieCb = UT_CookieVerifyCb;
    cookie_generate_success = true;
    cookie_valid = false;

    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_INTERNAL_EXCEPTION);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC003
* @spec -
* @title The server receives a Client Hello packet with valid cookie when isSupportDtlsCookieExchange is on.
* @precon nan
* @brief 1. Configure option isSupportDtlsCookieExchange is on. Configure appGenCookieCb and appVerifyCookieCb.
            appGenCookieCb always return true and appVerifyCookieCb always return true.
            Check whether server and client can handshake successfully. Expected result 1.
* @expect 1: The link is set up successfully.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC004(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);

    serverTlsCtx->config.tlsConfig.isSupportDtlsCookieExchange = true;
    serverTlsCtx->globalConfig->appGenCookieCb = UT_CookieGenerateCb;
    serverTlsCtx->globalConfig->appVerifyCookieCb = UT_CookieVerifyCb;
    cookie_generate_success = true;
    cookie_valid = true;

    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC005
* @spec -
* @title The server initializes macKey during default cookie verification.
* @precon nan
* @brief 1. Create a DTLS server HITLS_Ctx by using the frame framework and enable cookie exchange.
            2. Construct a ClientHello carrying a cookie and invoke HS_CheckCookie.
            3. Check whether cookieInfo->macKey is still all 0. Expected result 3.
* @expect 1. HS_CheckCookie is successfully executed.
* @expect 2. The cookie is invalid.
* @expect 3. cookieInfo->macKey is not all 0.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC005(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(serverTlsCtx != NULL);

    uint16_t cipherSuite = HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
    uint8_t cookie[] = {0x01};
    uint8_t zeroMacKey[MAC_KEY_LEN] = {0};
    ClientHelloMsg clientHello = {0};
    bool isCookieValid = true;

    serverTlsCtx->config.tlsConfig.isSupportDtlsCookieExchange = true;
    clientHello.version = HITLS_VERSION_DTLS12;
    clientHello.cookie = cookie;
    clientHello.cookieLen = sizeof(cookie);
    clientHello.cipherSuites = &cipherSuite;
    clientHello.cipherSuitesSize = 1;
    memset(clientHello.randomValue, 0x5A, sizeof(clientHello.randomValue));

    ASSERT_EQ(memcmp(serverTlsCtx->negotiatedInfo.cookieInfo.macKey, zeroMacKey, MAC_KEY_LEN), 0);
    ASSERT_EQ(HS_CheckCookie(serverTlsCtx, &clientHello, &isCookieValid), HITLS_SUCCESS);
    ASSERT_TRUE(isCookieValid == false);
    ASSERT_TRUE(memcmp(serverTlsCtx->negotiatedInfo.cookieInfo.macKey, zeroMacKey, MAC_KEY_LEN) != 0);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC006
* @spec -
* @title DTLS1.2 app cookie callbacks generate and verify exact cookie bytes.
* @precon nan
* @brief
* 1. Configure DTLS1.2 cookie exchange with appGenCookieCb and appVerifyCookieCb. Expected result 1.
* 2. Invoke HS_CalcCookie and HS_CheckCookie with the generated cookie. Expected result 2.
* 3. Tamper with the cookie and invoke HS_CheckCookie again. Expected result 3.
* @expect
* 1. The callbacks are configured successfully.
* 2. The generated cookie bytes match the callback output and verification succeeds.
* 3. The verification callback rejects the tampered cookie.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC006(void)
{
    FRAME_Init();
    ResetDtls12AppCookieCnt();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(tlsConfig, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCookieGenCb(tlsConfig, UT_Dtls12AppCookieGenerateCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCookieVerifyCb(tlsConfig, UT_Dtls12AppCookieVerifyCb), HITLS_SUCCESS);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(serverTlsCtx != NULL);

    ClientHelloMsg clientHello = {0};
    uint8_t cookie[DTLS_COOKIE_LEN] = {0};
    uint32_t cookieLen = sizeof(cookie);
    bool isCookieValid = false;

    ASSERT_EQ(HS_CalcCookie(serverTlsCtx, &clientHello, cookie, &cookieLen), HITLS_SUCCESS);
    ASSERT_EQ(g_dtls12AppCookieGenCnt, 1);
    ASSERT_EQ(cookieLen, sizeof(g_dtls12AppCookie));
    ASSERT_EQ(memcmp(cookie, g_dtls12AppCookie, sizeof(g_dtls12AppCookie)), 0);

    clientHello.cookie = cookie;
    clientHello.cookieLen = cookieLen;
    ASSERT_EQ(HS_CheckCookie(serverTlsCtx, &clientHello, &isCookieValid), HITLS_SUCCESS);
    ASSERT_TRUE(isCookieValid);
    ASSERT_EQ(g_dtls12AppCookieVerifyCnt, 1);

    cookie[0] ^= 0x01;
    isCookieValid = true;
    ASSERT_EQ(HS_CheckCookie(serverTlsCtx, &clientHello, &isCookieValid), HITLS_SUCCESS);
    ASSERT_TRUE(!isCookieValid);
    ASSERT_EQ(g_dtls12AppCookieVerifyCnt, 2);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(server);
}
/* END_CASE */

/** @
 * @test SDV_TLS_DTLS12_RENEGOTIATION_COOKIE_TC001
 * @precon DTLS 1.2 over UDP with cookie exchange and secure renegotiation enabled.
 * @brief Renegotiate with an empty cookie, optionally simulating a peer that requests a new cookie.
 * @expect The server only checks the initial cookie. An HVR retry preserves the new handshake's random.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_RENEGOTIATION_COOKIE_TC001(int requestHvr)
{
#ifndef HITLS_TLS_FEATURE_RENEGOTIATION
    SKIP_TEST();
#else
    FRAME_Init();
    ResetDtls12AppCookieCnt();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetRenegotiationSupport(config, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetClientRenegotiateSupport(config, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCookieGenCb(config, UT_Dtls12AppCookieGenerateCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCookieVerifyCb(config, UT_Dtls12AppCookieVerifyCb), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(g_dtls12AppCookieGenCnt, 1);
    ASSERT_EQ(g_dtls12AppCookieVerifyCnt, 1);

    TLS_NegotiatedInfo *info = &client->ssl->negotiatedInfo;
    uint8_t initialRandom[HS_RANDOM_SIZE];
    memcpy(initialRandom, info->clientRandom, sizeof(initialRandom));
    BSL_SAL_FREE(info->cookie);
    info->cookieSize = 0;
    if (requestHvr) {
        STUB_REPLACE(HS_CheckCookie, HS_CheckCookie_Custom);
    }
    ASSERT_EQ(HITLS_Renegotiate(client->ssl), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Connect(client->ssl), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    uint8_t renegotiationRandom[HS_RANDOM_SIZE];
    memcpy(renegotiationRandom, info->clientRandom, sizeof(renegotiationRandom));
    ASSERT_NE(memcmp(initialRandom, renegotiationRandom, HS_RANDOM_SIZE), 0);
    ASSERT_EQ(FRAME_CreateRenegotiation(client, server), HITLS_SUCCESS);
    ASSERT_EQ(g_dtls12AppCookieGenCnt, requestHvr ? 2 : 1);
    ASSERT_EQ(g_dtls12AppCookieVerifyCnt, requestHvr ? 2 : 1);
    ASSERT_EQ(memcmp(renegotiationRandom, info->clientRandom, HS_RANDOM_SIZE), 0);
    ASSERT_TRUE(server->ssl->negotiatedInfo.cookie == NULL);
    ASSERT_EQ(server->ssl->negotiatedInfo.cookieSize, 0);

EXIT:
    STUB_RESTORE(HS_CheckCookie);
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
#endif
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC007
* @spec -
* @title DTLS1.2 default cookie verification accepts cookie generated by previous MAC key.
* @precon nan
* @brief
* 1. Generate a default DTLS1.2 cookie. Expected result 1.
* 2. Simulate MAC key rotation by moving the generating key to preMacKey. Expected result 2.
* 3. Verify the generated cookie. Expected result 3.
* @expect
* 1. Cookie generation succeeds.
* 2. The current MAC key differs from the previous MAC key.
* 3. Cookie verification succeeds through preMacKey.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_HELLO_VERIFY_REQ_TC007(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(tlsConfig, true), HITLS_SUCCESS);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(serverTlsCtx != NULL);

    uint16_t cipherSuite = HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
    uint8_t zeroMacKey[MAC_KEY_LEN] = {0};
    uint8_t cookie[DTLS_COOKIE_LEN] = {0};
    uint32_t cookieLen = sizeof(cookie);
    ClientHelloMsg clientHello = {0};
    bool isCookieValid = false;

    clientHello.version = HITLS_VERSION_DTLS12;
    clientHello.cipherSuites = &cipherSuite;
    clientHello.cipherSuitesSize = 1;
    memset(clientHello.randomValue, 0x5A, sizeof(clientHello.randomValue));

    ASSERT_EQ(HS_CalcCookie(serverTlsCtx, &clientHello, cookie, &cookieLen), HITLS_SUCCESS);
    ASSERT_TRUE(cookieLen != 0);
    CookieInfo *cookieInfo = &serverTlsCtx->negotiatedInfo.cookieInfo;
    ASSERT_TRUE(memcmp(cookieInfo->macKey, zeroMacKey, MAC_KEY_LEN) != 0);
    memcpy(cookieInfo->preMacKey, cookieInfo->macKey, MAC_KEY_LEN);
    memset(cookieInfo->macKey, 0xA5, MAC_KEY_LEN);
    if (memcmp(cookieInfo->preMacKey, cookieInfo->macKey, MAC_KEY_LEN) == 0) {
        cookieInfo->macKey[0] ^= 0xFF;
    }

    clientHello.cookie = cookie;
    clientHello.cookieLen = cookieLen;
    ASSERT_EQ(HS_CheckCookie(serverTlsCtx, &clientHello, &isCookieValid), HITLS_SUCCESS);
    ASSERT_TRUE(isCookieValid);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC8422_ECPOINT_TC001
* @spec -
* @titleThe client receives an abnormal dot format field.
* @precon nan
* @brief 1. The client and server use the default initialization. Expected result 1.
* 2. The client initiates a connection request. When the client wants to read the Server Hello message,
* Modify the Elliptic curves point formats field, change the group supported by the field to 0x01, and send the field to the client. Expected result 2.
* @expect 1. Initialization succeeded.
* 2. The client sends a FATAL ALERT with the description of ALERT_ELLEGAL_PARAMETER.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC8422_ECPOINT_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_SERVER_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = true;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = SERVER_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    uint8_t Gdata[] = { 0x01 };
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    serverMsg->pointFormats.exState = INITIAL_FIELD;
    ASSERT_TRUE(FRAME_ModifyMsgInteger(HS_EX_TYPE_POINT_FORMATS, &(serverMsg->pointFormats.exType)) == HITLS_SUCCESS);
    serverMsg->pointFormats.exLen.state = INITIAL_FIELD;
    ASSERT_TRUE(FRAME_ModifyMsgArray8(Gdata, sizeof(Gdata)/sizeof(uint8_t),
        &(serverMsg->pointFormats.exData), &(serverMsg->pointFormats.exDataLen)) == HITLS_SUCCESS);
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.client->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    ASSERT_TRUE(testInfo.client->ssl != NULL);
    ASSERT_EQ(HITLS_Connect(testInfo.client->ssl), HITLS_MSG_HANDLE_UNSUPPORT_POINT_FORMAT);
    ioUserData = BSL_UIO_GetUserData(testInfo.client->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_ALERT;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_ALERT);
    FRAME_AlertMsg *alertMsg = &frameMsg.body.alertMsg;
    ASSERT_TRUE(alertMsg->alertLevel.data == ALERT_LEVEL_FATAL);
    ASSERT_TRUE(alertMsg->alertDescription.data == ALERT_ILLEGAL_PARAMETER);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC8422_EXTENSION_MISS_TC001
* @spec -
* @title The server receives a Client Hello packet that does not carry the group or dot format.
* @precon nan
* @brief 1. Configure the HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 cipher suite on the client and initialize the cipher suite on the server by default. Expected result 1.
* 2. When the client initiates a connection request and the server is about to read ClientHello,
* Delete the supported_groups and ec_point_formats fields from the packet. Expected result 2.
* @expect 1. Initialization succeeded.
* 2. The server sends a Server Hello packet with the HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 algorithm suite.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC8422_EXTENSION_MISS_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = TRY_RECV_CLIENT_HELLO;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    testInfo.isClient = false;
    ASSERT_TRUE(DefaultCfgStatusPark(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *recvBuf = ioUserData->recMsg.msg;
    uint32_t recvLen = ioUserData->recMsg.len;
    ASSERT_TRUE(recvLen != 0);
    uint32_t parseLen = 0;
    FRAME_Msg frameMsg = {0};
    FRAME_Type frameType = {0};
    frameType.versionType = HITLS_VERSION_DTLS12;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    frameType.handshakeType = CLIENT_HELLO;
    frameType.keyExType = HITLS_KEY_EXCH_ECDHE;
    frameType.transportType = BSL_UIO_UDP;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, recvBuf, recvLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    FRAME_ClientHelloMsg *clientMsg = &frameMsg.body.hsMsg.body.clientHello;
    clientMsg->supportedGroups.exState = MISSING_FIELD;
    clientMsg->pointFormats.exState = MISSING_FIELD;
    uint32_t sendLen = MAX_RECORD_LENTH;
    uint8_t sendBuf[MAX_RECORD_LENTH] = {0};
    ASSERT_TRUE(FRAME_PackMsg(&frameType, &frameMsg, sendBuf, sendLen, &sendLen) == HITLS_SUCCESS);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, sendBuf, sendLen) == HITLS_SUCCESS);
    FRAME_CleanMsg(&frameType, &frameMsg);
    memset(&frameMsg, 0, sizeof(frameMsg));
    CONN_Deinit(testInfo.server->ssl);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(HITLS_Accept(testInfo.server->ssl), HITLS_REC_NORMAL_IO_BUSY);
    ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    ASSERT_TRUE(sndLen != 0);
    parseLen = 0;
    frameType.recordType = REC_TYPE_HANDSHAKE;
    ASSERT_TRUE(FRAME_ParseMsg(&frameType, sndBuf, sndLen, &frameMsg, &parseLen) == HITLS_SUCCESS);
    ASSERT_TRUE(frameMsg.recType.data == REC_TYPE_HANDSHAKE);
    ASSERT_TRUE(frameMsg.body.hsMsg.type.data == SERVER_HELLO);
    FRAME_ServerHelloMsg *serverMsg = &frameMsg.body.hsMsg.body.serverHello;
    ASSERT_EQ(serverMsg->cipherSuite.data, HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384);

EXIT:
    FRAME_CleanMsg(&frameType, &frameMsg);
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_DTLS_RFC6347_RECV_ALERT_AFTER_CCS_TC001
* @spec RFC 6347 Sections 4, 4.2.4, and 4.2.7; RFC 5246 Section 7.2
* @title The client immediately terminates the handshake upon receiving a protected fatal Alert after CCS.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 client and server and park the client before it receives the server CCS. Expected result 1.
* 2. Let the client receive the CCS and activate the new read epoch while it is waiting for Finished. Expected result 2.
* 3. Send a protected fatal unexpected_message Alert from the server in the new epoch. Expected result 3.
* 4. Let the client process the Alert and inspect the connection state and received Alert information. Expected result 4.
* @expect
* 1. The client and server are initialized and parked successfully.
* 2. The client remains in CM_STATE_HANDSHAKING and waits for Finished.
* 3. The protected Alert is transferred to the client successfully.
* 4. RFC 6347 Section 4.2.4 defers only application data received before Finished, and Section 4.2.7
*    changes Alert retransmission rather than fatal-Alert processing. Therefore, RFC 5246 Section 7.2 applies:
*    the client processes the fatal Alert immediately, enters CM_STATE_ALERTED, and does not complete the handshake.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_DTLS_RFC6347_RECV_ALERT_AFTER_CCS_TC001(int uioType)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, uioType);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, uioType);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    client->needStopBeforeRecvCCS = true;
    server->needStopBeforeRecvCCS = true;
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);

    /* Step 1: Park the client in TRY_RECV_FINISH before it consumes the server CCS. */
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, TRY_RECV_FINISH) == HITLS_SUCCESS);

    /*
     * Step 2: Consume CCS. The new read epoch is now active, but the client is
     * still handshaking because the authenticated Finished has not arrived.
     */
    ASSERT_EQ(HITLS_Connect(clientTlsCtx), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(clientTlsCtx->state, CM_STATE_HANDSHAKING);

    /*
     * Step 3: Send fatal unexpected_message under the server's active write
     * epoch. REC_Write protects this Alert with the keys activated by CCS.
     */
    uint8_t alertdata[2] = {0x02, 0x0a};
    ASSERT_EQ(REC_Write(serverTlsCtx, REC_TYPE_ALERT, alertdata, sizeof(alertdata)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);

    /*
     * Step 4: RFC 6347 only permits buffering/discarding early application
     * data. It does not override RFC 5246's immediate fatal-Alert semantics.
     * The client must terminate now instead of waiting for Finished.
     */
    ASSERT_NE(HITLS_Connect(clientTlsCtx), HITLS_SUCCESS);
    ASSERT_EQ(clientTlsCtx->state, CM_STATE_ALERTED);
    ALERT_Info alertInfo = {0};
    ALERT_GetInfo(clientTlsCtx, &alertInfo);
    ASSERT_EQ(alertInfo.flag, ALERT_FLAG_RECV);
    ASSERT_EQ(alertInfo.level, ALERT_LEVEL_FATAL);
    ASSERT_EQ(alertInfo.description, ALERT_UNEXPECTED_MESSAGE);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC6347_TC001
* @spec -
* @title The client receives a Hello Request message which msg seq is not 0.
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. After the client finished handshake, the client receives a Hello Request message. Expected result 2.
* @expect 1. The initialization is successful.
* 2. The client igore the message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC6347_TC001()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);
    uint8_t buf[DTLS_HS_MSG_HEADER_SIZE] = {0u};
    buf[5] = 1;
    size_t len = DTLS_HS_MSG_HEADER_SIZE;
    REC_Write(serverTlsCtx, REC_TYPE_HANDSHAKE, buf, len);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    ASSERT_EQ(HITLS_Read(clientTlsCtx, readData, MAX_RECORD_LENTH, &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);

    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC001
* @spec -
* @title When testing the behavior of the client preparing to receive messages, querying the remaining timeout time,
            selecting whether to sleep, and then retransmitting the message
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. Stop the client in the TRY1 RECV_SERVER HELLO or TRY1 RECV_FINISH state. Expected result 2.
* 3. Obtain the remaining timeout period. Expected result 3.
* 4. Choose sleep mode and then resend the message. Expected result 4.
* 5. Do not sleep, and then retransmit the message. Expected result 5.
* @expect 1. The initialization is successful.
* 2. return success.
* 3. return success.
* 4. expecting the message to be successfully retransmit.
* 5. expecting to return HITLS_MSG_HANDLE_DTLS_RETRANSMIT_NOT_TIMEOUT.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC001(int isNeedSleep, int clientState)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, clientState) == HITLS_SUCCESS);
    uint64_t timeout = 0;
    int32_t ret = HITLS_DtlsGetTimeout(client->ssl, &timeout);
    ASSERT_TRUE(ret == HITLS_SUCCESS);
    if (isNeedSleep) {
        sleep(2); // the sleep time is greater than the timeout period, the retransmission operation is triggered
        ret = HITLS_DtlsProcessTimeout(client->ssl);
        // When there are multiple messages, retransmission will be blocked, so it will be busy.
        // If there is only one message, it will be successfully sent.
        if (ret == HITLS_REC_NORMAL_IO_BUSY) {
            ret = FRAME_TrasferMsgBetweenLink(client, server);
        }
        ASSERT_EQ(ret, HITLS_SUCCESS);

        ASSERT_TRUE(TestIsErrStackEmpty());
    } else {
        ret = HITLS_DtlsProcessTimeout(client->ssl);
        ASSERT_TRUE(ret == HITLS_MSG_HANDLE_DTLS_RETRANSMIT_NOT_TIMEOUT);
    }
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC002
* @spec -
* @title Testing the behavior of server when receiving client's finish after handshake in 2msl
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server and do handshake. Expected result 1.
* 2. After handshake, clientg send finish to server in 2msl. Expected result 2.
* @expect 1. The handshake is successful.
* 2. Server retransmit the last flight.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC002()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    tlsConfig->isSupportSessionTicket = false;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    uint32_t sendFinishLen = 24;
    // construct finish message with DTLS header
    uint8_t sendfinish[24] = {0x14, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
                              0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    ASSERT_EQ(REC_Write(clientTlsCtx, REC_TYPE_HANDSHAKE, sendfinish, sendFinishLen), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);

    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(serverTlsCtx, readBuf, READ_BUF_SIZE, &readLen), HITLS_REC_NORMAL_IO_BUSY);

    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    // the content of the buffer should be a CCS message
    ASSERT_EQ(sndLen, 14);
    uint8_t target[] = {0x14, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x05, 0x00, 0x01, 0x01};
    ASSERT_TRUE(memcmp(sndBuf, target, 14) == 0);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

STUB_DEFINE_RET1(int32_t, BSL_SAL_SysTimeGet, BSL_TIME *);
int32_t STUB_BSL_SAL_SysTimeGet(BSL_TIME *sysTime)
{
    int32_t ret = SAL_TIME_SysTimeGet(sysTime);
    if (ret == BSL_SUCCESS) {
        sysTime->year += 1;
    }
    return ret;
}
/* @
* @test UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC003
* @spec -
* @title Testing the behavior of server when receiving client's finish after handshake after 2msl
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server and do handshake. Expected result 1.
* 2. After handshake, clientg send finish to server after 2msl. Expected result 2.
* @expect 1. The handshake is successful.
* 2. Server ignore the finish message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC003()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    tlsConfig->isSupportSessionTicket = false;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    uint32_t sendFinishLen = 24;
    // construct finish message with DTLS header
    uint8_t sendfinish[24] = {0x14, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
                              0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    ASSERT_EQ(REC_Write(clientTlsCtx, REC_TYPE_HANDSHAKE, sendfinish, sendFinishLen), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);

    STUB_REPLACE(BSL_SAL_SysTimeGet, STUB_BSL_SAL_SysTimeGet);
    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(serverTlsCtx, readBuf, READ_BUF_SIZE, &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    RecRetransmitList *retransmitList = &serverTlsCtx->recCtx->retransmitList;
    ASSERT_TRUE(LIST_IS_EMPTY(&retransmitList->head) == true);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    STUB_RESTORE(BSL_SAL_SysTimeGet);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC004
* @spec -
* @title Testing the behavior of server when receiving client's finish after handshake after 2msl
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server and do handshake. Expected result 1.
* 2. After handshake, server try to read a message after 2msl. Expected result 2.
* @expect 1. The handshake is successful.
* 2. The server's retransmission list should be cleared.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC004()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    tlsConfig->isSupportSessionTicket = false;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    STUB_REPLACE(BSL_SAL_SysTimeGet, STUB_BSL_SAL_SysTimeGet);
    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(serverTlsCtx, readBuf, READ_BUF_SIZE, &readLen), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    RecRetransmitList *retransmitList = &serverTlsCtx->recCtx->retransmitList;
    ASSERT_TRUE(LIST_IS_EMPTY(&retransmitList->head) == true);
EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    STUB_RESTORE(BSL_SAL_SysTimeGet);
}
/* END_CASE */

STUB_DEFINE_RET4(int32_t, REC_Write, TLS_Ctx *, REC_Type, const uint8_t *, uint32_t);

int32_t STUB_REC_Write001(TLS_Ctx *ctx, REC_Type recordType, const uint8_t *data, uint32_t num)
{
    (void)ctx;
    (void)recordType;
    (void)data;
    (void)num;
    static int32_t count = 0;
    if (count == 1) {
        count++;
        return HITLS_REC_NORMAL_IO_BUSY;
    }
    count++;

    return 0;
}

static uint32_t DtlsTimerCallBack(HITLS_Ctx *ctx, uint32_t us)
{
    (void)ctx;
    (void)us;
    return 10000000; // timeout value is 1 second.
}

// When constructing the client to retransmit the message for the voyage "ckx-ccs-finish", it failed before
// retransmitting the CCS, and then retransmitted the message for this voyage again. The expected result is successful
// link establishment.
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC010()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    HITLS_SetDtlsTimerCb(server->ssl, DtlsTimerCallBack);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    // ckx-ccs-finish
    ASSERT_TRUE(FRAME_CreateConnection(client, server, false, TRY_SEND_FINISH) == HITLS_SUCCESS);
    sleep(1);
    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(client->io);

    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    bool isRecWriteStubbed = false;
    STUB_REPLACE(REC_Write, STUB_REC_Write001);
    isRecWriteStubbed = true;
    ASSERT_EQ(HITLS_Connect(clientTlsCtx), HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_EQ(clientTlsCtx->hsCtx->state, TRY_RECV_FINISH);
    ioUserData->sndMsg.len = 0;

    ASSERT_EQ(HITLS_Connect(clientTlsCtx), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(clientTlsCtx->hsCtx->state, TRY_RECV_FINISH);
    ioUserData->sndMsg.len = 0;
    STUB_RESTORE(REC_Write);
    isRecWriteStubbed = false;

    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);

    uint8_t writeData[] = {"abcd1234"};
    uint32_t writeLen = strlen("abcd1234");
    uint8_t readData[MAX_RECORD_LENTH] = {0};
    uint32_t readLen = MAX_RECORD_LENTH;
    uint32_t sendNum;
    ASSERT_EQ(HITLS_Write(client->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_Read(server->ssl, readData, MAX_RECORD_LENTH, &readLen), HITLS_SUCCESS);
    ASSERT_EQ(readLen, writeLen);
    ASSERT_EQ(memcmp(writeData, readData, readLen), 0);

EXIT:
    if (isRecWriteStubbed) {
        STUB_RESTORE(REC_Write);
    }
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC011
* @spec -
* @title Testing the behavior of server when the handshake flight timer has expired but the 2MSL timer
*        is still active, and the client sends its finish to server after handshake
* @precon nan
* @brief 1. Use the default configuration items to configure the client and server and do handshake. Expected result 1.
* 2. Expire the server's handshake flight timer while the 2MSL timer is still active. Expected result 2.
* 3. After handshake, client send finish to server. Expected result 3.
* @expect 1. The handshake is successful.
* 2. The server's flight timer is expired and the 2MSL timer is active.
* 3. Whether the finish message is accepted is governed by the 2MSL timer instead of the flight timer:
*    the server accepts the finish message, keeps its last flight queued, and retransmits the last flight.
*    The server goes back to the handshaking state (TRY_RECV_FINISH) while re-sending the last flight,
*    and the client stays in the transporting state.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RETRANSMIT_TC011()
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    tlsConfig->isSupportRenegotiation = true;
    tlsConfig->isSupportSessionTicket = false;
    ASSERT_TRUE(tlsConfig != NULL);
    FRAME_LinkObj *client = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    FRAME_LinkObj *server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL);
    ASSERT_TRUE(server != NULL);
    HITLS_Ctx *clientTlsCtx = FRAME_GetTlsCtx(client);
    HITLS_Ctx *serverTlsCtx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT) == HITLS_SUCCESS);
    ASSERT_TRUE(serverTlsCtx->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(clientTlsCtx->state == CM_STATE_TRANSPORTING);

    RecRetransmitList *retransmitList = &serverTlsCtx->recCtx->retransmitList;
    ASSERT_TRUE(LIST_IS_EMPTY(&retransmitList->head) == false);
    ASSERT_TRUE(serverTlsCtx->isDtls2MslTimerActive == true);
    // Simulate the peer retransmitting long after the last flight was sent: the handshake flight timer
    // has expired while the 2MSL timer is still active.
    sleep(2);

    uint32_t sendFinishLen = 24;
    // construct finish message with DTLS header
    uint8_t sendfinish[24] = {0x14, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c,
                              0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01};
    ASSERT_EQ(REC_Write(clientTlsCtx, REC_TYPE_HANDSHAKE, sendfinish, sendFinishLen), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(client, server), HITLS_SUCCESS);

    uint8_t readBuf[READ_BUF_SIZE] = {0};
    uint32_t readLen = 0;
    ASSERT_EQ(HITLS_Read(serverTlsCtx, readBuf, READ_BUF_SIZE, &readLen), HITLS_REC_NORMAL_IO_BUSY);

    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(server->io);
    uint8_t *sndBuf = ioUserData->sndMsg.msg;
    uint32_t sndLen = ioUserData->sndMsg.len;
    // the content of the buffer should be a CCS message
    ASSERT_EQ(sndLen, 14);
    uint8_t target[] = {0x14, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x05, 0x00, 0x01, 0x01};
    ASSERT_TRUE(memcmp(sndBuf, target, 14) == 0);
    ASSERT_TRUE(serverTlsCtx->state == CM_STATE_HANDSHAKING);
    ASSERT_TRUE(serverTlsCtx->hsCtx->state == TRY_RECV_FINISH);
    ASSERT_TRUE(clientTlsCtx->state == CM_STATE_TRANSPORTING);

    /* The last flight must be kept queued so the server can keep retransmitting it. */
    ASSERT_TRUE(LIST_IS_EMPTY(&retransmitList->head) == false);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_RFC5246_CONSUME_HANDSHAKE_LENGTH_TC001
* @spec -
* @title ConsumeHandshakeMessage should validate length after reading header.
* @precon nan
* @brief
* 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. A DTLS connection is established between the client and server. Expected result 2.
* 3. After connection is established, send an unexpected handshake message with length exceeding 20k.
*    Expected result 3: The system should reject the message during length validation.
* @expect
* 1. The initialization is successful.
* 2. The connection is set up successfully.
* 3. The system validates the length and rejects the oversized handshake message.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RFC5246_CONSUME_HANDSHAKE_LENGTH_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = HS_STATE_BUTT;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl->state == CM_STATE_TRANSPORTING);
    ASSERT_TRUE(testInfo.client->ssl->state == CM_STATE_TRANSPORTING);

    uint8_t unKnownHsHeader[12];
    unKnownHsHeader[0] = 100;
    BSL_Uint24ToByte(20480, &unKnownHsHeader[1]);
    BSL_Uint24ToByte(20480, &unKnownHsHeader[9]);

    ASSERT_EQ(REC_Write(testInfo.server->ssl, REC_TYPE_HANDSHAKE, unKnownHsHeader, sizeof(unKnownHsHeader)), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(testInfo.server, testInfo.client), HITLS_SUCCESS);

    uint8_t data[1024] = {0};
    uint32_t dataSize = 0;
    /* The system should reject the message during length validation in ConsumeHandshakeMessage */
    int32_t ret = HITLS_Read(testInfo.client->ssl, data, sizeof(data), &dataSize);
    ASSERT_EQ(ret, HITLS_MSG_HANDLE_UNEXPECTED_MESSAGE);
    ALERT_Info alertInfo = { 0 };
    ALERT_GetInfo(testInfo.client->ssl, &alertInfo);
    ASSERT_EQ(alertInfo.description, ALERT_UNEXPECTED_MESSAGE);

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_REASS_CLEAR_TC001
* @spec -
* @title HS_DeInit should clear stale DTLS 1.2 reassembly messages.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 link and initialize the handshake context. Expected result 1.
* 2. Append a complete but future-sequence handshake message to the reassembly queue. Expected result 2.
* 3. Deinitialize the handshake context. Expected result 3.
* @expect
* 1. The initialization is successful.
* 2. The reassembly queue is not empty.
* 3. The reassembly queue remains allocated on the connection but has no stale node.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_REASS_CLEAR_TC001(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    FRAME_LinkObj *server = NULL;
    HITLS_Ctx *ctx = NULL;
    uint8_t rawMsg[DTLS_HS_MSG_HEADER_SIZE + 1u] = {0};
    HS_MsgInfo msgInfo = {0};

    ASSERT_TRUE(tlsConfig != NULL);
    server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);
    ctx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(ctx != NULL);
    ctx->negotiatedInfo.version = HITLS_VERSION_DTLS12;
    ASSERT_TRUE(ctx->reassMsg != NULL);
    ASSERT_EQ(HS_Init(ctx), HITLS_SUCCESS);
    ASSERT_TRUE(ctx->hsCtx != NULL);
    ASSERT_TRUE(HS_ReassQueueIsEmpty(ctx));

    msgInfo.type = CERTIFICATE;
    msgInfo.length = 1u;
    msgInfo.sequence = ctx->hsCtx->expectRecvSeq + 1u;
    msgInfo.fragmentOffset = 0u;
    msgInfo.fragmentLength = 1u;
    msgInfo.rawMsg = rawMsg;
    msgInfo.headerAndBodyLen = sizeof(rawMsg);
    rawMsg[0] = (uint8_t)msgInfo.type;
    BSL_Uint24ToByte(msgInfo.length, &rawMsg[DTLS_HS_MSGLEN_ADDR]);
    BSL_Uint16ToByte(msgInfo.sequence, &rawMsg[DTLS_HS_MSGSEQ_ADDR]);
    BSL_Uint24ToByte(msgInfo.fragmentOffset, &rawMsg[DTLS_HS_FRAGMENT_OFFSET_ADDR]);
    BSL_Uint24ToByte(msgInfo.fragmentLength, &rawMsg[DTLS_HS_FRAGMENT_LEN_ADDR]);
    rawMsg[DTLS_HS_MSG_HEADER_SIZE] = 0xAAu;

    ASSERT_EQ(HS_ReassAppend(ctx, &msgInfo), HITLS_SUCCESS);
    ASSERT_TRUE(!HS_ReassQueueIsEmpty(ctx));

    HS_DeInit(ctx);
    ASSERT_TRUE(ctx->hsCtx == NULL);
    ASSERT_TRUE(ctx->reassMsg != NULL);
    ASSERT_TRUE(HS_ReassQueueIsEmpty(ctx));

EXIT:
    if (ctx != NULL && ctx->hsCtx != NULL) {
        HS_DeInit(ctx);
    }
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(server);
}
/* END_CASE */

/* @
* @test UT_TLS_DTLS_CONSISTENCY_CLEAR_TIMER_TC001
* @spec -
* @title HITLS_Clear should clear stale DTLS timer state.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 link and set retransmission and 2MSL timer state on the context. Expected result 1.
* 2. Call HITLS_Clear. Expected result 2.
* 3. Query DTLS timeout state. Expected result 3.
* @expect
* 1. The initialization is successful.
* 2. The retransmission timer and 2MSL timer state are cleared.
* 3. The cleared context has no pending DTLS timeout action.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_CLEAR_TIMER_TC001(void)
{
    FRAME_Init();
    HITLS_Config *tlsConfig = HITLS_CFG_NewDTLS12Config();
    FRAME_LinkObj *server = NULL;
    HITLS_Ctx *ctx = NULL;
    uint64_t remainTimeOut = 1u;

    ASSERT_TRUE(tlsConfig != NULL);
    server = FRAME_CreateLink(tlsConfig, BSL_UIO_UDP);
    ASSERT_TRUE(server != NULL);
    ctx = FRAME_GetTlsCtx(server);
    ASSERT_TRUE(ctx != NULL);

    ctx->timeoutValue = 1000u;
    ctx->timeoutNum = 3u;
    ctx->deadline = (BSL_TIME){BSL_TIME_SYSTEM_EPOCH_YEAR, 1, 1, 0, 0, 0, 0, 1};
    ctx->dtls2MslDeadline = (BSL_TIME){BSL_TIME_SYSTEM_EPOCH_YEAR, 1, 1, 0, 0, 0, 0, 1};
    ctx->isDtls2MslTimerActive = true;

    ASSERT_EQ(HITLS_Clear(ctx), HITLS_SUCCESS);
    ASSERT_EQ(ctx->timeoutValue, 0u);
    ASSERT_EQ(ctx->timeoutNum, 0u);
    ASSERT_EQ(ctx->deadline.year, 0u);
    ASSERT_EQ(ctx->deadline.month, 0u);
    ASSERT_EQ(ctx->deadline.day, 0u);
    ASSERT_EQ(ctx->deadline.hour, 0u);
    ASSERT_EQ(ctx->deadline.minute, 0u);
    ASSERT_EQ(ctx->deadline.second, 0u);
    ASSERT_EQ(ctx->deadline.millSec, 0u);
    ASSERT_EQ(ctx->deadline.microSec, 0u);
    ASSERT_EQ(ctx->isDtls2MslTimerActive, false);
    ASSERT_EQ(ctx->dtls2MslDeadline.year, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.month, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.day, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.hour, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.minute, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.second, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.millSec, 0u);
    ASSERT_EQ(ctx->dtls2MslDeadline.microSec, 0u);
    ASSERT_EQ(HITLS_DtlsGetTimeout(ctx, &remainTimeOut), HITLS_MSG_HANDLE_ERR_WITHOUT_TIMEOUT_ACTION);
    ASSERT_EQ(remainTimeOut, 0u);

EXIT:
    HITLS_CFG_FreeConfig(tlsConfig);
    FRAME_FreeLink(server);
}
/* END_CASE */

static int32_t SendReassFragment(FRAME_LinkObj *server, FRAME_LinkObj *client, const uint8_t *msg,
    uint32_t offset, uint32_t len)
{
    uint8_t fragment[MAX_RECORD_LENTH] = {0};
    (void)memcpy(fragment, msg, DTLS_HS_MSG_HEADER_SIZE);
    BSL_Uint24ToByte(offset, &fragment[DTLS_HS_FRAGMENT_OFFSET_ADDR]);
    BSL_Uint24ToByte(len, &fragment[DTLS_HS_FRAGMENT_LEN_ADDR]);
    (void)memcpy(&fragment[DTLS_HS_MSG_HEADER_SIZE], &msg[DTLS_HS_MSG_HEADER_SIZE + offset], len);
    int32_t ret = REC_Write(server->ssl, REC_TYPE_HANDSHAKE, fragment, DTLS_HS_MSG_HEADER_SIZE + len);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    return FRAME_TrasferMsgBetweenLink(server, client);
}

/**
 * @brief Consume a complete ServerHello while retaining a future Certificate fragment.
 * @expect Only the consumed node is removed; the Certificate reassembles and the handshake succeeds.
 * @precon DTLS 1.2 or DTLCP over UDP.
 */
/* BEGIN_CASE */
void SDV_TLS_DTLS_REASS_CONSUME_TC001(int isDtlcp, int cacheCurrent)
{
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t serverHello[MAX_RECORD_LENTH] = {0};
    uint8_t certificate[MAX_RECORD_LENTH] = {0};
    uint32_t certRecordLen = 0;
    FRAME_Init();
    if (isDtlcp) {
#ifdef HITLS_TLS_PROTO_DTLCP11
        config = HITLS_CFG_NewDTLCPConfig();
        ASSERT_TRUE(config != NULL);
        client = FRAME_CreateTLCPLink(config, BSL_UIO_UDP, true);
        server = FRAME_CreateTLCPLink(config, BSL_UIO_UDP, false);
#else
        SKIP_TEST();
#endif
    } else {
        config = HITLS_CFG_NewDTLS12Config();
        ASSERT_TRUE(config != NULL);
        client = FRAME_CreateLink(config, BSL_UIO_UDP);
        server = FRAME_CreateLink(config, BSL_UIO_UDP);
    }
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetMtu(client->ssl, 16384), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMtu(server->ssl, 16384), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, TRY_RECV_SERVER_HELLO), HITLS_SUCCESS);
    FrameUioUserData *ioData = BSL_UIO_GetUserData(client->io);
    ASSERT_TRUE(ioData->recMsg.len > REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSG_HEADER_SIZE);
    (void)memcpy(serverHello, &ioData->recMsg.msg[REC_DTLS_RECORD_HEADER_LEN],
        ioData->recMsg.len - REC_DTLS_RECORD_HEADER_LEN);
    ioData->recMsg.len = 0;
    ASSERT_EQ(serverHello[0], SERVER_HELLO);
    uint32_t helloLen = BSL_ByteToUint24(&serverHello[DTLS_HS_MSGLEN_ADDR]);
    uint16_t sequence = BSL_ByteToUint16(&serverHello[DTLS_HS_MSGSEQ_ADDR]);
    ASSERT_EQ(BSL_ByteToUint24(&serverHello[DTLS_HS_FRAGMENT_LEN_ADDR]), helloLen);

    ASSERT_EQ(HITLS_Accept(server->ssl), HITLS_REC_NORMAL_IO_BUSY);
    ASSERT_EQ(FRAME_TransportSendMsg(server->io, certificate, sizeof(certificate), &certRecordLen), HITLS_SUCCESS);
    ASSERT_TRUE(certRecordLen > REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSG_HEADER_SIZE);
    uint8_t *certMsg = &certificate[REC_DTLS_RECORD_HEADER_LEN];
    ASSERT_EQ(certMsg[0], CERTIFICATE);
    uint32_t certLen = BSL_ByteToUint24(&certMsg[DTLS_HS_MSGLEN_ADDR]);
    ASSERT_EQ(BSL_ByteToUint24(&certMsg[DTLS_HS_FRAGMENT_LEN_ADDR]), certLen);
    ASSERT_EQ(BSL_ByteToUint16(&certMsg[DTLS_HS_MSGSEQ_ADDR]), sequence + 1);
    ASSERT_TRUE(HS_ReassQueueIsEmpty(client->ssl));

    if (cacheCurrent) {
        ASSERT_EQ(SendReassFragment(server, client, serverHello, 0, 1), HITLS_SUCCESS);
        ASSERT_EQ(HS_RecvMsgProcess(client->ssl), HITLS_SUCCESS);
        ASSERT_EQ(client->ssl->hsCtx->expectRecvSeq, sequence);
        ASSERT_TRUE(!HS_ReassQueueIsEmpty(client->ssl));
    }
    ASSERT_EQ(SendReassFragment(server, client, certMsg, 0, 1), HITLS_SUCCESS);
    ASSERT_EQ(HS_RecvMsgProcess(client->ssl), HITLS_SUCCESS);
    ListHead *futureHead = client->ssl->reassMsg->head.prev;
    HS_ReassQueue *future = BSL_LIST_ENTRY(futureHead, HS_ReassQueue, head);
    ASSERT_EQ(future->sequence, sequence + 1);

    ASSERT_EQ(SendReassFragment(server, client, serverHello, 0, helloLen), HITLS_SUCCESS);
    ASSERT_EQ(HS_RecvMsgProcess(client->ssl), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->hsCtx->state, TRY_RECV_CERTIFICATE);
    ASSERT_EQ(client->ssl->hsCtx->expectRecvSeq, sequence + 1);
    ASSERT_TRUE(client->ssl->reassMsg->head.next == futureHead);
    ASSERT_TRUE(client->ssl->reassMsg->head.prev == futureHead);
    ASSERT_TRUE(!future->isReassComplete);
    ASSERT_EQ(future->reassBitMap[0], 1);

    ASSERT_EQ(SendReassFragment(server, client, certMsg, 1, certLen - 1), HITLS_SUCCESS);
    ASSERT_EQ(HS_RecvMsgProcess(client->ssl), HITLS_SUCCESS);
    ASSERT_EQ(HS_RecvMsgProcess(client->ssl), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->hsCtx->expectRecvSeq, sequence + 2);
    ASSERT_TRUE(HS_ReassQueueIsEmpty(client->ssl));
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_TRUE(isDtlcp ? TestIsErrStackNotEmpty() : TestIsErrStackEmpty());

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(config);
}
/* END_CASE */

/** @
* @test UT_TLS_DTLS_CONSISTENCY_RECV_FUTURE_EPOCH_APP_MSG_TC001
* @spec -
* @title After the DTLS1.2 connection is established, an application message of the next epoch is received and cached.
* @precon nan
* @brief
* 1. Use the default configuration items to configure the client and server. Expected result 1.
* 2. A DTLS connection is established between the client and server, and the read epoch of the server is 1. Expected result 2.
* 3. Construct an epoch 2 application record and send it to the server. Expected result 3.
* 4. The server invokes HITLS_Read. Expected result 4.
* @expect
* 1. The initialization is successful.
* 2. The connection is set up successfully and the server enters the CM_STATE_TRANSPORTING state.
* 3. The record is cached in the unprocessed message list instead of being decrypted.
* 4. HITLS_Read returns HITLS_REC_NORMAL_RECV_BUF_EMPTY so that the user reads again.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void UT_TLS_DTLS_CONSISTENCY_RECV_FUTURE_EPOCH_APP_MSG_TC001(void)
{
    HandshakeTestInfo testInfo = {0};
    testInfo.state = HS_STATE_BUTT;
    testInfo.isClient = false;
    testInfo.emsMode = HITLS_EMS_MODE_FORCE;
    ASSERT_TRUE(DefaultCfgStatusParkWithSuite(&testInfo, BSL_UIO_UDP) == HITLS_SUCCESS);
    ASSERT_TRUE(testInfo.server->ssl != NULL);
    ASSERT_EQ(testInfo.server->ssl->state, CM_STATE_TRANSPORTING);

    RecCtx *recCtx = (RecCtx *)testInfo.server->ssl->recCtx;
    ASSERT_EQ(recCtx->readEpoch, 1);

    /* Construct a DTLS1.2 record: type = app, epoch = 2, seq = 0. */
    uint8_t recordBody[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04,
                            0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C};
    uint8_t record[REC_DTLS_RECORD_HEADER_LEN + sizeof(recordBody)] = {0};
    record[0] = REC_TYPE_APP;
    BSL_Uint16ToByte(HITLS_VERSION_DTLS12, &record[1]);
    BSL_Uint16ToByte(2, &record[REC_DTLS_RECORD_EPOCH_OFFSET]);
    BSL_Uint16ToByte(sizeof(recordBody), &record[REC_DTLS_RECORD_LENGTH_OFFSET]);
    (void)memcpy(&record[REC_DTLS_RECORD_HEADER_LEN], recordBody, sizeof(recordBody));

    FrameUioUserData *ioUserData = BSL_UIO_GetUserData(testInfo.server->io);
    ioUserData->recMsg.len = 0;
    ASSERT_TRUE(FRAME_TransportRecMsg(testInfo.server->io, record, sizeof(record)) == HITLS_SUCCESS);

    uint8_t data[1024] = {0};
    uint32_t dataSize = 0;
    ASSERT_EQ(HITLS_Read(testInfo.server->ssl, data, sizeof(data), &dataSize), HITLS_REC_NORMAL_RECV_BUF_EMPTY);
    ASSERT_EQ(dataSize, 0);
    /* The record is cached and will be processed after the read epoch advances to 2. */
    ASSERT_EQ(recCtx->UnprocessedMsgList.count, 1);
    ASSERT_EQ(REC_EPOCH_GET(BSL_LIST_ENTRY(recCtx->UnprocessedMsgList.head.next, UnprocessedMsg, head)->hdr.epochSeq),
        2);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    HITLS_CFG_FreeConfig(testInfo.config);
    FRAME_FreeLink(testInfo.client);
    FRAME_FreeLink(testInfo.server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/* Drive the DTLS 1.2 server past the initial ClientHello until it emits HelloVerifyRequest, and capture
 * the handshake message bytes of that ClientHello. */
static int32_t DriveServerToHvr(FRAME_LinkObj *client, FRAME_LinkObj *server, uint8_t *chMsg, uint32_t *chMsgLen)
{
    for (uint32_t guard = 0; guard < 4; guard++) {
        (void)HITLS_Connect(client->ssl);
        FrameUioUserData *clientIo = BSL_UIO_GetUserData(client->io);
        if (clientIo->sndMsg.len == 0) {
            continue;
        }
        if (clientIo->sndMsg.len <= REC_DTLS_RECORD_HEADER_LEN) {
            return HITLS_INTERNAL_EXCEPTION;
        }
        (void)memcpy(chMsg, &clientIo->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN],
            clientIo->sndMsg.len - REC_DTLS_RECORD_HEADER_LEN);
        *chMsgLen = clientIo->sndMsg.len - REC_DTLS_RECORD_HEADER_LEN;
        int32_t ret = FRAME_TrasferMsgBetweenLink(client, server);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
        (void)HITLS_Accept(server->ssl);
        FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
        if (serverIo->sndMsg.len != 0) {
            return HITLS_SUCCESS;
        }
    }
    return HITLS_INTERNAL_EXCEPTION;
}

/** @
* @test SDV_TLS_DTLS12_DUP_LAST_CH_FRAGMENT_TC001
* @spec -
* @title A duplicate of the last initial ClientHello fragment received after HelloVerifyRequest must not block the
*        handshake.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 client and server with cookie exchange enabled. The server consumes the initial
*    ClientHello and sends HelloVerifyRequest. Expected result 1.
* 2. Deliver the last fragment of the consumed ClientHello a second time to the server. Expected result 2.
* 3. Let the client receive the HelloVerifyRequest and finish the handshake. Expected result 3.
* @expect
* 1. The server sends HelloVerifyRequest and stays in TRY_RECV_CLIENT_HELLO with expectRecvSeq 1.
* 2. The duplicate fragment cannot complete the ClientHello, so expectRecvSeq stays 1 and the server keeps
*    waiting for the cookie-carrying ClientHello instead of restarting the consumed one.
* 3. The handshake completes successfully on both sides.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_DUP_LAST_CH_FRAGMENT_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t chMsg[MAX_RECORD_LENTH] = {0};
    uint32_t chMsgLen = 0;

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);

    /* 1. The server consumes the initial ClientHello and emits HelloVerifyRequest. */
    ASSERT_EQ(DriveServerToHvr(client, server, chMsg, &chMsgLen), HITLS_SUCCESS);
    ASSERT_TRUE(server->ssl->hsCtx != NULL);
    ASSERT_EQ(server->ssl->hsCtx->state, TRY_RECV_CLIENT_HELLO);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 1u);
    uint32_t chBodyLen = BSL_ByteToUint24(&chMsg[DTLS_HS_MSGLEN_ADDR]);
    ASSERT_EQ(chMsgLen, DTLS_HS_MSG_HEADER_SIZE + chBodyLen);
    uint32_t headFragLen = chBodyLen / 2;
    ASSERT_TRUE(headFragLen > 0u && headFragLen < chBodyLen);

    /* 2. The last ClientHello fragment arrives a second time after HelloVerifyRequest has been sent. */
    ASSERT_EQ(SendReassFragment(client, server, chMsg, headFragLen, chBodyLen - headFragLen), HITLS_SUCCESS);
    (void)HITLS_Accept(server->ssl);

    /* The duplicate fragment must not restart the consumed initial ClientHello. */
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 1u);

    /* 3. The client answers the HelloVerifyRequest and the handshake completes. */
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/** @
* @test SDV_TLS_DTLS12_RETRANSMIT_FRAGMENTED_CH_TC001
* @spec -
* @title A fragmented retransmission of the initial ClientHello with a lost HelloVerifyRequest is reassembled and
*        answered with a new HelloVerifyRequest.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 client and server with cookie exchange enabled. The server consumes the initial
*    ClientHello and sends HelloVerifyRequest, which is lost. Expected result 1.
* 2. The client retransmits the initial ClientHello as two fragments. Expected result 2.
* 3. Let the client receive the new HelloVerifyRequest and finish the handshake. Expected result 3.
* @expect
* 1. The server stays in TRY_RECV_CLIENT_HELLO with expectRecvSeq 1.
* 2. A partial retransmission neither resets expectRecvSeq nor triggers a response; once the retransmitted
*    fragments form a complete ClientHello, the server restarts the sequence and sends a new HelloVerifyRequest.
* 3. The handshake completes successfully on both sides.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_RETRANSMIT_FRAGMENTED_CH_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t chMsg[MAX_RECORD_LENTH] = {0};
    uint32_t chMsgLen = 0;

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);

    /* 1. The server consumes the initial ClientHello and emits HelloVerifyRequest, which is lost. */
    ASSERT_EQ(DriveServerToHvr(client, server, chMsg, &chMsgLen), HITLS_SUCCESS);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 1u);
    uint32_t chBodyLen = BSL_ByteToUint24(&chMsg[DTLS_HS_MSGLEN_ADDR]);
    ASSERT_EQ(chMsgLen, DTLS_HS_MSG_HEADER_SIZE + chBodyLen);
    uint32_t headFragLen = chBodyLen / 2;
    ASSERT_TRUE(headFragLen > 0u && headFragLen < chBodyLen);
    FrameUioUserData *serverIo = BSL_UIO_GetUserData(server->io);
    serverIo->sndMsg.len = 0;

    /* 2. The client retransmits the initial ClientHello as two fragments. */
    ASSERT_EQ(SendReassFragment(client, server, chMsg, 0, headFragLen), HITLS_SUCCESS);
    (void)HITLS_Accept(server->ssl);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 1u);
    ASSERT_TRUE(serverIo->sndMsg.len == 0);
    ASSERT_EQ(SendReassFragment(client, server, chMsg, headFragLen, chBodyLen - headFragLen), HITLS_SUCCESS);
    (void)HITLS_Accept(server->ssl);

    /* The complete retransmitted ClientHello restarts the sequence and triggers a new HelloVerifyRequest. */
    ASSERT_TRUE(serverIo->sndMsg.len != 0);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 1u);

    /* 3. The client answers the new HelloVerifyRequest and the handshake completes. */
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);

EXIT:
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

static uint32_t g_multiRoundCheckCount = 0;
static uint32_t g_multiRoundInvalidRounds = 2u;
static int32_t STUB_MultiRoundCheckCookie(TLS_Ctx *ctx, const ClientHelloMsg *clientHello, bool *isCookieValid)
{
    (void)ctx;
    (void)clientHello;
    g_multiRoundCheckCount++;
    /* The first g_multiRoundInvalidRounds ClientHellos are rejected to force cookie rounds. */
    *isCookieValid = (g_multiRoundCheckCount > g_multiRoundInvalidRounds);
    return HITLS_SUCCESS;
}

static uint32_t CountReassNodes(const HITLS_Ctx *ssl)
{
    uint32_t count = 0;
    if (ssl->reassMsg == NULL) {
        return 0;
    }
    ListHead *node = ssl->reassMsg->head.next;
    while (node != &ssl->reassMsg->head) {
        count++;
        node = node->next;
    }
    return count;
}

/** @
* @test SDV_TLS_DTLS12_MULTI_ROUND_DUP_CH_FRAGMENT_TC001
* @spec -
* @title A duplicate fragment of the ClientHello consumed by a later cookie exchange round must not block the
*        handshake.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 client and server with cookie exchange enabled. Stub the cookie check so the first two
*    ClientHellos are rejected, forcing two HelloVerifyRequest rounds. Expected result 1.
* 2. Deliver the last fragment of the second-round ClientHello a second time to the server. Expected result 2.
* 3. Let the client receive the second HelloVerifyRequest and finish the handshake. Expected result 3.
* @expect
* 1. After two rounds the server is in TRY_RECV_CLIENT_HELLO with expectRecvSeq 2.
* 2. The duplicate fragment of the round-two ClientHello cannot complete the message, so expectRecvSeq stays 2
*    and the server keeps waiting for the next cookie-carrying ClientHello instead of restarting the sequence.
* 3. The stale reassembly node is dropped when the cookie exchange completes and the handshake completes
*    successfully on both sides.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_MULTI_ROUND_DUP_CH_FRAGMENT_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t chMsg1[MAX_RECORD_LENTH] = {0};
    uint32_t chMsg1Len = 0;
    uint8_t chMsg2[MAX_RECORD_LENTH] = {0};
    uint32_t chMsg2Len = 0;

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);
    g_multiRoundCheckCount = 0;
    STUB_REPLACE(HS_CheckCookie, STUB_MultiRoundCheckCookie);

    /* 1. Round one: the server consumes the first ClientHello and emits HelloVerifyRequest. */
    ASSERT_EQ(DriveServerToHvr(client, server, chMsg1, &chMsg1Len), HITLS_SUCCESS);
    (void)chMsg1Len;
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    /* Round two: the client answers with a cookie-carrying ClientHello which is rejected again. */
    ASSERT_EQ(DriveServerToHvr(client, server, chMsg2, &chMsg2Len), HITLS_SUCCESS);
    ASSERT_TRUE(server->ssl->hsCtx != NULL);
    ASSERT_EQ(server->ssl->hsCtx->state, TRY_RECV_CLIENT_HELLO);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 2u);
    uint32_t chBodyLen = BSL_ByteToUint24(&chMsg2[DTLS_HS_MSGLEN_ADDR]);
    ASSERT_EQ(chMsg2Len, DTLS_HS_MSG_HEADER_SIZE + chBodyLen);
    uint32_t headFragLen = chBodyLen / 2;
    ASSERT_TRUE(headFragLen > 0u && headFragLen < chBodyLen);

    /* 2. The last fragment of the round-two ClientHello arrives a second time. */
    ASSERT_EQ(SendReassFragment(client, server, chMsg2, headFragLen, chBodyLen - headFragLen), HITLS_SUCCESS);
    (void)HITLS_Accept(server->ssl);
    ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, 2u);
    ASSERT_TRUE(!HS_ReassQueueIsEmpty(server->ssl));

    /* 3. The client answers the second HelloVerifyRequest and the handshake completes. */
    ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);

EXIT:
    STUB_RESTORE(HS_CheckCookie);
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

/** @
* @test SDV_TLS_DTLS12_MULTI_ROUND_REASS_PRUNE_TC001
* @spec -
* @title Consuming a ClientHello prunes the stale reassembly nodes left by earlier cookie exchange rounds.
* @precon nan
* @brief
* 1. Create a DTLS 1.2 client and server with cookie exchange enabled. Stub the cookie check so the
*    first three ClientHellos are rejected, forcing three HelloVerifyRequest rounds. Expected result 1.
* 2. In each round, deliver an incomplete fragment of the ClientHello consumed by that round. Expected
*    result 2.
* 3. Let the fourth ClientHello validate the cookie and finish the handshake. Expected result 3.
* @expect
* 1. Each round advances expectRecvSeq without completing the retransmission.
* 2. The reassembly queue never holds more than one stale node: consuming each ClientHello removes the
*    nodes of the earlier rounds instead of accumulating them.
* 3. The handshake completes successfully on both sides.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_MULTI_ROUND_REASS_PRUNE_TC001(void)
{
    FRAME_Init();
    HITLS_Config *config = NULL;
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint8_t chMsg[MAX_RECORD_LENTH] = {0};
    uint32_t chMsgLen = 0;

    config = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(config != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(config, true), HITLS_SUCCESS);
    client = FRAME_CreateLink(config, BSL_UIO_UDP);
    server = FRAME_CreateLink(config, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);
    g_multiRoundCheckCount = 0;
    g_multiRoundInvalidRounds = 3u;
    STUB_REPLACE(HS_CheckCookie, STUB_MultiRoundCheckCookie);

    /* 1./2. Three rejected rounds; each round leaves one incomplete retransmission node. */
    for (uint32_t round = 0; round < 3; round++) {
        ASSERT_EQ(DriveServerToHvr(client, server, chMsg, &chMsgLen), HITLS_SUCCESS);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
        uint32_t chBodyLen = BSL_ByteToUint24(&chMsg[DTLS_HS_MSGLEN_ADDR]);
        uint32_t headFragLen = chBodyLen / 2;
        ASSERT_EQ(SendReassFragment(client, server, chMsg, headFragLen, chBodyLen - headFragLen), HITLS_SUCCESS);
        (void)HITLS_Accept(server->ssl);
        /* The fragment cannot complete the ClientHello, so the round must not restart the sequence. */
        ASSERT_EQ(server->ssl->hsCtx->expectRecvSeq, round + 1u);
        /* Consuming the next ClientHello prunes the earlier rounds' nodes: no accumulation. */
        ASSERT_EQ(CountReassNodes(server->ssl), 1u);
    }

    /* 3. The fourth ClientHello carries a valid cookie and the handshake completes. */
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);
    ASSERT_EQ(client->ssl->state, CM_STATE_TRANSPORTING);
    ASSERT_EQ(server->ssl->state, CM_STATE_TRANSPORTING);

EXIT:
    STUB_RESTORE(HS_CheckCookie);
    HITLS_CFG_FreeConfig(config);
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    FRAME_DeRegCryptMethod();
}
/* END_CASE */

enum {
    HVR_DEFAULT_CONFIG,
    HVR_SET_DTLS12,
    HVR_FORBID_DTLCP = DTLCP11_VERSION_BIT,
    HVR_FORBID_DTLS13 = DTLS13_VERSION_BIT,
    HVR_FORBID_DTLS = DTLS_VERSION_MASK,
};

#ifdef HITLS_TLS_PROTO_DTLS13
#define HVR_MIXED_RECORD_VERSION HITLS_VERSION_DTLS12
#define HVR_DISABLED_DTLCP_RECORD_VERSION 0 /* Rejected before cookie exchange. */
#else
#define HVR_MIXED_RECORD_VERSION HITLS_VERSION_DTLS10
#define HVR_DISABLED_DTLCP_RECORD_VERSION HITLS_VERSION_DTLS10
#endif

static HITLS_Config *NewHvrConfig(int version)
{
    switch (version) {
        case 0:
            return HITLS_CFG_NewDTLSConfig();
        case HITLS_VERSION_DTLS12:
            return HITLS_CFG_NewDTLS12Config();
#ifdef HITLS_TLS_PROTO_DTLCP11
        case HITLS_VERSION_TLCP_DTLCP11:
            return HITLS_CFG_NewDTLCPConfig();
#endif
        default:
            return NULL;
    }
}

/** @
 * @test SDV_TLS_DTLS_HVR_VERSION_TC001
 * @precon UDP with cookie exchange enabled.
 * @brief Check the ClientHello, the server's first response and the handshake result.
 * @expect The HVR uses the expected wire versions and incompatible peers receive a protocol_version alert.
 @ */
/* BEGIN_CASE */
void SDV_TLS_DTLS_HVR_VERSION_TC001(int clientVersion, int serverVersion, int restriction,
    int recordVersion, int hvrVersion, int expectedResult)
{
#ifndef HITLS_TLS_PROTO_DTLS13
    if (restriction == HVR_SET_DTLS12) {
        SKIP_TEST(); /* The mixed config already has a DTLS 1.2 maximum. */
    }
#endif
#ifndef HITLS_TLS_PROTO_DTLCP11
    if (clientVersion == HITLS_VERSION_TLCP_DTLCP11 || serverVersion == HITLS_VERSION_TLCP_DTLCP11 ||
        restriction == HVR_FORBID_DTLS) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_TLS_CONFIG_VERSION
    if (restriction != HVR_DEFAULT_CONFIG) {
        SKIP_TEST();
    }
#endif
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    HITLS_Config *clientConfig = NewHvrConfig(clientVersion);
    HITLS_Config *serverConfig = NewHvrConfig(serverVersion);
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetDtlsCookieExchangeSupport(serverConfig, true), HITLS_SUCCESS);
#ifdef HITLS_TLS_CONFIG_VERSION
    if (restriction == HVR_SET_DTLS12) {
        ASSERT_EQ(HITLS_CFG_SetVersion(serverConfig, HITLS_VERSION_DTLS12, HITLS_VERSION_DTLS12), HITLS_SUCCESS);
    } else if (restriction != HVR_DEFAULT_CONFIG) {
        ASSERT_EQ(HITLS_CFG_SetVersionForbid(serverConfig, (uint32_t)restriction), HITLS_SUCCESS);
    }
#endif
#ifdef HITLS_TLS_PROTO_DTLCP11
    if (clientVersion == HITLS_VERSION_TLCP_DTLCP11) {
        client = FRAME_CreateTLCPLink(clientConfig, BSL_UIO_UDP, true);
        server = FRAME_CreateTLCPLink(serverConfig, BSL_UIO_UDP, false);
    } else
#endif
    {
        client = FRAME_CreateLink(clientConfig, BSL_UIO_UDP);
        server = FRAME_CreateLink(serverConfig, BSL_UIO_UDP);
    }
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(HITLS_SetMtu(client->ssl, 16384), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_SetMtu(server->ssl, 16384), HITLS_SUCCESS);
    ASSERT_EQ(FRAME_CreateConnection(client, server, false, TRY_RECV_CLIENT_HELLO), HITLS_SUCCESS);

    FrameUioUserData *io = BSL_UIO_GetUserData(server->io);
    uint32_t bodyOffset = REC_DTLS_RECORD_HEADER_LEN + DTLS_HS_MSG_HEADER_SIZE;
    uint16_t offeredVersion = clientVersion == 0 ? HITLS_VERSION_DTLS12 : (uint16_t)clientVersion;
    ASSERT_TRUE(io->recMsg.len >= bodyOffset + sizeof(uint16_t));
    ASSERT_EQ(io->recMsg.msg[REC_DTLS_RECORD_HEADER_LEN], CLIENT_HELLO);
    ASSERT_EQ(BSL_ByteToUint16(&io->recMsg.msg[bodyOffset]), offeredVersion);

    int32_t ret = HITLS_Accept(server->ssl);
    ASSERT_EQ(server->ssl->negotiatedInfo.clientVersion, offeredVersion);
    if (recordVersion != 0) {
        ASSERT_TRUE(ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY);
        ASSERT_TRUE(io->sndMsg.len >= bodyOffset + sizeof(uint16_t));
        ASSERT_EQ(io->sndMsg.msg[0], REC_TYPE_HANDSHAKE);
        ASSERT_EQ(io->sndMsg.msg[REC_DTLS_RECORD_HEADER_LEN], HELLO_VERIFY_REQUEST);
        ASSERT_EQ(server->ssl->negotiatedInfo.version, 0);
        ASSERT_EQ(BSL_ByteToUint16(&io->sndMsg.msg[1]), recordVersion);
        ASSERT_EQ(BSL_ByteToUint16(&io->sndMsg.msg[bodyOffset]), hvrVersion);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(server, client), HITLS_SUCCESS);
        ret = FRAME_CreateConnection(client, server, true, HS_STATE_BUTT);
    } else {
        ASSERT_TRUE(io->sndMsg.len >= REC_DTLS_RECORD_HEADER_LEN + 2);
        ASSERT_EQ(io->sndMsg.msg[0], REC_TYPE_ALERT);
    }
    ASSERT_EQ(ret, expectedResult);
    if (expectedResult == HITLS_SUCCESS) {
        ASSERT_EQ(client->ssl->negotiatedInfo.version, offeredVersion);
        ASSERT_EQ(server->ssl->negotiatedInfo.version, offeredVersion);
    } else {
        ALERT_Info alert = {0};
        ALERT_GetInfo(server->ssl, &alert);
        ASSERT_EQ(alert.flag, ALERT_FLAG_SEND);
        ASSERT_EQ(alert.level, ALERT_LEVEL_FATAL);
        ASSERT_EQ(alert.description, ALERT_PROTOCOL_VERSION);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
}
/* END_CASE */

#define PSK_CCM_EXPLICIT_NONCE_LEN 8u

/* @
* @test SDV_TLS_DTLS12_PSK_CCM_CIPHER_SUITE_TC001
* @spec RFC 6655
* @title DTLS 1.2 handshake and data transfer with a PSK AES-CCM cipher suite.
* @precon nan
* @brief
* 1. Configure only the given PSK AES-CCM cipher suite and the PSK callbacks, without certificates. Expected result 1.
* 2. Establish a DTLS 1.2 connection between the client and server. Expected result 2.
* 3. Send application data in both directions. Expected result 3.
* @expect
* 1. The cipher suite is accepted.
* 2. The handshake succeeds and both ends negotiate the configured cipher suite.
* 3. The data is received correctly. Each record carries an 8-byte explicit nonce and a tag of the expected length.
* @prior Level 1
* @auto TRUE
@ */
/* BEGIN_CASE */
void SDV_TLS_DTLS12_PSK_CCM_CIPHER_SUITE_TC001(int cipherSuite, int cipherAlg, int tagLen)
{
#ifndef HITLS_TLS_FEATURE_PSK
    (void)cipherSuite;
    (void)cipherAlg;
    (void)tagLen;
    SKIP_TEST();
#else
#ifndef HITLS_TLS_SUITE_PSK_WITH_AES_256_CCM
    if (cipherSuite == HITLS_PSK_WITH_AES_256_CCM) {
        SKIP_TEST();
    }
#endif
#ifndef HITLS_TLS_SUITE_PSK_WITH_AES_128_CCM_8
    if (cipherSuite == HITLS_PSK_WITH_AES_128_CCM_8) {
        SKIP_TEST();
    }
#endif
    FRAME_Init();
    FRAME_LinkObj *client = NULL;
    FRAME_LinkObj *server = NULL;
    uint16_t cipherSuites[] = {(uint16_t)cipherSuite};
    HITLS_Config *clientConfig = HITLS_CFG_NewDTLS12Config();
    HITLS_Config *serverConfig = HITLS_CFG_NewDTLS12Config();
    ASSERT_TRUE(clientConfig != NULL && serverConfig != NULL);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(clientConfig, cipherSuites, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetCipherSuites(serverConfig, cipherSuites, 1), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPskClientCallback(clientConfig, ExampleClientCb), HITLS_SUCCESS);
    ASSERT_EQ(HITLS_CFG_SetPskServerCallback(serverConfig, ExampleServerCb), HITLS_SUCCESS);

    client = FRAME_CreateLinkEx(clientConfig, BSL_UIO_UDP);
    server = FRAME_CreateLinkEx(serverConfig, BSL_UIO_UDP);
    ASSERT_TRUE(client != NULL && server != NULL);
    ASSERT_EQ(FRAME_CreateConnection(client, server, true, HS_STATE_BUTT), HITLS_SUCCESS);

    FRAME_LinkObj *links[] = {client, server};
    for (uint32_t i = 0; i < 2; i++) {
        const CipherSuiteInfo *cipher = &links[i]->ssl->negotiatedInfo.cipherSuiteInfo;
        ASSERT_EQ(cipher->cipherSuite, cipherSuite);
        ASSERT_EQ(cipher->cipherAlg, cipherAlg);
        ASSERT_EQ(cipher->kxAlg, HITLS_KEY_EXCH_PSK);
        ASSERT_EQ(cipher->authAlg, HITLS_AUTH_PSK);
    }

    uint8_t writeData[] = "psk ccm application data";
    uint32_t writeLen = sizeof(writeData);
    for (uint32_t i = 0; i < 2; i++) {
        FRAME_LinkObj *sender = links[i];
        FRAME_LinkObj *receiver = links[1 - i];
        FrameUioUserData *io = BSL_UIO_GetUserData(sender->io);
        uint8_t readData[sizeof(writeData)] = {0};
        uint32_t readLen = 0;
        uint32_t sendNum = 0;
        ASSERT_EQ(io->sndMsg.len, 0);
        ASSERT_EQ(HITLS_Write(sender->ssl, writeData, writeLen, &sendNum), HITLS_SUCCESS);
        ASSERT_EQ(sendNum, writeLen);
        ASSERT_EQ(io->sndMsg.msg[0], REC_TYPE_APP);
        ASSERT_EQ(io->sndMsg.len, REC_DTLS_RECORD_HEADER_LEN + PSK_CCM_EXPLICIT_NONCE_LEN + writeLen + tagLen);
        ASSERT_EQ(FRAME_TrasferMsgBetweenLink(sender, receiver), HITLS_SUCCESS);
        ASSERT_EQ(HITLS_Read(receiver->ssl, readData, sizeof(readData), &readLen), HITLS_SUCCESS);
        ASSERT_EQ(readLen, writeLen);
        ASSERT_EQ(memcmp(writeData, readData, readLen), 0);
    }

EXIT:
    FRAME_FreeLink(client);
    FRAME_FreeLink(server);
    HITLS_CFG_FreeConfig(clientConfig);
    HITLS_CFG_FreeConfig(serverConfig);
#endif
}
/* END_CASE */
