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
#include <string.h>
#include "hitls_build.h"
#include "bsl_log_internal.h"
#include "bsl_err_internal.h"
#include "bsl_bytes.h"
#include "crypt.h"
#ifdef HITLS_TLS_SUITE_CIPHER_AEAD
#include "rec_crypto_aead.h"
#endif
#ifdef HITLS_TLS_SUITE_CIPHER_CBC
#include "rec_crypto_cbc.h"
#endif
#include "tls_binlog_id.h"
#include "rec_conn.h"
#include "rec_alert.h"
#include "indicator.h"
#include "hs.h"
#include "hs_common.h"
#include "hitls_error.h"
#include "rec_crypto.h"

#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
/* 16384 + 1: RFC8446 5.4. Record Padding the full encoded TLSInnerPlaintext MUST NOT exceed 2^14 + 1 octets. */
#define MAX_PADDING_LEN 16385


/* *
 * @brief   Obtain the content and record message types from the decrypted TLSInnerPlaintext.
 *          After TLS1.3 decryption, the TLSInnerPlaintext structure is used. The padding needs to be
            removed and the actual message type needs to be obtained.
 *
 *    struct {
 *            opaque content[TLSPlaintext.length];
 *            ContentType type;
 *            uint8 zeros[length_of_padding];
 *        } TLSInnerPlaintext;
 *
 * @param   text [IN] Decrypted content (TLSInnerPlaintext)
 * @param   textLen [OUT] Input (length of TLSInnerPlaintext)
 *                        Length of the output content
 * @param   recType [OUT] Message body length
 *
 * @return  HITLS_SUCCESS succeeded
 *          HITLS_ALERT_FATAL Unexpected Message
 */
int32_t RecParseInnerPlaintext(TLS_Ctx *ctx, const uint8_t *text, uint32_t *textLen, uint8_t *recType)
{
    /* The receiver decrypts and scans the field from the end to the beginning until it finds a non-zero octet. This
     * non-zero byte is the message type of record If no non-zero bytes are found, an unexpected alert needs to be sent
     * and the chain is terminated
     */
    uint32_t len = *textLen;
    for (uint32_t i = len; i > 0; i--) {
        if (text[i - 1] != 0) {
            *recType = text[i - 1];
            // When the value is the same as the rectype index, the value is the length of the content
            *textLen = i - 1;
            return HITLS_SUCCESS;
        }
    }

    BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_RECV_UNEXPECTED_MSG);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15453, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "Recved  UNEXPECTED_MESSAGE.", 0, 0, 0, 0);
    return RecordSendAlertMsg(ctx, ALERT_LEVEL_FATAL, ALERT_UNEXPECTED_MESSAGE);
}
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */

static int32_t DefaultDecryptPostProcess(TLS_Ctx *ctx, RecConnSuitInfo *suiteInfo, REC_TextInput *encryptedMsg,
    uint8_t *data, uint32_t *dataLen)
{
    (void)ctx;
    (void)suiteInfo;
    (void)encryptedMsg;
    (void)data;
    (void)dataLen;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    /* If the version is tls1.3 and encryption is required, you need to create a TLSInnerPlaintext message */
    if (IS_TLS13_FAMILY_CTX(ctx) && suiteInfo != NULL) {
        int32_t ret = RecParseInnerPlaintext(ctx, data, dataLen, &encryptedMsg->type);
        if (ret != HITLS_SUCCESS) {
            return ret;
        }
#ifdef HITLS_TLS_FEATURE_INDICATOR
        INDICATOR_MessageIndicate(0, GET_VERSION_FROM_CTX(ctx), RECORD_INNER_CONTENT_TYPE, &encryptedMsg->type, 1, ctx,
            ctx->config.tlsConfig.msgArg);
        if (encryptedMsg->type == REC_TYPE_ACK) {
            INDICATOR_MessageIndicate(0, GET_VERSION_FROM_CTX(ctx), REC_TYPE_ACK, data, *dataLen, ctx,
                ctx->config.tlsConfig.msgArg);
        }
#endif
    }
#endif
    return HITLS_SUCCESS;
}
static int32_t DefaultEncryptPreProcess(TLS_Ctx *ctx, uint8_t recordType, const uint8_t *data, uint32_t plainLen,
    RecordPlaintext *recPlaintext)
{
#if defined(HITLS_TLS_PROTO_TLS) || defined(HITLS_TLS_PROTO_DTLS13)
    (void)ctx, (void)data;
    recPlaintext->recordType = recordType;
    recPlaintext->plainLen = plainLen;
    recPlaintext->plainData = NULL;
#if defined(HITLS_TLS_PROTO_TLS13_FAMILY)
    if (!IS_TLS13_FAMILY_CTX(ctx) ||
        ctx->recCtx->writeStates.currentState->suiteInfo == NULL) {
        return HITLS_SUCCESS;
    }
    recPlaintext->isTlsInnerPlaintext = true;
    /* Currently, the padding length is set to 0. If required, the padding length can be customized */
    uint16_t recPaddingLength = 0;
    if (ctx->config.tlsConfig.recordPaddingCb != NULL) {
        recPaddingLength =
            (uint16_t)ctx->config.tlsConfig.recordPaddingCb(ctx, recordType, plainLen,
            ctx->config.tlsConfig.recordPaddingArg);
    }
    uint32_t minPaddingLength = 0;
#ifdef HITLS_TLS_PROTO_DTLS13
    if (ctx->negotiatedInfo.version == HITLS_VERSION_DTLS13) {
        uint32_t minPlainLen = 16u;
        if (ctx->recCtx->writeStates.currentState->suiteInfo != NULL) {
            uint8_t macLen = ctx->recCtx->writeStates.currentState->suiteInfo->macLen;
            if (macLen < minPlainLen) {
                minPlainLen -= macLen;
            } else {
                minPlainLen = 0;
            }
        }
        if (plainLen + sizeof(uint8_t) < minPlainLen) {
            minPaddingLength = minPlainLen - plainLen - sizeof(uint8_t);
        }
    }
#endif
    if (recPaddingLength < minPaddingLength) {
        recPaddingLength = (uint16_t)minPaddingLength;
    }

    /* TlsInnerPlaintext see rfc 8446 section 5.2 */

    /* tlsInnerPlaintext length = content length + record type length (1) + padding length */
    uint32_t tlsInnerPlaintextLen = plainLen + sizeof(uint8_t) + recPaddingLength;
    if (tlsInnerPlaintextLen > MAX_PADDING_LEN) {
        BSL_ERR_PUSH_ERROR(HITLS_REC_RECORD_OVERFLOW);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15669, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Pack TlsInnerPlaintext length(%u) MUST NOT exceed 2^14 + 1 octets.", tlsInnerPlaintextLen, 0, 0, 0);
        return HITLS_REC_RECORD_OVERFLOW;
    }

    uint8_t *tlsInnerPlaintext = BSL_SAL_Calloc(1u, tlsInnerPlaintextLen);
    if (tlsInnerPlaintext == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMALLOC_FAIL);
        return RETURN_ERROR_NUMBER_PROCESS(HITLS_MEMALLOC_FAIL, BINLOG_ID17253, "Calloc fail");
    }
    memcpy(tlsInnerPlaintext, data, plainLen);

    tlsInnerPlaintext[plainLen] = recordType;

    /* Padding is calloc when the memory is applied for. Therefore, the number of buffs to be supplemented is 0. You do
     * not need to perform any operation */
    recPlaintext->plainLen = tlsInnerPlaintextLen;
    recPlaintext->plainData = tlsInnerPlaintext;
    /* tls1.3 Hide the actual record type during encryption */
    recPlaintext->recordType = (uint8_t)REC_TYPE_APP;
#endif /* HITLS_TLS_PROTO_TLS13_FAMILY */
    return HITLS_SUCCESS;
#else
    (void)ctx, (void)recordType, (void)data, (void)plainLen, (void)recPlaintext;
    return HITLS_REC_ERR_NOT_SUPPORT_CIPHER;
#endif /* HITLS_TLS_PROTO_TLS */
}

static uint32_t PlainCalCiphertextLen(const TLS_Ctx *ctx, RecConnSuitInfo *suiteInfo, uint32_t plantextLen, bool isRead)
{
    (void)ctx;
    (void)suiteInfo;
    (void)isRead;
    return plantextLen;
}
static int32_t PlainCalPlantextBufLen(TLS_Ctx *ctx, RecConnSuitInfo *suiteInfo,
    uint32_t ciphertextLen, uint32_t *offset, uint32_t *plainLen)
{
    (void)ctx;
    (void)suiteInfo;
    *offset = 0;
    *plainLen = ciphertextLen;
    return HITLS_SUCCESS;
}
static int32_t PlainDecrypt(TLS_Ctx *ctx, RecConnState *suiteInfo, const REC_TextInput *cryptMsg,
    uint8_t *data, uint32_t *dataLen)
{
    (void)ctx;
    (void)suiteInfo;
    if (cryptMsg->textLen > *dataLen) {
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15404, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "RecConnDecrypt Failed: memcpy fail.", 0, 0, 0, 0);
        return HITLS_MEMCPY_FAIL;
    }
    memcpy(data, cryptMsg->text, cryptMsg->textLen);
    // For empty ciphersuite case, the plaintext length is equal to ciphertext length
    *dataLen = cryptMsg->textLen;
    return HITLS_SUCCESS;
}

static int32_t PlainEncrypt(TLS_Ctx *ctx, RecConnState *state, const REC_TextInput *plainMsg,
    uint8_t *cipherText, uint32_t cipherTextLen)
{
    (void)ctx;
    (void)state;
    if (plainMsg->textLen > cipherTextLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MEMCPY_FAIL);
        BSL_LOG_BINLOG_FIXLEN(BINLOG_ID15926, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
            "Record:memcpy fail.", 0, 0, 0, 0);
        return HITLS_MEMCPY_FAIL;
    }
    memcpy(cipherText, plainMsg->text, plainMsg->textLen);
    return HITLS_SUCCESS;
}

static int32_t UnsupoortDecrypt(TLS_Ctx *ctx, RecConnState *suiteInfo, const REC_TextInput *cryptMsg,
    uint8_t *data, uint32_t *dataLen)
{
    (void)ctx;
    (void)suiteInfo;
    (void)cryptMsg;
    (void)data;
    (void)dataLen;
    return HITLS_REC_ERR_NOT_SUPPORT_CIPHER;
}

static int32_t UnsupoortEncrypt(TLS_Ctx *ctx, RecConnState *state, const REC_TextInput *plainMsg,
    uint8_t *cipherText, uint32_t cipherTextLen)
{
    (void)ctx;
    (void)state;
    (void)plainMsg;
    (void)cipherText;
    (void)cipherTextLen;
    return HITLS_REC_ERR_NOT_SUPPORT_CIPHER;
}


const RecCryptoFunc *RecGetCryptoFuncs(const RecConnSuitInfo *suiteInfo)
{
    static RecCryptoFunc cryptoFuncPlain = {
        PlainCalCiphertextLen,
        PlainCalPlantextBufLen,
        PlainDecrypt,
        DefaultDecryptPostProcess,
        PlainEncrypt,
        DefaultEncryptPreProcess
    };
    if (suiteInfo == NULL) {
        return &cryptoFuncPlain;
    }
    switch (suiteInfo->cipherType) {
#ifdef HITLS_TLS_SUITE_CIPHER_AEAD
        case HITLS_AEAD_CIPHER:
            return RecGetAeadCryptoFuncs(DefaultDecryptPostProcess, DefaultEncryptPreProcess);
#endif
#ifdef HITLS_TLS_SUITE_CIPHER_CBC
        case HITLS_CBC_CIPHER:
            return RecGetCbcCryptoFuncs(DefaultDecryptPostProcess, DefaultEncryptPreProcess);
#endif
        default:
            break;
    }
    BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_NOT_SUPPORT_CIPHER);
    BSL_LOG_BINLOG_FIXLEN(BINLOG_ID16240, BSL_LOG_LEVEL_ERR, BSL_LOG_BINLOG_TYPE_RUN,
        "Internal error, unsupport cipher.", 0, 0, 0, 0);
    static RecCryptoFunc cryptoFuncUnsupport = {
        PlainCalCiphertextLen,
        PlainCalPlantextBufLen,
        UnsupoortDecrypt,
        DefaultDecryptPostProcess,
        UnsupoortEncrypt,
        DefaultEncryptPreProcess
    };
    return &cryptoFuncUnsupport;
}

#ifdef HITLS_TLS_PROTO_DTLS13
int32_t Dtls13CryptSequenceNumber(TLS_Ctx *ctx, RecConnSuitInfo *suiteInfo,
    const uint8_t *ciphertext, uint32_t cipherLen, uint8_t *seq, uint8_t seqLen)
{
    if (cipherLen < 16) { // rfc 9147 4.2.3 This procedure requires the ciphertext length to be at least 16 bytes
        return HITLS_INVALID_INPUT;
    }
    if (suiteInfo == NULL || ciphertext == NULL || seq == NULL || seqLen == 0 || seqLen > 2) {
        return HITLS_INVALID_INPUT;
    }
    uint8_t output[32] = {0};
    uint32_t outLen = sizeof(output);
    uint32_t snKeyLen = 0;
    HITLS_CipherAlgo cipherAlgo = suiteInfo->cipherAlg;
    HITLS_CipherAlgo algId;
    HITLS_CipherType type;
    uint8_t zeros[16] = {0};
    const uint8_t *in = ciphertext;
    uint8_t *iv = NULL;
    uint32_t ivLen = 0;
    uint8_t nonce[12] = {0};
    uint8_t counter[4] = {0};
    HITLS_CipherParameters cipherParam = {0};
    if (cipherAlgo == HITLS_CIPHER_AES_128_GCM ||
        cipherAlgo == HITLS_CIPHER_AES_128_CCM ||
        cipherAlgo == HITLS_CIPHER_AES_128_CCM8) {
        algId = HITLS_CIPHER_AES_128_ECB;
        type = HITLS_ECB_CIPHER;
        snKeyLen = 16;
    } else if (cipherAlgo == HITLS_CIPHER_AES_256_GCM ||
        cipherAlgo == HITLS_CIPHER_AES_256_CCM ||
        cipherAlgo == HITLS_CIPHER_AES_256_CCM8) {
        algId = HITLS_CIPHER_AES_256_ECB;
        type = HITLS_ECB_CIPHER;
        snKeyLen = 32;
    } else if (cipherAlgo == HITLS_CIPHER_CHACHA20_POLY1305) {
        /* RFC 9147 4.2.3: ChaCha20 mask uses raw ChaCha20 with counter = ciphertext[0..3]
         * and nonce = ciphertext[4..15]. This is not the ChaCha20-Poly1305 AEAD record cipher. */
        algId = HITLS_CIPHER_CHACHA20;
        type = HITLS_STREAM_CIPHER;
        snKeyLen = 32;
        in = zeros;

        memcpy(counter, ciphertext, 4);
        memcpy(nonce, &ciphertext[4], 12);
        iv = nonce;
        ivLen = 12;
        cipherParam.counter = counter;
        cipherParam.counterLen = 4;
    } else {
        BSL_ERR_PUSH_ERROR(HITLS_REC_ERR_NOT_SUPPORT_CIPHER);
        return HITLS_REC_ERR_NOT_SUPPORT_CIPHER;
    }

    cipherParam.ctx = &suiteInfo->snCtx;
    cipherParam.type = type;
    cipherParam.algo = algId;
    cipherParam.key = suiteInfo->snKey;
    cipherParam.keyLen = snKeyLen;
    cipherParam.iv = iv;
    cipherParam.ivLen = ivLen;
    int32_t ret = SAL_CRYPT_Encrypt(LIBCTX_FROM_CTX(ctx), ATTRIBUTE_FROM_CTX(ctx), &cipherParam, in, 16, output, &outLen);
    if (ret != HITLS_SUCCESS) {
        return ret;
    }
    for (size_t i = 0; i < seqLen; i++) {
        seq[i] ^= output[i];
    }
    return HITLS_SUCCESS;
}
#endif
