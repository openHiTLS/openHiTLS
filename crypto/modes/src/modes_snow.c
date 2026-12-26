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
#if defined(HITLS_CRYPTO_SNOW3G) || defined(HITLS_CRYPTO_SNOW5G)

#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_modes_snow.h"
#include "modes_local.h"

static int32_t SnowSetIv(MODES_CipherCtx *modeCtx, const uint8_t *iv, uint32_t ivLen)
{
    const EAL_SymMethod *method = modeCtx->commonCtx.ciphMeth;
    if (method == NULL || method->cipherCtrl == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    return method->cipherCtrl(modeCtx->commonCtx.ciphCtx, CRYPT_CTRL_SET_IV, (void *)(uintptr_t)iv, ivLen);
}

int32_t MODES_SNOW_InitCtx(MODES_CipherCtx *modeCtx, const uint8_t *key, uint32_t keyLen, const uint8_t *iv,
                           uint32_t ivLen, void *param, bool enc)
{
    (void)param;
    if (modeCtx == NULL || modeCtx->commonCtx.ciphMeth == NULL || modeCtx->commonCtx.ciphMeth->setEncryptKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    modeCtx->enc = enc;
    // Encryption and decryption are the same operation: the keystream is XORed to the data.
    int32_t ret = modeCtx->commonCtx.ciphMeth->setEncryptKey(modeCtx->commonCtx.ciphCtx, key, keyLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    return SnowSetIv(modeCtx, iv, ivLen);
}

int32_t MODES_SNOW_Update(MODES_CipherCtx *modeCtx, const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t *outLen)
{
    if (modeCtx == NULL || outLen == NULL || modeCtx->commonCtx.ciphMeth == NULL ||
        modeCtx->commonCtx.ciphMeth->encryptBlock == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (inLen == 0) {
        *outLen = 0;
        return CRYPT_SUCCESS;
    }
    if (inLen > *outLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_MODE_BUFF_LEN_NOT_ENOUGH);
        return CRYPT_MODE_BUFF_LEN_NOT_ENOUGH;
    }
    int32_t ret = modeCtx->commonCtx.ciphMeth->encryptBlock(modeCtx->commonCtx.ciphCtx, in, out, inLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    *outLen = inLen;
    return CRYPT_SUCCESS;
}

int32_t MODES_SNOW_Final(MODES_CipherCtx *modeCtx, uint8_t *out, uint32_t *outLen)
{
    if (outLen == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    (void)modeCtx;
    (void)out;
    *outLen = 0;
    return CRYPT_SUCCESS;
}

int32_t MODES_SNOW_Ctrl(MODES_CipherCtx *modeCtx, int32_t cmd, void *val, uint32_t valLen)
{
    if (modeCtx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (cmd) {
        case CRYPT_CTRL_GET_BLOCKSIZE:
            if (val == NULL || valLen != sizeof(uint32_t)) {
                BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            *(uint32_t *)val = 1;
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_REINIT_STATUS:
            BSL_SAL_CleanseData(modeCtx->data, EAL_MAX_BLOCK_LENGTH);
            modeCtx->dataLen = 0;
            modeCtx->pad = CRYPT_PADDING_NONE;
            return SnowSetIv(modeCtx, val, valLen);
        default:
            if (modeCtx->commonCtx.ciphMeth == NULL || modeCtx->commonCtx.ciphMeth->cipherCtrl == NULL) {
                BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
                return CRYPT_NULL_INPUT;
            }
            return modeCtx->commonCtx.ciphMeth->cipherCtrl(modeCtx->commonCtx.ciphCtx, cmd, val, valLen);
    }
}

#endif // HITLS_CRYPTO_SNOW3G || HITLS_CRYPTO_SNOW5G
