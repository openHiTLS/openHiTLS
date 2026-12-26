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

#include <stdlib.h>
#include <string.h>

#include "hitls_build.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_cipher.h"
#include "crypt_snow.h"

#define SNOW_KEY_MAX_LEN   32
#define SNOW_IV_LEN        16
#define SNOW_DATA_LEN      64
#define SNOW_OVERLAP_SHIFT 5
#define SNOW_HEAD_LEN      5
#define SNOW_GUARD_LEN     32
#define SNOW_GUARD_VALUE   0xA5

/* END_HEADER */

static uint32_t SnowKeyLen(int algId)
{
    uint32_t keyLen = 0;
    (void)CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_KEY_LEN, &keyLen);
    return keyLen;
}

/* Encrypts or decrypts the data with updates of at most 'step' bytes. */
static int32_t SnowUpdateBySteps(CRYPT_EAL_CipherCtx *ctx, const uint8_t *in, uint32_t len, uint8_t *out, uint32_t step)
{
    uint32_t pos = 0;
    while (pos < len) {
        uint32_t n = (len - pos < step) ? (len - pos) : step;
        uint32_t outLen = n;
        int32_t ret = CRYPT_EAL_CipherUpdate(ctx, in + pos, n, out + pos, &outLen);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        if (outLen != n) {
            return CRYPT_INVALID_ARG;
        }
        pos += n;
    }
    return CRYPT_SUCCESS;
}

/**
 * @test  SDV_CRYPTO_SNOW_INIT_API_TC001
 * @title  CRYPT_EAL_CipherInit invalid input parameter test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx. Expected result 1 is obtained.
 *    2.Call the Init interface with ctx, key or iv being NULL. Expected result 2 is obtained.
 *    3.Call the Init interface with a key that is one byte too short or too long. Expected result 3 is obtained.
 *    4.Call the Init interface with an IV length of 15, 17, 12 and 0. Expected result 4 is obtained.
 *    5.Call the Update interface after the failed Init. Expected result 5 is obtained.
 *    6.Call the Init interface with valid parameters. Expected result 6 is obtained.
 * @expect
 *    1.The context is created.
 *    2.Failed. Return CRYPT_NULL_INPUT.
 *    3.Failed. Return CRYPT_SNOW_KEYLEN_ERROR.
 *    4.Failed. Return CRYPT_SNOW_IVLEN_ERROR.
 *    5.Failed. Return CRYPT_EAL_ERR_STATE.
 *    6.Success. Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_INIT_API_TC001(int algId)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint8_t key[SNOW_KEY_MAX_LEN] = {0};
    uint8_t iv[SNOW_IV_LEN + 1] = {0};
    uint8_t data[SNOW_DATA_LEN] = {0};
    uint32_t outLen = sizeof(data);
    uint32_t keyLen = SnowKeyLen(algId);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_CipherInit(NULL, key, keyLen, iv, SNOW_IV_LEN, true), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, NULL, keyLen, iv, SNOW_IV_LEN, true), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, NULL, SNOW_IV_LEN, true), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen - 1, iv, SNOW_IV_LEN, true), CRYPT_SNOW_KEYLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen + 1, iv, SNOW_IV_LEN, true), CRYPT_SNOW_KEYLEN_ERROR);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, SNOW_IV_LEN - 1, true), CRYPT_SNOW_IVLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, SNOW_IV_LEN + 1, true), CRYPT_SNOW_IVLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, 12, true), CRYPT_SNOW_IVLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, 0, true), CRYPT_SNOW_IVLEN_ERROR);

    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, data, sizeof(data), data, &outLen), CRYPT_EAL_ERR_STATE);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, SNOW_IV_LEN, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, data, sizeof(data), data, &outLen), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_REINIT_API_TC001
 * @title  CRYPT_EAL_CipherReinit invalid input parameter test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx and call the Reinit interface before Init. Expected result 1 is obtained.
 *    2.Call the Init interface. Expected result 2 is obtained.
 *    3.Call the Reinit interface with ctx or iv being NULL. Expected result 3 is obtained.
 *    4.Call the Reinit interface with an IV length of 15 and 17. Expected result 4 is obtained.
 *    5.Call the Reinit interface with valid parameters. Expected result 5 is obtained.
 * @expect
 *    1.Failed. Return CRYPT_EAL_ERR_STATE.
 *    2.Success. Return CRYPT_SUCCESS.
 *    3.Failed. Return CRYPT_NULL_INPUT.
 *    4.Failed. Return CRYPT_SNOW_IVLEN_ERROR.
 *    5.Success. Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_REINIT_API_TC001(int algId)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint8_t key[SNOW_KEY_MAX_LEN] = {0};
    uint8_t iv[SNOW_IV_LEN + 1] = {0};
    uint32_t keyLen = SnowKeyLen(algId);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv, SNOW_IV_LEN), CRYPT_EAL_ERR_STATE);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, SNOW_IV_LEN, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(NULL, iv, SNOW_IV_LEN), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, NULL, SNOW_IV_LEN), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv, SNOW_IV_LEN - 1), CRYPT_SNOW_IVLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv, SNOW_IV_LEN + 1), CRYPT_SNOW_IVLEN_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv, SNOW_IV_LEN), CRYPT_SUCCESS);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_UPDATE_API_TC001
 * @title  CRYPT_EAL_CipherUpdate and CRYPT_EAL_CipherFinal parameter and state test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx and call the Update interface before Init. Expected result 1 is obtained.
 *    2.Call the Init interface. Expected result 2 is obtained.
 *    3.Call the Update interface with ctx, in, out or outLen being NULL. Expected result 3 is obtained.
 *    4.Call the Update interface with an output buffer shorter than the input. Expected result 4 is obtained.
 *    5.Call the Update interface with an output that starts inside the input. Expected result 5 is obtained.
 *    6.Call the Update interface with an input length of 0. Expected result 6 is obtained.
 *    7.Call the Update interface with valid parameters. Expected result 7 is obtained.
 *    8.Call the Final interface. Expected result 8 is obtained.
 *    9.Call the Update interface after Final and after Deinit. Expected result 9 is obtained.
 * @expect
 *    1.Failed. Return CRYPT_EAL_ERR_STATE.
 *    2.Success. Return CRYPT_SUCCESS.
 *    3.Failed. Return CRYPT_NULL_INPUT.
 *    4.Failed. Return CRYPT_MODE_BUFF_LEN_NOT_ENOUGH.
 *    5.Failed. Return CRYPT_EAL_ERR_PART_OVERLAP.
 *    6.Success. The output length is 0.
 *    7.Success. The output length is the input length.
 *    8.Success. The output length is 0.
 *    9.Failed. Return CRYPT_EAL_ERR_STATE.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_UPDATE_API_TC001(int algId)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint8_t key[SNOW_KEY_MAX_LEN] = {0};
    uint8_t iv[SNOW_IV_LEN] = {0};
    uint8_t in[SNOW_DATA_LEN + 1] = {0};
    uint8_t out[SNOW_DATA_LEN] = {0};
    uint32_t outLen = sizeof(out);
    uint32_t keyLen = SnowKeyLen(algId);

    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, &outLen), CRYPT_EAL_ERR_STATE);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, keyLen, iv, sizeof(iv), true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(NULL, in, SNOW_DATA_LEN, out, &outLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, NULL, SNOW_DATA_LEN, out, &outLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, NULL, &outLen), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, NULL), CRYPT_NULL_INPUT);

    outLen = SNOW_DATA_LEN - 1;
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, &outLen), CRYPT_MODE_BUFF_LEN_NOT_ENOUGH);

    outLen = SNOW_DATA_LEN;
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, in + 1, &outLen), CRYPT_EAL_ERR_PART_OVERLAP);

    outLen = sizeof(out);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, 0, out, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, 0);

    outLen = sizeof(out);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, SNOW_DATA_LEN);

    outLen = sizeof(out);
    ASSERT_EQ(CRYPT_EAL_CipherFinal(ctx, out, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, 0);

    outLen = sizeof(out);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, &outLen), CRYPT_EAL_ERR_STATE);
    CRYPT_EAL_CipherDeinit(ctx);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in, SNOW_DATA_LEN, out, &outLen), CRYPT_EAL_ERR_STATE);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_CTRL_API_TC001
 * @title  CRYPT_EAL_CipherGetInfo, CRYPT_EAL_CipherCtrl and padding interface test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Call the GetInfo interface for the key length, IV length, block length, stream and AEAD attributes.
 *      Expected result 1 is obtained.
 *    2.Create the context ctx and call the Init interface. Expected result 2 is obtained.
 *    3.Call the Ctrl interface with CRYPT_CTRL_GET_BLOCKSIZE. Expected result 3 is obtained.
 *    4.Call the Ctrl interface with CRYPT_CTRL_GET_BLOCKSIZE and a wrong length. Expected result 4 is obtained.
 *    5.Call the Ctrl interface with CRYPT_CTRL_SET_IV. Expected result 5 is obtained.
 *    6.Call the Ctrl interface with types that the algorithm does not support. Expected result 6 is obtained.
 *    7.Call the SetPadding and GetPadding interfaces. Expected result 7 is obtained.
 * @expect
 *    1.Success. The values are keyLen, 16, 1, 1 and 0.
 *    2.Success. Return CRYPT_SUCCESS.
 *    3.Success. The block size is 1.
 *    4.Failed. Return CRYPT_INVALID_ARG.
 *    5.Failed. Return CRYPT_EAL_CIPHER_CTRL_ERROR.
 *    6.Failed. Return CRYPT_SNOW_CTRLTYPE_ERROR.
 *    7.Failed. Return CRYPT_SNOW_CTRLTYPE_ERROR and CRYPT_PADDING_MAX_COUNT.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_CTRL_API_TC001(int algId, int keyLen)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint8_t key[SNOW_KEY_MAX_LEN] = {0};
    uint8_t iv[SNOW_IV_LEN] = {0};
    uint8_t data[SNOW_IV_LEN] = {0};
    uint32_t val = 0;
    CRYPT_EAL_CipherCtx *ctx = NULL;

    ASSERT_EQ(CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_KEY_LEN, &val), CRYPT_SUCCESS);
    ASSERT_EQ(val, keyLen);
    ASSERT_EQ(CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_IV_LEN, &val), CRYPT_SUCCESS);
    ASSERT_EQ(val, SNOW_IV_LEN);
    ASSERT_EQ(CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_BLOCK_LEN, &val), CRYPT_SUCCESS);
    ASSERT_EQ(val, 1);
    ASSERT_EQ(CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_IS_STREAM, &val), CRYPT_SUCCESS);
    ASSERT_EQ(val, 1);
    ASSERT_EQ(CRYPT_EAL_CipherGetInfo(algId, CRYPT_INFO_IS_AEAD, &val), CRYPT_SUCCESS);
    ASSERT_EQ(val, 0);
    ASSERT_TRUE(CRYPT_EAL_CipherIsValidAlgId(algId));

    ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key, (uint32_t)keyLen, iv, sizeof(iv), true), CRYPT_SUCCESS);

    val = 0;
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_BLOCKSIZE, &val, sizeof(val)), CRYPT_SUCCESS);
    ASSERT_EQ(val, 1);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_BLOCKSIZE, &val, sizeof(val) - 1), CRYPT_INVALID_ARG);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_BLOCKSIZE, NULL, sizeof(val)), CRYPT_INVALID_ARG);

    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_EAL_CIPHER_CTRL_ERROR);

    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_IV, data, sizeof(data)), CRYPT_SNOW_CTRLTYPE_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_COUNT, data, sizeof(uint32_t)), CRYPT_SNOW_CTRLTYPE_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_SET_AAD, data, sizeof(data)), CRYPT_SNOW_CTRLTYPE_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, data, sizeof(data)), CRYPT_SNOW_CTRLTYPE_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherCtrl(ctx, CRYPT_CTRL_GET_TAG, NULL, 0), CRYPT_SNOW_CTRLTYPE_ERROR);

    ASSERT_EQ(CRYPT_EAL_CipherSetPadding(ctx, CRYPT_PADDING_PKCS7), CRYPT_SNOW_CTRLTYPE_ERROR);
    ASSERT_EQ(CRYPT_EAL_CipherGetPadding(ctx), CRYPT_PADDING_MAX_COUNT);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW3G_STATE_API_TC001
 * @title  SNOW 3G algorithm context parameter and state test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Call the SetKey, Update and Ctrl functions with NULL parameters. Expected result 1 is obtained.
 *    2.Call the Update function and set the IV on a context without a key. Expected result 2 is obtained.
 *    3.Set the key and call the Update function before the IV is set. Expected result 3 is obtained.
 *    4.Set the IV and call the Update function. Expected result 4 is obtained.
 *    5.Set the key again and call the Update function. Expected result 5 is obtained.
 *    6.Clean the context and call the Update function. Expected result 6 is obtained.
 * @expect
 *    1.Failed. Return CRYPT_NULL_INPUT.
 *    2.Failed. Return CRYPT_SNOW_NO_KEYINFO.
 *    3.Failed. Return CRYPT_SNOW_NO_IVINFO.
 *    4.Success. Return CRYPT_SUCCESS.
 *    5.Failed. Return CRYPT_SNOW_NO_IVINFO.
 *    6.Failed. Return CRYPT_SNOW_NO_KEYINFO.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW3G_STATE_API_TC001(void)
{
#ifndef HITLS_CRYPTO_SNOW3G
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t key[SNOW3G_KEYLEN] = {0};
    uint8_t iv[SNOW3G_IVLEN] = {0};
    uint8_t data[SNOW_DATA_LEN] = {0};
    CRYPT_SNOW3G_Ctx ctx = {0};

    ASSERT_EQ(CRYPT_SNOW3G_SetKey(NULL, key, sizeof(key)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_SetKey(&ctx, NULL, sizeof(key)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_Update(NULL, data, data, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, NULL, data, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, NULL, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_Ctrl(NULL, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW3G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, NULL, sizeof(iv)), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_KEYINFO);
    ASSERT_EQ(CRYPT_SNOW3G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SNOW_NO_KEYINFO);

    ASSERT_EQ(CRYPT_SNOW3G_SetKey(&ctx, key, sizeof(key)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_IVINFO);

    ASSERT_EQ(CRYPT_SNOW3G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, data, sizeof(data)), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_SNOW3G_SetKey(&ctx, key, sizeof(key)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_IVINFO);

    CRYPT_SNOW3G_Clean(&ctx);
    CRYPT_SNOW3G_Clean(NULL);
    ASSERT_EQ(CRYPT_SNOW3G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_KEYINFO);

EXIT:
    CRYPT_SNOW3G_Clean(&ctx);
#endif
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW5G_STATE_API_TC001
 * @title  SNOW 5G algorithm context parameter and state test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Call the SetKey, Update and Ctrl functions with NULL parameters. Expected result 1 is obtained.
 *    2.Call the Update function and set the IV on a context without a key. Expected result 2 is obtained.
 *    3.Set the key and call the Update function before the IV is set. Expected result 3 is obtained.
 *    4.Set the IV and call the Update function. Expected result 4 is obtained.
 *    5.Set the key again and call the Update function. Expected result 5 is obtained.
 *    6.Clean the context and call the Update function. Expected result 6 is obtained.
 * @expect
 *    1.Failed. Return CRYPT_NULL_INPUT.
 *    2.Failed. Return CRYPT_SNOW_NO_KEYINFO.
 *    3.Failed. Return CRYPT_SNOW_NO_IVINFO.
 *    4.Success. Return CRYPT_SUCCESS.
 *    5.Failed. Return CRYPT_SNOW_NO_IVINFO.
 *    6.Failed. Return CRYPT_SNOW_NO_KEYINFO.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW5G_STATE_API_TC001(void)
{
#ifndef HITLS_CRYPTO_SNOW5G
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t key[SNOW5G_KEYLEN] = {0};
    uint8_t iv[SNOW5G_IVLEN] = {0};
    uint8_t data[SNOW_DATA_LEN] = {0};
    CRYPT_SNOW5G_Ctx ctx = {0};

    ASSERT_EQ(CRYPT_SNOW5G_SetKey(NULL, key, sizeof(key)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_SetKey(&ctx, NULL, sizeof(key)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_Update(NULL, data, data, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, NULL, data, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, NULL, sizeof(data)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(NULL, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_NULL_INPUT);
    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, NULL, sizeof(iv)), CRYPT_NULL_INPUT);

    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_KEYINFO);
    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SNOW_NO_KEYINFO);

    ASSERT_EQ(CRYPT_SNOW5G_SetKey(&ctx, key, sizeof(key)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_IVINFO);

    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, data, sizeof(data)), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_SNOW5G_SetKey(&ctx, key, sizeof(key)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_IVINFO);

    CRYPT_SNOW5G_Clean(&ctx);
    CRYPT_SNOW5G_Clean(NULL);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, data, data, sizeof(data)), CRYPT_SNOW_NO_KEYINFO);

EXIT:
    CRYPT_SNOW5G_Clean(&ctx);
#endif
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_ENCRYPT_FUNC_TC001
 * @title  SNOW 3G and SNOW 5G known answer test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx and initialize it for encryption. Expected result 1 is obtained.
 *    2.Encrypt the data with one update and call the Final interface. Expected result 2 is obtained.
 *    3.Initialize the context for decryption and decrypt the result in place. Expected result 3 is obtained.
 *    4.Reinitialize the context and encrypt the data with the output placed before the input, both overlapping.
 *      Expected result 4 is obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.The ciphertext is the same as the vector, the bytes after it are not modified and Final outputs nothing.
 *    3.The plaintext is the same as the vector and the bytes after it are not modified.
 *    4.The ciphertext is the same as the vector, the bytes after it are not modified and the error stack is empty.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_ENCRYPT_FUNC_TC001(int isProvider, int algId, Hex *key, Hex *iv, Hex *in, Hex *out)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint32_t len = in->len;
    uint32_t outLen = len;
    uint32_t tailLen = SNOW_OVERLAP_SHIFT + SNOW_GUARD_LEN;
    uint8_t *buf = NULL;
    uint8_t *ref = NULL;
    CRYPT_EAL_CipherCtx *ctx = TestCipherNewCtx(NULL, algId, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    buf = BSL_SAL_Malloc(len + tailLen);
    ref = BSL_SAL_Malloc(len + tailLen);
    ASSERT_TRUE(buf != NULL && ref != NULL);
    (void)memset(buf, SNOW_GUARD_VALUE, len + tailLen);
    (void)memset(ref, SNOW_GUARD_VALUE, len + tailLen);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("encrypt", buf, outLen, out->x, out->len);
    ASSERT_COMPARE("encrypt guard", buf + len, tailLen, ref + len, tailLen);
    outLen = tailLen;
    ASSERT_EQ(CRYPT_EAL_CipherFinal(ctx, buf + len, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, 0);
    ASSERT_COMPARE("final guard", buf + len, tailLen, ref + len, tailLen);

    outLen = len;
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, false), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, buf, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("decrypt in place", buf, outLen, in->x, in->len);
    ASSERT_COMPARE("decrypt guard", buf + len, tailLen, ref + len, tailLen);

    (void)memcpy(buf + SNOW_OVERLAP_SHIFT, in->x, len);
    (void)memcpy(ref, buf, len + tailLen);
    outLen = len;
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv->x, iv->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, buf + SNOW_OVERLAP_SHIFT, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("encrypt overlapping", buf, outLen, out->x, out->len);
    ASSERT_COMPARE("overlapping guard", buf + len, tailLen, ref + len, tailLen);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
    BSL_SAL_Free(buf);
    BSL_SAL_Free(ref);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_ENCRYPT_FUNC_TC002
 * @title  SNOW 3G and SNOW 5G multiple update test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx and initialize it. Expected result 1 is obtained.
 *    2.For every step size from 1 to 100 bytes, reinitialize the context and encrypt the data with updates of
 *      that size. Expected result 2 is obtained.
 *    3.Reinitialize the context and encrypt the data with updates of 1, 2, 3, ... bytes. Expected result 3 is
 *      obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.The ciphertext is the same as the vector for every step size.
 *    3.The ciphertext is the same as the vector.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_ENCRYPT_FUNC_TC002(int algId, Hex *key, Hex *iv, Hex *in, Hex *out)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint32_t len = in->len;
    uint32_t pos = 0;
    uint32_t step;
    uint8_t *buf = NULL;
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    buf = BSL_SAL_Malloc(len);
    ASSERT_TRUE(buf != NULL);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, true), CRYPT_SUCCESS);
    for (step = 1; step <= 100; step++) {
        (void)memset(buf, 0, len);
        ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv->x, iv->len), CRYPT_SUCCESS);
        ASSERT_EQ(SnowUpdateBySteps(ctx, in->x, len, buf, step), CRYPT_SUCCESS);
        ASSERT_COMPARE("fixed steps", buf, len, out->x, out->len);
    }

    (void)memset(buf, 0, len);
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv->x, iv->len), CRYPT_SUCCESS);
    for (step = 1; pos < len; step++) {
        uint32_t n = (len - pos < step) ? (len - pos) : step;
        uint32_t outLen = n;
        ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x + pos, n, buf + pos, &outLen), CRYPT_SUCCESS);
        ASSERT_EQ(outLen, n);
        pos += n;
    }
    ASSERT_COMPARE("growing steps", buf, len, out->x, out->len);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
    BSL_SAL_Free(buf);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_KEYSTREAM_FUNC_TC001
 * @title  SNOW 3G and SNOW 5G keystream test at an offset
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx and initialize it. Expected result 1 is obtained.
 *    2.Encrypt offset + ks->len zero bytes in place. Expected result 2 is obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.The output from the offset on is the same as the keystream of the vector.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_KEYSTREAM_FUNC_TC001(int algId, Hex *key, Hex *iv, int offset, Hex *ks)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint32_t len = (uint32_t)offset + ks->len;
    uint32_t outLen = len;
    uint8_t *buf = NULL;
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    buf = BSL_SAL_Calloc(1, len);
    ASSERT_TRUE(buf != NULL);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, buf, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, len);
    ASSERT_COMPARE("keystream", buf + offset, ks->len, ks->x, ks->len);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
    BSL_SAL_Free(buf);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_REINIT_FUNC_TC001
 * @title  SNOW 3G and SNOW 5G reinitialization test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx, initialize it with iv1 and encrypt a few bytes, so that keystream is left over.
 *      Expected result 1 is obtained.
 *    2.Reinitialize the context with iv2 and encrypt the data. Expected result 2 is obtained.
 *    3.Reinitialize the context with iv1 and encrypt the data. Expected result 3 is obtained.
 *    4.Initialize the context with the key and iv2 again and encrypt the data. Expected result 4 is obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.The ciphertext is the same as out2.
 *    3.The ciphertext is the same as out1.
 *    4.The ciphertext is the same as out2.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_REINIT_FUNC_TC001(int algId, Hex *key, Hex *iv1, Hex *iv2, Hex *in, Hex *out1, Hex *out2)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint32_t len = in->len;
    uint32_t outLen = len;
    uint32_t headLen = (len < SNOW_HEAD_LEN) ? len : SNOW_HEAD_LEN;
    uint8_t *buf = NULL;
    CRYPT_EAL_CipherCtx *ctx = CRYPT_EAL_CipherNewCtx(algId);
    ASSERT_TRUE(ctx != NULL);
    buf = BSL_SAL_Malloc(len);
    ASSERT_TRUE(buf != NULL);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv1->x, iv1->len, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, headLen, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("head", buf, outLen, out1->x, headLen);

    outLen = len;
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv2->x, iv2->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("reinit iv2", buf, outLen, out2->x, out2->len);

    outLen = len;
    ASSERT_EQ(CRYPT_EAL_CipherReinit(ctx, iv1->x, iv1->len), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("reinit iv1", buf, outLen, out1->x, out1->len);

    outLen = len;
    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv2->x, iv2->len, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, len, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_COMPARE("init iv2", buf, outLen, out2->x, out2->len);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
    BSL_SAL_Free(buf);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW_DUP_CTX_FUNC_TC001
 * @title  SNOW 3G and SNOW 5G context duplication test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Create the context ctx, initialize it and encrypt the first third of the data. Expected result 1 is obtained.
 *    2.Duplicate the context with CRYPT_EAL_CipherDupCtx and CRYPT_EAL_CipherCopyCtx. Expected result 2 is obtained.
 *    3.Encrypt the rest of the data with each of the three contexts. Expected result 3 is obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.Success. The contexts are created.
 *    3.All three ciphertexts are the same as the vector.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW_DUP_CTX_FUNC_TC001(int isProvider, int algId, Hex *key, Hex *iv, Hex *in, Hex *out)
{
    if (IsCipherAlgDisabled(algId)) {
        SKIP_TEST();
    }
    TestMemInit();
    uint32_t len = in->len;
    uint32_t headLen = len / 3;
    uint32_t outLen = headLen;
    uint8_t *buf = NULL;
    CRYPT_EAL_CipherCtx *dupCtx = NULL;
    CRYPT_EAL_CipherCtx *copyCtx = NULL;
    CRYPT_EAL_CipherCtx *ctx = TestCipherNewCtx(NULL, algId, "provider=default", isProvider);
    ASSERT_TRUE(ctx != NULL);
    copyCtx = TestCipherNewCtx(NULL, algId, "provider=default", isProvider);
    ASSERT_TRUE(copyCtx != NULL);
    buf = BSL_SAL_Malloc(len);
    ASSERT_TRUE(buf != NULL);

    ASSERT_EQ(CRYPT_EAL_CipherInit(ctx, key->x, key->len, iv->x, iv->len, true), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_EAL_CipherUpdate(ctx, in->x, headLen, buf, &outLen), CRYPT_SUCCESS);
    ASSERT_EQ(outLen, headLen);

    dupCtx = CRYPT_EAL_CipherDupCtx(ctx);
    ASSERT_TRUE(dupCtx != NULL);
    ASSERT_EQ(CRYPT_EAL_CipherCopyCtx(copyCtx, ctx), CRYPT_SUCCESS);

    ASSERT_EQ(SnowUpdateBySteps(ctx, in->x + headLen, len - headLen, buf + headLen, len), CRYPT_SUCCESS);
    ASSERT_COMPARE("source", buf, len, out->x, out->len);

    (void)memset(buf + headLen, 0, len - headLen);
    ASSERT_EQ(SnowUpdateBySteps(dupCtx, in->x + headLen, len - headLen, buf + headLen, len), CRYPT_SUCCESS);
    ASSERT_COMPARE("dup", buf, len, out->x, out->len);

    (void)memset(buf + headLen, 0, len - headLen);
    ASSERT_EQ(SnowUpdateBySteps(copyCtx, in->x + headLen, len - headLen, buf + headLen, len), CRYPT_SUCCESS);
    ASSERT_COMPARE("copy", buf, len, out->x, out->len);

EXIT:
    CRYPT_EAL_CipherFreeCtx(ctx);
    CRYPT_EAL_CipherFreeCtx(dupCtx);
    CRYPT_EAL_CipherFreeCtx(copyCtx);
    BSL_SAL_Free(buf);
}
/* END_CASE */

/**
 * @test  SDV_CRYPTO_SNOW5G_KEYSTREAM_LIMIT_TC001
 * @title  SNOW 5G keystream length limit test
 * @precon Registering memory-related functions.
 * @brief
 *    1.Set the key and the IV and move the block counter of the context to two blocks before the limit of 2^57
 *      blocks. Expected result 1 is obtained.
 *    2.Encrypt three blocks. Expected result 2 is obtained.
 *    3.Encrypt one block and 15 bytes. Expected result 3 is obtained.
 *    4.Encrypt 2 bytes, then 1 byte. Expected result 4 is obtained.
 *    5.Encrypt 1 byte. Expected result 5 is obtained.
 *    6.Set the IV again and encrypt three blocks. Expected result 6 is obtained.
 * @expect
 *    1.Success. Return CRYPT_SUCCESS.
 *    2.Failed. Return CRYPT_SNOW_KEYSTREAM_OVERFLOW and the output is not written.
 *    3.Success. The last block of the keystream is in use.
 *    4.Failed. Return CRYPT_SNOW_KEYSTREAM_OVERFLOW. Then success, the last keystream byte is used.
 *    5.Failed. Return CRYPT_SNOW_KEYSTREAM_OVERFLOW.
 *    6.Success. Return CRYPT_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_CRYPTO_SNOW5G_KEYSTREAM_LIMIT_TC001(void)
{
#ifndef HITLS_CRYPTO_SNOW5G
    SKIP_TEST();
#else
    TestMemInit();
    uint8_t key[SNOW5G_KEYLEN] = {0};
    uint8_t iv[SNOW5G_IVLEN] = {0};
    uint8_t in[3 * SNOW5G_BLOCKSIZE] = {0};
    uint8_t out[3 * SNOW5G_BLOCKSIZE] = {0};
    uint8_t zero[3 * SNOW5G_BLOCKSIZE] = {0};
    CRYPT_SNOW5G_Ctx ctx = {0};

    ASSERT_EQ(CRYPT_SNOW5G_SetKey(&ctx, key, sizeof(key)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SUCCESS);
    ctx.blocks = ((uint64_t)1 << 57) - 2;

    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 3 * SNOW5G_BLOCKSIZE), CRYPT_SNOW_KEYSTREAM_OVERFLOW);
    ASSERT_COMPARE("no output", out, sizeof(out), zero, sizeof(zero));

    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 2 * SNOW5G_BLOCKSIZE - 1), CRYPT_SUCCESS);
    ASSERT_TRUE(ctx.blocks == ((uint64_t)1 << 57));

    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 2), CRYPT_SNOW_KEYSTREAM_OVERFLOW);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 1), CRYPT_SUCCESS);

    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 1), CRYPT_SNOW_KEYSTREAM_OVERFLOW);

    ASSERT_EQ(CRYPT_SNOW5G_Ctrl(&ctx, CRYPT_CTRL_SET_IV, iv, sizeof(iv)), CRYPT_SUCCESS);
    ASSERT_EQ(CRYPT_SNOW5G_Update(&ctx, in, out, 3 * SNOW5G_BLOCKSIZE), CRYPT_SUCCESS);

EXIT:
    CRYPT_SNOW5G_Clean(&ctx);
#endif
}
/* END_CASE */
