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

/**
 * @defgroup crypt_eal_codecs
 * @ingroup crypt
 * @brief public/private key encode/decode
 */

#ifndef CRYPT_EAL_CODECS_H
#define CRYPT_EAL_CODECS_H

#include "bsl_params.h"
#include "bsl_types.h"
#include "bsl_list.h"
#include "crypt_eal_pkey.h"
#include "crypt_eal_provider.h"

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

typedef struct CRYPT_DecoderCtx CRYPT_DECODER_Ctx;

/**
 * @brief Create a decoder context for the specified format and type
 * 
 * @param   libCtx  [IN] provider library context
 * @param   pkeyAlgId [IN] Input pkey algorithm ID, see CRYPT_PKEY_AlgId
 * @param   attrName [IN] Attribute name for specific type decoding (can be NULL)
 * @warning The selected provider must remain loaded until the returned ctx is freed.
 * @return CRYPT_DECODER_Ctx* Decoder context, returns NULL on failure
 */
CRYPT_DECODER_Ctx *CRYPT_DECODE_ProviderNewCtx(CRYPT_EAL_LibCtx *libCtx, int32_t pkeyAlgId, const char *attrName);

/**
 * @brief Free the decoder context
 * 
 * @param   ctx [IN] Decoder context
 */
void CRYPT_DECODE_Free(CRYPT_DECODER_Ctx *ctx);

/**
 * @brief Set decoder parameters
 * 
 * @param   ctx [IN] Decoder context
 * @param   param [IN] Parameter
 * @return int32_t CRYPT_SUCCESS on success, error code on failure
 */
int32_t CRYPT_DECODE_SetParam(CRYPT_DECODER_Ctx *ctx, const BSL_Param *param);

/**
 * @brief Get decoder parameters
 * 
 * @param   ctx [IN] Decoder context
 * @param   param [IN/OUT] Parameter (output)
 * @return int32_t CRYPT_SUCCESS on success, error code on failure
 */
int32_t CRYPT_DECODE_GetParam(CRYPT_DECODER_Ctx *ctx, BSL_Param *param);

/**
 * @brief Perform decoding operation
 * 
 * @param   ctx [IN] Decoder context
 * @param   inParam [IN] Input parameter
 * @param   outParam [OUT] Output object to store decoding results
 * @return int32_t CRYPT_SUCCESS on success, error code on failure
 */
int32_t CRYPT_DECODE_Decode(CRYPT_DECODER_Ctx *ctx, const BSL_Param *inParam, BSL_Param **outParam);

/**
 * @brief Free the output data
 * 
 * @param   ctx [IN] Decoder context
 * @param   outData [IN] Output data
 */
void CRYPT_DECODE_FreeOutData(CRYPT_DECODER_Ctx *ctx, BSL_Param *outData);

typedef struct CRYPT_DECODER_PoolCtx CRYPT_DECODER_PoolCtx;

/**
 * @brief Command codes for CRYPT_DECODE_PoolCtrl function
 */
typedef enum {
    /** Set the target format */
    CRYPT_DECODE_POOL_CMD_SET_TARGET_FORMAT,
    /** Set the target type */
    CRYPT_DECODE_POOL_CMD_SET_TARGET_TYPE,
    /**
     * Control whether the pool still owns the returned output of the last
     * successful decode step.
     *
     * This command is meaningful only after CRYPT_DECODE_PoolDecode succeeds.
     * If the final output is produced by the previous decoder-path node,
     * passing false transfers ownership of that returned output to the caller
     * so CRYPT_DECODE_PoolFreeCtx will not free it again.
     *
     * If the decode path contains only the initial node, the returned output is
     * the original caller-owned input and this command is a no-op.
     */
    CRYPT_DECODE_POOL_CMD_SET_FLAG_FREE_OUT_DATA,
} CRYPT_DECODE_POOL_CMD;

/**
 * @brief Create a decoder pool context
 * 
 * @param   libCtx [IN] EAL library context
 * @param   attrName [IN] Provider attribute name, can be NULL
 * @param   pkeyAlgId [IN] Input pkey algorithm ID, see CRYPT_PKEY_AlgId
 * @param   format [IN] Input data format:
 *                  "ASN1"
 *                  "PEM"
 *                  "PFX_COM"
 *                  "PKCS12"
 *                  "OBJECT"
 * @param   type [IN] Decoding target type:
 *                  "PRIKEY_PKCS8_UNENCRYPT"
 *                  "PRIKEY_PKCS8_ENCRYPT"
 *                  "PRIKEY_RSA"
 *                  "PRIKEY_ECC"
 *                  "PUBKEY_SUBKEY"
 *                  "PUBKEY_RSA"
 *                  "PUBKEY_SUBKEY_WITHOUT_SEQ"
 * @return CRYPT_DECODER_PoolCtx* Decoder pool context on success, NULL on failure
 */
CRYPT_DECODER_PoolCtx *CRYPT_DECODE_PoolNewCtx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId,
    const char *format, const char *type);

/**
 * @brief Free a decoder pool context
 * 
 * @param   poolCtx [IN] Decoder pool context
 */
void CRYPT_DECODE_PoolFreeCtx(CRYPT_DECODER_PoolCtx *poolCtx);

/**
 * @brief Decode the input data with the decoder chain
 * 
 * @param   poolCtx [IN] Decoder pool context
 * @param   inParam [IN] Input data
 * @param   outParam [OUT] Output Data
 * @return int32_t CRYPT_SUCCESS on success, error code on failure
 */
int32_t CRYPT_DECODE_PoolDecode(CRYPT_DECODER_PoolCtx *poolCtx, const BSL_Param *inParam, BSL_Param **outParam);

/**
 * @brief Control operation for decoder pool
 * 
 * @param   poolCtx [IN] Decoder pool context
 * @param   cmd [IN] Control command, see CRYPT_DECODE_POOL_CMD
 * @param   val [IN/OUT] The value of the control command
 * @param   valLen [IN] The length of the value
 * @return int32_t CRYPT_SUCCESS on success, error code on failure
 */
int32_t CRYPT_DECODE_PoolCtrl(CRYPT_DECODER_PoolCtx *poolCtx, int32_t cmd, void *val, int32_t valLen);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Decode formatted buffer of pkey
 *
 * @param   format [IN] the buffer format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   encode [IN] the encoded asn1 buffer.
 *          BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM: the buff of encode needs to end with '\0'
 *          the dataLen should exclude the end '\0'
 * @param   pwd [IN] the password, maybe NULL for unencrypted private key / public key.
 * @param   pwdlen [IN] the length of password.
 * @param   ealPKey [OUT] created CRYPT_EAL_PkeyCtx which parsed from the ans1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_DecodeBuffKey(int32_t format, int32_t type, BSL_Buffer *encode, const uint8_t *pwd, uint32_t pwdlen,
    CRYPT_EAL_PkeyCtx **ealPKey);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Decode formatted buffer of pkey with provider
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   pkeyAlgId [IN] Input pkey algorithm ID, see CRYPT_PKEY_AlgId
 * @param   format [IN] the buffer format:
 *                  "ASN1"
 *                  "PEM"
 *                  "PFX_COM"
 *                  "PKCS12"
 *                  "OBJECT"
 * @param   type [IN] the type of pkey:
 *                  "PRIKEY_PKCS8_UNENCRYPT"
 *                  "PRIKEY_PKCS8_ENCRYPT"
 *                  "PRIKEY_RSA"
 *                  "PRIKEY_ECC"
 *                  "PUBKEY_SUBKEY"
 *                  "PUBKEY_RSA"
 *                  "PUBKEY_SUBKEY_WITHOUT_SEQ"
 * @param   encode [IN] the encoded asn1 buffer.
 *          BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM: the buff of encode needs to end with '\0'
 *          the dataLen should exclude the end '\0'
 * @param   pwd [IN] the password buffer, maybe NULL for unencrypted private key / public key.
 * @param   ealPKey [OUT] created CRYPT_EAL_PkeyCtx which parsed from the ans1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderDecodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId,
    const char *format, const char *type, BSL_Buffer *encode, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Decode formatted file of pkey
 *
 * @param   format [IN] the file format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   path [IN] the encoded file path.
 * @param   pwd [IN] the password, maybe NULL for unencrypted private key / public key.
 * @param   pwdlen [IN] the length of password.
 * @param   ealPKey [OUT] created CRYPT_EAL_PkeyCtx which parsed from the path.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_DecodeFileKey(int32_t format, int32_t type, const char *path, uint8_t *pwd, uint32_t pwdlen,
    CRYPT_EAL_PkeyCtx **ealPKey);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Decode formatted file of pkey with extended parameters
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   pkeyAlgId [IN] Input pkey algorithm ID, see CRYPT_PKEY_AlgId
 * @param   format [IN] the file format:
 *                  "ASN1"
 *                  "PEM"
 *                  "PFX_COM"
 *                  "PKCS12"
 *                  "OBJECT"
 * @param   type [IN] the type of pkey:
 *                  "PRIKEY_PKCS8_UNENCRYPT"
 *                  "PRIKEY_PKCS8_ENCRYPT"
 *                  "PRIKEY_RSA"
 *                  "PRIKEY_ECC"
 *                  "PUBKEY_SUBKEY"
 *                  "PUBKEY_RSA"
 *                  "PUBKEY_SUBKEY_WITHOUT_SEQ"
 * @param   path [IN] the encoded file path.
 * @param   pwd [IN] the password buffer, maybe NULL for unencrypted private key / public key.
 * @param   ealPKey [OUT] created CRYPT_EAL_PkeyCtx which parsed from the path.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderDecodeFileKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, int32_t pkeyAlgId,
    const char *format, const char *type, const char *path, const BSL_Buffer *pwd, CRYPT_EAL_PkeyCtx **ealPKey);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted buffer of pkey
 *
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   encodeParam [IN] pkcs8 encryption params. ML-DSA private keys use the default output format order.
 * @param   format [IN] the file format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   encode [OUT] the encoded asn1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_EncodeBuffKey(CRYPT_EAL_PkeyCtx *ealPKey, const CRYPT_EncodeParam *encodeParam, int32_t format,
    int32_t type, BSL_Buffer *encode);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted buffer of pkey with extended parameters
 *
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   param [IN] extended encode parameters, may be NULL. For ML-DSA and ML-KEM,
 *                  CRYPT_PARAM_ENCODE_OUTPUT_FORMATS is a BSL_PARAM_TYPE_UINT32_PTR containing exactly one
 *                  algorithm-specific private-key format value. For ML-DSA, the value is a
 *                  CRYPT_ALGO_MLDSA_PRIV_KEY_FORMAT_TYPE; if absent, SEED_ONLY is used when the key contains a
 *                  seed, otherwise PRIV_ONLY is used. For ML-KEM, the value is a
 *                  CRYPT_ALGO_MLKEM_DK_FORMAT_TYPE value; if absent, SEED_ONLY is used when the key contains a
 *                  seed, otherwise DK_ONLY is used. An empty or multiple-value parameter is invalid.
 *                  For ML-DSA and SLH-DSA PKCS#8 output, the presence-only
 *                  CRYPT_PARAM_ENCODE_ONE_ASYMMETRIC_KEY marker requests RFC 5958 version 1 output with a publicKey
 *                  exported from ealPKey. Only the marker identifier is inspected; its type, value, valueLen and
 *                  useLen fields are ignored. Encoding Attributes is not supported.
 *                  For CRYPT_PRIKEY_PKCS8_ENCRYPT, the following parameters are required:
 *                  CRYPT_PARAM_ENCODE_DERIVE_MODE, CRYPT_PARAM_ENCODE_PBES_ID,
 *                  CRYPT_PARAM_ENCODE_PBKDF_ID, CRYPT_PARAM_ENCODE_HMAC_ID,
 *                  CRYPT_PARAM_ENCODE_SYM_ID, CRYPT_PARAM_ENCODE_SALT_LEN and
 *                  CRYPT_PARAM_ENCODE_ITERATION are BSL_PARAM_TYPE_UINT32;
 *                  CRYPT_PARAM_ENCODE_PASSWORD is BSL_PARAM_TYPE_OCTETS. PBES2 with PBKDF2 is supported.
 * @param   format [IN] the file format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   encode [OUT] the encoded asn1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_EncodeBuffKeyEx(CRYPT_EAL_PkeyCtx *ealPKey, const BSL_Param *param, int32_t format, int32_t type,
    BSL_Buffer *encode);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted buffer of pkey with provider
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   encodeParam [IN] pkcs8 encryption params. ML-DSA private keys use the default output format order.
 * @param   format [IN] the buffer format:
 *                  "ASN1"
 *                  "PEM"
 *                  "PFX_COM"
 *                  "PKCS12"
 *                  "OBJECT"
 * @param   type [IN] the type of pkey:
 *                  "PRIKEY_PKCS8_UNENCRYPT"
 *                  "PRIKEY_PKCS8_ENCRYPT"
 *                  "PRIKEY_RSA"
 *                  "PRIKEY_ECC"
 *                  "PUBKEY_SUBKEY"
 *                  "PUBKEY_RSA"
 *                  "PUBKEY_SUBKEY_WITHOUT_SEQ"
 * @param   encode [OUT] the encoded asn1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderEncodeBuffKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const char *format, const char *type, BSL_Buffer *encode);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted buffer of pkey with provider and extended parameters
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   param [IN] extended encode parameters, may be NULL. PKCS#8 encryption and OneAsymmetricKey parameters
 *                  have the same semantics as CRYPT_EAL_EncodeBuffKeyEx.
 * @param   format [IN] the buffer format string.
 * @param   type [IN] the pkey type string.
 * @param   encode [OUT] the encoded asn1 buffer.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderEncodeBuffKeyEx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const BSL_Param *param, const char *format, const char *type, BSL_Buffer *encode);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted file of pkey
 *
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   encodeParam [IN] pkcs8 encryption params. ML-DSA private keys use the default output format order.
 * @param   format [IN] the file format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   path [IN] the encoded file path.
 * @attention On Linux, macOS and Windows, the built-in file backend writes private keys with owner-only permissions.
 * Custom SAL file callbacks must enforce their own private-file permissions.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_EncodeFileKey(CRYPT_EAL_PkeyCtx *ealPKey, const CRYPT_EncodeParam *encodeParam, int32_t format,
    int32_t type, const char *path);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted file of pkey with extended parameters
 *
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   param [IN] extended encode parameters, may be NULL. PKCS#8 encryption and OneAsymmetricKey parameters
 *                  have the same semantics as CRYPT_EAL_EncodeBuffKeyEx.
 * @param   format [IN] the file format: BSL_FORMAT_UNKNOWN/BSL_FORMAT_PEM/BSL_FORMAT_DER
 * @param   type [IN] the type of pkey, see CRYPT_ENCDEC_TYPE
 * @param   path [IN] the encoded file path.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_EncodeFileKeyEx(CRYPT_EAL_PkeyCtx *ealPKey, const BSL_Param *param, int32_t format, int32_t type,
    const char *path);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted file of pkey with provider
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   encodeParam [IN] pkcs8 encryption params. ML-DSA private keys use the default output format order.
 * @param   format [IN] the file format:
 *                  "ASN1"
 *                  "PEM"
 *                  "PFX_COM"
 *                  "PKCS12"
 *                  "OBJECT"
 * @param   type [IN] the type of pkey:
 *                  "PRIKEY_PKCS8_UNENCRYPT"
 *                  "PRIKEY_PKCS8_ENCRYPT"
 *                  "PRIKEY_RSA"
 *                  "PRIKEY_ECC"
 *                  "PUBKEY_SUBKEY"
 *                  "PUBKEY_RSA"
 *                  "PUBKEY_SUBKEY_WITHOUT_SEQ"
 * @param   path [IN] the encoded file path.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderEncodeFileKey(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const CRYPT_EncodeParam *encodeParam, const char *format, const char *type, const char *path);

/**
 * @ingroup crypt_eal_codecs
 * @brief   Encode formatted file of pkey with provider and extended parameters
 *
 * @param   libCtx [IN] the library context of provider.
 * @param   attrName [IN] provider attribute name, maybe NULL.
 * @param   ealPKey [IN] CRYPT_EAL_PkeyCtx to encode.
 * @param   param [IN] extended encode parameters, may be NULL. PKCS#8 encryption and OneAsymmetricKey parameters
 *                  have the same semantics as CRYPT_EAL_EncodeBuffKeyEx.
 * @param   format [IN] the file format string.
 * @param   type [IN] the pkey type string.
 * @param   path [IN] the encoded file path.
 *
 * @retval #CRYPT_SUCCESS, if success.
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_ProviderEncodeFileKeyEx(CRYPT_EAL_LibCtx *libCtx, const char *attrName, CRYPT_EAL_PkeyCtx *ealPKey,
    const BSL_Param *param, const char *format, const char *type, const char *path);

/**
 * @brief Derive encryption key and IV from password data
 *
 * @param   cipherId [IN] Cipher algorithm ID, see CRYPT_CIPHER_AlgId
 * @param   mdId [IN] Message digest algorithm ID, see CRYPT_MD_AlgId
 * @param   count [IN] Iteration count for key derivation (must be > 0)
 * @param   salt [IN] Salt value for key derivation (salt == NULL || salt->data == NULL means no salt)
 * @param   data [IN] Input data (password or other key derivation data)
 * @param   iv [IN/OUT] Output buffer for derived IV (iv->dataLen will be set to actual output length)
 * @param   key [IN/OUT] Output buffer for derived key (key->dataLen will be set to actual output length)
 *
 * @retval #CRYPT_SUCCESS, if success.
 * @retval #CRYPT_NULL_INPUT, if key->data or iv->data is NULL
 * @retval #CRYPT_INVALID_ARG, if count is 0, data is invalid, or buffer is too small
 *         Other error codes see the crypt_errno.h
 */
int32_t CRYPT_EAL_BytesToKey(int32_t cipherId, int32_t mdId, int32_t count,
    BSL_Buffer *salt, BSL_Buffer *data, BSL_Buffer *iv, BSL_Buffer *key);

#ifdef __cplusplus
}
#endif // __cplusplus

#endif // CRYPT_EAL_CODECS_H
