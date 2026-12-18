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
 * @file hitls_pki_cms.h
 * @brief CMS public APIs.
 */

/**
 * @defgroup cms
 * @ingroup pki
 * @brief CMS processing interfaces.
 */

#ifndef HITLS_PKI_CMS_H
#define HITLS_PKI_CMS_H

#include "hitls_pki_types.h"
#include "bsl_params.h"
#include "hitls_pki_cert.h"
#include "crypt_eal_pkey.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _HITLS_CMS HITLS_CMS;

/**
 * @ingroup cms
 * @brief Create a new CMS handle
 * @param libCtx library context
 * @param attrName Attribute/profile name
 * @param dataType CMS content/data type (e.g., SignedData)
 * @return Pointer to the newly created CMS handle on success, or NULL on failure
 */
HITLS_CMS *HITLS_CMS_ProviderNew(HITLS_PKI_LibCtx *libCtx, const char *attrName, int32_t dataType);

/**
 * @ingroup cms
 * @brief Free CMS structure
 * @param cms CMS structure to free
 */
void HITLS_CMS_Free(HITLS_CMS *cms);

/**
 * @ingroup cms
 * @brief cms parse
 * @par Description: parse cms buffer, and set the cms struct. Now only support to parse signeddata.
 *
 * @attention Only support to parse cms buffer.
 * @param libCtx         [IN] lib context
 * @param attrName       [IN] attribute name
 * @param param          [IN] parameter
 * @param encode         [IN] encode data
 * @param cms            [OUT] the cms struct.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_ProviderParseBuff(HITLS_PKI_LibCtx *libCtx, const char *attrName, const BSL_Param *param,
    const BSL_Buffer *encode, HITLS_CMS **cms);

/**
 * @ingroup cms
 * @brief cms parse file
 * @par Description: parse cms file, and set the cms struct.
 *
 * @attention Only support to parse cms files.
 * @param libCtx         [IN] lib context
 * @param attrName       [IN] attribute name
 * @param param          [IN] parameter
 * @param path           [IN] cms file path.
 * @param cms            [OUT] the cms struct.
 * @retval #HITLS_PKI_SUCCESS, success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_ProviderParseFile(HITLS_PKI_LibCtx *libCtx, const char *attrName, const BSL_Param *param,
    const char *path, HITLS_CMS **cms);

/**
 * @ingroup cms
 * @brief Create signer information and perform one-shot signing.
 * @par Description:
 *   - Always builds a CMS_SignerInfo from the supplied certificate using the requested version.
 *   - The function performs a complete one-shot signing flow and adds the generated SignerInfo
 *     into the CMS SignedData structure.
 *
 * @param cms             [IN] CMS SignedData handle that will own the signer (must be SignedData type)
 * @param prvKey          [IN] Private key used for signing
 * @param cert            [IN] Signer certificate used to derive identifier fields
 * @param msg             [IN] Message buffer to sign
 * @param optionalParam   [IN] Optional parameters (can be NULL), including
 *                             HITLS_CMS_PARAM_SET_ALG_PROTECTION for signed attributes.
 * @retval #HITLS_PKI_SUCCESS on success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_DataSign(HITLS_CMS *cms, CRYPT_EAL_PkeyCtx *prvKey, HITLS_X509_Cert *cert, BSL_Buffer *msg,
    const BSL_Param *optionalParam);

/**
 * @ingroup cms
 * @brief Verify CMS SignedData signatures
 * @par Description: Verify all signatures in the CMS SignedData structure.
 *
 * @attention The message data must be provided for detached SignedData; it is optional for non-detached.
 *            This interface dose not impose an upper limit on the number of certificates.
 * @param cms             [IN] CMS structure containing signatures to verify
 * @param msg             [IN] Message data to verify (required for detached, optional for non-detached)
 * @param inputParam      [IN] Optional parameters (can be NULL). It may contain untrusted cert-list, ca-cert list,
 *                             store flags, and HITLS_CMS_PARAM_VERIFY_PURPOSE.
 * @param output          [OUT] If not NULL, returns the actual message buffer used for verification
 *                             (points to msg for detached, or to embedded content for attached)
 * @retval #HITLS_PKI_SUCCESS on success (all signatures are valid).
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_DataVerify(HITLS_CMS *cms, BSL_Buffer *msg, const BSL_Param *inputParam, BSL_Buffer *output);

/**
 * @ingroup cms
 * @brief Initialize streaming operation for CMS SignedData (unified interface)
 * @par Description: Unified interface for initializing streaming operations.
 *
 * Streams detached SignedData through DataUpdate and DataFinal. ML-DSA, SLH-DSA,
 * and HSS/LMS require signed attributes in streaming mode.
 *
 * @attention A repeated initialization resets the streaming digest state.
 * @param cms             [IN/OUT] CMS structure to initialize
 * @param option           [IN] Operation option，ref hitls_pki_types.h
 * @param param            [IN] Optional parameters (can be NULL).
 * @retval #HITLS_PKI_SUCCESS on success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_DataInit(int32_t option, HITLS_CMS *cms, const BSL_Param *param);

/**
 * @ingroup cms
 * @brief Update streaming operation with input data chunk (unified interface)
 * @par Description: Deal with a chunk of detached input data. This function can be
 * called multiple times to process the input data in chunks.
 *
 * Works for both sign and verify.
 *
 * @attention Call HITLS_CMS_DataInit before calling this function.
 * @param cms             [IN/OUT] CMS structure
 * @param input           [IN] Input data chunk to process
 * @retval #HITLS_PKI_SUCCESS on success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_DataUpdate(HITLS_CMS *cms, const BSL_Buffer *input);

/**
 * @ingroup cms
 * @brief Finalize streaming operation (unified interface)
 * @par Description:
 * Finalize the streaming operation. For sign, this generates the signature and adds
 * the completed SignerInfo to the CMS structure. For verification, this finalizes the
 * digest computation, compares with message-digest attributes, and verifies all signatures.
 *
 * The function determines the operation type based on the option set in HITLS_CMS_DataInit.
 *
 * @attention Call HITLS_CMS_DataInit before calling this function.
 * @param cms             [IN/OUT] CMS structure
 * @param param            [IN] Parameters:
 *                            - For signing: Optional parameters (can be NULL) for signature
 *                            - For verification: Optional parameters (can be NULL) containing untrusted cert-list,
 *                                              ca-cert list, etc.
 * @retval #HITLS_PKI_SUCCESS on success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_DataFinal(HITLS_CMS *cms, const BSL_Param *param);

/**
 * @ingroup cms
 * @brief Control and modify CMS auxiliary data (certificates, CRLs, etc.), or read the fields of a CMS structure
 * @par Description:
 * Supported cmd values in hitls_pki_types.h: HITLS_CMS_Cmd.
 *
 * The following commands read a SignedData, either parsed or generated:
 * - HITLS_CMS_GET_VERSION: val is int32_t *, valLen is sizeof(int32_t). Outputs the SignedData version. It is 0
 *   for a SignedData that is being generated and has not been signed yet.
 * - HITLS_CMS_GET_DIGEST_ALGS: val is BSL_Buffer *, valLen is sizeof(BSL_Buffer), val->data must be NULL.
 *   Outputs the digestAlgorithms set as an array of int32_t (BslCid) in val->data, and the size of the array
 *   in bytes in val->dataLen. The array is allocated here and the caller frees it with BSL_SAL_Free.
 *   If the set is empty, val->data is NULL and val->dataLen is 0.
 * - HITLS_CMS_GET_CERTS: val is HITLS_X509_List **, valLen is sizeof(HITLS_X509_List *), *val must be NULL.
 *   Outputs the list of the embedded certificates (HITLS_X509_Cert), which is NULL or empty if there is none.
 *   The list belongs to cms: it is read-only, must not be freed, and is valid until cms is modified or freed.
 * - HITLS_CMS_GET_CRLS: same as HITLS_CMS_GET_CERTS, for the list of the embedded CRLs (HITLS_X509_Crl).
 * - HITLS_CMS_GET_SIGNER_CERTS: val is HITLS_X509_List **, valLen is sizeof(HITLS_X509_List *), *val must be NULL.
 *   Outputs a new list in SignerInfo order. Each entry is the first embedded HITLS_X509_Cert matching the
 *   issuer name and serial number (v1) or subject key identifier (v3). Entries may repeat.
 *   These matches are not verified. Use HITLS_CMS_DataVerify for signature and certificate verification.
 *   The certificates belong to cms and are valid until cms is modified or freed. The caller frees only the list,
 *   with BSL_LIST_FreeWithoutData.
 *   Fails with HITLS_CMS_ERR_SIGNEDDATA_NO_SIGNERINFO if there is no SignerInfo, and with
 *   HITLS_CMS_ERR_SIGNEDDATA_NO_FIND_CERT if the certificate of any signer is not embedded.
 *
 * @param cms             [IN/OUT] CMS structure to modify or read
 * @param cmd             [IN] Control command (e.g., add cert, add crl)
 * @param val             [IN/OUT] Pointer to data or object for the command
 * @param valLen          [IN] Length of data pointed by val (if applicable)
 * @retval #HITLS_PKI_SUCCESS on success.
 *         Error codes can be found in hitls_pki_errno.h
 */
int32_t HITLS_CMS_Ctrl(HITLS_CMS *cms, int32_t cmd, void *val, uint32_t valLen);

#ifdef __cplusplus
}
#endif

#endif // HITLS_PKI_CMS_H
