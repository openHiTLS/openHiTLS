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
 * @defgroup crypt_eal_milenage
 * @ingroup crypt
 * @brief MILENAGE and MILENAGE-256 authentication and key generation functions of 3GPP AKA
 *
 * Lengths in bytes:
 *
 *     value               MILENAGE    MILENAGE-256
 *     K                   16          16 or 32
 *     OP, OPc             16          32
 *     RAND                16          16, 18, 20, ..., 32
 *     SQN                 6           6 to 12
 *     AMF                 2           2
 *     MAC-A, MAC-S        8           8 to 32
 *     RES                 8           4 to 32
 *     CK, IK              16          16 to 32
 *     AK, AK*             6           6 to 12
 *     constant ci         16          16
 *
 * In MILENAGE-256 the lengths of RAND, K, SQN and of the output are inputs of the functions: a shorter output is
 * not a prefix of a longer one. Both sides of an authentication therefore have to use the same lengths.
 *
 * An output buffer may overlap the input buffers of the same call. The output buffers of one call must not overlap
 * each other.
 *
 * Side channels: K, OP, OPc and everything derived from them is processed in constant time, that is without
 * secret-dependent branches, memory addresses or instructions of data-dependent duration, by a bitsliced kernel or by
 * the AES instructions of the ARMv8 Crypto Extension. Intermediate values are cleared before a function returns, and
 * MAC-A and MAC-S are compared in constant time. Power analysis, electromagnetic analysis and fault injection are
 * outside the scope of this software implementation.
 *
 * In builds with the ARMv8 assembly, the CPU capabilities detected by CRYPT_EAL_Init (#CRYPT_EAL_INIT_CPU) select the
 * kernel when the key is set: the AES instructions if the CPU has them, otherwise the bitsliced kernel. If the
 * capabilities include FEAT_DIT (ARMv8.4), PSTATE.DIT is set during the computation.
 */

#ifndef CRYPT_EAL_MILENAGE_H
#define CRYPT_EAL_MILENAGE_H

#include <stdint.h>
#include "crypt_errno.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CRYPT_EAL_MilenageCtx CRYPT_EAL_MilenageCtx;

/**
 * @ingroup crypt_eal_milenage
 * @brief MILENAGE algorithm set
 */
typedef enum {
    CRYPT_MILENAGE_128 = 0, /**< MILENAGE, 3GPP TS 35.205/35.206: AES-128 kernel, 128-bit K. */
    CRYPT_MILENAGE_256 = 1, /**< MILENAGE-256, 3GPP TS 35.234/35.235: Rijndael-256-256 kernel, 128-bit or 256-bit K. */
} CRYPT_MILENAGE_AlgId;

/**
 * @ingroup crypt_eal_milenage
 * @brief Form of the operator variant algorithm configuration field passed with the key
 */
typedef enum {
    CRYPT_MILENAGE_OP = 0, /**< OP: OPc is derived from OP and K. */
    CRYPT_MILENAGE_OPC = 1, /**< OPc, as stored for a subscriber. */
} CRYPT_MILENAGE_OpType;

/**
 * @ingroup crypt_eal_milenage
 * @brief Function that derives the anonymity key AK* of the re-synchronisation token AUTS
 */
typedef enum {
    CRYPT_MILENAGE_AUTS_F5STAR = 0, /**< f5*: AK* is derived from RAND. */
    CRYPT_MILENAGE_AUTS_F5STARSTAR = 1, /**< f5** of MILENAGE-256: AK* is derived from RAND and MAC-S. */
} CRYPT_MILENAGE_AutsAkFunc;

#define CRYPT_MILENAGE_AMF_LEN   2 /**< Length of the authentication management field AMF in bytes. */
#define CRYPT_MILENAGE_CONST_LEN 16 /**< Length of an algorithm constant ci in bytes. */

#define CRYPT_MILENAGE_128_KEY_LEN  16 /**< MILENAGE: length of K in bytes. */
#define CRYPT_MILENAGE_128_OP_LEN   16 /**< MILENAGE: length of OP and OPc in bytes. */
#define CRYPT_MILENAGE_128_RAND_LEN 16 /**< MILENAGE: length of RAND in bytes. */
#define CRYPT_MILENAGE_128_SQN_LEN  6 /**< MILENAGE: length of SQN in bytes. */
#define CRYPT_MILENAGE_128_AK_LEN   6 /**< MILENAGE: length of AK and AK* in bytes. */
#define CRYPT_MILENAGE_128_MAC_LEN  8 /**< MILENAGE: length of MAC-A and MAC-S in bytes. */
#define CRYPT_MILENAGE_128_RES_LEN  8 /**< MILENAGE: length of RES in bytes. */
#define CRYPT_MILENAGE_128_CK_LEN   16 /**< MILENAGE: length of CK in bytes. */
#define CRYPT_MILENAGE_128_IK_LEN   16 /**< MILENAGE: length of IK in bytes. */
#define CRYPT_MILENAGE_128_AUTN_LEN 16 /**< MILENAGE: length of AUTN in bytes. */
#define CRYPT_MILENAGE_128_AUTS_LEN 14 /**< MILENAGE: length of AUTS in bytes. */

#define CRYPT_MILENAGE_256_OP_LEN           32 /**< MILENAGE-256: length of OP and OPc in bytes. */
#define CRYPT_MILENAGE_256_MIN_KEY_LEN      16 /**< MILENAGE-256: length of a 128-bit K in bytes. */
#define CRYPT_MILENAGE_256_MAX_KEY_LEN      32 /**< MILENAGE-256: length of a 256-bit K in bytes. */
#define CRYPT_MILENAGE_256_MIN_RAND_LEN     16 /**< MILENAGE-256: minimum length of RAND in bytes. */
#define CRYPT_MILENAGE_256_MAX_RAND_LEN     32 /**< MILENAGE-256: maximum length of RAND in bytes. */
#define CRYPT_MILENAGE_256_MIN_SQN_LEN      6 /**< MILENAGE-256: minimum length of SQN in bytes. */
#define CRYPT_MILENAGE_256_MAX_SQN_LEN      12 /**< MILENAGE-256: maximum length of SQN in bytes. */
#define CRYPT_MILENAGE_256_MIN_AK_LEN       6 /**< MILENAGE-256: minimum length of AK and AK* in bytes. */
#define CRYPT_MILENAGE_256_MAX_AK_LEN       12 /**< MILENAGE-256: maximum length of AK and AK* in bytes. */
#define CRYPT_MILENAGE_256_MIN_MAC_LEN      8 /**< MILENAGE-256: minimum length of MAC-A and MAC-S in bytes. */
#define CRYPT_MILENAGE_256_MAX_MAC_LEN      32 /**< MILENAGE-256: maximum length of MAC-A and MAC-S in bytes. */
#define CRYPT_MILENAGE_256_MIN_RES_LEN      4 /**< MILENAGE-256: minimum length of RES in bytes. */
#define CRYPT_MILENAGE_256_MAX_RES_LEN      32 /**< MILENAGE-256: maximum length of RES in bytes. */
#define CRYPT_MILENAGE_256_MIN_CK_LEN       16 /**< MILENAGE-256: minimum length of CK in bytes. */
#define CRYPT_MILENAGE_256_MAX_CK_LEN       32 /**< MILENAGE-256: maximum length of CK in bytes. */
#define CRYPT_MILENAGE_256_MIN_IK_LEN       16 /**< MILENAGE-256: minimum length of IK in bytes. */
#define CRYPT_MILENAGE_256_MAX_IK_LEN       32 /**< MILENAGE-256: maximum length of IK in bytes. */
#define CRYPT_MILENAGE_256_MAX_AUTN_LEN     46 /**< MILENAGE-256: maximum length of AUTN in bytes. */
#define CRYPT_MILENAGE_256_MAX_AUTS_LEN     44 /**< MILENAGE-256: maximum length of AUTS in bytes. */
#define CRYPT_MILENAGE_256_MAX_ALGONAME_LEN 31 /**< MILENAGE-256: maximum length of ALGONAME in bytes. */

/**
 * @ingroup crypt_eal_milenage
 * @brief   Create a MILENAGE context.
 *
 * A new context holds the default constants of the specification, for MILENAGE-256 the algorithm name
 * "MILENAGE2.0" of 3GPP, and derives AK* of the re-synchronisation token with f5*.
 *
 * @param   id [IN] Algorithm set
 *
 * @retval  CRYPT_EAL_MilenageCtx pointer if successful, NULL if failed
 */
CRYPT_EAL_MilenageCtx *CRYPT_EAL_MilenageNewCtx(CRYPT_MILENAGE_AlgId id);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Clear and release a MILENAGE context.
 *
 * @param   ctx [IN] Context to release, may be NULL
 */
void CRYPT_EAL_MilenageFreeCtx(CRYPT_EAL_MilenageCtx *ctx);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Set the subscriber key K together with OP or OPc.
 *
 * The context can be re-keyed any number of times, which avoids one allocation per subscriber on the network side.
 * The settings made by CRYPT_EAL_MilenageSetConst, CRYPT_EAL_MilenageSetAlgoName and
 * CRYPT_EAL_MilenageSetAutsAkFunc are kept.
 *
 * @param   ctx    [IN/OUT] MILENAGE context
 * @param   key    [IN] Subscriber key K
 * @param   keyLen [IN] Length of K
 * @param   opType [IN] Whether op holds OP or OPc
 * @param   op     [IN] OP or OPc
 * @param   opLen  [IN] Length of op
 *
 * @retval  #CRYPT_SUCCESS              Success
 * @retval  #CRYPT_NULL_INPUT           ctx, key or op is NULL
 * @retval  #CRYPT_INVALID_ARG          opType is invalid
 * @retval  #CRYPT_MILENAGE_ERR_KEY_LEN keyLen is invalid
 * @retval  #CRYPT_MILENAGE_ERR_OP_LEN  opLen is invalid
 */
int32_t CRYPT_EAL_MilenageSetKey(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *key, uint32_t keyLen,
                                 CRYPT_MILENAGE_OpType opType, const uint8_t *op, uint32_t opLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Get OPc of the current key, for example to personalise a USIM from K and OP.
 *
 * @param   ctx    [IN] MILENAGE context with a key
 * @param   opc    [OUT] OPc
 * @param   opcLen [IN/OUT] Size of the opc buffer / length of OPc
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN The opc buffer is too small
 */
int32_t CRYPT_EAL_MilenageGetOpc(const CRYPT_EAL_MilenageCtx *ctx, uint8_t *opc, uint32_t *opcLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Replace one of the algorithm constants by an operator-specific value.
 *
 * The constants are public configuration data and are not handled as secrets.
 *
 * MILENAGE has the pairs (ci, ri) for i = 1 to 5. According to 3GPP TS 35.206 clause 5.3 the five pairs have to
 * differ from each other, otherwise two functions can produce the same output. Identical pairs may exist while the
 * constants are being set, but the functions that compute with them return #CRYPT_MILENAGE_ERR_CONST until all
 * pairs differ. The same clause recommends that c1 has even parity and that c2 to c5 have odd parity, as the
 * default constants have; this is not checked.
 *
 * MILENAGE-256 has the constants ci for i = 0 to 7, which belong to f1*, f1, f2, f3, f4, f5, f5* and f5**, and no
 * rotations. Any values are allowed, including identical ones.
 *
 * @param   ctx   [IN/OUT] MILENAGE context
 * @param   index [IN] Index i of the constant
 * @param   c     [IN] Constant ci, first byte first
 * @param   cLen  [IN] Length of ci, #CRYPT_MILENAGE_CONST_LEN
 * @param   r     [IN] MILENAGE: rotation amount ri in bits, 0 to 127. MILENAGE-256: 0
 *
 * @retval  #CRYPT_SUCCESS            Success
 * @retval  #CRYPT_NULL_INPUT         ctx or c is NULL
 * @retval  #CRYPT_MILENAGE_ERR_CONST index, cLen or r is out of range
 */
int32_t CRYPT_EAL_MilenageSetConst(CRYPT_EAL_MilenageCtx *ctx, uint32_t index, const uint8_t *c, uint32_t cLen,
                                   uint32_t r);

/**
 * @ingroup crypt_eal_milenage
 * @brief   MILENAGE-256: set the algorithm name ALGONAME that enters the derivation of OPc from OP.
 *
 * 3GPP uses "MILENAGE2.0", which is the default; other names are meant for uses of the algorithm framework outside
 * 3GPP. The name takes effect when CRYPT_EAL_MilenageSetKey is next called with OP.
 *
 * @param   ctx     [IN/OUT] MILENAGE-256 context
 * @param   name    [IN] ASCII characters of the name without a terminating zero, may be NULL if nameLen is 0
 * @param   nameLen [IN] Length of the name, at most #CRYPT_MILENAGE_256_MAX_ALGONAME_LEN
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               ctx is NULL, or name is NULL and nameLen is not 0
 * @retval  #CRYPT_MILENAGE_ERR_NOT_SUPPORT The context is not a MILENAGE-256 context
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN nameLen is too large
 * @retval  #CRYPT_INVALID_ARG              The name contains a byte that is zero or not ASCII
 */
int32_t CRYPT_EAL_MilenageSetAlgoName(CRYPT_EAL_MilenageCtx *ctx, const uint8_t *name, uint32_t nameLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Select the function that CRYPT_EAL_MilenageGenAuts and CRYPT_EAL_MilenageVerifyAuts use for AK*.
 *
 * f5** of MILENAGE-256 makes AK* depend on MAC-S, so that two AUTS tokens of one RAND do not reveal the difference
 * of their sequence numbers. The USIM and the network have to use the same function.
 *
 * @param   ctx  [IN/OUT] MILENAGE context
 * @param   func [IN] f5* or f5**
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               ctx is NULL
 * @retval  #CRYPT_INVALID_ARG              func is invalid
 * @retval  #CRYPT_MILENAGE_ERR_NOT_SUPPORT f5** is requested and the context is not a MILENAGE-256 context
 */
int32_t CRYPT_EAL_MilenageSetAutsAkFunc(CRYPT_EAL_MilenageCtx *ctx, CRYPT_MILENAGE_AutsAkFunc func);

/**
 * @ingroup crypt_eal_milenage
 * @brief   f1: network authentication code MAC-A.
 *
 * @param   ctx    [IN] MILENAGE context with a key
 * @param   rnd    [IN] Random challenge RAND
 * @param   rndLen [IN] Length of RAND
 * @param   sqn    [IN] Sequence number SQN
 * @param   sqnLen [IN] Length of SQN
 * @param   amf    [IN] Authentication management field AMF, #CRYPT_MILENAGE_AMF_LEN bytes
 * @param   mac    [OUT] MAC-A
 * @param   macLen [IN] Length of MAC-A
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageF1(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, const uint8_t *sqn,
                             uint32_t sqnLen, const uint8_t *amf, uint8_t *mac, uint32_t macLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   f1*: re-synchronisation authentication code MAC-S.
 *
 * The parameters and return values are those of CRYPT_EAL_MilenageF1 with MAC-S in place of MAC-A.
 */
int32_t CRYPT_EAL_MilenageF1Star(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                 const uint8_t *sqn, uint32_t sqnLen, const uint8_t *amf, uint8_t *mac,
                                 uint32_t macLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   f2, f3, f4 and f5: RES, CK, IK and AK.
 *
 * An output whose pointer is NULL is not computed and its length is ignored. All requested outputs are computed
 * by one parallel pass of the kernel.
 *
 * @param   ctx    [IN] MILENAGE context with a key
 * @param   rnd    [IN] Random challenge RAND
 * @param   rndLen [IN] Length of RAND
 * @param   res    [OUT] f2 output RES, may be NULL
 * @param   resLen [IN] Length of RES
 * @param   ck     [OUT] f3 output CK, may be NULL
 * @param   ckLen  [IN] Length of CK
 * @param   ik     [OUT] f4 output IK, may be NULL
 * @param   ikLen  [IN] Length of IK
 * @param   ak     [OUT] f5 output AK, may be NULL
 * @param   akLen  [IN] Length of AK
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               ctx or rnd is NULL, or no output is requested
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageF2345(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, uint8_t *res,
                                uint32_t resLen, uint8_t *ck, uint32_t ckLen, uint8_t *ik, uint32_t ikLen, uint8_t *ak,
                                uint32_t akLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   f5*: anonymity key AK* of the re-synchronisation message.
 *
 * @param   ctx    [IN] MILENAGE context with a key
 * @param   rnd    [IN] Random challenge RAND
 * @param   rndLen [IN] Length of RAND
 * @param   ak     [OUT] AK*
 * @param   akLen  [IN] Length of AK*
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageF5Star(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen, uint8_t *ak,
                                 uint32_t akLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   f5** of MILENAGE-256: anonymity key AK* of the re-synchronisation message, bound to MAC-S.
 *
 * @param   ctx     [IN] MILENAGE-256 context with a key
 * @param   rnd     [IN] Random challenge RAND
 * @param   rndLen  [IN] Length of RAND
 * @param   macS    [IN] MAC-S of the re-synchronisation message, the output of f1*
 * @param   macSLen [IN] Length of MAC-S
 * @param   ak      [OUT] AK*
 * @param   akLen   [IN] Length of AK*
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NOT_SUPPORT The context is not a MILENAGE-256 context
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageF5StarStar(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *macS, uint32_t macSLen, uint8_t *ak, uint32_t akLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Network side: generate AUTN, XRES, CK and IK of an authentication vector for a given RAND and SQN.
 *
 * AUTN = (SQN ^ AK) || AMF || MAC-A, where AK has the length of SQN and MAC-A the remaining autnLen - sqnLen -
 * #CRYPT_MILENAGE_AMF_LEN bytes. f1 to f5 share the first kernel call and run in one parallel pass, which is
 * faster than calling CRYPT_EAL_MilenageF1 and CRYPT_EAL_MilenageF2345 one after the other.
 *
 * @param   ctx     [IN] MILENAGE context with a key
 * @param   rnd     [IN] Random challenge RAND, to be drawn from a cryptographic random number generator
 * @param   rndLen  [IN] Length of RAND
 * @param   sqn     [IN] Sequence number SQN
 * @param   sqnLen  [IN] Length of SQN
 * @param   amf     [IN] Authentication management field AMF, #CRYPT_MILENAGE_AMF_LEN bytes
 * @param   autn    [OUT] Authentication token AUTN
 * @param   autnLen [IN] Length of AUTN
 * @param   res     [OUT] Expected response XRES
 * @param   resLen  [IN] Length of XRES
 * @param   ck      [OUT] Cipher key CK
 * @param   ckLen   [IN] Length of CK
 * @param   ik      [OUT] Integrity key IK
 * @param   ikLen   [IN] Length of IK
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageGenAuthVector(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                        const uint8_t *sqn, uint32_t sqnLen, const uint8_t *amf, uint8_t *autn,
                                        uint32_t autnLen, uint8_t *res, uint32_t resLen, uint8_t *ck, uint32_t ckLen,
                                        uint8_t *ik, uint32_t ikLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   USIM side: verify AUTN of a challenge and derive SQN, RES, CK and IK.
 *
 * AUTN is split as described for CRYPT_EAL_MilenageGenAuthVector. MAC-A is compared in constant time. Nothing is
 * written to the outputs when the verification fails. Whether the recovered SQN is fresh has to be checked by the
 * caller; RES, CK and IK must not be used before that.
 *
 * @param   ctx     [IN] MILENAGE context with a key
 * @param   rnd     [IN] Random challenge RAND
 * @param   rndLen  [IN] Length of RAND
 * @param   autn    [IN] Authentication token AUTN
 * @param   autnLen [IN] Length of AUTN
 * @param   sqn     [OUT] Sequence number SQN recovered from AUTN
 * @param   sqnLen  [IN] Length of SQN
 * @param   res     [OUT] Response RES
 * @param   resLen  [IN] Length of RES
 * @param   ck      [OUT] Cipher key CK
 * @param   ckLen   [IN] Length of CK
 * @param   ik      [OUT] Integrity key IK
 * @param   ikLen   [IN] Length of IK
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 * @retval  #CRYPT_MILENAGE_ERR_MAC_VERIFY  MAC-A in AUTN is wrong
 */
int32_t CRYPT_EAL_MilenageVerifyAutn(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *autn, uint32_t autnLen, uint8_t *sqn, uint32_t sqnLen, uint8_t *res,
                                     uint32_t resLen, uint8_t *ck, uint32_t ckLen, uint8_t *ik, uint32_t ikLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   USIM side: generate the re-synchronisation token AUTS = (SQNms ^ AK*) || MAC-S.
 *
 * AK* has the length of SQNms and MAC-S the remaining autsLen - sqnLen bytes. MAC-S is computed over an all-zero
 * AMF as required by 3GPP TS 33.102 clause 6.3.3. AK* is the output of the function selected by
 * CRYPT_EAL_MilenageSetAutsAkFunc.
 *
 * @param   ctx     [IN] MILENAGE context with a key
 * @param   rnd     [IN] RAND of the challenge that is answered
 * @param   rndLen  [IN] Length of RAND
 * @param   sqnMs   [IN] Sequence number SQNms of the USIM
 * @param   sqnLen  [IN] Length of SQNms
 * @param   auts    [OUT] Re-synchronisation token AUTS
 * @param   autsLen [IN] Length of AUTS
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 */
int32_t CRYPT_EAL_MilenageGenAuts(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                  const uint8_t *sqnMs, uint32_t sqnLen, uint8_t *auts, uint32_t autsLen);

/**
 * @ingroup crypt_eal_milenage
 * @brief   Network side: verify the re-synchronisation token AUTS and recover SQNms.
 *
 * AUTS is split as described for CRYPT_EAL_MilenageGenAuts. MAC-S is compared in constant time. Nothing is written
 * to sqnMs when the verification fails.
 *
 * @param   ctx     [IN] MILENAGE context with a key
 * @param   rnd     [IN] RAND of the challenge that was rejected
 * @param   rndLen  [IN] Length of RAND
 * @param   auts    [IN] Re-synchronisation token AUTS
 * @param   autsLen [IN] Length of AUTS
 * @param   sqnMs   [OUT] Sequence number SQNms of the USIM
 * @param   sqnLen  [IN] Length of SQNms
 *
 * @retval  #CRYPT_SUCCESS                  Success
 * @retval  #CRYPT_NULL_INPUT               A pointer is NULL
 * @retval  #CRYPT_MILENAGE_ERR_NO_KEY      The key has not been set
 * @retval  #CRYPT_MILENAGE_ERR_CONST       MILENAGE: two of the pairs (ci, ri) are identical
 * @retval  #CRYPT_MILENAGE_ERR_INVALID_LEN A length is invalid
 * @retval  #CRYPT_MILENAGE_ERR_MAC_VERIFY  MAC-S in AUTS is wrong
 */
int32_t CRYPT_EAL_MilenageVerifyAuts(const CRYPT_EAL_MilenageCtx *ctx, const uint8_t *rnd, uint32_t rndLen,
                                     const uint8_t *auts, uint32_t autsLen, uint8_t *sqnMs, uint32_t sqnLen);

#ifdef __cplusplus
}
#endif

#endif /* CRYPT_EAL_MILENAGE_H */
