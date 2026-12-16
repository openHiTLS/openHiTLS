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

#ifndef HITLS_MTC_PROOF_H
#define HITLS_MTC_PROOF_H

#include "hitls_build.h"
#ifdef HITLS_PKI_MTC

#include <stdint.h>
#include <stdbool.h>
#include "bsl_types.h"
#include "crypt_algid.h"
#include "crypt_eal_md.h"
#include "crypt_eal_pkey.h"
#include "hitls_pki_mtc.h"
#include "hitls_mtc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MTC_PROOF_UINT64_SIZE       8u
#define MTC_PROOF_UINT48_SIZE       6u  /* MTCProof start/end on the wire */
#define MTC_PROOF_LEN_PREFIX_1      1u
#define MTC_PROOF_LEN_PREFIX_2      2u
#define MTC_PROOF_LEN_PREFIX_3      3u
#define MTC_PROOF_MAX_U24           0xFFFFFFu
#define MTC_PROOF_FIXED_HEADER_SIZE (MTC_PROOF_UINT48_SIZE * 2u)

/* draft-09 §Signature Format domain-separation label: "subtree/v1\n\0" (12 bytes) */
#define MTC_COSIGN_LABEL_SIZE       12u
#define MTC_COSIGN_LABEL            "subtree/v1\n"

#define MTC_DEFAULT_HASH_SIZE       32u /* SHA-256 */

typedef struct {
    HITLS_MTC_TrustAnchorId cosignerId;
    uint8_t *signature;
    uint32_t signatureLen;
} HITLS_MTC_CosignerSig;

typedef struct {
    uint8_t *extensions;
    uint32_t extensionsLen;
    uint64_t start;
    uint64_t end;
    uint8_t *inclusionProof;
    uint32_t inclusionProofLen;
    HITLS_MTC_CosignerSig *signatures;
    uint32_t signatureCount;
} HITLS_MTC_Proof;

typedef struct {
    HITLS_MTC_TrustAnchorId cosignerId;
    const CRYPT_EAL_PkeyCtx *pubKey;
    int32_t sigAlgCid;
    CRYPT_MD_AlgId mdAlg;
    CRYPT_MD_AlgId mgfMdAlg;            /* RSA-PSS MGF1 digest (0 defaults to mdAlg) */
    int32_t pssSaltLen;                 /* RSA-PSS salt length */
    bool hasPssSaltLen;                 /* true when pssSaltLen was explicitly specified (including 0) */
} HITLS_MTC_Cosigner;

typedef struct {
    uint16_t logNumber;
    HITLS_MTC_TrustAnchorId logId;
    uint64_t start;
    uint64_t end;
    uint8_t hash[64];
    uint32_t hashLen;
} HITLS_MTC_TrustedSubtree;

typedef struct {
    uint64_t start;
    uint64_t end;
} HITLS_MTC_SerialRange;

typedef bool (*HITLS_MTC_CosignerPolicyCb)(
    const HITLS_MTC_TrustAnchorId *verifiedIds,
    uint32_t verifiedCount,
    void *userData);

typedef struct {
    HITLS_MTC_TrustAnchorId caId;
    CRYPT_MD_AlgId hashAlg;
    const HITLS_MTC_Cosigner *cosigners;
    uint32_t cosignerCount;
    uint32_t minCosignerCount;
    bool allowWithoutCaCosigner;
    HITLS_MTC_CosignerPolicyCb cosignerPolicyCb;
    void *cosignerPolicyArg;
    const HITLS_MTC_TrustedSubtree *trustedSubtrees;
    uint32_t trustedSubtreeCount;
    uint64_t minSerial;
    uint64_t maxSerial;
    const HITLS_MTC_SerialRange *revokedRanges;
    uint32_t revokedRangeCount;
} HITLS_MTC_VerifyParam;

typedef struct {
    HITLS_MTC_TrustAnchorId caId;
    CRYPT_MD_AlgId hashAlg;
    int32_t sigAlgCid;
    CRYPT_MD_AlgId sigMdAlg;
    CRYPT_MD_AlgId sigMgfMdAlg;
    int32_t pssSaltLen;
    bool hasPssSaltLen;
    bool canSignCrl;
    CRYPT_EAL_PkeyCtx *pubKey;
    uint8_t *ski;
    uint32_t skiLen;
    uint64_t minSerial;
    uint64_t maxSerial;
} HITLS_MTC_CaInfo;

typedef struct {
    uint64_t start;
    uint64_t end;
} HITLS_MTC_SubtreeRange;

typedef struct {
    uint64_t number;
    uint64_t treeSize;
    uint64_t expiry;
} HITLS_MTC_Landmark;

typedef struct {
    HITLS_MTC_TrustAnchorId baseId;
    HITLS_MTC_Landmark *landmarks;
    uint32_t landmarkCount;
} HITLS_MTC_LandmarkSeq;

typedef struct {
    CRYPT_EAL_PkeyCtx *pubKey;
    BSL_Buffer ski;
    bool canSignCrl;
} HITLS_MTC_CrlIssuer;

typedef struct {
    uint32_t minSecurityBits;          /* 0 = disabled */
    CRYPT_EAL_LibCtx *libCtx;          /* Provider library context */
    const char *attrName;              /* Provider attribute query */
#ifdef HITLS_CRYPTO_SM2
    const BSL_Buffer *sm2UserId;       /* SM2 cosigner user ID from StoreCtx */
#endif
    HITLS_MTC_CrlIssuer *crlIssuerOut;
} HITLS_MTC_VerifyOpts;

/* Internal trust-store refcount and verification hooks (called by x509_verify) */
int32_t HitlsMtcTrustStoreUpRef(HITLS_MTC_TrustStore *store);

int32_t HITLS_MTC_VerifyCertWithStore(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_TrustStore *store,
    const HITLS_MTC_VerifyOpts *opts);

/* MTCProof codec.
 * Precondition for HITLS_MTC_ProofDecode: *proof MUST be empty (zero-initialized or
 * cleaned via HITLS_MTC_ProofClean before reuse); passing a populated struct without
 * cleaning leaks prior allocations. Decoding constructs into a temporary object,
 * cleans temporary allocations on error without modifying *proof, and commits *proof
 * only on HITLS_PKI_SUCCESS. */
int32_t HITLS_MTC_ProofDecode(const uint8_t *buf, uint32_t bufLen, HITLS_MTC_Proof *proof);
int32_t HITLS_MTC_ProofEncode(const HITLS_MTC_Proof *proof, uint8_t *buf, uint32_t *bufLen);
void HITLS_MTC_ProofClean(HITLS_MTC_Proof *proof);

/* Unified internal PKI provider-aware MD helpers (hidden in libhitls_pki). */
CRYPT_EAL_MdCtx *HITLS_MTC_MdNewCtx(CRYPT_EAL_LibCtx *libCtx, CRYPT_MD_AlgId mdAlgId,
    const char *attrName);
int32_t HITLS_MTC_MdOneshot(CRYPT_EAL_LibCtx *libCtx, CRYPT_MD_AlgId mdAlgId,
    const char *attrName, const uint8_t *in, uint32_t inLen,
    uint8_t *out, uint32_t *outLen);

/* Verification & log entry helpers */
int32_t HITLS_MTC_SplitSerial(uint64_t serial, uint16_t *logNumber, uint64_t *index);

int32_t HITLS_MTC_VerifyCertPlants(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_VerifyParam *param);

int32_t HITLS_MTC_VerifyCertPlantsEx(
    int32_t signAlgCid,
    const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *sigValue, uint32_t sigValueLen,
    const HITLS_MTC_VerifyParam *param,
    const HITLS_MTC_VerifyOpts *opts);

int32_t HITLS_MTC_BuildLogEntry(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    CRYPT_MD_AlgId hashAlg, uint8_t **entryDer, uint32_t *entryDerLen);

int32_t HITLS_MTC_BuildLogEntryEx(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    CRYPT_MD_AlgId hashAlg, CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    uint8_t **entryDer, uint32_t *entryDerLen);

int32_t HITLS_MTC_ComputeEntryHash(const uint8_t *entryDer, uint32_t entryDerLen,
    const uint8_t *ext, uint32_t extLen, CRYPT_MD_AlgId hashAlg,
    uint8_t *hash, uint32_t *hashLen);

int32_t HITLS_MTC_ComputeEntryHashEx(const uint8_t *entryDer, uint32_t entryDerLen,
    const uint8_t *ext, uint32_t extLen, CRYPT_MD_AlgId hashAlg,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    uint8_t *hash, uint32_t *hashLen);

int32_t HITLS_MTC_ComputeEntryHashDirect(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *ext, uint32_t extLen, CRYPT_MD_AlgId hashAlg,
    uint8_t *hash, uint32_t *hashLen);

int32_t HITLS_MTC_ComputeEntryHashDirectEx(const uint8_t *tbsRawData, uint32_t tbsRawDataLen,
    const uint8_t *ext, uint32_t extLen, CRYPT_MD_AlgId hashAlg,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    uint8_t *hash, uint32_t *hashLen);

#if defined(HITLS_BSL_PEM)
int32_t HITLS_MTC_EncodeLogEntryPem(const uint8_t *entryDer, uint32_t entryDerLen,
    uint8_t **pem, uint32_t *pemLen);
int32_t HITLS_MTC_DecodeLogEntryPem(uint8_t *pem, uint32_t pemLen,
    uint8_t **entryDer, uint32_t *entryDerLen);
#endif

int32_t HITLS_MTC_BuildCosignedSubtree(
    const uint8_t *cosignerId, uint32_t cosignerIdLen,
    uint64_t timestamp,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    uint8_t *out, uint32_t *outLen);

/* CA cert parsing.
 * Precondition: info must be zero-initialized or cleaned via HITLS_MTC_CaInfoClean prior to call;
 * on failure, *info is left unmodified. */
int32_t HITLS_MTC_ParseCaCert(const HITLS_X509_Cert *caCert, HITLS_MTC_CaInfo *info);
void HITLS_MTC_CaInfoClean(HITLS_MTC_CaInfo *info);

/* Subtree primitives */
bool HITLS_MTC_IsValidSubtree(uint64_t start, uint64_t end);

int32_t HITLS_MTC_FindSubtrees(uint64_t start, uint64_t end,
    HITLS_MTC_SubtreeRange *subtrees, uint32_t *count);

int32_t HITLS_MTC_EvalInclusionProof(
    const uint8_t *entryHash, uint32_t hashLen,
    const uint8_t *proofNodes, uint32_t proofNodesLen,
    uint64_t index, uint64_t start, uint64_t end,
    CRYPT_MD_AlgId mdAlgId,
    uint8_t *subtreeHash, uint32_t *subtreeHashLen);

int32_t HITLS_MTC_EvalInclusionProofEx(
    const uint8_t *entryHash, uint32_t hashLen,
    const uint8_t *proofNodes, uint32_t proofNodesLen,
    uint64_t index, uint64_t start, uint64_t end,
    CRYPT_MD_AlgId mdAlgId,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    uint8_t *subtreeHash, uint32_t *subtreeHashLen);

int32_t HITLS_MTC_VerifySubtreeConsistency(
    uint64_t start, uint64_t end, uint64_t treeSize,
    const uint8_t *proof, uint32_t proofLen,
    const uint8_t *subtreeHash, const uint8_t *rootHash,
    uint32_t hashLen, CRYPT_MD_AlgId mdAlgId);

int32_t HITLS_MTC_VerifySubtreeConsistencyEx(
    uint64_t start, uint64_t end, uint64_t treeSize,
    const uint8_t *proof, uint32_t proofLen,
    const uint8_t *subtreeHash, const uint8_t *rootHash,
    uint32_t hashLen, CRYPT_MD_AlgId mdAlgId,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName);

/* Cosigner signature verification */
int32_t HITLS_MTC_VerifyCosignerSig(
    const HITLS_MTC_Cosigner *cosigner,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    const uint8_t *signature, uint32_t signatureLen,
    CRYPT_MD_AlgId defaultMdAlg);

int32_t HITLS_MTC_VerifyCosignerSigEx(
    const HITLS_MTC_Cosigner *cosigner,
    const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *subtreeHash, uint32_t hashLen,
    const uint8_t *signature, uint32_t signatureLen,
    CRYPT_MD_AlgId defaultMdAlg,
    const HITLS_MTC_VerifyOpts *opts);

/* Trusted subtree matching (3-state C24 outcome) */
int32_t HITLS_MTC_MatchTrustedSubtreeEx(
    const HITLS_MTC_TrustedSubtree *subtrees, uint32_t subtreeCount,
    const uint8_t *caId, uint32_t caIdLen,
    uint16_t logNumber, const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *computedHash, uint32_t hashLen,
    HITLS_MTC_SubtreeMatchStatus *status);

int32_t HITLS_MTC_MatchTrustedSubtree(
    const HITLS_MTC_TrustedSubtree *subtrees, uint32_t subtreeCount,
    uint16_t logNumber, const uint8_t *logId, uint32_t logIdLen,
    uint64_t start, uint64_t end,
    const uint8_t *computedHash, uint32_t hashLen);

/* Landmark sequence management */
int32_t HITLS_MTC_GetLandmarkSubtrees(
    const HITLS_MTC_LandmarkSeq *seq, uint32_t landmarkIdx,
    HITLS_MTC_SubtreeRange *subtrees, uint32_t *count);

int32_t HITLS_MTC_FindLandmarkForEntry(
    const HITLS_MTC_LandmarkSeq *seq, uint64_t entryIndex, uint64_t currentTime,
    uint32_t *landmarkIdx, HITLS_MTC_SubtreeRange *subtree);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_PKI_MTC */
#endif /* HITLS_MTC_PROOF_H */
