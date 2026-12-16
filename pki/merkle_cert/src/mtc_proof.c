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
#ifdef HITLS_PKI_MTC

#include <string.h>
#include "bsl_sal.h"
#include "bsl_err_internal.h"
#include "bsl_bytes.h"
#include "hitls_pki_errno.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_merkle.h"
#include "hitls_mtc_proof.h"

static uint32_t BitLengthU64(uint64_t v)
{
    uint32_t bits = 0;
    while (v > 0) {
        bits++;
        v >>= 1;
    }
    return bits;
}

/* ── MTCLogEntryExtension validation (draft-09 §Log Entries) ──────── */

int32_t HITLS_MTC_ValidateLogEntryExtensions(const uint8_t *ext, uint32_t extLen)
{
    if (extLen == 0) {
        return HITLS_PKI_SUCCESS;
    }
    if (ext == NULL || extLen > UINT16_MAX) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    uint32_t off = 0;
    uint16_t prevType = 0;
    bool first = true;
    while (off < extLen) {
        if (extLen - off < 2u * MTC_PROOF_LEN_PREFIX_2) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        uint16_t extType = BSL_ByteToUint16(&ext[off]);
        uint16_t dataLen = BSL_ByteToUint16(&ext[off + MTC_PROOF_LEN_PREFIX_2]);
        off += 2u * MTC_PROOF_LEN_PREFIX_2;
        if (dataLen > extLen - off) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        if (!first && extType <= prevType) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        first = false;
        prevType = extType;
        off += dataLen;
    }
    return HITLS_PKI_SUCCESS;
}

/* ── MTCProof decode (draft-09 §Certificate Format) ───────────────── */

/* Cosignature order key: shorter cosigner_id first, then lexicographical. */
static int CompareCosignerIds(const HITLS_MTC_TrustAnchorId *a, const HITLS_MTC_TrustAnchorId *b)
{
    if (a->idLen != b->idLen) {
        return (a->idLen < b->idLen) ? -1 : 1;
    }
    return memcmp(a->id, b->id, a->idLen);
}

static int32_t DecodeTrustAnchorId(const uint8_t *buf, uint32_t bufLen,
                                   uint32_t *offset, HITLS_MTC_TrustAnchorId *id)
{
    if (*offset >= bufLen) {
        return HITLS_MTC_ERR_PARSE_FAIL;
    }
    uint8_t idLen = buf[*offset];
    (*offset)++;
    if (idLen == 0 || idLen > bufLen - *offset) {
        return HITLS_MTC_ERR_PARSE_FAIL;
    }
    id->id = BSL_SAL_Dump(&buf[*offset], idLen);
    if (id->id == NULL) {
        return BSL_MALLOC_FAIL;
    }
    id->idLen = idLen;
    *offset += idLen;
    return HITLS_PKI_SUCCESS;
}

static int32_t DecodeCosignerSigs(const uint8_t *buf, uint32_t bufLen,
                                  uint32_t *offset, HITLS_MTC_Proof *proof)
{
    if (*offset > bufLen || MTC_PROOF_LEN_PREFIX_3 > bufLen - *offset) {
        return HITLS_MTC_ERR_PARSE_FAIL;
    }
    uint32_t sigsLen = BSL_ByteToUint24(&buf[*offset]);
    *offset += MTC_PROOF_LEN_PREFIX_3;

    if (sigsLen > bufLen - *offset) {
        return HITLS_MTC_ERR_PARSE_FAIL;
    }

    if (sigsLen == 0) {
        proof->signatures = NULL;
        proof->signatureCount = 0;
        return HITLS_PKI_SUCCESS;
    }

    /* First pass: count cosignatures and check framing */
    uint32_t tempOff = *offset;
    uint32_t sigsEnd = *offset + sigsLen;
    uint32_t count = 0;
    while (tempOff < sigsEnd) {
        uint8_t cosignerIdLen = buf[tempOff++];
        if (cosignerIdLen == 0 || cosignerIdLen > sigsEnd - tempOff) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        tempOff += cosignerIdLen;

        if (MTC_PROOF_LEN_PREFIX_2 > sigsEnd - tempOff) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        uint16_t sigDataLen = BSL_ByteToUint16(&buf[tempOff]);
        tempOff += MTC_PROOF_LEN_PREFIX_2;
        if (sigDataLen > sigsEnd - tempOff) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        tempOff += sigDataLen;
        count++;
    }
    if (tempOff != sigsEnd) {
        return HITLS_MTC_ERR_PARSE_FAIL;
    }

    proof->signatures = BSL_SAL_Calloc(count, sizeof(HITLS_MTC_CosignerSig));
    if (proof->signatures == NULL) {
        return BSL_MALLOC_FAIL;
    }
    proof->signatureCount = count;

    /* Second pass: decode each cosignature and enforce strict cosigner_id ordering */
    for (uint32_t i = 0; i < count; i++) {
        int32_t ret = DecodeTrustAnchorId(buf, sigsEnd, offset,
                                          &proof->signatures[i].cosignerId);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }

        if (i > 0 && CompareCosignerIds(&proof->signatures[i - 1].cosignerId,
                                        &proof->signatures[i].cosignerId) >= 0) {
            return HITLS_MTC_ERR_PROOF_ORDER;
        }

        if (MTC_PROOF_LEN_PREFIX_2 > sigsEnd - *offset) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        uint16_t sigDataLen = BSL_ByteToUint16(&buf[*offset]);
        *offset += MTC_PROOF_LEN_PREFIX_2;

        if (sigDataLen > sigsEnd - *offset) {
            return HITLS_MTC_ERR_PARSE_FAIL;
        }
        if (sigDataLen == 0) {
            continue; /* 0-length signature permitted (e.g. GREASE cosignatures) */
        }
        proof->signatures[i].signature = BSL_SAL_Dump(&buf[*offset], sigDataLen);
        if (proof->signatures[i].signature == NULL) {
            return BSL_MALLOC_FAIL;
        }
        proof->signatures[i].signatureLen = sigDataLen;
        *offset += sigDataLen;
    }

    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ProofDecode(const uint8_t *buf, uint32_t bufLen,
                              HITLS_MTC_Proof *proof)
{
    if (buf == NULL || proof == NULL || bufLen == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    HITLS_MTC_Proof tmp = {0};
    uint32_t offset = 0;
    int32_t ret = HITLS_PKI_SUCCESS;
    uint16_t extLen = 0;
    uint16_t proofLen = 0;

    /* extensions: MTCLogEntryExtension extensions<0..2^16-1> */
    if (MTC_PROOF_LEN_PREFIX_2 > bufLen) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }
    extLen = BSL_ByteToUint16(&buf[offset]);
    offset += MTC_PROOF_LEN_PREFIX_2;
    if (extLen > bufLen - offset) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }
    ret = HITLS_MTC_ValidateLogEntryExtensions(&buf[offset], extLen);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }
    if (extLen > 0) {
        tmp.extensions = BSL_SAL_Dump(&buf[offset], extLen);
        if (tmp.extensions == NULL) {
            ret = BSL_MALLOC_FAIL;
            goto ERR;
        }
        tmp.extensionsLen = extLen;
    }
    offset += extLen;

    /* start, end: uint48 */
    if (MTC_PROOF_FIXED_HEADER_SIZE > bufLen - offset) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }
    tmp.start = BSL_ByteToUint48(&buf[offset]);
    offset += MTC_PROOF_UINT48_SIZE;
    tmp.end = BSL_ByteToUint48(&buf[offset]);
    offset += MTC_PROOF_UINT48_SIZE;

    /* inclusion_proof: opaque<0..2^16-1> */
    if (MTC_PROOF_LEN_PREFIX_2 > bufLen - offset) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }
    proofLen = BSL_ByteToUint16(&buf[offset]);
    offset += MTC_PROOF_LEN_PREFIX_2;
    if (proofLen > bufLen - offset) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }
    if (proofLen > 0) {
        tmp.inclusionProof = BSL_SAL_Dump(&buf[offset], proofLen);
        if (tmp.inclusionProof == NULL) {
            ret = BSL_MALLOC_FAIL;
            goto ERR;
        }
        tmp.inclusionProofLen = proofLen;
    }
    offset += proofLen;

    /* signatures: Cosignature<0..2^24-1> */
    ret = DecodeCosignerSigs(buf, bufLen, &offset, &tmp);
    if (ret != HITLS_PKI_SUCCESS) {
        goto ERR;
    }
    if (offset != bufLen) {
        ret = HITLS_MTC_ERR_PARSE_FAIL;
        goto ERR;
    }

    *proof = tmp;
    return HITLS_PKI_SUCCESS;

ERR:
    BSL_ERR_PUSH_ERROR(ret);
    HITLS_MTC_ProofClean(&tmp);
    return ret;
}

/* ── MTCProof encode (draft-09 §Certificate Format) ───────────────── */

static int32_t CalcSigsEncodedLen(const HITLS_MTC_Proof *proof, uint32_t *length)
{
    if (proof == NULL || length == NULL ||
        (proof->signatureCount > 0 && proof->signatures == NULL)) {
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint32_t total = 0;
    for (uint32_t i = 0; i < proof->signatureCount; i++) {
        const HITLS_MTC_CosignerSig *sig = &proof->signatures[i];
        if (sig->cosignerId.id == NULL || sig->cosignerId.idLen == 0 ||
            sig->cosignerId.idLen > UINT8_MAX || sig->signatureLen > UINT16_MAX ||
            (sig->signatureLen > 0 && sig->signature == NULL)) {
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
        if (i > 0 && CompareCosignerIds(&proof->signatures[i - 1].cosignerId,
                                        &sig->cosignerId) >= 0) {
            return HITLS_MTC_ERR_PROOF_ORDER;
        }
        uint32_t itemLen = MTC_PROOF_LEN_PREFIX_1 + sig->cosignerId.idLen +
                           MTC_PROOF_LEN_PREFIX_2 + sig->signatureLen;
        if (itemLen > MTC_PROOF_MAX_U24 - total) {
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
        total += itemLen;
    }
    *length = total;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_ProofEncode(const HITLS_MTC_Proof *proof,
                              uint8_t *buf, uint32_t *bufLen)
{
    if (proof == NULL || bufLen == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }
    if (proof->extensionsLen > UINT16_MAX || proof->inclusionProofLen > UINT16_MAX ||
        (proof->extensionsLen > 0 && proof->extensions == NULL) ||
        (proof->inclusionProofLen > 0 && proof->inclusionProof == NULL) ||
        proof->start >= (UINT64_C(1) << 48) || proof->end >= (UINT64_C(1) << 48)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    int32_t ret = HITLS_MTC_ValidateLogEntryExtensions(proof->extensions, proof->extensionsLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint32_t sigsPayloadLen = 0;
    ret = CalcSigsEncodedLen(proof, &sigsPayloadLen);
    if (ret != HITLS_PKI_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    uint32_t totalLen = MTC_PROOF_LEN_PREFIX_2 + proof->extensionsLen +
                        MTC_PROOF_FIXED_HEADER_SIZE +
                        MTC_PROOF_LEN_PREFIX_2 + proof->inclusionProofLen +
                        MTC_PROOF_LEN_PREFIX_3 + sigsPayloadLen;

    if (buf == NULL) {
        *bufLen = totalLen;
        return HITLS_PKI_SUCCESS;
    }
    if (*bufLen < totalLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    uint32_t offset = 0;
    BSL_Uint16ToByte((uint16_t)proof->extensionsLen, &buf[offset]);
    offset += MTC_PROOF_LEN_PREFIX_2;
    if (proof->extensionsLen > 0) {
        (void)memcpy(&buf[offset], proof->extensions, proof->extensionsLen);
        offset += proof->extensionsLen;
    }

    BSL_Uint48ToByte(proof->start, &buf[offset]);
    offset += MTC_PROOF_UINT48_SIZE;
    BSL_Uint48ToByte(proof->end, &buf[offset]);
    offset += MTC_PROOF_UINT48_SIZE;

    BSL_Uint16ToByte((uint16_t)proof->inclusionProofLen, &buf[offset]);
    offset += MTC_PROOF_LEN_PREFIX_2;
    if (proof->inclusionProofLen > 0) {
        (void)memcpy(&buf[offset], proof->inclusionProof, proof->inclusionProofLen);
        offset += proof->inclusionProofLen;
    }

    BSL_Uint24ToByte(sigsPayloadLen, &buf[offset]);
    offset += MTC_PROOF_LEN_PREFIX_3;

    for (uint32_t i = 0; i < proof->signatureCount; i++) {
        const HITLS_MTC_CosignerSig *sig = &proof->signatures[i];
        buf[offset++] = (uint8_t)sig->cosignerId.idLen;
        (void)memcpy(&buf[offset], sig->cosignerId.id, sig->cosignerId.idLen);
        offset += sig->cosignerId.idLen;
        BSL_Uint16ToByte((uint16_t)sig->signatureLen, &buf[offset]);
        offset += MTC_PROOF_LEN_PREFIX_2;
        if (sig->signatureLen > 0) {
            (void)memcpy(&buf[offset], sig->signature, sig->signatureLen);
            offset += sig->signatureLen;
        }
    }

    *bufLen = offset;
    return HITLS_PKI_SUCCESS;
}

/* ── MTCProof cleanup ────────────────────────────────────────────── */

void HITLS_MTC_ProofClean(HITLS_MTC_Proof *proof)
{
    if (proof == NULL) {
        return;
    }
    BSL_SAL_FREE(proof->extensions);
    BSL_SAL_FREE(proof->inclusionProof);

    if (proof->signatures != NULL) {
        for (uint32_t i = 0; i < proof->signatureCount; i++) {
            BSL_SAL_FREE(proof->signatures[i].cosignerId.id);
            BSL_SAL_FREE(proof->signatures[i].signature);
        }
        BSL_SAL_FREE(proof->signatures);
    }
    (void)memset(proof, 0, sizeof(*proof));
}

/* ── Unified internal PKI provider-aware MD & single node-hash helpers ── */

CRYPT_EAL_MdCtx *HITLS_MTC_MdNewCtx(CRYPT_EAL_LibCtx *libCtx, CRYPT_MD_AlgId mdAlgId,
                                    const char *attrName)
{
    if (libCtx != NULL || attrName != NULL) {
#ifdef HITLS_CRYPTO_PROVIDER
        return CRYPT_EAL_ProviderMdNewCtx(libCtx, (int32_t)mdAlgId, attrName);
#else
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return NULL;
#endif
    }
    return CRYPT_EAL_MdNewCtx(mdAlgId);
}

int32_t HITLS_MTC_MdOneshot(CRYPT_EAL_LibCtx *libCtx, CRYPT_MD_AlgId mdAlgId,
                            const char *attrName, const uint8_t *in, uint32_t inLen,
                            uint8_t *out, uint32_t *outLen)
{
    if (libCtx == NULL && attrName == NULL) {
        return CRYPT_EAL_Md(mdAlgId, in, inLen, out, outLen);
    }
    CRYPT_EAL_MdCtx *mdCtx = HITLS_MTC_MdNewCtx(libCtx, mdAlgId, attrName);
    if (mdCtx == NULL) {
        return CRYPT_MEM_ALLOC_FAIL;
    }
    int32_t ret = CRYPT_EAL_MdInit(mdCtx);
    if (ret == CRYPT_SUCCESS && inLen > 0) {
        ret = CRYPT_EAL_MdUpdate(mdCtx, in, inLen);
    }
    if (ret == CRYPT_SUCCESS) {
        ret = CRYPT_EAL_MdFinal(mdCtx, out, outLen);
    }
    CRYPT_EAL_MdFreeCtx(mdCtx);
    return ret;
}

/* Single internal PKI node-hash entry: libhitls_crypto hides MerkleHashNode via
 * -fvisibility=hidden, so PKI reuses CRYPT_MERKLE_NODE_PREFIX and provider-aware MD here. */
static int32_t HashNode(CRYPT_MD_AlgId mdAlgId,
                        CRYPT_EAL_LibCtx *libCtx, const char *attrName,
                        const uint8_t *left, const uint8_t *right,
                        uint32_t hashLen, uint8_t *out)
{
    CRYPT_EAL_MdCtx *mdCtx = HITLS_MTC_MdNewCtx(libCtx, mdAlgId, attrName);
    if (mdCtx == NULL) {
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    int32_t ret = CRYPT_EAL_MdInit(mdCtx);
    uint8_t prefix = CRYPT_MERKLE_NODE_PREFIX;
    uint32_t outLen = CRYPT_MERKLE_MAX_DIGEST_LEN;
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }

    ret = CRYPT_EAL_MdUpdate(mdCtx, &prefix, 1);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, left, hashLen);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }
    ret = CRYPT_EAL_MdUpdate(mdCtx, right, hashLen);
    if (ret != CRYPT_SUCCESS) {
        goto ERR;
    }

    ret = CRYPT_EAL_MdFinal(mdCtx, out, &outLen);

ERR:
    CRYPT_EAL_MdFreeCtx(mdCtx);
    return (ret == CRYPT_SUCCESS) ? HITLS_PKI_SUCCESS : HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
}

int32_t HITLS_MTC_EvalInclusionProofEx(
    const uint8_t *entryHash, uint32_t hashLen,
    const uint8_t *proofNodes, uint32_t proofNodesLen,
    uint64_t index, uint64_t start, uint64_t end,
    CRYPT_MD_AlgId mdAlgId,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName,
    uint8_t *subtreeHash, uint32_t *subtreeHashLen)
{
    if (entryHash == NULL || subtreeHash == NULL || subtreeHashLen == NULL ||
        (proofNodes == NULL && proofNodesLen > 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

#ifndef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return CRYPT_NOT_SUPPORT;
    }
#endif

    if (!HITLS_MTC_IsValidSubtree(start, end) || index < start || index >= end) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(mdAlgId);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN || hashLen != digestLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    if (proofNodesLen % digestLen != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    uint32_t nodeCount = proofNodesLen / digestLen;
    uint64_t fn = index - start;
    uint64_t sn = end - start - 1;

    uint8_t r[CRYPT_MERKLE_MAX_DIGEST_LEN];
    (void)memcpy(r, entryHash, digestLen);

    for (uint32_t i = 0; i < nodeCount; i++) {
        if (sn == 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        }
        const uint8_t *p = proofNodes + (uint64_t)i * digestLen;
        int32_t ret;
        if ((fn & 1u) != 0 || fn == sn) {
            ret = HashNode(mdAlgId, libCtx, attrName, p, r, digestLen, r);
            while ((fn & 1u) == 0 && fn != 0) {
                fn >>= 1;
                sn >>= 1;
            }
        } else {
            ret = HashNode(mdAlgId, libCtx, attrName, r, p, digestLen, r);
        }
        if (ret != HITLS_PKI_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        fn >>= 1;
        sn >>= 1;
    }

    if (sn != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    if (*subtreeHashLen < digestLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    (void)memcpy(subtreeHash, r, digestLen);
    *subtreeHashLen = digestLen;
    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_EvalInclusionProof(
    const uint8_t *entryHash, uint32_t hashLen,
    const uint8_t *proofNodes, uint32_t proofNodesLen,
    uint64_t index, uint64_t start, uint64_t end,
    CRYPT_MD_AlgId mdAlgId,
    uint8_t *subtreeHash, uint32_t *subtreeHashLen)
{
    return HITLS_MTC_EvalInclusionProofEx(entryHash, hashLen, proofNodes, proofNodesLen,
                                          index, start, end, mdAlgId, NULL, NULL,
                                          subtreeHash, subtreeHashLen);
}

/* ── Subtree validity check (draft-09 §Definition of a Subtree) ──── */

bool HITLS_MTC_IsValidSubtree(uint64_t start, uint64_t end)
{
    if (start > end) {
        return false;
    }
    if (start == end) {
        return true;
    }
    uint64_t size = end - start;
    if (size > (UINT64_C(1) << 63)) {
        return start == 0;
    }
    uint64_t bitCeil = 1;
    while (bitCeil < size) {
        bitCeil <<= 1;
    }
    return (start & (bitCeil - 1)) == 0;
}

/* ── Select two covering subtrees (draft-09 §Selecting Two Subtrees) ── */

int32_t HITLS_MTC_FindSubtrees(uint64_t start, uint64_t end,
                               HITLS_MTC_SubtreeRange *subtrees, uint32_t *count)
{
    if (subtrees == NULL || start > end) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    if (end - start <= 1) {
        subtrees[0].start = start;
        subtrees[0].end = end;
        subtrees[1].start = end;
        subtrees[1].end = end;
        if (count != NULL) {
            *count = 2;
        }
        return HITLS_PKI_SUCCESS;
    }

    uint64_t last = end - 1;
    uint32_t split = BitLengthU64(start ^ last) - 1;
    uint64_t mask = (UINT64_C(1) << split) - 1;
    uint64_t mid = last & ~mask;

    uint32_t leftSplit = BitLengthU64(~start & mask);
    uint64_t leftStart = start & ~((UINT64_C(1) << leftSplit) - 1);

    subtrees[0].start = leftStart;
    subtrees[0].end = mid;
    subtrees[1].start = mid;
    subtrees[1].end = end;
    if (count != NULL) {
        *count = 2;
    }
    return HITLS_PKI_SUCCESS;
}

/* ── Subtree consistency proof verification (draft-09 §Subtree Consistency Proofs) ── */

int32_t HITLS_MTC_VerifySubtreeConsistencyEx(
    uint64_t start, uint64_t end, uint64_t treeSize,
    const uint8_t *proof, uint32_t proofLen,
    const uint8_t *subtreeHash, const uint8_t *rootHash,
    uint32_t hashLen, CRYPT_MD_AlgId mdAlgId,
    CRYPT_EAL_LibCtx *libCtx, const char *attrName)
{
    if ((proof == NULL && proofLen > 0) || subtreeHash == NULL || rootHash == NULL) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

#ifndef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return CRYPT_NOT_SUPPORT;
    }
#endif

    /* Step 1: Validate subtree and bounds */
    if (!HITLS_MTC_IsValidSubtree(start, end) || end > treeSize) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(mdAlgId);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN || digestLen != hashLen) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }
    if (proofLen % digestLen != 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    /* Step 2: Empty subtree [x, x) requires empty proof and subtreeHash == HASH("") */
    if (start == end) {
        if (proofLen != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        }
        uint8_t emptyHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
        uint32_t emptyHashLen = sizeof(emptyHash);
        int32_t mdRet = HITLS_MTC_MdOneshot(libCtx, mdAlgId, attrName, NULL, 0, emptyHash, &emptyHashLen);
        if (mdRet != CRYPT_SUCCESS || emptyHashLen != digestLen ||
            ConstTimeMemcmp(subtreeHash, emptyHash, digestLen) != UINT32_MAX) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        }
        return HITLS_PKI_SUCCESS;
    }

    uint32_t nodeCount = proofLen / digestLen;
    uint32_t nodeIdx = 0;

    /* Step 3 */
    uint64_t fn = start;
    uint64_t sn = end - 1;
    uint64_t tn = treeSize - 1;

    /* Steps 4-5: initial right-shifts */
    if (sn == tn) {
        while (fn != sn) {
            fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    } else {
        while (fn != sn && (sn & 1u) != 0) {
            fn >>= 1;
            sn >>= 1;
            tn >>= 1;
        }
    }

    /* Steps 6-7 */
    uint8_t fr[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint8_t sr[CRYPT_MERKLE_MAX_DIGEST_LEN];

    if (fn == sn) {
        (void)memcpy(fr, subtreeHash, digestLen);
        (void)memcpy(sr, subtreeHash, digestLen);
    } else {
        if (nodeIdx >= nodeCount) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        }
        (void)memcpy(fr, &proof[nodeIdx * digestLen], digestLen);
        (void)memcpy(sr, &proof[nodeIdx * digestLen], digestLen);
        nodeIdx++;
    }

    /* Step 8: iterate proof nodes */
    int32_t ret;
    for (; nodeIdx < nodeCount; nodeIdx++) {
        const uint8_t *c = &proof[nodeIdx * digestLen];

        if (tn == 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
            return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
        }

        if ((sn & 1u) != 0 || sn == tn) {
            if (fn < sn) {
                ret = HashNode(mdAlgId, libCtx, attrName, c, fr, digestLen, fr);
                if (ret != HITLS_PKI_SUCCESS) {
                    BSL_ERR_PUSH_ERROR(ret);
                    return ret;
                }
            }
            ret = HashNode(mdAlgId, libCtx, attrName, c, sr, digestLen, sr);
            if (ret != HITLS_PKI_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return ret;
            }
            while ((sn & 1u) == 0 && sn != 0) {
                fn >>= 1;
                sn >>= 1;
                tn >>= 1;
            }
        } else {
            ret = HashNode(mdAlgId, libCtx, attrName, sr, c, digestLen, sr);
            if (ret != HITLS_PKI_SUCCESS) {
                BSL_ERR_PUSH_ERROR(ret);
                return ret;
            }
        }

        fn >>= 1;
        sn >>= 1;
        tn >>= 1;
    }

    /* Step 9: final check */
    if (tn != 0 ||
        ConstTimeMemcmp(fr, subtreeHash, digestLen) != UINT32_MAX ||
        ConstTimeMemcmp(sr, rootHash, digestLen) != UINT32_MAX) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_PROOF_VERIFY_FAIL);
        return HITLS_MTC_ERR_PROOF_VERIFY_FAIL;
    }

    return HITLS_PKI_SUCCESS;
}

int32_t HITLS_MTC_VerifySubtreeConsistency(
    uint64_t start, uint64_t end, uint64_t treeSize,
    const uint8_t *proof, uint32_t proofLen,
    const uint8_t *subtreeHash, const uint8_t *rootHash,
    uint32_t hashLen, CRYPT_MD_AlgId mdAlgId)
{
    return HITLS_MTC_VerifySubtreeConsistencyEx(start, end, treeSize, proof, proofLen,
                                                subtreeHash, rootHash, hashLen, mdAlgId,
                                                NULL, NULL);
}

#endif /* HITLS_PKI_MTC */
