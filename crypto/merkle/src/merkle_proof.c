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
#ifdef HITLS_CRYPTO_MERKLE

#include <stdint.h>
#include <string.h>
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_merkle.h"
#include "merkle_local.h"

/**
 * @brief Helper: compute ceil(log2(n)) for n >= 1.
 */
static uint32_t CeilLog2(uint32_t n)
{
    if (n <= 1) {
        return 0;
    }
    uint32_t log = 0;
    uint32_t val = n - 1;
    while (val > 0) {
        val >>= 1;
        log++;
    }
    return log;
}

/* RFC 6962 non-perfect trees have index-dependent proof lengths. */
static uint32_t ExpectedProofPathLen(uint32_t idx, uint32_t count)
{
    uint32_t pathLen = 0;
    while (count > 1) {
        uint32_t k = MerkleLargestPow2LessThan(count);
        pathLen++;
        if (idx < k) {
            count = k;
        } else {
            idx -= k;
            count -= k;
        }
    }
    return pathLen;
}

/**
 * @brief Recursively compute the subtree hash for a range of leaf hashes
 *        AND collect the authentication path for a target leaf.
 *
 * This follows the RFC 6962 Section 2.1 recursive Merkle tree structure.
 * Because sibling subtrees are recomputed on demand without caching internal
 * nodes, generating one proof performs O(n) hash operations and produces an
 * O(log n)-node authentication path.
 *
 * @param leafHashes   [IN]  Contiguous leaf hashes starting at this subtree's first leaf
 * @param count        [IN]  Number of leaves in this subtree
 * @param targetIndex  [IN]  Index of the target leaf relative to this subtree's start
 * @param out          [OUT] Subtree root hash
 * @param path         [OUT] Authentication path buffer (appended to)
 * @param pathPos      [IN/OUT] Current position in the authentication path
 * @param ctx          [IN]  Merkle tree context (for hash params)
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
static int32_t ComputeSubtreeAndCollectPath(const uint8_t *leafHashes, uint32_t count,
                                            uint32_t targetIndex,
                                            uint8_t *out,
                                            uint8_t *path, uint32_t *pathPos,
                                            const CRYPT_MERKLE_Ctx *ctx)
{
    uint32_t digestLen = ctx->digestLen;

    /* Base case: single leaf */
    if (count == 1) {
        (void)memcpy(out, leafHashes, digestLen);
        return CRYPT_SUCCESS;
    }

    /* Split at the largest power of 2 strictly less than count */
    uint32_t k = MerkleLargestPow2LessThan(count);

    uint8_t leftHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint8_t rightHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    int32_t ret;

    if (targetIndex < k) {
        /* Target is in the left subtree */
        ret = ComputeSubtreeAndCollectPath(leafHashes, k, targetIndex,
                                           leftHash, path, pathPos, ctx);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        ret = MerkleComputeSubtreeHash(leafHashes + (uint64_t)k * digestLen,
                                       count - k, rightHash, ctx);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        (void)memcpy(path + (uint64_t)(*pathPos) * digestLen, rightHash, digestLen);
        (*pathPos)++;
    } else {
        /* Target is in the right subtree */
        ret = MerkleComputeSubtreeHash(leafHashes, k, leftHash, ctx);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        ret = ComputeSubtreeAndCollectPath(
            leafHashes + (uint64_t)k * digestLen, count - k,
            targetIndex - k,
            rightHash, path, pathPos, ctx);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        (void)memcpy(path + (uint64_t)(*pathPos) * digestLen, leftHash, digestLen);
        (*pathPos)++;
    }

    /* Compute this node: H(0x01 || left || right) */
    ret = MerkleHashNode(ctx->mdAlgId, ctx->libCtx, ctx->attrName,
                         leftHash, rightHash, digestLen, out, digestLen);
    return ret;
}

int32_t CRYPT_MERKLE_GenProof(const CRYPT_MERKLE_Ctx *ctx, uint32_t leafIndex,
                               CRYPT_MERKLE_Proof *proof)
{
    if (ctx == NULL || proof == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (!ctx->isBuilt || ctx->nodes == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (leafIndex >= ctx->leafCount) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    uint32_t digestLen = ctx->digestLen;
    uint32_t pathLen = CeilLog2(ctx->leafCount);

    CRYPT_MERKLE_Proof tmp = {0};
    tmp.leafIndex = leafIndex;
    tmp.leafCount = ctx->leafCount;
    tmp.digestLen = digestLen;
    tmp.pathLen = pathLen;

    if (pathLen == 0) {
        /* Single leaf: no path needed, root is the leaf hash itself */
        tmp.path = NULL;
        *proof = tmp;
        return CRYPT_SUCCESS;
    }

    /* Allocate path buffer */
    uint64_t pathBufSize = (uint64_t)pathLen * digestLen;
    if (pathBufSize > UINT32_MAX) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    tmp.path = BSL_SAL_Malloc((uint32_t)pathBufSize);
    if (tmp.path == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    /* Collect authentication path by recursively traversing the tree.
     * The leaf hashes are stored at ctx->nodes[0..leafCount*digestLen). */
    uint32_t pathPos = 0;
    uint8_t rootHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    int32_t ret = ComputeSubtreeAndCollectPath(ctx->nodes, ctx->leafCount,
                                               leafIndex, rootHash,
                                               tmp.path, &pathPos, ctx);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_Free(tmp.path);
        return ret;
    }

    /* Update to the actual path length collected */
    tmp.pathLen = pathPos;
    *proof = tmp;

    return CRYPT_SUCCESS;
}

/**
 * @brief Recursively reconstruct the subtree root from a leaf hash and auth path.
 *
 * Mirrors the GenProof bottom-up path order: at each split, the deeper
 * sibling is consumed first, then the current-level sibling.
 */
static int32_t VerifySubtreeRecursive(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                      const uint8_t *currentHash, uint32_t digestLen,
                                      uint32_t idx, uint32_t count,
                                      const uint8_t *path, uint32_t *pathIdx, uint32_t pathLen,
                                      uint8_t *out)
{
    if (count == 1) {
        (void)memcpy(out, currentHash, digestLen);
        return CRYPT_SUCCESS;
    }

    uint32_t k = MerkleLargestPow2LessThan(count);
    uint8_t leftResult[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint8_t rightResult[CRYPT_MERKLE_MAX_DIGEST_LEN];
    int32_t ret;

    if (idx < k) {
        /* Target in left subtree: recurse left first, then read right sibling */
        ret = VerifySubtreeRecursive(libCtx, mdAlgId, attrName, currentHash, digestLen,
                                     idx, k, path, pathIdx, pathLen, leftResult);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        if (*pathIdx >= pathLen) {
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        (void)memcpy(rightResult, path + (uint64_t)(*pathIdx) * digestLen, digestLen);
        (*pathIdx)++;
    } else {
        /* Target in right subtree: recurse right first, then read left sibling */
        ret = VerifySubtreeRecursive(libCtx, mdAlgId, attrName, currentHash, digestLen,
                                     idx - k, count - k, path, pathIdx, pathLen, rightResult);
        if (ret != CRYPT_SUCCESS) {
            return ret;
        }
        if (*pathIdx >= pathLen) {
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        (void)memcpy(leftResult, path + (uint64_t)(*pathIdx) * digestLen, digestLen);
        (*pathIdx)++;
    }

    return MerkleHashNode(mdAlgId, libCtx, attrName, leftResult, rightResult, digestLen, out, digestLen);
}

/**
 * @brief Internal: verify a proof given a pre-computed leaf hash.
 *
 * Reconstructs the root from the leaf hash and the authentication path
 * using the RFC 6962 recursive structure, then compares using constant-time comparison.
 */
static int32_t VerifyProofInternal(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                   const uint8_t *leafHash, uint32_t digestLen,
                                   const CRYPT_MERKLE_Proof *proof,
                                   const uint8_t *expectedRoot, uint32_t rootLen)
{
    if (leafHash == NULL || proof == NULL || expectedRoot == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (rootLen != digestLen || proof->digestLen != digestLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (proof->leafIndex >= proof->leafCount || proof->leafCount == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

#ifndef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return CRYPT_NOT_SUPPORT;
    }
#endif

    /* Special case: single leaf tree has no path */
    if (proof->leafCount == 1) {
        if (proof->pathLen != 0) {
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        if (ConstTimeMemcmp(leafHash, expectedRoot, digestLen) != UINT32_MAX) {
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
        }
        return CRYPT_SUCCESS;
    }

    /* Reconstruct root from leaf hash and authentication path using
     * recursive verification that mirrors the GenProof bottom-up path order. */
    if (proof->pathLen != ExpectedProofPathLen(proof->leafIndex, proof->leafCount)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (proof->path == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    uint32_t pathIdx = 0;
    uint8_t computedRoot[CRYPT_MERKLE_MAX_DIGEST_LEN];
    int32_t ret = VerifySubtreeRecursive(libCtx, mdAlgId, attrName, leafHash, digestLen,
                                         proof->leafIndex, proof->leafCount,
                                         proof->path, &pathIdx, proof->pathLen,
                                         computedRoot);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    if (pathIdx != proof->pathLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    if (ConstTimeMemcmp(computedRoot, expectedRoot, digestLen) != UINT32_MAX) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    return CRYPT_SUCCESS;
}

int32_t CRYPT_MERKLE_VerifyProofEx(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                   const uint8_t *leafData, uint32_t leafDataLen,
                                   const CRYPT_MERKLE_Proof *proof,
                                   const uint8_t *expectedRoot, uint32_t rootLen)
{
    if (proof == NULL || expectedRoot == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(mdAlgId);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }

    /* Hash the leaf data: H(0x00 || leafData) */
    uint8_t leafHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    int32_t ret = MerkleHashLeaf(mdAlgId, libCtx, attrName, leafData, leafDataLen,
                                 leafHash, digestLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    return VerifyProofInternal(libCtx, mdAlgId, attrName, leafHash, digestLen,
                               proof, expectedRoot, rootLen);
}

int32_t CRYPT_MERKLE_VerifyProof(CRYPT_MD_AlgId mdAlgId, const uint8_t *leafData,
                                 uint32_t leafDataLen, const CRYPT_MERKLE_Proof *proof,
                                 const uint8_t *expectedRoot, uint32_t rootLen)
{
    return CRYPT_MERKLE_VerifyProofEx(NULL, mdAlgId, NULL, leafData, leafDataLen,
                                      proof, expectedRoot, rootLen);
}

int32_t CRYPT_MERKLE_VerifyProofFromHashEx(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                           const uint8_t *leafHash, uint32_t leafHashLen,
                                           const CRYPT_MERKLE_Proof *proof,
                                           const uint8_t *expectedRoot, uint32_t rootLen)
{
    if (leafHash == NULL || proof == NULL || expectedRoot == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }

    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(mdAlgId);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return CRYPT_ERR_ALGID;
    }

    if (leafHashLen != digestLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    return VerifyProofInternal(libCtx, mdAlgId, attrName, leafHash, digestLen,
                               proof, expectedRoot, rootLen);
}

int32_t CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_AlgId mdAlgId, const uint8_t *leafHash,
                                         uint32_t leafHashLen, const CRYPT_MERKLE_Proof *proof,
                                         const uint8_t *expectedRoot, uint32_t rootLen)
{
    return CRYPT_MERKLE_VerifyProofFromHashEx(NULL, mdAlgId, NULL, leafHash, leafHashLen,
                                              proof, expectedRoot, rootLen);
}

void CRYPT_MERKLE_FreeProof(CRYPT_MERKLE_Proof *proof)
{
    if (proof == NULL) {
        return;
    }
    if (proof->path != NULL) {
        uint64_t cleanSize = (uint64_t)proof->pathLen * proof->digestLen;
        if (cleanSize > 0 && cleanSize <= UINT32_MAX) {
            BSL_SAL_CleanseData(proof->path, (uint32_t)cleanSize);
        }
        BSL_SAL_Free(proof->path);
        proof->path = NULL;
    }
    proof->pathLen = 0;
    proof->leafIndex = 0;
    proof->leafCount = 0;
    proof->digestLen = 0;
}

#endif /* HITLS_CRYPTO_MERKLE */
