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
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "crypt_errno.h"
#include "crypt_eal_md.h"
#include "crypt_merkle.h"
#include "merkle_local.h"

CRYPT_MERKLE_Ctx *CRYPT_MERKLE_NewCtx(CRYPT_MD_AlgId mdAlgId)
{
    return CRYPT_MERKLE_NewCtxEx(NULL, mdAlgId, NULL);
}

CRYPT_MERKLE_Ctx *CRYPT_MERKLE_NewCtxEx(void *libCtx, CRYPT_MD_AlgId mdAlgId,
                                         const char *attrName)
{
#ifndef HITLS_CRYPTO_PROVIDER
    if (libCtx != NULL || attrName != NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
        return NULL;
    }
#endif
    uint32_t digestLen = CRYPT_EAL_MdGetDigestSize(mdAlgId);
    if (digestLen == 0 || digestLen > CRYPT_MERKLE_MAX_DIGEST_LEN) {
        BSL_ERR_PUSH_ERROR(CRYPT_ERR_ALGID);
        return NULL;
    }

    CRYPT_MERKLE_Ctx *ctx = BSL_SAL_Calloc(1, sizeof(CRYPT_MERKLE_Ctx));
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }

    ctx->mdAlgId = mdAlgId;
    ctx->digestLen = digestLen;
    ctx->leafCount = 0;
    ctx->nodes = NULL;
    ctx->nodeCount = 0;
    ctx->isBuilt = false;
    ctx->libCtx = libCtx;
    ctx->attrName = NULL;
    if (attrName != NULL) {
        size_t attrLen = strlen(attrName) + 1;
        if (attrLen > UINT32_MAX) {
            BSL_SAL_Free(ctx);
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return NULL;
        }
        ctx->attrName = BSL_SAL_Dump(attrName, (uint32_t)attrLen);
        if (ctx->attrName == NULL) {
            BSL_SAL_Free(ctx);
            BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
            return NULL;
        }
    }

    return ctx;
}

void CRYPT_MERKLE_FreeCtx(CRYPT_MERKLE_Ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    if (ctx->nodes != NULL) {
        uint64_t cleanSize = (uint64_t)ctx->nodeCount * ctx->digestLen;
        BSL_SAL_CleanseData(ctx->nodes, (uint32_t)cleanSize);
        BSL_SAL_Free(ctx->nodes);
        ctx->nodes = NULL;
    }
    BSL_SAL_FREE(ctx->attrName);
    BSL_SAL_Free(ctx);
}

uint32_t CRYPT_MERKLE_GetDigestLen(const CRYPT_MERKLE_Ctx *ctx)
{
    if (ctx == NULL) {
        return 0;
    }
    return ctx->digestLen;
}

/**
 * @brief Compute the largest power of 2 strictly less than n.
 *
 * Per RFC 6962 Section 2.1, this is used to split the leaves
 * when the count is not a power of two.
 */
uint32_t MerkleLargestPow2LessThan(uint32_t n)
{
    /* n must be > 1 for this to make sense */
    uint32_t k = 1;
    while (k <= (n - 1) / 2) {
        k <<= 1;
    }
    return k;
}

/**
 * @brief Recursively compute the Merkle tree hash for a range of leaf hashes.
 *
 * Uses the RFC 6962 Section 2.1 algorithm:
 *   MTH({d(0)}) = H(0x00 || d(0))   -- but leaves are pre-hashed here
 *   MTH(D_n) = H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
 *   where k is the largest power of 2 less than n.
 *
 * Since we are called with pre-hashed leaves, the single-leaf case
 * simply copies the pre-hashed value.
 *
 * @param leafHashes [IN]  Array of pre-hashed leaves (contiguous, each digestLen bytes)
 * @param count      [IN]  Number of leaves in this subtree
 * @param out        [OUT] Output buffer for the subtree root hash
 * @param ctx        [IN]  Merkle tree context (for hash params)
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t MerkleComputeSubtreeHash(const uint8_t *leafHashes, uint32_t count,
                                 uint8_t *out, const CRYPT_MERKLE_Ctx *ctx)
{
    uint32_t digestLen = ctx->digestLen;

    /* Base case: single leaf -- already hashed */
    if (count == 1) {
        (void)memcpy(out, leafHashes, digestLen);
        return CRYPT_SUCCESS;
    }

    /* Split at the largest power of 2 strictly less than count */
    uint32_t k = MerkleLargestPow2LessThan(count);

    uint8_t leftHash[CRYPT_MERKLE_MAX_DIGEST_LEN];
    uint8_t rightHash[CRYPT_MERKLE_MAX_DIGEST_LEN];

    /* Recurse left subtree: leaves [0, k) */
    int32_t ret = MerkleComputeSubtreeHash(leafHashes, k, leftHash, ctx);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    /* Recurse right subtree: leaves [k, count) */
    ret = MerkleComputeSubtreeHash(leafHashes + (uint64_t)k * digestLen, count - k, rightHash, ctx);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }

    /* Compute internal node: H(0x01 || left || right) */
    ret = MerkleHashNode(ctx->mdAlgId, ctx->libCtx, ctx->attrName,
                         leftHash, rightHash, digestLen, out, digestLen);
    return ret;
}

/**
 * @brief Store all tree nodes into the flat array for proof generation.
 *
 * We store the tree in a flat layout:
 *   - Positions [0, leafCount) hold the leaf hashes.
 *   - Each subsequent "level" merges pairs from the previous level
 *     using the RFC 6962 split algorithm.
 *
 * Rather than a simple binary-heap layout (which only works for perfect
 * binary trees), we store a mapping that allows proof extraction for
 * arbitrary leaf counts. The approach: we store the leafCount leaf hashes
 * contiguously, then append the (2*leafCount - 1 - leafCount) internal
 * node hashes in a breadth-first manner.
 *
 * However, for the RFC 6962 tree (not a complete binary tree), a simpler
 * approach is to store only the leaf hashes and recompute the authentication
 * path on demand in GenProof. This avoids complex index mapping.
 *
 * Design decision: we store only the leaf hashes and recompute paths.
 * This uses O(n) memory for n leaves, O(n) hashing per proof, and O(log(n)) proof size.
 */
static int32_t BuildTreeInternal(CRYPT_MERKLE_Ctx *ctx, const uint8_t *leafHashes,
                                 uint32_t leafCount)
{
    uint32_t digestLen = ctx->digestLen;

    /* Allocate storage: leafCount hashes + 1 root hash */
    if (leafCount > UINT32_MAX - 1) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    uint32_t nodeCount = leafCount + 1;
    uint64_t allocSize = (uint64_t)nodeCount * digestLen;
    if (allocSize > UINT32_MAX) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    uint8_t *newNodes = BSL_SAL_Malloc((uint32_t)allocSize);
    if (newNodes == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    /* Copy leaf hashes into positions [0, leafCount) */
    (void)memcpy(newNodes, leafHashes, (uint64_t)leafCount * digestLen);

    /* Compute the root hash and store at position leafCount */
    uint8_t *rootSlot = newNodes + (uint64_t)leafCount * digestLen;
    int32_t ret = MerkleComputeSubtreeHash(leafHashes, leafCount, rootSlot, ctx);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_CleanseData(newNodes, (uint32_t)allocSize);
        BSL_SAL_Free(newNodes);
        return ret;
    }

    /* Replace the previous tree only after the new tree is complete. */
    if (ctx->nodes != NULL) {
        uint64_t prevSize = (uint64_t)ctx->nodeCount * digestLen;
        BSL_SAL_CleanseData(ctx->nodes, (uint32_t)prevSize);
        BSL_SAL_Free(ctx->nodes);
    }
    ctx->nodes = newNodes;
    ctx->leafCount = leafCount;
    ctx->nodeCount = nodeCount;
    ctx->isBuilt = true;

    return CRYPT_SUCCESS;
}

int32_t CRYPT_MERKLE_Build(CRYPT_MERKLE_Ctx *ctx, const uint8_t **leaves,
                           const uint32_t *leafLens, uint32_t leafCount)
{
    if (ctx == NULL || leaves == NULL || leafLens == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (leafCount == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    uint32_t digestLen = ctx->digestLen;

    /* Allocate temporary buffer for leaf hashes */
    uint64_t hashBufSize = (uint64_t)leafCount * digestLen;
    if (hashBufSize > UINT32_MAX) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    uint8_t *leafHashes = BSL_SAL_Malloc((uint32_t)hashBufSize);
    if (leafHashes == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }

    /* Hash each leaf: H(0x00 || leaf_data) */
    for (uint32_t i = 0; i < leafCount; i++) {
        int32_t ret = MerkleHashLeaf(ctx->mdAlgId, ctx->libCtx, ctx->attrName,
                                     leaves[i], leafLens[i],
                                     leafHashes + (uint64_t)i * digestLen, digestLen);
        if (ret != CRYPT_SUCCESS) {
            BSL_SAL_CleanseData(leafHashes, (uint32_t)hashBufSize);
            BSL_SAL_Free(leafHashes);
            return ret;
        }
    }

    int32_t ret = BuildTreeInternal(ctx, leafHashes, leafCount);

    BSL_SAL_CleanseData(leafHashes, (uint32_t)hashBufSize);
    BSL_SAL_Free(leafHashes);

    return ret;
}

int32_t CRYPT_MERKLE_BuildFromHashes(CRYPT_MERKLE_Ctx *ctx, const uint8_t *leafHashes,
                                      uint32_t leafCount)
{
    if (ctx == NULL || leafHashes == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (leafCount == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    return BuildTreeInternal(ctx, leafHashes, leafCount);
}

int32_t CRYPT_MERKLE_GetRoot(const CRYPT_MERKLE_Ctx *ctx, uint8_t *root,
                              uint32_t *rootLen)
{
    if (ctx == NULL || root == NULL || rootLen == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (!ctx->isBuilt || ctx->nodes == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (*rootLen < ctx->digestLen) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }

    /* Root is stored at position leafCount in the nodes array */
    const uint8_t *rootHash = ctx->nodes + (uint64_t)ctx->leafCount * ctx->digestLen;
    (void)memcpy(root, rootHash, ctx->digestLen);
    *rootLen = ctx->digestLen;

    return CRYPT_SUCCESS;
}

#endif /* HITLS_CRYPTO_MERKLE */
