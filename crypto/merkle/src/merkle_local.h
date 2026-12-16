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

#ifndef MERKLE_LOCAL_H
#define MERKLE_LOCAL_H

#include "hitls_build.h"
#ifdef HITLS_CRYPTO_MERKLE

#include <stdint.h>
#include <stdbool.h>
#include "crypt_algid.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Internal Merkle tree context */
struct CryptMerkleCtx {
    CRYPT_MD_AlgId mdAlgId;     /* Hash algorithm */
    uint32_t digestLen;          /* Hash output length */
    uint32_t leafCount;          /* Number of leaves */
    uint8_t *nodes;              /* Flat array storing the recursive tree hash results */
    uint32_t nodeCount;          /* Total number of node slots allocated */
    bool isBuilt;                /* Whether tree has been constructed */
    void *libCtx;                /* Provider library context */
    char *attrName;              /* Provider attribute name (owned copy) */
};

/**
 * @brief Compute leaf hash: H(0x00 || data)
 *
 * @param mdAlgId [IN]  Hash algorithm ID
 * @param libCtx  [IN]  Provider library context, may be NULL
 * @param attrName [IN] Provider attribute name, may be NULL
 * @param data    [IN]  Leaf data
 * @param dataLen [IN]  Leaf data length
 * @param out     [OUT] Output buffer for hash (at least digestLen bytes)
 * @param outLen  [IN]  Output buffer length
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t MerkleHashLeaf(CRYPT_MD_AlgId mdAlgId, void *libCtx, const char *attrName,
                       const uint8_t *data, uint32_t dataLen,
                       uint8_t *out, uint32_t outLen);

/**
 * @brief Compute internal node hash: H(0x01 || left || right)
 *
 * @param mdAlgId [IN]  Hash algorithm ID
 * @param libCtx  [IN]  Provider library context, may be NULL
 * @param attrName [IN] Provider attribute name, may be NULL
 * @param left    [IN]  Left child hash
 * @param right   [IN]  Right child hash
 * @param hashLen [IN]  Hash digest length (length of left and right)
 * @param out     [OUT] Output buffer for hash (at least hashLen bytes)
 * @param outLen  [IN]  Output buffer length
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t MerkleHashNode(CRYPT_MD_AlgId mdAlgId, void *libCtx, const char *attrName,
                       const uint8_t *left, const uint8_t *right,
                       uint32_t hashLen, uint8_t *out, uint32_t outLen);

/**
 * @brief Compute the largest power of 2 strictly less than n (n > 1).
 */
uint32_t MerkleLargestPow2LessThan(uint32_t n);

/**
 * @brief Recursively compute the RFC 6962 subtree hash over pre-hashed leaves.
 */
int32_t MerkleComputeSubtreeHash(const uint8_t *leafHashes, uint32_t count,
                                 uint8_t *out, const struct CryptMerkleCtx *ctx);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_CRYPTO_MERKLE */
#endif /* MERKLE_LOCAL_H */
