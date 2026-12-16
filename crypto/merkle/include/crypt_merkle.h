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

#ifndef CRYPT_MERKLE_H
#define CRYPT_MERKLE_H

#include "hitls_build.h"
#ifdef HITLS_CRYPTO_MERKLE

#include <stdint.h>
#include "crypt_algid.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum supported hash digest length (SHA-512 = 64 bytes) */
#define CRYPT_MERKLE_MAX_DIGEST_LEN  64

/* Maximum tree height (supports up to 2^32 leaves) */
#define CRYPT_MERKLE_MAX_HEIGHT      32

/* Domain separation prefixes per RFC 6962 / MTC draft */
#define CRYPT_MERKLE_LEAF_PREFIX     0x00
#define CRYPT_MERKLE_NODE_PREFIX     0x01

/**
 * @brief Opaque Merkle tree context
 */
typedef struct CryptMerkleCtx CRYPT_MERKLE_Ctx;

/**
 * @brief Merkle inclusion proof
 *
 * Contains the authentication path from a leaf to the root.
 */
typedef struct {
    uint32_t leafIndex;     /* Index of the leaf in the tree */
    uint32_t leafCount;     /* Total number of leaves in the tree */
    uint32_t pathLen;       /* Number of nodes in authentication path */
    uint8_t *path;          /* Concatenated sibling hashes (pathLen * digestLen) */
    uint32_t digestLen;     /* Hash digest length */
} CRYPT_MERKLE_Proof;

/**
 * @brief Create a new Merkle tree context
 *
 * @param mdAlgId  Hash algorithm ID (CRYPT_MD_SHA256, CRYPT_MD_SHA384, etc.)
 *
 * @return Context pointer, or NULL on failure
 */
CRYPT_MERKLE_Ctx *CRYPT_MERKLE_NewCtx(CRYPT_MD_AlgId mdAlgId);

/**
 * @brief Create a new Merkle tree context with provider support
 *
 * The provider library context libCtx is borrowed; the caller must keep it
 * valid for the lifetime of the returned Merkle tree context. The attribute
 * string attrName is deep-copied into the context, so the caller may modify
 * or free it immediately after this call.
 *
 * @param libCtx   Library context for provider (borrowed), may be NULL
 * @param mdAlgId  Hash algorithm ID
 * @param attrName Provider attribute name (deep-copied), may be NULL
 *
 * @return Context pointer, or NULL on failure
 */
CRYPT_MERKLE_Ctx *CRYPT_MERKLE_NewCtxEx(void *libCtx, CRYPT_MD_AlgId mdAlgId,
                                        const char *attrName);

/**
 * @brief Free a Merkle tree context
 *
 * Releases all internal storage including the computed tree nodes.
 *
 * @param ctx  Context to free (NULL-safe)
 */
void CRYPT_MERKLE_FreeCtx(CRYPT_MERKLE_Ctx *ctx);

/**
 * @brief Build the Merkle tree from an array of leaf data
 *
 * Each leaf is hashed as H(0x00 || leaf_data). Internal nodes are
 * computed as H(0x01 || left_child || right_child). If the number
 * of leaves is not a power of two, the tree is balanced using
 * the algorithm from RFC 6962 Section 2.1.
 *
 * @param ctx       [IN] Merkle tree context
 * @param leaves    [IN] Array of leaf data buffers
 * @param leafLens  [IN] Array of leaf data lengths
 * @param leafCount [IN] Number of leaves (must be >= 1)
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t CRYPT_MERKLE_Build(CRYPT_MERKLE_Ctx *ctx, const uint8_t **leaves,
                           const uint32_t *leafLens, uint32_t leafCount);

/**
 * @brief Build the Merkle tree from pre-hashed leaf values
 *
 * Skips the leaf hashing step. Each entry in leafHashes is
 * already H(0x00 || leaf_data).
 *
 * @param ctx        [IN] Merkle tree context
 * @param leafHashes [IN] Array of pre-computed leaf hashes (each digestLen bytes)
 * @param leafCount  [IN] Number of leaves (must be >= 1)
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t CRYPT_MERKLE_BuildFromHashes(CRYPT_MERKLE_Ctx *ctx, const uint8_t *leafHashes,
                                     uint32_t leafCount);

/**
 * @brief Get the root hash of the built tree
 *
 * @param ctx      [IN]  Merkle tree context (tree must be built)
 * @param root     [OUT] Buffer to receive root hash (at least digestLen bytes)
 * @param rootLen  [IN/OUT] IN: buffer size, OUT: actual root hash length
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t CRYPT_MERKLE_GetRoot(const CRYPT_MERKLE_Ctx *ctx, uint8_t *root,
                             uint32_t *rootLen);

/**
 * @brief Generate an inclusion proof for a specific leaf
 *
 * Recomputes sibling subtree hashes on demand in O(n) hash operations,
 * producing an O(log n)-node authentication path (no internal node caching).
 *
 * Output ownership contract:
 *   - @p proof must be empty (zero-initialized) and must not hold an unfreed
 *     path buffer.
 *   - Before reusing a previously populated @p proof, the caller must call
 *     CRYPT_MERKLE_FreeProof(proof).
 *   - On failure, @p *proof is left unchanged and no partial allocation is
 *     committed to it.
 *
 * @param ctx       [IN]  Merkle tree context (tree must be built)
 * @param leafIndex [IN]  Index of the leaf (0-based)
 * @param proof     [OUT] Empty proof structure (caller must free with CRYPT_MERKLE_FreeProof)
 *
 * @return CRYPT_SUCCESS on success, error code otherwise
 */
int32_t CRYPT_MERKLE_GenProof(const CRYPT_MERKLE_Ctx *ctx, uint32_t leafIndex,
                              CRYPT_MERKLE_Proof *proof);

/**
 * @brief Verify a Merkle inclusion proof with provider support
 *
 * Recomputes the root from the leaf data and authentication path using the
 * specified provider context, then compares with the provided expected root
 * using constant-time comparison.
 *
 * Both libCtx and attrName are borrowed for the duration of this call.
 *
 * @param libCtx       [IN] Provider library context (borrowed), may be NULL
 * @param mdAlgId      [IN] Hash algorithm used to build the tree
 * @param attrName     [IN] Provider attribute name (borrowed), may be NULL
 * @param leafData     [IN] Original leaf data (may be NULL when leafDataLen == 0)
 * @param leafDataLen  [IN] Length of leaf data
 * @param proof        [IN] Inclusion proof
 * @param expectedRoot [IN] Expected root hash
 * @param rootLen      [IN] Length of expected root hash
 *
 * @return CRYPT_SUCCESS if proof is valid, error code otherwise
 */
int32_t CRYPT_MERKLE_VerifyProofEx(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                   const uint8_t *leafData, uint32_t leafDataLen,
                                   const CRYPT_MERKLE_Proof *proof,
                                   const uint8_t *expectedRoot, uint32_t rootLen);

/**
 * @brief Verify a Merkle inclusion proof
 *
 * Recomputes the root from the leaf data and authentication path,
 * then compares with the provided expected root using constant-time comparison.
 *
 * This is a standalone function that does NOT require a built tree context.
 *
 * @param mdAlgId      [IN] Hash algorithm used to build the tree
 * @param leafData     [IN] Original leaf data
 * @param leafDataLen  [IN] Length of leaf data
 * @param proof        [IN] Inclusion proof
 * @param expectedRoot [IN] Expected root hash
 * @param rootLen      [IN] Length of expected root hash
 *
 * @return CRYPT_SUCCESS if proof is valid, error code otherwise
 */
int32_t CRYPT_MERKLE_VerifyProof(CRYPT_MD_AlgId mdAlgId, const uint8_t *leafData,
                                 uint32_t leafDataLen, const CRYPT_MERKLE_Proof *proof,
                                 const uint8_t *expectedRoot, uint32_t rootLen);

/**
 * @brief Verify a Merkle inclusion proof from a pre-hashed leaf with provider support
 *
 * Same as CRYPT_MERKLE_VerifyProofEx but accepts a pre-computed leaf hash.
 * Both libCtx and attrName are borrowed for the duration of this call.
 *
 * @param libCtx       [IN] Provider library context (borrowed), may be NULL
 * @param mdAlgId      [IN] Hash algorithm used for internal nodes
 * @param attrName     [IN] Provider attribute name (borrowed), may be NULL
 * @param leafHash     [IN] Pre-computed leaf hash (digestLen bytes)
 * @param leafHashLen  [IN] Length of leaf hash
 * @param proof        [IN] Inclusion proof
 * @param expectedRoot [IN] Expected root hash
 * @param rootLen      [IN] Length of expected root hash
 *
 * @return CRYPT_SUCCESS if proof is valid, error code otherwise
 */
int32_t CRYPT_MERKLE_VerifyProofFromHashEx(void *libCtx, CRYPT_MD_AlgId mdAlgId, const char *attrName,
                                           const uint8_t *leafHash, uint32_t leafHashLen,
                                           const CRYPT_MERKLE_Proof *proof,
                                           const uint8_t *expectedRoot, uint32_t rootLen);

/**
 * @brief Verify a Merkle inclusion proof from a pre-hashed leaf
 *
 * Same as CRYPT_MERKLE_VerifyProof but accepts a pre-computed leaf hash.
 *
 * @param mdAlgId      [IN] Hash algorithm used for internal nodes
 * @param leafHash     [IN] Pre-computed leaf hash (digestLen bytes)
 * @param leafHashLen  [IN] Length of leaf hash
 * @param proof        [IN] Inclusion proof
 * @param expectedRoot [IN] Expected root hash
 * @param rootLen      [IN] Length of expected root hash
 *
 * @return CRYPT_SUCCESS if proof is valid, error code otherwise
 */
int32_t CRYPT_MERKLE_VerifyProofFromHash(CRYPT_MD_AlgId mdAlgId, const uint8_t *leafHash,
                                         uint32_t leafHashLen, const CRYPT_MERKLE_Proof *proof,
                                         const uint8_t *expectedRoot, uint32_t rootLen);

/**
 * @brief Free a Merkle proof structure
 *
 * Releases the path buffer inside the proof. Does NOT free the proof struct itself.
 *
 * @param proof [IN] Proof to free (NULL-safe)
 */
void CRYPT_MERKLE_FreeProof(CRYPT_MERKLE_Proof *proof);

/**
 * @brief Get the digest length for the configured hash algorithm
 *
 * @param ctx [IN] Merkle tree context
 *
 * @return Digest length in bytes, or 0 if ctx is NULL
 */
uint32_t CRYPT_MERKLE_GetDigestLen(const CRYPT_MERKLE_Ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif /* HITLS_CRYPTO_MERKLE */
#endif /* CRYPT_MERKLE_H */
