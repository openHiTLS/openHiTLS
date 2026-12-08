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
#ifdef HITLS_CRYPTO_SLH_DSA

#include <stddef.h>
#include "securec.h"
#include "bsl_bytes.h"
#include "bsl_err_internal.h"
#include "bsl_sal.h"
#include "bsl_asn1_internal.h"
#include "crypt_errno.h"
#include "crypt_algid.h"
#include "crypt_util_rand.h"
#include "eal_md_local.h"
#include "crypt_slh_dsa.h"
#include "slh_dsa_local.h"
#include "slh_dsa_hash.h"
#include "slh_dsa_fors.h"
#include "slh_dsa_hypertree.h"

#define MAX_DIGEST_SIZE 64
#define BYTE_BITS          8
#define SLH_DSA_PREFIX_LEN 2
#define ASN1_HEADER_LEN    2
#define SPLIT_CEIL(a, b)   (((a) + (b) - 1) / (b))
#define SPLIT_BYTES(a)     SPLIT_CEIL(a, BYTE_BITS)
#define NUM_OF_CRYPT_SLH_DSA_ALGID 12

typedef struct {
    BSL_Param *pubSeed;
    BSL_Param *pubRoot;
} SlhDsaPubKeyParam;

typedef struct {
    BSL_Param *prvSeed;
    BSL_Param *prvPrf;
    BSL_Param *pubSeed;
    BSL_Param *pubRoot;
} SlhDsaPrvKeyParam;

// reference to FIPS-205, table 2
static uint32_t g_slhDsaN[NUM_OF_CRYPT_SLH_DSA_ALGID] = {16, 16, 16, 16, 24, 24, 24, 24, 32, 32, 32, 32};
static uint32_t g_slhDsaH[NUM_OF_CRYPT_SLH_DSA_ALGID] = {63, 63, 66, 66, 63, 63, 66, 66, 64, 64, 68, 68};
static uint32_t g_slhDsaD[NUM_OF_CRYPT_SLH_DSA_ALGID] = {7, 7, 22, 22, 7, 7, 22, 22, 8, 8, 17, 17};
static uint32_t g_slhDsaHp[NUM_OF_CRYPT_SLH_DSA_ALGID] = {9, 9, 3, 3, 9, 9, 3, 3, 8, 8, 4, 4}; // xmss height
static uint32_t g_slhDsaA[NUM_OF_CRYPT_SLH_DSA_ALGID] = {12, 12, 6, 6, 14, 14, 8, 8, 14, 14, 9, 9};
static uint32_t g_slhDsaK[NUM_OF_CRYPT_SLH_DSA_ALGID] = {14, 14, 33, 33, 17, 17, 33, 33, 22, 22, 35, 35};
static uint32_t g_slhDsaM[NUM_OF_CRYPT_SLH_DSA_ALGID] = {30, 30, 34, 34, 39, 39, 42, 42, 47, 47, 49, 49};
static uint32_t g_slhDsaPkBytes[NUM_OF_CRYPT_SLH_DSA_ALGID] = {32, 32, 32, 32, 48, 48, 48, 48, 64, 64, 64, 64};
static uint32_t g_slhDsaSigBytes[NUM_OF_CRYPT_SLH_DSA_ALGID] = {7856,  7856,  17088, 17088, 16224, 16224,
                                                                35664, 35664, 29792, 29792, 49856, 49856};
static uint8_t g_secCategory[] = {1, 1, 1, 1, 3, 3, 3, 3, 5, 5, 5, 5};

// "UC" means uncompressed
static void UCAdrsSetLayerAddr(void *adrs, uint32_t layer)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(layer, sa->uc.layerAddr, 0);
}

static void UCAdrsSetTreeAddr(void *adrs, uint64_t tree)
{
    // Write 8-byte tree address starting from offset 4 in 12-byte treeAddr field
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT64_BE(tree, sa->uc.treeAddr, 4);
}

static void UCAdrsSetType(void *adrs, uint32_t type)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(type, sa->uc.type, 0);
    (void)memset_s(sa->uc.padding, sizeof(sa->uc.padding), 0, sizeof(sa->uc.padding));
}

static void UCAdrsSetKeyPairAddr(void *adrs, uint32_t keyPair)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(keyPair, sa->uc.padding, 0);
}

static void UCAdrsSetChainAddr(void *adrs, uint32_t chain)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(chain, sa->uc.padding, 4); // chain address is 4 bytes, start from 4-th byte
}

static void UCAdrsSetTreeHeight(void *adrs, uint32_t height)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(height, sa->uc.padding, 4); // tree height is 4 bytes, start from 4-th byte
}

static void UCAdrsSetHashAddr(void *adrs, uint32_t hash)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(hash, sa->uc.padding, 8); // hash address is 4 bytes, start from 8-th byte
}

static void UCAdrsSetTreeIndex(void *adrs, uint32_t index)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(index, sa->uc.padding, 8); // tree index is 4 bytes, start from 8-th byte
}

static uint32_t UCAdrsGetTreeIndex(const void *adrs)
{
    const SlhDsaAdrs *sa = (const SlhDsaAdrs *)adrs;
    return GET_UINT32_BE(sa->uc.padding, 8); // tree index is 4 bytes, start from 8-th byte
}

static void UCAdrsCopyKeyPairAddr(void *adrs, const void *adrs2)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    const SlhDsaAdrs *sa2 = (const SlhDsaAdrs *)adrs2;
    (void)memcpy_s(sa->uc.padding, sizeof(sa->uc.padding), sa2->uc.padding,
                   4); // key pair address is 4 bytes, start from 4-th byte
}

static uint32_t UCAdrsGetAdrsLen(void)
{
    return SLH_DSA_ADRS_LEN;
}

// "C" means compressed
static void CAdrsSetLayerAddr(void *adrs, uint32_t layer)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    sa->c.layerAddr = (uint8_t)layer;
}

static void CAdrsSetTreeAddr(void *adrs, uint64_t tree)
{
    // Write 8-byte tree address starting from offset 0 in 8-byte treeAddr field
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT64_BE(tree, sa->c.treeAddr, 0);
}

static void CAdrsSetType(void *adrs, uint32_t type)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    sa->c.type = (uint8_t)type;
    (void)memset_s(sa->c.padding, sizeof(sa->c.padding), 0, sizeof(sa->c.padding));
}

static void CAdrsSetKeyPairAddr(void *adrs, uint32_t keyPair)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(keyPair, sa->c.padding, 0);
}

static void CAdrsSetChainAddr(void *adrs, uint32_t chain)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(chain, sa->c.padding, 4); // chain address is 4 bytes, start from 4-th byte
}

static void CAdrsSetTreeHeight(void *adrs, uint32_t height)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(height, sa->c.padding, 4); // tree height is 4 bytes, start from 4-th byte
}

static void CAdrsSetHashAddr(void *adrs, uint32_t hash)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(hash, sa->c.padding, 8); // hash address is 4 bytes, start from 8-th byte
}

static void CAdrsSetTreeIndex(void *adrs, uint32_t index)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    PUT_UINT32_BE(index, sa->c.padding, 8); // tree index is 4 bytes, start from 8-th byte
}

static uint32_t CAdrsGetTreeIndex(const void *adrs)
{
    const SlhDsaAdrs *sa = (const SlhDsaAdrs *)adrs;
    return GET_UINT32_BE(sa->c.padding, 8); // tree index is 4 bytes, start from 8-th byte
}

static void CAdrsCopyKeyPairAddr(void *adrs, const void *adrs2)
{
    SlhDsaAdrs *sa = (SlhDsaAdrs *)adrs;
    const SlhDsaAdrs *sa2 = (const SlhDsaAdrs *)adrs2;
    (void)memcpy_s(sa->c.padding, sizeof(sa->c.padding), sa2->c.padding,
                   4); // key pair address is 4 bytes, start from 4-th byte
}

static uint32_t CAdrsGetAdrsLen(void)
{
    return SLH_DSA_ADRS_COMPRESSED_LEN;
}

static const CryptAdrsOps g_adrsOps[2] = {{
    .setLayerAddr = UCAdrsSetLayerAddr,
    .setTreeAddr = UCAdrsSetTreeAddr,
    .setType = UCAdrsSetType,
    .setKeyPairAddr = UCAdrsSetKeyPairAddr,
    .setChainAddr = UCAdrsSetChainAddr,
    .setTreeHeight = UCAdrsSetTreeHeight,
    .setHashAddr = UCAdrsSetHashAddr,
    .setTreeIndex = UCAdrsSetTreeIndex,
    .getTreeIndex = UCAdrsGetTreeIndex,
    .copyKeyPairAddr = UCAdrsCopyKeyPairAddr,
    .getAdrsLen = UCAdrsGetAdrsLen,
},
{
    .setLayerAddr = CAdrsSetLayerAddr,
    .setTreeAddr = CAdrsSetTreeAddr,
    .setType = CAdrsSetType,
    .setKeyPairAddr = CAdrsSetKeyPairAddr,
    .setChainAddr = CAdrsSetChainAddr,
    .setTreeHeight = CAdrsSetTreeHeight,
    .setHashAddr = CAdrsSetHashAddr,
    .setTreeIndex = CAdrsSetTreeIndex,
    .getTreeIndex = CAdrsGetTreeIndex,
    .copyKeyPairAddr = CAdrsCopyKeyPairAddr,
    .getAdrsLen = CAdrsGetAdrsLen,
}};

void InitTreeCtxFromSlhDsaCtx(TreeCtx *treeCtx, const CryptSlhDsaCtx *ctx)
{
    /* Initialize algorithm parameters */
    treeCtx->n = ctx->para.n;
    treeCtx->hp = ctx->para.hp;
    treeCtx->d = ctx->para.d;
    treeCtx->wotsLen = 2 * ctx->para.n + 3;

    /* Initialize key material */
    treeCtx->pubSeed = ctx->prvKey.pub.seed;
    treeCtx->skSeed = ctx->prvKey.seed;
    treeCtx->root = ctx->prvKey.pub.root;

    /* Initialize hash function table - directly use SLH-DSA's hash functions */
    treeCtx->hashFuncs = ctx->hashFuncs;
    /* Initialize address operations */
    treeCtx->adrsOps = &ctx->adrsOps;
    treeCtx->originalCtx = (void *)(uintptr_t)ctx;
    treeCtx->isXmss = false;
}

void BaseB(const uint8_t *x, uint32_t xLen, uint32_t b, uint32_t *out, uint32_t outLen)
{
    uint32_t bit = 0;
    uint32_t o = 0;
    uint32_t xi = 0;
    for (uint32_t i = 0; i < outLen; i++) {
        while (bit < b && xi < xLen) {
            o = (o << BYTE_BITS) + x[xi];
            bit += 8;
            xi++;
        }
        bit -= b;
        out[i] = o >> bit;
        // keep the remaining bits
        o &= (1 << bit) - 1;
    }
}

// ToInt(b[0:l]) mod 2^m
static uint64_t ToIntMod(const uint8_t *b, uint32_t l, uint32_t m)
{
    uint64_t ret = 0;
    for (uint32_t i = 0; i < l; i++) {
        ret = (ret << BYTE_BITS) + b[i];
    }

    return ret & (~(uint64_t)0 >> (64 - m)); // mod 2^m is same to ~(uint64_t)0 >> (64 - m)
}

CryptSlhDsaCtx *CRYPT_SLH_DSA_NewCtx(void)
{
    CryptSlhDsaCtx *ctx = (CryptSlhDsaCtx *)BSL_SAL_Calloc(sizeof(CryptSlhDsaCtx), 1);
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }
    ctx->para.algId = 0;
    ctx->isPrehash = false;
    ctx->isDeterministic = false;
    return ctx;
}

#ifdef HITLS_CRYPTO_PROVIDER
CryptSlhDsaCtx *CRYPT_SLH_DSA_NewCtxEx(void *libCtx)
{
    CryptSlhDsaCtx *ctx = CRYPT_SLH_DSA_NewCtx();
    if (ctx == NULL) {
        return NULL;
    }
    ctx->libCtx = libCtx;
    return ctx;
}
#endif

void CRYPT_SLH_DSA_FreeCtx(CryptSlhDsaCtx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    BSL_SAL_Free(ctx->context);
    BSL_SAL_CleanseData(ctx->prvKey.seed, sizeof(ctx->prvKey.seed));
    BSL_SAL_CleanseData(ctx->prvKey.prf, sizeof(ctx->prvKey.prf));
    BSL_SAL_Free(ctx);
}

CryptSlhDsaCtx *CRYPT_SLH_DSA_DupCtx(CryptSlhDsaCtx *ctx)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return NULL;
    }
    CryptSlhDsaCtx *newCtx = CRYPT_SLH_DSA_NewCtx();
    if (newCtx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return NULL;
    }
    (void)memcpy_s(newCtx, sizeof(CryptSlhDsaCtx), ctx, sizeof(CryptSlhDsaCtx));
    newCtx->context = NULL;
    if (ctx->context != NULL) {
        newCtx->context = BSL_SAL_Dump(ctx->context, ctx->contextLen);
        if (newCtx->context == NULL) {
            CRYPT_SLH_DSA_FreeCtx(newCtx);
            return NULL;
        }
    }
    return newCtx;
}

static bool CheckNotSlhDsaAlgId(int32_t algId)
{
    if (algId > CRYPT_SLH_DSA_SHAKE_256F || algId < CRYPT_SLH_DSA_SHA2_128S) {
        return true;
    }
    return false;
}

static void SlhDsaResetKeyMaterial(CryptSlhDsaCtx *ctx)
{
    BSL_SAL_CleanseData(&ctx->prvKey, sizeof(ctx->prvKey));
    ctx->keyType = 0;
}

int32_t CRYPT_SLH_DSA_Gen(CryptSlhDsaCtx *ctx)
{
    int32_t ret;
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (CheckNotSlhDsaAlgId(ctx->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    uint32_t n = ctx->para.n;
    uint32_t d = ctx->para.d;
    uint32_t hp = ctx->para.hp;
    ret = CRYPT_RandEx(ctx->libCtx, ctx->prvKey.seed, n);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        SlhDsaResetKeyMaterial(ctx);
        return ret;
    }

    ret = CRYPT_RandEx(ctx->libCtx, ctx->prvKey.prf, n);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        SlhDsaResetKeyMaterial(ctx);
        return ret;
    }

    ret = CRYPT_RandEx(ctx->libCtx, ctx->prvKey.pub.seed, n);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        SlhDsaResetKeyMaterial(ctx);
        return ret;
    }
    SlhDsaAdrs adrs = {0};
    ctx->adrsOps.setLayerAddr(&adrs, d - 1);
    uint8_t node[SLH_DSA_MAX_N] = {0};
    TreeCtx treeCtx;
    InitTreeCtxFromSlhDsaCtx(&treeCtx, ctx);

    ret = XmssTree_ComputeNode(node, 0, hp, &adrs, &treeCtx, NULL, 0);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        SlhDsaResetKeyMaterial(ctx);
        return ret;
    }
    ctx->keyType = SLH_DSA_PRVKEY | SLH_DSA_PUBKEY;

    (void)memcpy_s(ctx->prvKey.pub.root, n, node, n);
    return CRYPT_SUCCESS;
}

static int32_t GetAddRand(const CryptSlhDsaCtx *ctx, uint8_t *addrand)
{
    uint32_t n = ctx->para.n;
    if (ctx->isDeterministic) {
        (void)memcpy_s(addrand, SLH_DSA_MAX_N, ctx->prvKey.pub.seed, n);
        return CRYPT_SUCCESS;
    }
    return CRYPT_RandEx(ctx->libCtx, addrand, n);
}

static void GetTreeAndLeafIdx(const uint8_t *digest, const CryptSlhDsaCtx *ctx, uint64_t *treeIdx, uint32_t *leafIdx)
{
    uint32_t a = ctx->para.a;
    uint32_t k = ctx->para.k;
    uint32_t h = ctx->para.h;
    uint32_t d = ctx->para.d;

    uint32_t mdIdx = SPLIT_BYTES(k * a);
    uint32_t treeIdxLen = SPLIT_BYTES(h - h / d);
    uint32_t leafIdxLen = SPLIT_BYTES(h / d);
    *treeIdx = ToIntMod(digest + mdIdx, treeIdxLen, h - h / d);
    *leafIdx = (uint32_t)ToIntMod(digest + mdIdx + treeIdxLen, leafIdxLen, h / d);
}

int32_t SlhDsaSignInternal(const CryptSlhDsaCtx *ctx, const uint8_t *msg, uint32_t msgLen, const uint8_t *addrand,
    uint8_t *sig, uint32_t *sigLen)
{
    uint32_t n = ctx->para.n;
    uint32_t a = ctx->para.a;
    uint32_t k = ctx->para.k;
    uint32_t mdIdx = SPLIT_BYTES(k * a);
    uint64_t treeIdx;
    uint32_t leafIdx;

    SlhDsaAdrs adrs = {0};
    uint32_t offset = 0;
    uint32_t left = *sigLen;

    int32_t ret = ctx->hashFuncs->prfmsg(ctx, addrand, msg, msgLen, sig);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    offset += n;
    uint8_t digest[SLH_DSA_MAX_M] = {0};
    ret = ctx->hashFuncs->hmsg(ctx, sig, msg, msgLen, NULL, digest);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    GetTreeAndLeafIdx(digest, ctx, &treeIdx, &leafIdx);
    ctx->adrsOps.setTreeAddr(&adrs, treeIdx);
    ctx->adrsOps.setType(&adrs, FORS_TREE);
    ctx->adrsOps.setKeyPairAddr(&adrs, leafIdx);
    ret = ForsSign(digest, mdIdx, &adrs, ctx, sig + offset, &left);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    uint8_t pk[SLH_DSA_MAX_N] = {0};
    ret = ForsPkFromSig(sig + n, left, digest, mdIdx, &adrs, ctx, pk);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    offset += left;
    left = *sigLen - offset;
    ret = HypertreeSign(pk, n, treeIdx, leafIdx, ctx, sig + offset, &left);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    *sigLen = offset + left;
    return CRYPT_SUCCESS;
}

int32_t SlhDsaVerifyInternal(const CryptSlhDsaCtx *ctx, const uint8_t *msg, uint32_t msgLen, const uint8_t *sig, uint32_t sigLen)
{
    int32_t ret;
    uint32_t n = ctx->para.n;
    uint32_t a = ctx->para.a;
    uint32_t k = ctx->para.k;
    uint32_t sigBytes = ctx->para.sigBytes;
    uint32_t mdIdx = SPLIT_BYTES(k * a);
    uint64_t treeIdx;
    uint32_t leafIdx;

    if (sigLen != sigBytes) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_SIG_LEN);
        return CRYPT_SLHDSA_ERR_INVALID_SIG_LEN;
    }

    SlhDsaAdrs adrs = {0};
    uint32_t offset = 0;

    uint8_t digest[SLH_DSA_MAX_M] = {0};
    ret = ctx->hashFuncs->hmsg(ctx, sig, msg, msgLen, NULL, digest);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    offset += n;

    GetTreeAndLeafIdx(digest, ctx, &treeIdx, &leafIdx);
    ctx->adrsOps.setTreeAddr(&adrs, treeIdx);
    ctx->adrsOps.setType(&adrs, FORS_TREE);
    ctx->adrsOps.setKeyPairAddr(&adrs, leafIdx);
    uint8_t pk[SLH_DSA_MAX_N] = {0};
    ret = ForsPkFromSig(sig + offset, (1 + a) * k * n, digest, mdIdx, &adrs, ctx, pk);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    offset += (1 + a) * k * n;
    ret = HypertreeVerify(pk, n, sig + offset, sigLen - offset, treeIdx, leafIdx, ctx);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    return CRYPT_SUCCESS;
}

static uint32_t GetMdSize(const EAL_MdMethod *hashMethod, int32_t hashId)
{
    if (hashId == CRYPT_MD_SHAKE128) {
        return 32;  // To use SHAKE128, generate a 32-byte digest.
    } else if (hashId == CRYPT_MD_SHAKE256) {
        return 64;  // To use SHAKE256, generate a 64-byte digest.
    }
    return hashMethod->mdSize;
}

static int32_t SafeAddU32(uint32_t base, uint32_t add, uint32_t *out)
{
    if (base > UINT32_MAX - add) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    *out = base + add;
    return CRYPT_SUCCESS;
}


static int32_t MsgEncode(const CryptSlhDsaCtx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
    uint8_t **mpOut, uint32_t *mpLenOut)
{
    int32_t ret;
    BslOidString *oid = NULL;
    uint32_t offset = 0;
    uint8_t prehash[MAX_DIGEST_SIZE] = {0};
    uint32_t prehashLen = sizeof(prehash);
    uint32_t mpLen = SLH_DSA_PREFIX_LEN;
    RETURN_RET_IF_ERR(SafeAddU32(mpLen, ctx->contextLen, &mpLen), ret);
    if (ctx->isPrehash) {
        const EAL_MdMethod *md = EAL_MdFindDefaultMethod(algId);
        if (md == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED);
            return CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED;
        }
        oid = BSL_OBJ_GetOID((BslCid)algId);
        if (oid == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED);
            return CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED;
        }
        RETURN_RET_IF_ERR(SafeAddU32(mpLen, 2 + oid->octetLen, &mpLen), ret);
        prehashLen = GetMdSize(md, algId);
        if (prehashLen < 2 * ctx->para.n) {
            BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED);
            return CRYPT_SLHDSA_ERR_PREHASH_ID_NOT_SUPPORTED;
        }
        const CRYPT_ConstData constData = {data, dataLen};
        ret = CRYPT_CalcHash(NULL, md, &constData, 1, prehash, &prehashLen);
        if (ret != CRYPT_SUCCESS) {
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        RETURN_RET_IF_ERR(SafeAddU32(mpLen, prehashLen, &mpLen), ret);
    } else {
        RETURN_RET_IF_ERR(SafeAddU32(mpLen, dataLen, &mpLen), ret);
    }

    uint8_t *mp = (uint8_t *)BSL_SAL_Malloc(mpLen);
    if (mp == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
        return CRYPT_MEM_ALLOC_FAIL;
    }
    mp[0] = ctx->isPrehash ? 1 : 0;
    mp[1] = (uint8_t)ctx->contextLen;
    (void)memcpy_s(mp + SLH_DSA_PREFIX_LEN, mpLen - SLH_DSA_PREFIX_LEN, ctx->context, ctx->contextLen);
    offset += SLH_DSA_PREFIX_LEN + ctx->contextLen;

    if (ctx->isPrehash) {
        // asn1 encoding of hash oid
        (mp + offset)[0] = BSL_ASN1_TAG_OBJECT_ID;
        (mp + offset)[1] = (uint8_t)oid->octetLen;
        offset += 2; // asn1 header length is 2
        (void)memcpy_s(mp + offset, mpLen - offset, oid->octs, oid->octetLen);
        offset += oid->octetLen;
        (void)memcpy_s(mp + offset, mpLen - offset, prehash, prehashLen);
    } else if (dataLen != 0) {
        (void)memcpy_s(mp + offset, mpLen - offset, data, dataLen);
    }
    *mpOut = mp;
    *mpLenOut = mpLen;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_Sign(CryptSlhDsaCtx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen, uint8_t *sign,
                           uint32_t *signLen)
{
    int32_t ret;
    uint8_t *mp = NULL;
    uint32_t mpLen = 0;

    if (ctx == NULL || (data == NULL && dataLen != 0) || sign == NULL || signLen == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (CheckNotSlhDsaAlgId(ctx->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    if ((ctx->keyType & SLH_DSA_PRVKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PRVKEY);
        return CRYPT_SLHDSA_ERR_NO_PRVKEY;
    }
    if (*signLen < ctx->para.sigBytes) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_SIG_LEN);
        return CRYPT_SLHDSA_ERR_INVALID_SIG_LEN;
    }
    ret = MsgEncode(ctx, algId, data, dataLen, &mp, &mpLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    uint8_t addrand[SLH_DSA_MAX_N] = {0};
    ret = GetAddRand(ctx, addrand);
    if (ret != CRYPT_SUCCESS) {
        BSL_SAL_ClearFree(mp, mpLen);
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    ret = SlhDsaSignInternal(ctx, mp, mpLen, addrand, sign, signLen);
    BSL_SAL_CleanseData(addrand, sizeof(addrand));
    BSL_SAL_ClearFree(mp, mpLen);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        BSL_SAL_CleanseData(sign, ctx->para.sigBytes);
        return ret;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_Verify(const CryptSlhDsaCtx *ctx, int32_t algId, const uint8_t *data, uint32_t dataLen,
                             const uint8_t *sign, uint32_t signLen)
{
    (void)algId;
    int32_t ret;
    uint8_t *mp = NULL;
    uint32_t mpLen = 0;

    if (ctx == NULL || (data == NULL && dataLen != 0) || sign == NULL || signLen == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (CheckNotSlhDsaAlgId(ctx->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    if ((ctx->keyType & (SLH_DSA_PUBKEY | SLH_DSA_PRVKEY)) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PUBKEY);
        return CRYPT_SLHDSA_ERR_NO_PUBKEY;
    }
    ret = MsgEncode(ctx, algId, data, dataLen, &mp, &mpLen);
    if (ret != CRYPT_SUCCESS) {
        return ret;
    }
    ret = SlhDsaVerifyInternal(ctx, mp, mpLen, sign, signLen);
    BSL_SAL_ClearFree(mp, mpLen);
    return ret;
}

static int32_t SlhDsaSetAlgId(CryptSlhDsaCtx *ctx, void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(int32_t)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (ctx->para.algId != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_CTRL_INIT_REPEATED);
        return CRYPT_SLHDSA_CTRL_INIT_REPEATED;
    }
    int32_t algId = *(int32_t *)val;
    if (CheckNotSlhDsaAlgId(algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    ctx->para.algId = algId;
    int32_t index = algId - CRYPT_SLH_DSA_SHA2_128S;
    ctx->para.n = g_slhDsaN[index];
    ctx->para.h = g_slhDsaH[index];
    ctx->para.d = g_slhDsaD[index];
    ctx->para.hp = g_slhDsaHp[index];
    ctx->para.a = g_slhDsaA[index];
    ctx->para.k = g_slhDsaK[index];
    ctx->para.m = g_slhDsaM[index];
    ctx->para.pkBytes = g_slhDsaPkBytes[index];
    ctx->para.sigBytes = g_slhDsaSigBytes[index];
    ctx->para.secCategory = g_secCategory[index];
    SlhDsaInitHashFuncs(ctx);
    ctx->adrsOps = ctx->para.isCompressed ? g_adrsOps[1] : g_adrsOps[0];
    return CRYPT_SUCCESS;
}

static int32_t SetContextInfo(CryptSlhDsaCtx *ctx, void *val, uint32_t len)
{
    if (val == NULL && len != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (len > 255) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_CONTEXT_LEN_OVERFLOW);
        return CRYPT_SLHDSA_ERR_CONTEXT_LEN_OVERFLOW;
    }
    uint8_t *newContext = NULL;
    if (len != 0) {
        newContext = BSL_SAL_Dump(val, len);
        if (newContext == NULL) {
            BSL_ERR_PUSH_ERROR(CRYPT_MEM_ALLOC_FAIL);
            return CRYPT_MEM_ALLOC_FAIL;
        }
    }
    BSL_SAL_FREE(ctx->context);
    ctx->context = newContext;
    ctx->contextLen = len;
    return CRYPT_SUCCESS;
}

static int32_t SlhDsaGetParaId(CryptSlhDsaCtx *ctx, void *val, uint32_t len)
{
    if (len != sizeof(int32_t) || val == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    if (CheckNotSlhDsaAlgId(ctx->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    *(int32_t *)val = ctx->para.algId;
    return CRYPT_SUCCESS;
}
static int32_t GetSignLen(const CryptSlhDsaCtx *ctx, void *val, uint32_t len)
{
    if (len != sizeof(uint32_t) || val == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    *(uint32_t *)val = ctx->para.sigBytes;
    return CRYPT_SUCCESS;
}

static int32_t SlhDsaGetSecBits(const CryptSlhDsaCtx *ctx, void *val, uint32_t len)
{
    if (val == NULL || len != sizeof(int32_t)) {
        BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
        return CRYPT_INVALID_ARG;
    }
    // FIPS 205 Table 2: secCategory 1->128-bit, 3->192-bit, 5->256-bit
    switch (ctx->para.secCategory) {
        case 1:
            *(int32_t *)val = 128;
            break;
        case 3:
            *(int32_t *)val = 192;
            break;
        case 5:
            *(int32_t *)val = 256;
            break;
        default:
            return CRYPT_INVALID_ARG;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_Ctrl(CryptSlhDsaCtx *ctx, int32_t opt, void *val, uint32_t len)
{
    if (ctx == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    switch (opt) {
        case CRYPT_CTRL_SET_PARA_BY_ID:
            return SlhDsaSetAlgId(ctx, val, len);
        case CRYPT_CTRL_GET_PARAID:
            return SlhDsaGetParaId(ctx, val, len);
        case CRYPT_CTRL_SET_PREHASH_MODE:
            if (val == NULL || len != sizeof(int32_t)) {
                BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            ctx->isPrehash = (*(int32_t *)val != 0);
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_SET_CTX_INFO:
            return SetContextInfo(ctx, val, len);
        case CRYPT_CTRL_GET_SLH_DSA_KEY_LEN:
            if (val == NULL || len != sizeof(uint32_t)) {
                BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            *(uint32_t *)val = ctx->para.n;
            return CRYPT_SUCCESS;
        /* Supports bidirectional switching between deterministic and non-deterministic modes. */
        case CRYPT_CTRL_SET_DETERMINISTIC_FLAG:
            if (val == NULL || len != sizeof(int32_t)) {
                BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
                return CRYPT_INVALID_ARG;
            }
            ctx->isDeterministic = (*(int32_t *)val != 0);
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_CLEAN_PUB_KEY:
            BSL_SAL_CleanseData(ctx->prvKey.pub.seed, sizeof(ctx->prvKey.pub.seed));
            BSL_SAL_CleanseData(ctx->prvKey.pub.root, sizeof(ctx->prvKey.pub.root));
            return CRYPT_SUCCESS;
        case CRYPT_CTRL_GET_SIGNLEN:
            return GetSignLen(ctx, val, len);
        case CRYPT_CTRL_GET_SECBITS:
            return SlhDsaGetSecBits(ctx, val, len);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_NOT_SUPPORT);
            return CRYPT_NOT_SUPPORT;
    }
}

static int32_t PubKeyCheck(const CryptSlhDsaCtx *ctx, const CRYPT_SlhDsaPub *pub)
{
    if (ctx == NULL || pub == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (pub->seed == NULL || pub->root == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (pub->len != ctx->para.n) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_KEYLEN);
        return CRYPT_SLHDSA_ERR_INVALID_KEYLEN;
    }
    return CRYPT_SUCCESS;
}

static int32_t PrvKeyCheck(const CryptSlhDsaCtx *ctx, const CRYPT_SlhDsaPrv *prv)
{
    if (ctx == NULL || prv == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (prv->prf == NULL || prv->seed == NULL || prv->pub.root == NULL || prv->pub.seed == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (prv->pub.len != ctx->para.n) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_KEYLEN);
        return CRYPT_SLHDSA_ERR_INVALID_KEYLEN;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_GetPubKey(const CryptSlhDsaCtx *ctx, CRYPT_SlhDsaPub *pub)
{
    int32_t ret = PubKeyCheck(ctx, pub);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PUBKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PUBKEY);
        return CRYPT_SLHDSA_ERR_NO_PUBKEY;
    }
    pub->len = ctx->para.n;
    (void)memcpy_s(pub->seed, pub->len, ctx->prvKey.pub.seed, ctx->para.n);
    (void)memcpy_s(pub->root, pub->len, ctx->prvKey.pub.root, ctx->para.n);

    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_GetPrvKey(const CryptSlhDsaCtx *ctx, CRYPT_SlhDsaPrv *prv)
{
    int32_t ret = PrvKeyCheck(ctx, prv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PRVKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PRVKEY);
        return CRYPT_SLHDSA_ERR_NO_PRVKEY;
    }
    prv->pub.len = ctx->para.n;
    (void)memcpy_s(prv->seed, prv->pub.len, ctx->prvKey.seed, ctx->para.n);
    (void)memcpy_s(prv->prf, prv->pub.len, ctx->prvKey.prf, ctx->para.n);
    (void)memcpy_s(prv->pub.seed, prv->pub.len, ctx->prvKey.pub.seed, ctx->para.n);
    (void)memcpy_s(prv->pub.root, prv->pub.len, ctx->prvKey.pub.root, ctx->para.n);

    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_SetPubKey(CryptSlhDsaCtx *ctx, const CRYPT_SlhDsaPub *pub)
{
    int32_t ret = PubKeyCheck(ctx, pub);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PRVKEY) != 0) {
        if (memcmp(ctx->prvKey.pub.seed, pub->seed, ctx->para.n) != 0 ||
            memcmp(ctx->prvKey.pub.root, pub->root, ctx->para.n) != 0) {
            BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_KEY_EXISTS);
            return CRYPT_SLHDSA_ERR_KEY_EXISTS;
        }
        return CRYPT_SUCCESS;
    }
    (void)memcpy_s(ctx->prvKey.pub.seed, sizeof(ctx->prvKey.pub.seed), pub->seed, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.root, sizeof(ctx->prvKey.pub.root), pub->root, ctx->para.n);
    ctx->keyType |= SLH_DSA_PUBKEY;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_SetPrvKey(CryptSlhDsaCtx *ctx, const CRYPT_SlhDsaPrv *prv)
{
    int32_t ret = PrvKeyCheck(ctx, prv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    (void)memcpy_s(ctx->prvKey.seed, sizeof(ctx->prvKey.seed), prv->seed, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.prf, sizeof(ctx->prvKey.prf), prv->prf, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.seed, sizeof(ctx->prvKey.pub.seed), prv->pub.seed, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.root, sizeof(ctx->prvKey.pub.root), prv->pub.root, ctx->para.n);
    ctx->keyType = SLH_DSA_PRVKEY | SLH_DSA_PUBKEY;
    return CRYPT_SUCCESS;
}

static int32_t PubKeyParamCheck(const CryptSlhDsaCtx *ctx, BSL_Param *para, SlhDsaPubKeyParam *pub)
{
    if (ctx == NULL || para == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    pub->pubSeed = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PUB_SEED);
    pub->pubRoot = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PUB_ROOT);
    if (pub->pubSeed == NULL || pub->pubSeed->value == NULL || pub->pubRoot == NULL || pub->pubRoot->value == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (pub->pubSeed->valueLen != ctx->para.n || pub->pubRoot->valueLen != ctx->para.n) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_KEYLEN);
        return CRYPT_SLHDSA_ERR_INVALID_KEYLEN;
    }
    return CRYPT_SUCCESS;
}

static int32_t PrvKeyParamCheck(const CryptSlhDsaCtx *ctx, BSL_Param *para, SlhDsaPrvKeyParam *prv)
{
    if (ctx == NULL || para == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    prv->prvSeed = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PRV_SEED);
    prv->prvPrf = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PRV_PRF);
    prv->pubSeed = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PUB_SEED);
    prv->pubRoot = EAL_FindParam(para, CRYPT_PARAM_SLH_DSA_PUB_ROOT);
    if (prv->prvSeed == NULL || prv->prvSeed->value == NULL || prv->prvPrf == NULL || prv->prvPrf->value == NULL ||
        prv->pubSeed == NULL || prv->pubSeed->value == NULL || prv->pubRoot == NULL || prv->pubRoot->value == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (prv->prvSeed->valueLen != ctx->para.n || prv->prvPrf->valueLen != ctx->para.n ||
        prv->pubSeed->valueLen != ctx->para.n || prv->pubRoot->valueLen != ctx->para.n) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_KEYLEN);
        return CRYPT_SLHDSA_ERR_INVALID_KEYLEN;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_GetPubKeyEx(const CryptSlhDsaCtx *ctx, BSL_Param *para)
{
    SlhDsaPubKeyParam pub;
    int32_t ret = PubKeyParamCheck(ctx, para, &pub);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PUBKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PUBKEY);
        return CRYPT_SLHDSA_ERR_NO_PUBKEY;
    }
    pub.pubSeed->useLen = pub.pubRoot->useLen = ctx->para.n;
    (void)memcpy_s(pub.pubSeed->value, pub.pubSeed->valueLen, ctx->prvKey.pub.seed, ctx->para.n);
    (void)memcpy_s(pub.pubRoot->value, pub.pubRoot->valueLen, ctx->prvKey.pub.root, ctx->para.n);

    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_GetPrvKeyEx(const CryptSlhDsaCtx *ctx, BSL_Param *para)
{
    SlhDsaPrvKeyParam prv;
    int32_t ret = PrvKeyParamCheck(ctx, para, &prv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PRVKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PRVKEY);
        return CRYPT_SLHDSA_ERR_NO_PRVKEY;
    }
    prv.prvSeed->useLen = ctx->para.n;
    prv.prvPrf->useLen = ctx->para.n;
    prv.pubSeed->useLen = ctx->para.n;
    prv.pubRoot->useLen = ctx->para.n;
    (void)memcpy_s(prv.prvSeed->value, prv.prvSeed->valueLen, ctx->prvKey.seed, ctx->para.n);
    (void)memcpy_s(prv.prvPrf->value, prv.prvPrf->valueLen, ctx->prvKey.prf, ctx->para.n);
    (void)memcpy_s(prv.pubSeed->value, prv.pubSeed->valueLen, ctx->prvKey.pub.seed, ctx->para.n);
    (void)memcpy_s(prv.pubRoot->value, prv.pubRoot->valueLen, ctx->prvKey.pub.root, ctx->para.n);

    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_SetPubKeyEx(CryptSlhDsaCtx *ctx, const BSL_Param *para)
{
    SlhDsaPubKeyParam pub;
    int32_t ret = PubKeyParamCheck(ctx, (BSL_Param *)(uintptr_t)para, &pub);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if ((ctx->keyType & SLH_DSA_PRVKEY) != 0) {
        if (memcmp(ctx->prvKey.pub.seed, pub.pubSeed->value, ctx->para.n) != 0 ||
            memcmp(ctx->prvKey.pub.root, pub.pubRoot->value, ctx->para.n) != 0) {
            BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_KEY_EXISTS);
            return CRYPT_SLHDSA_ERR_KEY_EXISTS;
        }
        return CRYPT_SUCCESS;
    }
    (void)memcpy_s(ctx->prvKey.pub.seed, ctx->para.n, pub.pubSeed->value, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.root, ctx->para.n, pub.pubRoot->value, ctx->para.n);
    ctx->keyType |= SLH_DSA_PUBKEY;
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_SetPrvKeyEx(CryptSlhDsaCtx *ctx, const BSL_Param *para)
{
    SlhDsaPrvKeyParam prv;
    int32_t ret = PrvKeyParamCheck(ctx, (BSL_Param *)(uintptr_t)para, &prv);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }

    (void)memcpy_s(ctx->prvKey.seed, sizeof(ctx->prvKey.seed), prv.prvSeed->value, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.prf, sizeof(ctx->prvKey.prf), prv.prvPrf->value, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.seed, sizeof(ctx->prvKey.pub.seed), prv.pubSeed->value, ctx->para.n);
    (void)memcpy_s(ctx->prvKey.pub.root, sizeof(ctx->prvKey.pub.root), prv.pubRoot->value, ctx->para.n);
    ctx->keyType = SLH_DSA_PRVKEY | SLH_DSA_PUBKEY;
    return CRYPT_SUCCESS;
}

#ifdef HITLS_CRYPTO_SLH_DSA_CHECK

static int32_t SlhDsaComputeRoot(const CryptSlhDsaCtx *prvKey, uint8_t *root)
{
    SlhDsaAdrs adrs = {0};
    prvKey->adrsOps.setLayerAddr(&adrs, prvKey->para.d - 1);
    TreeCtx treeCtx;
    InitTreeCtxFromSlhDsaCtx(&treeCtx, prvKey);
    return XmssTree_ComputeNode(root, 0, prvKey->para.hp, &adrs, &treeCtx, NULL, 0);
}

static int32_t SlhDsaKeyPairCheck(const CryptSlhDsaCtx *pubKey, const CryptSlhDsaCtx *prvKey)
{
    if (pubKey == NULL || prvKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (CheckNotSlhDsaAlgId(pubKey->para.algId) || CheckNotSlhDsaAlgId(prvKey->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    if (pubKey->para.algId != prvKey->para.algId) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL);
        return CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL;
    }
    if ((pubKey->keyType & SLH_DSA_PUBKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PUBKEY);
        return CRYPT_SLHDSA_ERR_NO_PUBKEY;
    }
    if ((prvKey->keyType & SLH_DSA_PRVKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PRVKEY);
        return CRYPT_SLHDSA_ERR_NO_PRVKEY;
    }
    if (memcmp(pubKey->prvKey.pub.seed, prvKey->prvKey.pub.seed, prvKey->para.n) != 0 ||
        memcmp(pubKey->prvKey.pub.root, prvKey->prvKey.pub.root, prvKey->para.n) != 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL);
        return CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL;
    }
    uint8_t node[SLH_DSA_MAX_N] = {0};
    int32_t ret = SlhDsaComputeRoot(prvKey, node);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (ConstTimeMemcmp(node, pubKey->prvKey.pub.root, prvKey->para.n) == 0) {
        ret = CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL;
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_PAIRWISE_CHECK_FAIL);
    }
    return ret;
}

static int32_t SlhDsaPrvKeyCheck(const CryptSlhDsaCtx *prvKey)
{
    if (prvKey == NULL) {
        BSL_ERR_PUSH_ERROR(CRYPT_NULL_INPUT);
        return CRYPT_NULL_INPUT;
    }
    if (CheckNotSlhDsaAlgId(prvKey->para.algId)) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_INVALID_ALGID);
        return CRYPT_SLHDSA_ERR_INVALID_ALGID;
    }
    if ((prvKey->keyType & SLH_DSA_PRVKEY) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_NO_PRVKEY);
        return CRYPT_SLHDSA_ERR_NO_PRVKEY;
    }
    uint8_t node[SLH_DSA_MAX_N] = {0};
    int32_t ret = SlhDsaComputeRoot(prvKey, node);
    if (ret != CRYPT_SUCCESS) {
        BSL_ERR_PUSH_ERROR(ret);
        return ret;
    }
    if (ConstTimeMemcmp(node, prvKey->prvKey.pub.root, prvKey->para.n) == 0) {
        BSL_ERR_PUSH_ERROR(CRYPT_SLHDSA_ERR_ROOT_MISMATCH);
        return CRYPT_SLHDSA_ERR_ROOT_MISMATCH;
    }
    return CRYPT_SUCCESS;
}

int32_t CRYPT_SLH_DSA_Check(uint32_t checkType, const CryptSlhDsaCtx *pkey1, const CryptSlhDsaCtx *pkey2)
{
    switch (checkType) {
        case CRYPT_PKEY_CHECK_KEYPAIR:
            return SlhDsaKeyPairCheck(pkey1, pkey2);
        case CRYPT_PKEY_CHECK_PRVKEY:
            return SlhDsaPrvKeyCheck(pkey1);
        default:
            BSL_ERR_PUSH_ERROR(CRYPT_INVALID_ARG);
            return CRYPT_INVALID_ARG;
    }
}

#endif // HITLS_CRYPTO_SLH_DSA_CHECK

#endif // HITLS_CRYPTO_SLH_DSA
