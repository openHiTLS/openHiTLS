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
#include "bsl_err_internal.h"
#include "hitls_pki_errno.h"
#include "hitls_pki_mtc.h"
#include "hitls_mtc_proof.h"

#define MTC_SUBTREES_PER_LANDMARK 2u

static bool ValidateLandmarkPair(const HITLS_MTC_Landmark *prev, const HITLS_MTC_Landmark *curr)
{
    /* draft-09 §Landmark Tree Sizes:
     *   - consecutive numbering: curr->number == prev->number + 1
     *   - strictly increasing treeSize: curr->treeSize > prev->treeSize
     *   - non-decreasing expiry: curr->expiry >= prev->expiry */
    return curr->number == prev->number + 1u &&
           curr->treeSize > prev->treeSize &&
           curr->expiry >= prev->expiry;
}

int32_t HITLS_MTC_GetLandmarkSubtrees(
    const HITLS_MTC_LandmarkSeq *seq, uint32_t landmarkIdx,
    HITLS_MTC_SubtreeRange *subtrees, uint32_t *count)
{
    if (seq == NULL || seq->landmarks == NULL || subtrees == NULL ||
        landmarkIdx >= seq->landmarkCount) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    const HITLS_MTC_Landmark *lm = &seq->landmarks[landmarkIdx];
    if (lm->number == 0) {
        /* draft-09 §Landmark Tree Sizes:
         * Landmark 0 MUST have treeSize == 0, expiry == 0, and subtrees [0, 0), [0, 0). */
        if (lm->treeSize != 0 || lm->expiry != 0) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
        subtrees[0].start = 0;
        subtrees[0].end = 0;
        subtrees[1].start = 0;
        subtrees[1].end = 0;
        if (count != NULL) {
            *count = MTC_SUBTREES_PER_LANDMARK;
        }
        return HITLS_PKI_SUCCESS;
    }

    if (landmarkIdx == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    const HITLS_MTC_Landmark *prev = &seq->landmarks[landmarkIdx - 1u];
    if (!ValidateLandmarkPair(prev, lm)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    return HITLS_MTC_FindSubtrees(prev->treeSize, lm->treeSize, subtrees, count);
}

int32_t HITLS_MTC_FindLandmarkForEntry(
    const HITLS_MTC_LandmarkSeq *seq, uint64_t entryIndex, uint64_t currentTime,
    uint32_t *landmarkIdx, HITLS_MTC_SubtreeRange *subtree)
{
    if (seq == NULL || seq->landmarks == NULL || seq->landmarkCount == 0) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    /* Validate landmark 0 invariants if present at index 0. */
    if (seq->landmarks[0].number == 0 &&
        (seq->landmarks[0].treeSize != 0 || seq->landmarks[0].expiry != 0)) {
        BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
        return HITLS_MTC_ERR_INVALID_PARAM;
    }

    for (uint32_t i = 1; i < seq->landmarkCount; i++) {
        if (!ValidateLandmarkPair(&seq->landmarks[i - 1u], &seq->landmarks[i])) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_INVALID_PARAM);
            return HITLS_MTC_ERR_INVALID_PARAM;
        }
    }

    /* draft-09 §Constructing Landmark-Relative Certificates:
     * Find lowest-numbered landmark L whose treeSize > entryIndex.
     * L must be active (number > 0 and expiry > currentTime). */
    for (uint32_t i = 1; i < seq->landmarkCount; i++) {
        const HITLS_MTC_Landmark *prev = &seq->landmarks[i - 1u];
        const HITLS_MTC_Landmark *curr = &seq->landmarks[i];
        if (entryIndex < prev->treeSize) {
            break;
        }
        if (entryIndex >= curr->treeSize) {
            continue;
        }
        /* Found the unique landmark L whose [prev_tree_size, tree_size) contains entryIndex. */
        if (curr->number == 0 || curr->expiry <= currentTime) {
            BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LANDMARK_MISMATCH);
            return HITLS_MTC_ERR_LANDMARK_MISMATCH;
        }

        HITLS_MTC_SubtreeRange subtrees[MTC_SUBTREES_PER_LANDMARK];
        uint32_t cnt = 0;
        int32_t ret = HITLS_MTC_GetLandmarkSubtrees(seq, i, subtrees, &cnt);
        if (ret != HITLS_PKI_SUCCESS) {
            return ret;
        }
        for (uint32_t j = 0; j < cnt; j++) {
            if (entryIndex >= subtrees[j].start && entryIndex < subtrees[j].end) {
                if (landmarkIdx != NULL) {
                    *landmarkIdx = i;
                }
                if (subtree != NULL) {
                    *subtree = subtrees[j];
                }
                return HITLS_PKI_SUCCESS;
            }
        }
        break;
    }

    BSL_ERR_PUSH_ERROR(HITLS_MTC_ERR_LANDMARK_MISMATCH);
    return HITLS_MTC_ERR_LANDMARK_MISMATCH;
}

#endif /* HITLS_PKI_MTC */
