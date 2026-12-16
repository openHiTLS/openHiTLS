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

#ifndef BSL_DER_INTERNAL_H
#define BSL_DER_INTERNAL_H

#include "hitls_build.h"
#ifdef HITLS_BSL_ASN1

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "bsl_bytes.h"

/* Strict DER TLV parser (single-byte tag, minimal definite length, bounds checked).
 * When expectedTag != 0, requires buf[0] == expectedTag; when expectedTag == 0,
 * accepts any valid single-byte tag (rejecting high-tag-number 0x1F). */
static inline bool BSL_ASN1_ReadDerTlv(const uint8_t *buf, uint32_t bufLen, uint8_t expectedTag, uint32_t *headerLen,
                                       uint32_t *valueLen, uint32_t *totalLen)
{
    if (buf == NULL || bufLen < 2u || (buf[0] & 0x1Fu) == 0x1Fu) {
        return false;
    }
    if (expectedTag != 0 && buf[0] != expectedTag) {
        return false;
    }
    uint32_t header = 2u;
    uint32_t value = buf[1];
    if (value >= 0x80u) {
        uint32_t lengthBytes = value & 0x7Fu;
        if (lengthBytes == 0 || lengthBytes > sizeof(uint32_t) || lengthBytes > bufLen - header || buf[2] == 0) {
            return false;
        }
        uint8_t padded[sizeof(uint32_t)] = {0};
        (void)memcpy(padded + sizeof(padded) - lengthBytes, buf + header, lengthBytes);
        value = BSL_ByteToUint32(padded);
        if (value < 0x80u) {
            return false;
        }
        header += lengthBytes;
    }
    if (value > bufLen - header) {
        return false;
    }
    if (headerLen != NULL) {
        *headerLen = header;
    }
    if (valueLen != NULL) {
        *valueLen = value;
    }
    if (totalLen != NULL) {
        *totalLen = header + value;
    }
    return true;
}

#endif
#endif
