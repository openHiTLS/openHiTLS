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
#if defined(HITLS_CRYPTO_SNOW3G) || defined(HITLS_CRYPTO_SNOW5G)

#include "snow_local.h"

#ifdef SNOW_BITSLICE_SBOX

/*
 * Rijndael S-box as a Boolean circuit: the straight-line program of J. Boyar and R. Peralta, "A new combinational
 * logic minimization technique with applications to cryptology" (113 gates). Only XOR, AND and NOT are applied to
 * whole words, so neither the memory accesses nor the control flow depend on the processed data.
 * u[0] is the most significant bit of the byte, as in the paper.
 */
void SNOW_AesSubBytes(uint32_t q[8])
{
    const uint32_t u0 = q[7], u1 = q[6], u2 = q[5], u3 = q[4], u4 = q[3], u5 = q[2], u6 = q[1], u7 = q[0];
    uint32_t y[22];
    uint32_t t[68];
    uint32_t z[18];

    // Top linear layer.
    y[14] = u3 ^ u5;
    y[13] = u0 ^ u6;
    y[9] = u0 ^ u3;
    y[8] = u0 ^ u5;
    t[0] = u1 ^ u2;
    y[1] = t[0] ^ u7;
    y[4] = y[1] ^ u3;
    y[12] = y[13] ^ y[14];
    y[2] = y[1] ^ u0;
    y[5] = y[1] ^ u6;
    y[3] = y[5] ^ y[8];
    t[1] = u4 ^ y[12];
    y[15] = t[1] ^ u5;
    y[20] = t[1] ^ u1;
    y[6] = y[15] ^ u7;
    y[10] = y[15] ^ t[0];
    y[11] = y[20] ^ y[9];
    y[7] = u7 ^ y[11];
    y[17] = y[10] ^ y[11];
    y[19] = y[10] ^ y[8];
    y[16] = t[0] ^ y[11];
    y[21] = y[13] ^ y[16];
    y[18] = u0 ^ y[16];

    // Shared non-linear layer: inversion in GF(2^8).
    t[2] = y[12] & y[15];
    t[3] = y[3] & y[6];
    t[4] = t[3] ^ t[2];
    t[5] = y[4] & u7;
    t[6] = t[5] ^ t[2];
    t[7] = y[13] & y[16];
    t[8] = y[5] & y[1];
    t[9] = t[8] ^ t[7];
    t[10] = y[2] & y[7];
    t[11] = t[10] ^ t[7];
    t[12] = y[9] & y[11];
    t[13] = y[14] & y[17];
    t[14] = t[13] ^ t[12];
    t[15] = y[8] & y[10];
    t[16] = t[15] ^ t[12];
    t[17] = t[4] ^ t[14];
    t[18] = t[6] ^ t[16];
    t[19] = t[9] ^ t[14];
    t[20] = t[11] ^ t[16];
    t[21] = t[17] ^ y[20];
    t[22] = t[18] ^ y[19];
    t[23] = t[19] ^ y[21];
    t[24] = t[20] ^ y[18];
    t[25] = t[21] ^ t[22];
    t[26] = t[21] & t[23];
    t[27] = t[24] ^ t[26];
    t[28] = t[25] & t[27];
    t[29] = t[28] ^ t[22];
    t[30] = t[23] ^ t[24];
    t[31] = t[22] ^ t[26];
    t[32] = t[31] & t[30];
    t[33] = t[32] ^ t[24];
    t[34] = t[23] ^ t[33];
    t[35] = t[27] ^ t[33];
    t[36] = t[24] & t[35];
    t[37] = t[36] ^ t[34];
    t[38] = t[27] ^ t[36];
    t[39] = t[29] & t[38];
    t[40] = t[25] ^ t[39];
    t[41] = t[40] ^ t[37];
    t[42] = t[29] ^ t[33];
    t[43] = t[29] ^ t[40];
    t[44] = t[33] ^ t[37];
    t[45] = t[42] ^ t[41];
    z[0] = t[44] & y[15];
    z[1] = t[37] & y[6];
    z[2] = t[33] & u7;
    z[3] = t[43] & y[16];
    z[4] = t[40] & y[1];
    z[5] = t[29] & y[7];
    z[6] = t[42] & y[11];
    z[7] = t[45] & y[17];
    z[8] = t[41] & y[10];
    z[9] = t[44] & y[12];
    z[10] = t[37] & y[3];
    z[11] = t[33] & y[4];
    z[12] = t[43] & y[13];
    z[13] = t[40] & y[5];
    z[14] = t[29] & y[2];
    z[15] = t[42] & y[9];
    z[16] = t[45] & y[14];
    z[17] = t[41] & y[8];

    // Bottom linear layer, including the affine constant 0x63.
    t[46] = z[15] ^ z[16];
    t[47] = z[10] ^ z[11];
    t[48] = z[5] ^ z[13];
    t[49] = z[9] ^ z[10];
    t[50] = z[2] ^ z[12];
    t[51] = z[2] ^ z[5];
    t[52] = z[7] ^ z[8];
    t[53] = z[0] ^ z[3];
    t[54] = z[6] ^ z[7];
    t[55] = z[16] ^ z[17];
    t[56] = z[12] ^ t[48];
    t[57] = t[50] ^ t[53];
    t[58] = z[4] ^ t[46];
    t[59] = z[3] ^ t[54];
    t[60] = t[46] ^ t[57];
    t[61] = z[14] ^ t[57];
    t[62] = t[52] ^ t[58];
    t[63] = t[49] ^ t[58];
    t[64] = z[4] ^ t[59];
    t[65] = t[61] ^ t[62];
    t[66] = z[1] ^ t[63];
    t[67] = t[64] ^ t[65];

    q[7] = t[59] ^ t[63];
    q[4] = t[53] ^ t[66];
    q[6] = ~(t[64] ^ q[4]);
    q[5] = ~(t[55] ^ t[67]);
    q[3] = t[51] ^ t[66];
    q[2] = t[47] ^ t[65];
    q[1] = ~(t[56] ^ t[62]);
    q[0] = ~(t[48] ^ t[60]);
}

#endif // SNOW_BITSLICE_SBOX

#endif // HITLS_CRYPTO_SNOW3G || HITLS_CRYPTO_SNOW5G
