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

#ifdef HITLS_CRYPTO_ENTROPY
#include "entropy_seed_pool.h"
#else
#include <winsock2.h>
#include "bsl_sal.h"
#endif

int main(void)
{
#ifdef HITLS_CRYPTO_ENTROPY
    uint8_t buf[16];
    return ENTROPY_SysEntropyGet(NULL, buf, sizeof(buf)) != sizeof(buf);
#else
    int32_t fd = BSL_SAL_Socket(AF_INET, SOCK_DGRAM, 0);
    return fd < 0 || BSL_SAL_SockClose(fd) != 0;
#endif
}
