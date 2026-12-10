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

#ifndef FRAME_ASYNC_WIN_FDSET_H
#define FRAME_ASYNC_WIN_FDSET_H

#include <stddef.h>
#include <stdint.h>
#include <winsock2.h>

/* Winsock select uses the count and a packed array of SOCKETs after the ABI padding. */
typedef struct {
    u_int fd_count;
    SOCKET fd_array[];
} FrameAsyncFdSet;

_Static_assert(offsetof(FrameAsyncFdSet, fd_array) == offsetof(fd_set, fd_array), "Winsock fd_set layout");

static inline uint32_t FrameAsyncFdSetBytes(uint32_t count)
{
    const size_t offset = offsetof(FrameAsyncFdSet, fd_array);
    if (count > (UINT32_MAX - offset) / sizeof(SOCKET)) {
        return 0;
    }
    return (uint32_t)(offset + count * sizeof(SOCKET));
}

#endif
