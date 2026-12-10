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

#include <stdio.h>
#include <stdlib.h>
#include "../../framework/async/src/frame_async_win_fdset.h"

/* Exercise real Winsock select without requiring a TCP peer or sending traffic. */
static int CheckSet(uint32_t count)
{
    uint32_t bytes = FrameAsyncFdSetBytes(count);
    if (bytes != offsetof(fd_set, fd_array) + count * sizeof(SOCKET)) {
        return 1;
    }
    FrameAsyncFdSet *set = calloc(1, bytes);
    SOCKET *sockets = calloc(count, sizeof(SOCKET));
    int ret = 1;
    uint32_t opened = 0;
    if (set == NULL || sockets == NULL) {
        goto EXIT;
    }
    for (uint32_t i = 0; i < count; i++) {
        SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sock == INVALID_SOCKET) {
            goto EXIT;
        }
        sockets[opened++] = sock;
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            goto EXIT;
        }
        set->fd_array[i] = sock;
    }
    set->fd_count = count;
    struct timeval timeout = {0};
    if (select(0, NULL, (fd_set *)(void *)set, NULL, &timeout) != (int)count || set->fd_count != count) {
        goto EXIT;
    }
    ret = 0;
EXIT:
    while (opened != 0) {
        closesocket(sockets[--opened]);
    }
    free(sockets);
    free(set);
    return ret;
}

int main(void)
{
    uint32_t limit = (UINT32_MAX - offsetof(fd_set, fd_array)) / sizeof(SOCKET);
    if (FrameAsyncFdSetBytes(limit) == 0 || FrameAsyncFdSetBytes(limit + 1) != 0) {
        return 1;
    }
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return 1;
    }
    int ret = CheckSet(1) || CheckSet(FD_SETSIZE) || CheckSet(FD_SETSIZE + 1);
    WSACleanup();
    return ret;
}
