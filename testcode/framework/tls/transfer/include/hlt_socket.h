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

#ifndef HLT_SOCKET_H
#define HLT_SOCKET_H
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <limits.h>
/* SDV and BSL use signed 32-bit descriptors. Never silently narrow a SOCKET. */
static inline int HltSocketId(SOCKET s)
{
    if (s == INVALID_SOCKET) {
        return -1;
    }
    if (s > INT_MAX) {
        closesocket(s);
        return -1;
    }
    return (int)s;
}
#define HltSocketClose   closesocket
#define HLT_BIND_ADDRESS INADDR_LOOPBACK
#else
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#define HltSocketId(s)   (s)
#define HltSocketClose   close
#define HLT_BIND_ADDRESS INADDR_ANY
#endif
#endif
