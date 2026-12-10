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

#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

typedef int32_t (*OpenSocket)(int32_t, int32_t, int32_t);
typedef int32_t (*CloseSocket)(int32_t);
#define CHECK(expr)                                                      \
    do {                                                                 \
        if (!(expr)) {                                                   \
            fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); \
            return 1;                                                    \
        }                                                                \
    } while (0)

static int NativeSocketError(void)
{
    SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock == INVALID_SOCKET) {
        return WSAGetLastError();
    }
    return closesocket(sock);
}

static int CheckModule(const char *dll, int callerOwnsRef)
{
    WSADATA data;
    if (callerOwnsRef) {
        CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    }
    int baseline = callerOwnsRef ? 0 : WSANOTINITIALISED;
    HMODULE module = LoadLibraryA(dll);
    CHECK(module != NULL);
    OpenSocket create = (OpenSocket)(void *)GetProcAddress(module, "BSL_SAL_Socket");
    CloseSocket closeSock = (CloseSocket)(void *)GetProcAddress(module, "BSL_SAL_SockClose");
    CHECK(create != NULL && closeSock != NULL && NativeSocketError() == baseline);
    CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
    CHECK(socket(-1, SOCK_STREAM, 0) == INVALID_SOCKET);
    int createError = WSAGetLastError();
    CHECK(createError != 0 && WSACleanup() == 0);
    CHECK(create(-1, SOCK_STREAM, 0) < 0 && WSAGetLastError() == createError);
    CHECK(NativeSocketError() == baseline);
    int32_t first = create(AF_INET, SOCK_STREAM, 0);
    int32_t second = create(AF_INET, SOCK_DGRAM, 0);
    CHECK(first >= 0 && second >= 0 && closeSock(first) == 0);
    CHECK(NativeSocketError() == 0);
    SOCKET external = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(external != INVALID_SOCKET && external <= INT32_MAX && closeSock((int32_t)external) == 0);
    int type = 0;
    int len = sizeof(type);
    CHECK(getsockopt((SOCKET)second, SOL_SOCKET, SO_TYPE, (char *)&type, &len) == 0 && type == SOCK_DGRAM);
    CHECK(closeSock(second) == 0 && NativeSocketError() == baseline);
    CHECK(FreeLibrary(module) && NativeSocketError() == baseline);
    if (callerOwnsRef) {
        CHECK(WSACleanup() == 0);
    }
    CHECK(NativeSocketError() == WSANOTINITIALISED);
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2 && NativeSocketError() == WSANOTINITIALISED);
    for (int i = 0; i < 4; i++) {
        CHECK(CheckModule(argv[1], i % 2) == 0);
    }
    return 0;
}
