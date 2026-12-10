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

/* Simulation provider: portable notify object (D2) - eventfd on Linux, pipe elsewhere,
 * a non-blocking loopback socket pair on Windows. Winsock can wait only on sockets, so a
 * pipe could not be polled there; the pair keeps the same contract: nothing to read until
 * a signal is written, and reading the signal clears it. */

#include "sim_prov_internal.h"
#include <errno.h>
#include <fcntl.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifdef HITLS_CRYPTO_PROVIDER

#ifdef __linux__
#include <sys/eventfd.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

static int32_t SimNotifyFdCreatePair(SOCKET *readEnd, SOCKET *writeEnd)
{
    SOCKET listener = INVALID_SOCKET;
    SOCKET writer = INVALID_SOCKET;
    SOCKET reader = INVALID_SOCKET;
    struct sockaddr_in addr;
    int addrLen = (int)sizeof(addr);
    u_long nonBlock = 1;

    /* Each live pair owns a Winsock reference until SimNotifyFdDestroy. */
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        return SIM_PROV_ERR_MEMORY;
    }
    (void)memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    /* The system picks a free port, so two objects never collide. */
    addr.sin_port = 0;

    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        goto ERR;
    }
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 1) != 0 ||
        getsockname(listener, (struct sockaddr *)&addr, &addrLen) != 0) {
        goto ERR;
    }
    writer = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (writer == INVALID_SOCKET) {
        goto ERR;
    }
    /* The listener is already queued, so this connect completes without waiting. */
    if (connect(writer, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        goto ERR;
    }
    reader = accept(listener, NULL, NULL);
    if (reader == INVALID_SOCKET) {
        goto ERR;
    }
    (void)closesocket(listener);
    listener = INVALID_SOCKET;

    /* A signal is never lost to a full buffer and a poll without data does not block. */
    if (ioctlsocket(reader, FIONBIO, &nonBlock) != 0 || ioctlsocket(writer, FIONBIO, &nonBlock) != 0) {
        goto ERR;
    }
    *readEnd = reader;
    *writeEnd = writer;
    return SIM_PROV_SUCCESS;
ERR:
    if (listener != INVALID_SOCKET) {
        (void)closesocket(listener);
    }
    if (writer != INVALID_SOCKET) {
        (void)closesocket(writer);
    }
    if (reader != INVALID_SOCKET) {
        (void)closesocket(reader);
    }
    (void)WSACleanup();
    return SIM_PROV_ERR_MEMORY;
}
#endif

int32_t SimNotifyFdCreate(SimNotifyFd *nfd)
{
    if (nfd == NULL) {
        return SIM_PROV_ERR_ARG;
    }
    nfd->fd = SIM_NOTIFY_FD_INVALID;
    nfd->write = SIM_NOTIFY_FD_INVALID;
#ifdef _WIN32
    if (SimNotifyFdCreatePair(&nfd->fd, &nfd->write) != SIM_PROV_SUCCESS) {
        return SIM_PROV_ERR_MEMORY;
    }
    return SIM_PROV_SUCCESS;
#elif defined(__linux__)
    int fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) {
        return SIM_PROV_ERR_MEMORY;
    }
    nfd->fd = fd;
    return SIM_PROV_SUCCESS;
#else
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
        return SIM_PROV_ERR_MEMORY;
    }
    (void)fcntl(fds[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(fds[1], F_SETFL, O_NONBLOCK);
    /* keep the exec behavior identical to the eventfd path (EFD_CLOEXEC) */
    (void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    nfd->fd = fds[0];
    nfd->write = fds[1];
    return SIM_PROV_SUCCESS;
#endif
}

void SimNotifyFdDestroy(SimNotifyFd *nfd)
{
    if (nfd == NULL) {
        return;
    }
#ifdef _WIN32
    if (nfd->fd != SIM_NOTIFY_FD_INVALID) {
        (void)closesocket(nfd->fd);
        nfd->fd = SIM_NOTIFY_FD_INVALID;
    }
    if (nfd->write != SIM_NOTIFY_FD_INVALID) {
        (void)closesocket(nfd->write);
        nfd->write = SIM_NOTIFY_FD_INVALID;
        (void)WSACleanup();
    }
#else
    if (nfd->fd >= 0) {
        (void)close(nfd->fd);
        nfd->fd = -1;
    }
    if (nfd->write >= 0) {
        (void)close(nfd->write);
        nfd->write = -1;
    }
#endif
}

void SimNotifyFdSignal(const SimNotifyFd *nfd)
{
#ifdef _WIN32
    if (nfd == NULL || nfd->write == SIM_NOTIFY_FD_INVALID) {
        return;
    }
    uint64_t one = 1;
    (void)send(nfd->write, (const char *)&one, sizeof(one), 0);
#elif defined(__linux__)
    if (nfd == NULL || nfd->fd < 0) {
        return;
    }
    uint64_t one = 1;
    (void)write(nfd->fd, &one, sizeof(one));
#else
    if (nfd == NULL || nfd->fd < 0) {
        return;
    }
    uint8_t one = 1;
    if (nfd->write >= 0) {
        (void)write(nfd->write, &one, sizeof(one));
    }
#endif
}

#endif /* HITLS_CRYPTO_PROVIDER */
