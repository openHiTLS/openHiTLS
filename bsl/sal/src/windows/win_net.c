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
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_NET)

#include <stdbool.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include "bsl_sal.h"
#include "bsl_errno.h"
#include "sal_net.h"
#include "sal_netimpl.h"
#if defined(__has_include)
#if __has_include(<afunix.h>)
#include <afunix.h>
#define SAL_NET_HAS_AFUNIX
#endif
#endif

typedef struct sockaddr_storage BSL_SOCKADDR_STORAGE;

/* Winsock option numbers missing from older MinGW-w64 headers. */
#ifndef IP_MTU
#define IP_MTU 73
#endif
#ifndef IPV6_MTU
#define IPV6_MTU 72
#endif

/* The SAL_NET_* constants of bsl_sal.h carry the Linux values. Map the ones whose
 * Windows values differ, the same way posix_net.c does for Darwin. */
#define ADDRESS_SOCKET_TYPE_HITLS_2_WIN(hitlsType) (hitlsType)
#define ADDRESS_PROTOCOL_HITLS_2_WIN(hitlsType)    (hitlsType)
#define ADDRESS_FAMILY_HITLS_2_WIN(hitlsType)      ((hitlsType) == SAL_NET_IPV6 ? AF_INET6 : (hitlsType))
#define ADDRESS_FAMILY_WIN_2_HITLS(hitlsType)      ((hitlsType) == AF_INET6 ? SAL_NET_IPV6 : (hitlsType))

/* Option numbers are only unique within a level, so an option is mapped under its own level. */
static void SalNetSockoptHitls2Win(int32_t level, int32_t name, int32_t *winLevel, int32_t *winName)
{
    *winLevel = level;
    *winName = name;
    if (level == SAL_NET_SOL_SOCKET) {
        *winLevel = SOL_SOCKET;
        if (name == SAL_NET_SO_REUSEADDR) {
            *winName = SO_REUSEADDR;
        } else if (name == SAL_NET_SO_KEEPALIVE) {
            *winName = SO_KEEPALIVE;
        } else if (name == SAL_NET_SO_ERROR) {
            *winName = SO_ERROR;
        }
    } else if (level == SAL_NET_IPPROTO_IPV6) {
        if (name == SAL_NET_IPV6_V6ONLY) {
            *winName = IPV6_V6ONLY;
        } else if (name == SAL_NET_IPV6_MTU) {
            *winName = IPV6_MTU;
        }
    } else if (level == SAL_NET_IPPROTO_IP && name == SAL_NET_IP_MTU) {
        *winName = IP_MTU;
    }
}

/* Missing from some MinGW-w64 headers: reports of ICMP "TTL expired" on UDP sockets. */
#ifndef SIO_UDP_NETRESET
#define SIO_UDP_NETRESET _WSAIOW(IOC_VENDOR, 15)
#endif

/* Winsock takes int lengths; cap a larger request, the caller sees a short transfer. */
#define SAL_NET_IO_LEN(len) (((len) > (size_t)INT_MAX) ? INT_MAX : (int)(len))

/* Only sockets opened by this backend own a Winsock reference. Applications may
 * also pass their own sockets to the SAL close function. */
typedef struct SalNetOwnedSocket {
    struct SalNetOwnedSocket *next;
    SOCKET socket;
} SalNetOwnedSocket;

static SRWLOCK g_socketLock = SRWLOCK_INIT;
static SalNetOwnedSocket *g_ownedSockets;

static void SalNetTrackSocket(SalNetOwnedSocket *owned)
{
    AcquireSRWLockExclusive(&g_socketLock);
    owned->next = g_ownedSockets;
    g_ownedSockets = owned;
    ReleaseSRWLockExclusive(&g_socketLock);
}

/* The layers above compare socket errors with the errno constants (would-block,
 * interrupted, message too long ...), which is what the POSIX backend reports. Winsock has
 * its own WSAE* codes: return the errno counterpart where one exists and the Winsock
 * code itself otherwise (the two ranges do not overlap). */
static int32_t SalNetErrnoFromWsa(int32_t wsaError)
{
    static const struct {
        int32_t wsaError;
        int32_t posixError;
    } errorMap[] = {
        {WSAEWOULDBLOCK, EWOULDBLOCK},
        {WSAEINTR, EINTR},
        {WSAEINPROGRESS, EINPROGRESS},
        {WSAEALREADY, EALREADY},
        {WSAENOTCONN, ENOTCONN},
        {WSAEMSGSIZE, EMSGSIZE},
        {WSAECONNRESET, ECONNRESET},
        {WSAECONNABORTED, ECONNABORTED},
        {WSAECONNREFUSED, ECONNREFUSED},
        {WSAETIMEDOUT, ETIMEDOUT},
        {WSAEADDRINUSE, EADDRINUSE},
        {WSAEADDRNOTAVAIL, EADDRNOTAVAIL},
        {WSAENETDOWN, ENETDOWN},
        {WSAENETUNREACH, ENETUNREACH},
        {WSAENETRESET, ENETRESET},
        {WSAEHOSTUNREACH, EHOSTUNREACH},
        {WSAEISCONN, EISCONN},
        {WSAENOBUFS, ENOBUFS},
        {WSAENOTSOCK, ENOTSOCK},
        {WSAEAFNOSUPPORT, EAFNOSUPPORT},
        {WSAEPROTONOSUPPORT, EPROTONOSUPPORT},
        {WSAENOPROTOOPT, ENOPROTOOPT},
        {WSAEOPNOTSUPP, EOPNOTSUPP},
        {WSAEDESTADDRREQ, EDESTADDRREQ},
        {WSAEINVAL, EINVAL},
        {WSAEFAULT, EFAULT},
        {WSAEACCES, EACCES},
        {WSAEMFILE, EMFILE},
        {WSAEBADF, EBADF},
    };
    for (size_t i = 0; i < sizeof(errorMap) / sizeof(errorMap[0]); i++) {
        if (errorMap[i].wsaError == wsaError) {
            return errorMap[i].posixError;
        }
    }
    return wsaError;
}

static int32_t SalNetLastError(void)
{
    return SalNetErrnoFromWsa(WSAGetLastError());
}

/* Error of a failed send or receive, with two Winsock specifics of datagram sockets reported the
 * POSIX way, as a retry:
 * - A timeout set with SO_RCVTIMEO or SO_SNDTIMEO fails with WSAETIMEDOUT where POSIX reports
 *   EAGAIN (DTLS relies on that for its retransmissions). A stream socket is left in an undefined
 *   state by such a timeout, so it stays an error there.
 * - An ICMP answer to an earlier datagram (port unreachable, TTL expired) fails the next call with
 *   WSAECONNRESET or WSAENETRESET. POSIX reports nothing on a socket without a fixed peer, and any
 *   host can send such an answer. A connected socket keeps the error, as on POSIX. */
static int32_t SalNetTransferError(SOCKET sock)
{
    int32_t wsaError = WSAGetLastError();
    if (wsaError != WSAETIMEDOUT && wsaError != WSAECONNRESET && wsaError != WSAENETRESET) {
        return SalNetErrnoFromWsa(wsaError);
    }
    int type = 0;
    int typeLen = (int)sizeof(type);
    if (getsockopt(sock, SOL_SOCKET, SO_TYPE, (char *)&type, &typeLen) != 0 || type != SOCK_DGRAM) {
        return SalNetErrnoFromWsa(wsaError);
    }
    if (wsaError == WSAETIMEDOUT) {
        return EWOULDBLOCK;
    }
    struct sockaddr_storage peer;
    int peerLen = (int)sizeof(peer);
    if (getpeername(sock, (struct sockaddr *)&peer, &peerLen) != 0) {
        return EWOULDBLOCK;
    }
    return SalNetErrnoFromWsa(wsaError);
}

/* A datagram longer than the buffer: Winsock fills the buffer, discards the rest and fails
 * with WSAEMSGSIZE, where the POSIX calls return the truncated length. Report it the POSIX
 * way, so that an oversized datagram is an ordinary read for the layers above. */
static int32_t SalNetRecvResult(SOCKET sock, int32_t ret, int32_t bufLen, int32_t *err)
{
    if (ret >= 0) {
        return ret;
    }
    if (WSAGetLastError() == WSAEMSGSIZE) {
        return bufLen;
    }
    if (err != NULL) {
        *err = SalNetTransferError(sock);
    }
    return ret;
}

int32_t SAL_NET_Write(int32_t fd, const void *buf, uint32_t len, int32_t *err)
{
    if (err == NULL) {
        return -1;
    }
    /* The descriptors handled by the SAL net layer are sockets on Windows. */
    int32_t ret = (int32_t)send((SOCKET)fd, (const char *)buf, SAL_NET_IO_LEN(len), 0);
    if (ret < 0) {
        *err = SalNetTransferError((SOCKET)fd);
    }
    return ret;
}

int32_t SAL_NET_Read(int32_t fd, void *buf, uint32_t len, int32_t *err)
{
    if (err == NULL) {
        return -1;
    }
    int32_t ioLen = SAL_NET_IO_LEN(len);
    return SalNetRecvResult((SOCKET)fd, (int32_t)recv((SOCKET)fd, (char *)buf, ioLen, 0), ioLen, err);
}

int32_t SAL_NET_Sendto(int32_t sock, const void *buf, size_t len, int32_t flags, void *address, int32_t addrLen,
                       int32_t *err)
{
    if (err == NULL) {
        return BSL_NULL_INPUT;
    }
    int32_t ret = (int32_t)sendto((SOCKET)sock, (const char *)buf, SAL_NET_IO_LEN(len), flags,
                                  (struct sockaddr *)address, (int)addrLen);
    if (ret < 0) {
        *err = SalNetTransferError((SOCKET)sock);
    }
    return ret;
}

int32_t SAL_NET_Recvfrom(int32_t sock, void *buf, size_t len, int32_t flags, void *address, int32_t *addrLen,
                         int32_t *err)
{
    if (err == NULL) {
        return BSL_NULL_INPUT;
    }
    int32_t ioLen = SAL_NET_IO_LEN(len);
    int32_t ret =
        (int32_t)recvfrom((SOCKET)sock, (char *)buf, ioLen, flags, (struct sockaddr *)address, (int *)addrLen);
    return SalNetRecvResult((SOCKET)sock, ret, ioLen, err);
}

int32_t SAL_NET_SockAddrNew(BSL_SAL_SockAddr *sockAddr)
{
    BSL_SOCKADDR_STORAGE *addr = (BSL_SOCKADDR_STORAGE *)BSL_SAL_Calloc(1, sizeof(BSL_SOCKADDR_STORAGE));
    if (addr == NULL) {
        return BSL_MALLOC_FAIL;
    }
    *sockAddr = (BSL_SAL_SockAddr)addr;
    return BSL_SUCCESS;
}

void SAL_NET_SockAddrFree(BSL_SAL_SockAddr sockAddr)
{
    BSL_SAL_Free(sockAddr);
}

int32_t SAL_NET_SockAddrGetFamily(const BSL_SAL_SockAddr sockAddr)
{
    const BSL_SOCKADDR_STORAGE *addr = (const BSL_SOCKADDR_STORAGE *)sockAddr;
    if (addr == NULL) {
        return ADDRESS_FAMILY_WIN_2_HITLS(AF_UNSPEC);
    }
    return ADDRESS_FAMILY_WIN_2_HITLS(addr->ss_family);
}

uint32_t SAL_NET_SockAddrSize(const BSL_SAL_SockAddr sockAddr)
{
    const BSL_SOCKADDR_STORAGE *addr = (const BSL_SOCKADDR_STORAGE *)sockAddr;
    if (addr == NULL) {
        return 0;
    }
    switch (addr->ss_family) {
        case AF_INET:
            return sizeof(struct sockaddr_in);
        case AF_INET6:
            return sizeof(struct sockaddr_in6);
#ifdef SAL_NET_HAS_AFUNIX
        case AF_UNIX:
            return sizeof(struct sockaddr_un);
#endif
        default:
            break;
    }
    return sizeof(BSL_SOCKADDR_STORAGE);
}

void SAL_NET_SockAddrCopy(BSL_SAL_SockAddr dst, BSL_SAL_SockAddr src)
{
    BSL_SOCKADDR_STORAGE *dstAddr = (BSL_SOCKADDR_STORAGE *)dst;
    BSL_SOCKADDR_STORAGE *srcAddr = (BSL_SOCKADDR_STORAGE *)src;
    uint32_t srcAddrLen = 0;
    switch (srcAddr->ss_family) {
        case AF_INET:
            srcAddrLen = sizeof(struct sockaddr_in);
            break;
        case AF_INET6:
            srcAddrLen = sizeof(struct sockaddr_in6);
            break;
#ifdef SAL_NET_HAS_AFUNIX
        case AF_UNIX:
            srcAddrLen = sizeof(struct sockaddr_un);
            break;
#endif
        default:
            break;
    }
    memcpy(dstAddr, srcAddr, srcAddrLen);
}

int32_t SAL_NET_Socket(int32_t af, int32_t type, int32_t protocol)
{
    WSADATA data;
    int error = WSAStartup(MAKEWORD(2, 2), &data);
    if (error != 0) {
        WSASetLastError(error);
        return -1;
    }
    int32_t winFamily = ADDRESS_FAMILY_HITLS_2_WIN(af);
    int32_t winType = ADDRESS_SOCKET_TYPE_HITLS_2_WIN(type);
    int32_t winProtocol = ADDRESS_PROTOCOL_HITLS_2_WIN(protocol);
    SOCKET sock = socket(winFamily, winType, winProtocol);
    /* The SAL carries descriptors as int32_t and treats negative values as invalid.
     * Windows keeps the significant part of a kernel handle within 32 bits, but refuse
     * a handle that would not survive the round trip instead of mishandling it later. */
    if (sock == INVALID_SOCKET) {
        error = WSAGetLastError();
        (void)WSACleanup();
        WSASetLastError(error);
        return -1;
    }
    SalNetOwnedSocket *owned = sock <= (SOCKET)INT32_MAX ? BSL_SAL_Malloc(sizeof(*owned)) : NULL;
    if (owned == NULL) {
        (void)closesocket(sock);
        (void)WSACleanup();
        WSASetLastError(sock > (SOCKET)INT32_MAX ? WSAEMFILE : WSAENOBUFS);
        return -1;
    }
    if (winType == SOCK_DGRAM) {
        /* By default an ICMP answer to an earlier datagram makes the next receive on a UDP socket
         * fail with WSAECONNRESET or WSAENETRESET, even on an unconnected socket. Turn that off:
         * one unreachable peer must not look like a broken socket. Systems that do not know an
         * option keep the default, which SalNetTransferError handles as well. */
        BOOL reportReset = FALSE;
        DWORD returned = 0;
        (void)WSAIoctl(sock, SIO_UDP_CONNRESET, &reportReset, sizeof(reportReset), NULL, 0, &returned, NULL, NULL);
        (void)WSAIoctl(sock, SIO_UDP_NETRESET, &reportReset, sizeof(reportReset), NULL, 0, &returned, NULL, NULL);
    }
    owned->socket = sock;
    SalNetTrackSocket(owned);
    return (int32_t)sock;
}

int32_t SAL_NET_SockClose(int32_t sockId)
{
    SOCKET sock = (SOCKET)sockId;
    AcquireSRWLockExclusive(&g_socketLock);
    SalNetOwnedSocket **link = &g_ownedSockets;
    while (*link != NULL && (*link)->socket != sock) {
        link = &(*link)->next;
    }
    SalNetOwnedSocket *owned = *link;
    if (owned != NULL) {
        *link = owned->next;
    }
    ReleaseSRWLockExclusive(&g_socketLock);
    /* A lingering close can block. Other sockets can be created or closed while it waits. */
    if (closesocket(sock) != 0) {
        int error = WSAGetLastError();
        if (owned != NULL) {
            SalNetTrackSocket(owned);
        }
        WSASetLastError(error);
        return BSL_SAL_ERR_NET_SOCKCLOSE;
    }
    if (owned != NULL) {
        BSL_SAL_Free(owned);
        (void)WSACleanup();
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SetSockopt(int32_t sockId, int32_t level, int32_t name, const void *val, int32_t len)
{
    int32_t winLevel;
    int32_t winName;
    SalNetSockoptHitls2Win(level, name, &winLevel, &winName);
    if (setsockopt((SOCKET)sockId, winLevel, winName, (const char *)val, (int)len) != 0) {
        return BSL_SAL_ERR_NET_SETSOCKOPT;
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_GetSockopt(int32_t sockId, int32_t level, int32_t name, void *val, int32_t *len)
{
    int32_t winLevel;
    int32_t winName;
    SalNetSockoptHitls2Win(level, name, &winLevel, &winName);
    if (getsockopt((SOCKET)sockId, winLevel, winName, (char *)val, (int *)len) != 0) {
        return BSL_SAL_ERR_NET_GETSOCKOPT;
    }
    if (winLevel == SOL_SOCKET && winName == SO_ERROR && *len >= (int32_t)sizeof(int32_t)) {
        /* The pending error of the socket, reported with the same errno values as the other calls. */
        int32_t *pending = (int32_t *)val;
        if (*pending != 0) {
            *pending = SalNetErrnoFromWsa(*pending);
        }
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SockListen(int32_t sockId, int32_t backlog)
{
    if (listen((SOCKET)sockId, backlog) != 0) {
        return BSL_SAL_ERR_NET_LISTEN;
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SockBind(int32_t sockId, BSL_SAL_SockAddr addr, size_t len)
{
    if (bind((SOCKET)sockId, (struct sockaddr *)addr, (int)len) != 0) {
        return BSL_SAL_ERR_NET_BIND;
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SockConnect(int32_t sockId, BSL_SAL_SockAddr addr, size_t len)
{
    if (connect((SOCKET)sockId, (struct sockaddr *)addr, (int)len) != 0) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            /* A non-blocking connect in progress: POSIX reports it as EINPROGRESS. */
            WSASetLastError(WSAEINPROGRESS);
        }
        return BSL_SAL_ERR_NET_CONNECT;
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SockSend(int32_t sockId, const void *msg, size_t len, int32_t flags)
{
    return (int32_t)send((SOCKET)sockId, (const char *)msg, SAL_NET_IO_LEN(len), flags);
}

int32_t SAL_NET_SockRecv(int32_t sockfd, void *buff, size_t len, int32_t flags)
{
    int32_t ioLen = SAL_NET_IO_LEN(len);
    return SalNetRecvResult((SOCKET)sockfd, (int32_t)recv((SOCKET)sockfd, (char *)buff, ioLen, flags), ioLen, NULL);
}

int32_t SAL_NET_Select(int32_t nfds, void *readfds, void *writefds, void *exceptfds, void *timeout)
{
    /* Winsock ignores nfds. */
    return select(nfds, (fd_set *)readfds, (fd_set *)writefds, (fd_set *)exceptfds, timeout);
}

int32_t SAL_NET_Ioctlsocket(int32_t sockId, long cmd, unsigned long *arg)
{
    if (ioctlsocket((SOCKET)sockId, cmd, (u_long *)arg) != 0) {
        return BSL_SAL_ERR_NET_IOCTL;
    }
    return BSL_SUCCESS;
}

int32_t SAL_NET_SockGetErrno(void)
{
    return SalNetLastError();
}

#endif
