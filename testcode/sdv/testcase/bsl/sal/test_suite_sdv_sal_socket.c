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

/* BEGIN_HEADER */

#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef _WIN32
/* The SAL headers leave Winsock to the platform headers; Winsock 2 must come
 * first so that the SAL's own windows.h include does not pull in Winsock 1. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#else
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/select.h>
#endif
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/time.h>
#include <time.h>
#include "bsl_sal.h"
#include "bsl_errno.h"
#include "sal_net.h"

#define READ_TIME_OUT_SEC 3   // 3s timeout

static int32_t SetReceiveTimeout(int32_t sock, uint32_t seconds)
{
#ifdef _WIN32
    DWORD timeout = seconds * 1000;
#else
    struct timeval timeout = {0};
    timeout.tv_sec = seconds;
#endif
    return BSL_SAL_SetSockopt(sock, SAL_NET_SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}

/* END_HEADER */

/**
 * @test SDV_BSL_SAL_SOCKET_FUNC_TC001
 * @title Socket-related function test
 * @precon nan
 * @brief
 *    1. Call BSL_SAL_Socket to create a TCP socket. Expected result 1 is displayed.
 *    2. Set the TCP timeout period. Expected result 2 is obtained.
 *    3. Close tcp socket. Expected result 3 is obtained.
 *    4. Call BSL_SAL_Socket to create a UDP socket. Expected result 4 is displayed.
 *    5. Set the UDP timeout period. Expected result 5 is obtained.
 *    6. Close UDP socket. Expected result 6 is obtained.
 * @expect
 *    1. Created successfully.
 *    2. Setting successfully.
 *    3. Closed successfully.
 *    4. Created successfully.
 *    5. Setting successfully.
 *    6. Closed successfully.
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_SOCKET_FUNC_TC001(void)
{
    int32_t tcp = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, SAL_NET_IPPROTO_TCP);
    int32_t udp = -1;
    ASSERT_TRUE(tcp != -1);
    ASSERT_EQ(SetReceiveTimeout(tcp, READ_TIME_OUT_SEC), BSL_SUCCESS);
#ifdef _WIN32
    DWORD timeout = 0;
    int32_t len = sizeof(timeout);
    ASSERT_EQ(BSL_SAL_GetSockopt(tcp, SAL_NET_SOL_SOCKET, SO_RCVTIMEO, &timeout, &len), BSL_SUCCESS);
    ASSERT_EQ(timeout, READ_TIME_OUT_SEC * 1000);
#endif
    ASSERT_TRUE(BSL_SAL_SockClose(tcp) == 0);
    tcp = -1;
    udp = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, 0);
    ASSERT_TRUE(udp != -1);
    ASSERT_EQ(SetReceiveTimeout(udp, READ_TIME_OUT_SEC), BSL_SUCCESS);
#ifdef _WIN32
    timeout = 0;
    len = sizeof(timeout);
    ASSERT_EQ(BSL_SAL_GetSockopt(udp, SAL_NET_SOL_SOCKET, SO_RCVTIMEO, &timeout, &len), BSL_SUCCESS);
    ASSERT_EQ(timeout, READ_TIME_OUT_SEC * 1000);
#endif
    ASSERT_TRUE(BSL_SAL_SockClose(udp) == 0);
    udp = -1;
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    if (tcp != -1) {
        (void)BSL_SAL_SockClose(tcp);
    }
    if (udp != -1) {
        (void)BSL_SAL_SockClose(udp);
    }
}
/* END_CASE */

#ifdef HITLS_BSL_SAL_THREAD
/* The parent publishes the listening socket before starting either worker
 * and reads each worker's result only after joining it. */
#define TCP_MSG "Hello,TCP!!"
#define TCP_MSG_LEN 11

/* Recorded outcomes; PENDING means the thread has not reported anything. */
#define TCP_PENDING 0
#define TCP_DONE_OK 1
#define TCP_DONE_FAIL 2

/* Binds a loopback socket of the given type to an ephemeral port and reports
 * the port and the bound socket. A port derived from the process id can be
 * taken by another process or by a socket of an earlier run that is still
 * closing, which made these cases fail intermittently. */
static int32_t TestSalBindLoopback(int32_t type, uint16_t *port)
{
    int32_t sock = BSL_SAL_Socket(SAL_NET_IPV4, type, 0);
    if (sock == -1) {
        return -1;
    }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = 0; /* the system picks a free port */
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
    int len = (int)sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    if (BSL_SAL_SockBind(sock, (BSL_SAL_SockAddr)&addr, sizeof(addr)) != 0 ||
        getsockname(sock, (struct sockaddr *)&addr, &len) != 0) {
        (void)BSL_SAL_SockClose(sock);
        return -1;
    }
    *port = ntohs(addr.sin_port);
    return sock;
}

typedef struct {
    int32_t listener;
    uint16_t port;
    int32_t clientRet;
    int32_t serverRet;
} TcpExchange;

#define TEST_TCP_CHECK(ret, cond)                 \
    do {                                          \
        if (!(cond)) {                            \
            (ret) = TCP_DONE_FAIL;                \
            goto EXIT;                            \
        }                                         \
    } while (0)

static int32_t TestSetNonblocking(int32_t sock, bool enabled)
{
#ifdef _WIN32
    unsigned long mode = enabled ? 1 : 0;
    return BSL_SAL_Ioctlsocket(sock, FIONBIO, &mode);
#else
    int flags = fcntl(sock, F_GETFL);
    return flags < 0 ? -1 : fcntl(sock, F_SETFL, enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
#endif
}

static int64_t TestSocketNowMs(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

/* A peer may withdraw a connection between select and accept. Never block
 * on the listener or restart the timeout after a spurious wakeup. */
static int32_t TestAccept(int32_t listener, int32_t timeoutMs)
{
#ifndef _WIN32
    if (listener < 0 || listener >= FD_SETSIZE) {
        return -1;
    }
#endif
    int64_t start = TestSocketNowMs();
    if (start < 0 || TestSetNonblocking(listener, true) != 0) {
        return -1;
    }
    for (;;) {
        int64_t now = TestSocketNowMs();
        int64_t remaining = start + timeoutMs - now;
        if (now < 0 || remaining <= 0) {
            return -1;
        }
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(listener, &readers);
        struct timeval wait = {(long)(remaining / 1000), (long)(remaining % 1000) * 1000};
        int32_t ready = BSL_SAL_Select(listener + 1, &readers, NULL, NULL, &wait);
        if (ready == 0) {
            return -1;
        }
        if (ready < 0) {
            if (BSL_SAL_SockGetLastSocketError() == EINTR) {
                continue;
            }
            return -1;
        }
#ifdef _WIN32
        SOCKET accepted = accept((SOCKET)listener, NULL, NULL);
        if (accepted != INVALID_SOCKET) {
            if (accepted > (SOCKET)INT32_MAX) {
                (void)closesocket(accepted);
                return -1;
            }
            return (int32_t)accepted;
        }
#else
        int accepted = accept(listener, NULL, NULL);
        if (accepted >= 0) {
            return accepted;
        }
#endif
        int32_t error = BSL_SAL_SockGetLastSocketError();
        if (error != EAGAIN && error != EWOULDBLOCK && error != EINTR && error != ECONNABORTED && error != ECONNRESET) {
            return -1;
        }
    }
}

static int g_selectCalls;

static int32_t TestStaleReadiness(int32_t nfds, void *readfds, void *writefds, void *exceptfds, void *timeout)
{
    (void)nfds;
    (void)readfds;
    (void)writefds;
    (void)exceptfds;
    (void)timeout;
    return ++g_selectCalls == 1 ? 1 : 0;
}

static void *TestTcpServer(void *args)
{
    TcpExchange *exchange = args;
    int32_t ret = TCP_DONE_OK;
    int32_t serConn = TestAccept(exchange->listener, READ_TIME_OUT_SEC * 1000);
    uint8_t buff[TCP_MSG_LEN] = {0};
    TEST_TCP_CHECK(ret, serConn != -1);
    TEST_TCP_CHECK(ret, TestSetNonblocking(serConn, false) == 0);

    /* The client has connected and sends right away, so a short receive timeout
     * is generous; it only guards against a silently stalled peer. */
    TEST_TCP_CHECK(ret, SetReceiveTimeout(serConn, 2) == BSL_SUCCESS);

    int32_t received = 0;
    while (received < TCP_MSG_LEN) {
        int32_t n = BSL_SAL_SockRecv(serConn, buff + received, sizeof(buff) - received, 0);
        /* Fewer bytes than requested, a closed peer or an error all end the loop. */
        TEST_TCP_CHECK(ret, n > 0);
        received += n;
    }
    TEST_TCP_CHECK(ret, memcmp(buff, TCP_MSG, TCP_MSG_LEN) == 0);
    TEST_TCP_CHECK(ret, BSL_SAL_SockSend(serConn, buff, 1, 0) == 1);
EXIT:
    if (serConn != -1) {
        (void)BSL_SAL_SockClose(serConn);
    }
    exchange->serverRet = ret;
    return NULL;
}

static void *TestTcpClient(void *args)
{
    TcpExchange *exchange = args;
    int32_t ret = TCP_DONE_OK;
    int32_t socketRemote = -1;
    struct sockaddr_in remoteAddr = {0};
    remoteAddr.sin_family = AF_INET;
    remoteAddr.sin_port = htons(exchange->port);
    remoteAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    socketRemote = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, 0);
    TEST_TCP_CHECK(ret, socketRemote != -1);
    TEST_TCP_CHECK(ret, BSL_SAL_SockConnect(socketRemote, (BSL_SAL_SockAddr)&remoteAddr, sizeof(remoteAddr)) == 0);
    int32_t sent = (int32_t)BSL_SAL_SockSend(socketRemote, TCP_MSG, TCP_MSG_LEN, 0);
    TEST_TCP_CHECK(ret, sent == TCP_MSG_LEN);
    uint8_t ack = 0;
    TEST_TCP_CHECK(ret, SetReceiveTimeout(socketRemote, READ_TIME_OUT_SEC) == BSL_SUCCESS);
    TEST_TCP_CHECK(ret, BSL_SAL_SockRecv(socketRemote, &ack, 1, 0) == 1 && ack == TCP_MSG[0]);
EXIT:
    if (socketRemote != -1) {
        (void)BSL_SAL_SockClose(socketRemote);
    }
    exchange->clientRet = ret;
    return NULL;
}
#endif

/**
 * @test SDV_BSL_SAL_SOCKET_FUNC_TC002
 * @title Socket-related function test
 * @precon nan
 * @brief
 *    1. Creating a TCP Server. Expected result 1 is obtained.
 *    2. Creating a TCP Client. Expected result 2 is obtained.
 * @expect
 *    1. Created successfully.
 *    2. Created successfully.
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_SOCKET_FUNC_TC002(void)
{
#ifndef HITLS_BSL_SAL_THREAD
    SKIP_TEST();
#else
    TcpExchange exchange = {-1, 0, TCP_PENDING, TCP_PENDING};
    BSL_SAL_ThreadId serverThread = NULL;
    BSL_SAL_ThreadId clientThread = NULL;
    exchange.listener = TestSalBindLoopback(SAL_NET_SOCK_STREAM, &exchange.port);
    ASSERT_TRUE(exchange.listener != -1);
    ASSERT_EQ(BSL_SAL_SockListen(exchange.listener, 5), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadCreate(&serverThread, TestTcpServer, &exchange), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_ThreadCreate(&clientThread, TestTcpClient, &exchange), BSL_SUCCESS);
    BSL_SAL_ThreadClose(clientThread);
    clientThread = NULL;
    BSL_SAL_ThreadClose(serverThread);
    serverThread = NULL;
    ASSERT_EQ(exchange.serverRet, TCP_DONE_OK);
    ASSERT_EQ(exchange.clientRet, TCP_DONE_OK);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    if (clientThread != NULL) {
        BSL_SAL_ThreadClose(clientThread);
    }
    if (serverThread != NULL) {
        BSL_SAL_ThreadClose(serverThread);
    }
    if (exchange.listener != -1) {
        (void)BSL_SAL_SockClose(exchange.listener);
    }
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_SAL_SOCKET_ACCEPT_TIMEOUT_TC001
 * @precon Loopback TCP and thread support.
 * @brief Wait without a client, then simulate readiness after a connection was withdrawn.
 * @expect Both attempts time out; the stale event is followed by another select.
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_SOCKET_ACCEPT_TIMEOUT_TC001(void)
{
#ifndef HITLS_BSL_SAL_THREAD
    SKIP_TEST();
#else
    uint16_t port = 0;
    int32_t listener = TestSalBindLoopback(SAL_NET_SOCK_STREAM, &port);
    ASSERT_TRUE(listener != -1);
    ASSERT_EQ(BSL_SAL_SockListen(listener, 1), BSL_SUCCESS);
    ASSERT_EQ(TestAccept(listener, 50), -1);
    g_selectCalls = 0;
    ASSERT_EQ(BSL_SAL_CallBack_Ctrl(BSL_SAL_NET_SELECT_CB_FUNC, TestStaleReadiness), BSL_SUCCESS);
    ASSERT_EQ(TestAccept(listener, 1000), -1);
    ASSERT_EQ(g_selectCalls, 2);
EXIT:
    (void)BSL_SAL_CallBack_Ctrl(BSL_SAL_NET_SELECT_CB_FUNC, NULL);
    if (listener != -1) {
        (void)BSL_SAL_SockClose(listener);
    }
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_SAL_SOCKET_FUNC_TC003
 * @title Socket constant conversion test
 * @precon nan
 * @brief
 *    1. Convert native AF_INET6 address family to SAL address family. Expected result 1 is displayed.
 *    2. Create an IPv6 socket and set IPV6_V6ONLY through SAL constants. Expected result 2 is displayed.
 *    3. Create an IPv4 socket and set/get SOL_SOCKET options through SAL constants. Expected result 3 is displayed.
 * @expect
 *    1. Converted to SAL_NET_IPV6.
 *    2. Set successfully.
 *    3. Set/get successfully.
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_SOCKET_FUNC_TC003(void)
{
    int32_t ipv4Sock = -1;
    int32_t ipv6Sock = -1;
    int32_t optVal = 1;
    int32_t optLen = sizeof(optVal);
    struct sockaddr_storage addr = {0};

    addr.ss_family = AF_INET6;
    ASSERT_EQ(SAL_SockAddrGetFamily((BSL_SAL_SockAddr)&addr), SAL_NET_IPV6);

    ipv6Sock = BSL_SAL_Socket(SAL_NET_IPV6, SAL_NET_SOCK_STREAM, SAL_NET_IPPROTO_TCP);
    ASSERT_TRUE(ipv6Sock != -1);
    ASSERT_EQ(BSL_SAL_SetSockopt(ipv6Sock, SAL_NET_IPPROTO_IPV6, SAL_NET_IPV6_V6ONLY,
        (char *)&optVal, sizeof(optVal)), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_SockClose(ipv6Sock), BSL_SUCCESS);
    ipv6Sock = -1;

    ipv4Sock = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_STREAM, SAL_NET_IPPROTO_TCP);
    ASSERT_TRUE(ipv4Sock != -1);
    ASSERT_EQ(BSL_SAL_SetSockopt(ipv4Sock, SAL_NET_SOL_SOCKET, SAL_NET_SO_REUSEADDR,
        (char *)&optVal, sizeof(optVal)), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_SetSockopt(ipv4Sock, SAL_NET_SOL_SOCKET, SAL_NET_SO_KEEPALIVE,
        (char *)&optVal, sizeof(optVal)), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_GetSockopt(ipv4Sock, SAL_NET_SOL_SOCKET, SAL_NET_SO_ERROR,
        (char *)&optVal, &optLen), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_SockClose(ipv4Sock), BSL_SUCCESS);
    ipv4Sock = -1;
EXIT:
    if (ipv6Sock != -1) {
        BSL_SAL_SockClose(ipv6Sock);
    }
    if (ipv4Sock != -1) {
        BSL_SAL_SockClose(ipv4Sock);
    }
    return;
}
/* END_CASE */

/**
 * @test  SDV_BSL_SAL_SELECT_FUNC_TC001
 * @title  Socket-related function test
 * @precon  nan
 * @brief
 *    1. Open the /dev/urandom file only. Expected result 1 is obtained.
 *    2. Call BSL_SAL_Select to check the number of open read-only descriptors.
         Expected result 2 is obtained.
 * @expect
 *    1. Opened successfully.
 *    2. Read-only descriptor open count is greater than 0
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_SELECT_FUNC_TC001(void)
{
#ifdef _WIN32
    /* Winsock select() accepts sockets only, and there is no /dev/urandom, so
     * the readable descriptor is a UDP socket that has already received a
     * datagram. A fresh socket is not readable, which is checked first. */
    uint16_t port = 0;
    int32_t fd = TestSalBindLoopback(SAL_NET_SOCK_DGRAM, &port);
    ASSERT_TRUE(fd != -1);
    struct sockaddr_in localAddr = {0};
    localAddr.sin_family = AF_INET;
    localAddr.sin_port = htons(port);
    localAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ASSERT_TRUE(BSL_SAL_SockConnect(fd, (BSL_SAL_SockAddr)&localAddr, sizeof(localAddr)) == 0);

    fd_set fds;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 0;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    ASSERT_EQ(BSL_SAL_Select(fd + 1, &fds, NULL, NULL, &tv), 0);

    const char *msg = "x";
    ASSERT_EQ(BSL_SAL_SockSend(fd, msg, 1, 0), 1);
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    ASSERT_TRUE(BSL_SAL_Select(fd + 1, &fds, NULL, NULL, &tv) > 0);
    ASSERT_TRUE(FD_ISSET(fd, &fds));
EXIT:
    if (fd != -1) {
        (void)BSL_SAL_SockClose(fd);
    }
#else
    const char *path = "/dev/urandom";
    int fd = open(path, O_RDONLY);
    ASSERT_TRUE(fd != -1);
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    ASSERT_TRUE(BSL_SAL_Select(fd + 1, &fds, NULL, NULL, &tv) > 0);
EXIT:
    close(fd);
#endif
}
/* END_CASE */
