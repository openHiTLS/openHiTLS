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
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#ifdef _WIN32
/* Winsock 2 has to come before anything that pulls in windows.h. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/select.h>
#include <sys/ioctl.h>
#endif
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/time.h>
#include "bsl_sal.h"
#include "sal_net.h"
#include "bsl_errno.h"
#include "bsl_uio.h"
#include "uio_base.h"
#include "sal_atomic.h"
#include "uio_abstraction.h"
#include "hitls_type.h"
#include "hitls.h"
#include "hitls_config.h"
#include "bsl_uio.h"
#include "hitls_func.h"
#include "bsl_base64.h"
/* END_HEADER */

#define MAX_BUF_SIZE 255
#define IP_V4_LEN 4
#define IP_V6_LEN 16

/**
 * @test SDV_BSL_UIO_FILE_MODE_TC001
 * @precon File UIO is enabled.
 * @brief Write, append and read with an explicit mode, including update streams.
 * @expect Windows text streams translate LF independently of the host CRT default.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_FILE_MODE_TC001(int text)
{
#ifndef HITLS_BSL_UIO_FILE
    (void)text;
    SKIP_TEST();
#else
    /* The mini UIO build has no default SAL allocator. */
    TestMemInit();
    char path[64] = {0};
    const int32_t modes[] = {BSL_UIO_FILE_WRITE, BSL_UIO_FILE_APPEND, BSL_UIO_FILE_READ | BSL_UIO_FILE_APPEND,
        BSL_UIO_FILE_READ, BSL_UIO_FILE_READ | BSL_UIO_FILE_WRITE};
    BSL_UIO *file = NULL;
    FILE *raw = NULL;
    char buf[16] = {0};
    const char *expected = "a\na\na\n";
#ifdef _WIN32
    /* Older MinGW MSVCRT import libraries lack _get_fmode and _set_fmode. */
    int saved = _fmode;
    /* Set the opposite CRT default to verify that the UIO mode takes precedence. */
    _fmode = text ? _O_BINARY : _O_TEXT;
    if (text) {
        expected = "a\r\na\r\na\r\n";
    }
#endif
    ASSERT_TRUE(snprintf(path, sizeof(path), "sdv-mode-%ld.tmp", (long)getpid()) > 0);
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        int32_t flags = modes[i] | (text ? BSL_UIO_FILE_TEXT : 0);
        uint32_t len = 0;
        file = BSL_UIO_New(BSL_UIO_FileMethod());
        ASSERT_TRUE(file != NULL);
        ASSERT_EQ(BSL_UIO_Ctrl(file, BSL_UIO_FILE_OPEN, flags, path), BSL_SUCCESS);
        if (i < 3) {
            ASSERT_EQ(BSL_UIO_Write(file, "a\n", 2, &len), BSL_SUCCESS);
            ASSERT_EQ(len, 2);
        } else {
            ASSERT_EQ(BSL_UIO_Read(file, buf, sizeof(buf), &len), BSL_SUCCESS);
            ASSERT_COMPARE("read back", buf, len, "a\na\na\n", 6);
        }
        BSL_UIO_Free(file);
        file = NULL;
    }
    raw = fopen(path, "rb");
    ASSERT_TRUE(raw != NULL);
    size_t bytes = fread(buf, 1, sizeof(buf), raw);
    ASSERT_COMPARE("disk bytes", buf, bytes, expected, strlen(expected));
EXIT:
    BSL_UIO_Free(file);
    if (raw != NULL) {
        (void)fclose(raw);
    }
    (void)remove(path);
#ifdef _WIN32
    _fmode = saved;
#endif
#endif
}
/* END_CASE */

static int32_t g_writeRet;
static uint32_t g_writeLen;
static int32_t STUB_Write(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *writeLen)
{
    (void)uio;
    (void)buf;
    (void)len;

    *writeLen = g_writeLen;
    return g_writeRet;
}

static int32_t g_readRet;
static uint32_t g_readLen;
static int32_t STUB_Read(BSL_UIO *uio, void *buf, uint32_t len, uint32_t *readLen)
{
    (void)uio;
    (void)buf;
    (void)len;

    *readLen = g_readLen;
    return g_readRet;
}

static int32_t g_ctrlRet1;
static int32_t g_ctrlRet2;
static int32_t g_ctrlRet3;
static BSL_UIO_CtrlParameter g_ctrlCmd1;
static BSL_UIO_CtrlParameter g_ctrlCmd2;
static BSL_UIO_CtrlParameter g_ctrlCmd3;
static uint16_t g_shareKeyId;
static uint16_t g_delShareKeyId;
static uint8_t g_isEmpty;
static int32_t STUB_Ctrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *param)
{
    (void)larg;
    (void)uio;
    (void)param;
    if (cmd == BSL_UIO_SCTP_ADD_AUTH_SHARED_KEY) {
        BSL_UIO_SctpAuthKey *key = (BSL_UIO_SctpAuthKey *)param;
        g_shareKeyId = key->shareKeyId;
    }

    if (cmd == BSL_UIO_SCTP_DEL_PRE_AUTH_SHARED_KEY) {
        g_delShareKeyId = *(uint16_t*)param;
    }

    if (cmd == BSL_UIO_SCTP_SND_BUFF_IS_EMPTY) {
        *(uint8_t *)param = g_isEmpty;
    }

    if ((int32_t)g_ctrlCmd1 == cmd) {
        return g_ctrlRet1;
    }

    if ((int32_t)g_ctrlCmd2 == cmd) {
        return g_ctrlRet2;
    }

    if ((int32_t)g_ctrlCmd3 == cmd) {
        return g_ctrlRet3;
    }

    return BSL_UIO_FAIL;
}

const BSL_UIO_Method * GetUioMethodByType(int uioType)
{
    switch (uioType) {
#ifdef HITLS_BSL_UIO_TCP
        case BSL_UIO_TCP:
            return BSL_UIO_TcpMethod();
#endif
#ifdef HITLS_BSL_UIO_UDP
        case BSL_UIO_UDP:
            return BSL_UIO_UdpMethod();
#endif
#ifdef HITLS_BSL_UIO_MEM
        case BSL_UIO_MEM:
            return BSL_UIO_MemMethod();
#endif
        case BSL_UIO_BUFFER:
            return BSL_UIO_BufferMethod();
        default:
            return NULL;
    }
}

typedef struct {
    int32_t len;
    uint8_t index;
    uint8_t *buff;
} CustomLowCtx;

static int32_t BslUioCreate(BSL_UIO *uio)
{
    int32_t len = 20;
    int32_t ret;
    CustomLowCtx *lowCtx = BSL_SAL_Calloc(1, sizeof(CustomLowCtx));
    if (lowCtx == NULL) {
        ret = BSL_MALLOC_FAIL;
        goto EXIT;
    }
    lowCtx->buff = BSL_SAL_Malloc(len);
    if (lowCtx->buff == NULL) {
        ret = BSL_MALLOC_FAIL;
        goto EXIT;
    }
    lowCtx->len = len;
    BSL_UIO_SetCtx(uio, (void *)lowCtx);
    BSL_UIO_SetInit(uio, 1);
    return BSL_SUCCESS;
EXIT:
    if(lowCtx != NULL) {
        BSL_SAL_FREE(lowCtx->buff);
        BSL_SAL_FREE(lowCtx);
    }
    return ret;
}

static int32_t BslUioDestroy(BSL_UIO *uio)
{
    CustomLowCtx *lowCtx = BSL_UIO_GetCtx(uio);
    if (lowCtx == NULL) {
        return BSL_INVALID_ARG;
    }
    BSL_SAL_FREE(lowCtx->buff);
    BSL_SAL_FREE(lowCtx);
    BSL_UIO_SetCtx(uio, NULL);
    return BSL_SUCCESS;
}

static int32_t BslUioWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *writeLen)
{
    CustomLowCtx *lowCtx = BSL_UIO_GetCtx(uio);
    if (lowCtx == NULL) {
        return BSL_INVALID_ARG;
    }
    uint32_t reslen = lowCtx->len - lowCtx->index;
    if (reslen < len) {
        return BSL_INVALID_ARG;
    }
    memcpy(lowCtx->buff + lowCtx->index, buf, len);
    lowCtx->index += len;
    *writeLen = len;
    return BSL_SUCCESS;
}

static int32_t BslUioRead(BSL_UIO *uio, void *buf, uint32_t len, uint32_t *readLen)
{
    CustomLowCtx *lowCtx = BSL_UIO_GetCtx(uio);
    if (lowCtx == NULL) {
        return BSL_INVALID_ARG;
    }
    if (lowCtx->index == 0) {
        return BSL_INVALID_ARG;
    }

    int copyLen = (lowCtx->index > len) ? len : lowCtx->index;
    memcpy(buf, lowCtx->buff, copyLen);
    *readLen = copyLen;
    lowCtx->index -= copyLen;
    return BSL_SUCCESS;
}

#define BSL_CUSTOM_UIO_GET_INDEX 0x100

static int32_t BslUioCtrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *parg)
{
    (void)larg;
    CustomLowCtx *lowCtx = BSL_UIO_GetCtx(uio);
    if (lowCtx == NULL) {
        return BSL_INVALID_ARG;
    }
    if (cmd == BSL_CUSTOM_UIO_GET_INDEX) {
        *(uint32_t *)parg = lowCtx->index;
        return BSL_SUCCESS;
    }
    return BSL_INVALID_ARG;
}

static int32_t BslUioPuts(BSL_UIO *uio, const char *buf, uint32_t *writeLen)
{
    (void) uio;
    (void) buf;
    (void) writeLen;
    return BSL_INVALID_ARG;
}

static int32_t BslUioGets(BSL_UIO *uio, char *buf, uint32_t *readLen)
{
    (void) uio;
    (void) buf;
    (void) readLen;
    return BSL_INVALID_ARG;
}

/**
 * @test  SDV_BSL_UIO_NEW_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1. Construct the tcp/sctp/udp method structure, and invoke BSL_UIO_New.
 *    2. Invoke the BSL_UIO_GetTransportType interface.
 * @expect
 *    1. Expected the uio is not NULL, and transport type is the target type
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_NEW_API_TC001(void)
{
#if defined(HITLS_BSL_UIO_TCP) || defined(HITLS_BSL_UIO_UDP)
    TestMemInit();
    /* Set method to NULL */
    BSL_UIO *uio = BSL_UIO_New(NULL);
    ASSERT_TRUE(uio == NULL);
    TestErrClear();
#ifdef HITLS_BSL_UIO_TCP
    /* Set transportType to tcp and construct the method structure. */
    {
        const BSL_UIO_Method *ori = BSL_UIO_TcpMethod();
        BSL_UIO_Method method = {0};
        memcpy(&method, ori, sizeof(method));
        method.uioWrite = STUB_Write;
        method.uioRead = STUB_Read;
        method.uioCtrl = STUB_Ctrl;
        uio = BSL_UIO_New(&method);
        ASSERT_TRUE(uio != NULL && BSL_UIO_GetTransportType(uio) == BSL_UIO_TCP);
        BSL_UIO_Free(uio);
    }
#endif
#ifdef HITLS_BSL_UIO_UDP
    /* Set transportType to udp and construct the method structure. */
    {
        const BSL_UIO_Method *ori = BSL_UIO_UdpMethod();
        BSL_UIO_Method method = {0};
        memcpy(&method, ori, sizeof(method));
        method.uioWrite = STUB_Write;
        method.uioRead = STUB_Read;
        method.uioCtrl = STUB_Ctrl;
        uio = BSL_UIO_New(&method);
        ASSERT_TRUE(uio != NULL && BSL_UIO_GetTransportType(uio) == BSL_UIO_UDP);
        BSL_UIO_Free(uio);
    }
#endif
ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_NEW_API_TC002
 * @title BSL uio and meth parameter test
 * @precon Registering memory-related functions.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_NEW_API_TC002(void)
{
    TestMemInit();

    BSL_UIO *uio = BSL_UIO_New(NULL);
    ASSERT_EQ(uio, NULL);
    TestErrClear();
    BSL_UIO_Method *ori = BSL_UIO_NewMethod();
    ASSERT_NE(ori, NULL);
    int32_t customType = BSL_UIO_EXTEND + 3;

    ASSERT_EQ(BSL_UIO_SetMethodType(ori, customType), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_READ_CB, BslUioRead), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_WRITE_CB, BslUioWrite), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_CTRL_CB, BslUioCtrl), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_CREATE_CB, BslUioCreate), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_DESTROY_CB, BslUioDestroy), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_PUTS_CB, BslUioPuts), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_GETS_CB, BslUioGets), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_READ_CB, NULL), BSL_NULL_INPUT);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_GETS_CB + 1, BslUioGets), BSL_INVALID_ARG);

    uio = BSL_UIO_New(ori);
    ASSERT_NE(uio, NULL);

    ASSERT_EQ(BSL_UIO_GetTransportType(uio), customType);

    char *test = "test ";
    uint32_t len = 0;
    ASSERT_EQ(BSL_UIO_Gets(uio, test, &len), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_UIO_Puts(uio, test, &len), BSL_INVALID_ARG);

EXIT:
    BSL_UIO_Free(uio);
    BSL_UIO_FreeMethod(ori);
}
/* END_CASE */


/**
 * @test  SDV_BSL_UIO_NEW_API_TC001
 * @title BSL uio and meth functional test
 * @precon Registering memory-related functions.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_NEW_FUNC_TC001(void)
{
    uint8_t test[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    TestMemInit();

    BSL_UIO_Method *ori = BSL_UIO_NewMethod();
    ASSERT_NE(ori, NULL);
    int32_t customType = BSL_UIO_EXTEND + 3;

    ASSERT_EQ(BSL_UIO_SetMethodType(ori, customType), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_READ_CB, BslUioRead), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_WRITE_CB, BslUioWrite), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_CTRL_CB, BslUioCtrl), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_CREATE_CB, BslUioCreate), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_DESTROY_CB, BslUioDestroy), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_PUTS_CB, BslUioPuts), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetMethod(ori, BSL_UIO_GETS_CB, BslUioGets), BSL_SUCCESS);
    BSL_UIO *uio = BSL_UIO_New(ori);
    ASSERT_NE(uio, NULL);

    ASSERT_EQ(BSL_UIO_GetTransportType(uio), customType);

    uint32_t len = 0;
    ASSERT_EQ(BSL_UIO_Write(uio, test, 3, &len), BSL_SUCCESS);
    ASSERT_EQ(len, 3);

    ASSERT_EQ(BSL_UIO_Write(uio, &test[3], 7, &len), BSL_SUCCESS);
    ASSERT_EQ(len, 7);

    uint32_t index = 0;
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_CUSTOM_UIO_GET_INDEX, sizeof(index), &index), BSL_SUCCESS);
    ASSERT_EQ(index, 10);

    uint8_t readBuff[20] = {0};
    ASSERT_EQ(BSL_UIO_Read(uio, readBuff, 8, &len), BSL_SUCCESS);
    ASSERT_EQ(len, 8);

    ASSERT_EQ(BSL_UIO_Read(uio, &readBuff[7], 8, &len), BSL_SUCCESS);
    ASSERT_EQ(len, 2);

    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_CUSTOM_UIO_GET_INDEX, sizeof(index), &index), BSL_SUCCESS);
    ASSERT_EQ(index, 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
    BSL_UIO_FreeMethod(ori);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_INIT_FUNC_TC001
 * @title  Init status value test: The uio type of the FD can be set.
 * @precon  nan
 * @brief
 *    1.BSL_UIO_New,Expected result 1 is obtained.
 *    2.BSL_UIO_GET_INIT,Expected result 2 is obtained.
 *    3.BSL_UIO_GET_FD,Expected result 3 is obtained.
 *    4.BSL_UIO_SET_FD,Expected result 4 is obtained.
 *    5.BSL_UIO_GET_INIT,Expected result 5 is obtained.
 *    6.BSL_UIO_GET_FD,Expected result 6 is obtained.
 * @expect
 *    1.Expected success
 *    2.The value of init is 0.
 *    3.Expected failure, The error code is BSL_UIO_UNINITIALIZED,fd is - 1.
 *    4.Expected success
 *    5.The value of init is 1.
 *    6.Expected success
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_INIT_FUNC_TC001(int uioType)
{
    BSL_UIO *uio = NULL;
    int32_t fd = 5;
    uint8_t init = 0;
    int32_t getFd = 0;

    const BSL_UIO_Method *ori = NULL;
    switch (uioType) {
        case BSL_UIO_TCP:
        case BSL_UIO_UDP:
            ori = GetUioMethodByType(uioType);
            break;
        default: // The uio of the FD cannot be set.
            ASSERT_TRUE(false);
    }
    ASSERT_TRUE(ori != NULL);

    uio = BSL_UIO_New(ori);
    ASSERT_TRUE(uio != NULL);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_INIT, (int32_t)sizeof(init), &init), BSL_SUCCESS);
    ASSERT_EQ(init, 0);

    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(fd), &fd), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_INIT, (int32_t)sizeof(init), &init), BSL_SUCCESS);
    ASSERT_EQ(init, 1);

    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_FD, (int32_t)sizeof(fd), &getFd), BSL_SUCCESS);
    ASSERT_EQ(getFd, fd);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_INIT_FUNC_TC002
 * @title  Init status value test: Test the UIO type whose init is set to 1 during create.
 * @precon  nan
 * @brief
 *    1.Call BSL_UIO_New. Expected result 1 is obtained.
 *    2.Call BSL_UIO_GET_INIT. Expected result 1 is obtained.
 * @expect
 *    1.Success
 *    2.init is 1
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_INIT_FUNC_TC002(int uioType)
{
    BSL_UIO *uio = NULL;
    uint8_t init = 0;

    const BSL_UIO_Method *ori = NULL;
    switch (uioType) {
        case BSL_UIO_BUFFER:
        case BSL_UIO_MEM:
            ori = GetUioMethodByType(uioType);
            break;
        default:
            ASSERT_TRUE(false);
    }
    ASSERT_TRUE(ori != NULL);

    uio = BSL_UIO_New(ori);
    ASSERT_TRUE(uio != NULL);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_INIT, (int32_t)sizeof(init), &init), BSL_SUCCESS);
    ASSERT_EQ(init, 1);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  UT_BSL_UIO_FREE_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1. Set UIO to null and invoke BSL_UIO_Free. Expected result 1 is obtained.
 * @expect
 *    1. It is expected that the program does not dump code. No memory leakage occurs.
 */
/* BEGIN_CASE */
void UT_BSL_UIO_FREE_API_TC001(void)
{
    /* The test UIO is empty. */
    BSL_UIO_Free(NULL);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_SETUSERDATA_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1.The specified uio is empty, Invoke BSL_UIO_SetUserData,Expected result 1 is obtained.
 *    2.Construct the uio object,  the user data is empty, invoke the BSL_UIO_SetUserData interface.
        Expected result 2 is obtained.
 *    3.Invoke BSL_UIO_SetUserData to specify that data1 is not null, Expected result 3 is obtained.
 *    4.User data2 is not empty, call BSL_UIO_SetUserData again, Expected result 4 is obtained.
 *    5.Releasing a UIO Object, Expected result 5 is obtained.
 * @expect
 *    1.Expected return failure
 *    2.Expected success
 *    3.Expected success
 *    4.Expected success
 *    5.It is expected that the program does not have code dump and no memory leakage occurs.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_SETUSERDATA_API_TC001(void)
{
    BSL_UIO *uio = NULL;
    void *userData1 = (void *)STUB_Write;
    void *userData2 = (void *)STUB_Read;
    /* The test UIO is empty. */
    int32_t ret = BSL_UIO_SetUserData(NULL, userData1);
    ASSERT_TRUE(ret == BSL_NULL_INPUT);

    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);

    ret = BSL_UIO_SetUserData(uio, NULL);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ret = BSL_UIO_SetUserData(uio, userData1);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ret = BSL_UIO_SetUserData(uio, userData2);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_GETUSERDATA_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1.The specified uio is empty., invoke BSL_UIO_GetUserData. Expected result 1 is obtained.
 *    2.Construct the uio object, invoke BSL_UIO_GetUserData. Expected result 2 is obtained.
 *    3.Construct user data, invoke BSL_UIO_SetUserData. Expected result 3 is obtained.
 *    4.Invoke BSL_UIO_GetUserData. Expected result 4 is obtained.
 *    5.Invoke BSL_UIO_Free. Expected result 5 is obtained.
 * @expect
 *    1.Expected return NULL
 *    2.Expected return NULL
 *    3.Expected success
 *    4.The expected return value is the same as the data pointer.
 *    5.It is expected that the program does not have code dump and no memory leakage occurs.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_GETUSERDATA_API_TC001(void)
{
    BSL_UIO *uio = NULL;
    void *userData = (void *)STUB_Write;
    /* The test UIO is empty. */
    void *data = BSL_UIO_GetUserData(NULL);
    ASSERT_TRUE(data == NULL);

    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);

    int32_t ret = BSL_UIO_SetUserData(uio, userData);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    data = BSL_UIO_GetUserData(uio);
    ASSERT_TRUE(data == userData);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_FLAGS_FUNC_TC001
 * @title  UIO Setting the Status Test
 * @precon  nan
 * @brief
 *    1.BSL_UIO_New. Expected result 1 is obtained.
 *    2.BSL_UIO_SetFlags. Expected result 2 is obtained.
 * @expect
 *    1.Expected success
 *    2.If the flags are invalid, BSL_INVALID_ARG is returned. If the flags are valid, BSL_SUCCESS is returned.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_FLAGS_FUNC_TC001(int uioType)
{
    BSL_UIO *uio = NULL;

    const BSL_UIO_Method *ori = GetUioMethodByType(uioType);
    ASSERT_TRUE(ori != NULL);

    uio = BSL_UIO_New(ori);
    ASSERT_TRUE(uio != NULL);

    // 0000 0001
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_READ), BSL_SUCCESS);
    // 0000 0010
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_WRITE), BSL_SUCCESS);
    // 0000 0100
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_IO_SPECIAL), BSL_SUCCESS);
    // 0000 0111
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_RWS), BSL_SUCCESS);
    // 0000 1000
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_SHOULD_RETRY), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
    // 0001 0000
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_MEM_READ_ONLY), BSL_INVALID_ARG);
    // 0010 0000
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_BASE64_NO_NEWLINE), BSL_SUCCESS);
    // 0100 0000
    ASSERT_EQ(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_BASE64_PEM), BSL_SUCCESS);
    // 0111 1111
    ASSERT_EQ(BSL_UIO_SetFlags(uio, 0b01111111), BSL_INVALID_ARG);
    // 0110 1111
    ASSERT_EQ(BSL_UIO_SetFlags(uio, 0b01101111), BSL_SUCCESS);
    // 1110 1111
    ASSERT_EQ(BSL_UIO_SetFlags(uio, 0b11101111), BSL_INVALID_ARG);

    ASSERT_EQ(BSL_UIO_SetFlags(uio, -1), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_UIO_SetFlags(uio, INT_MAX), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_UIO_SetFlags(uio, 0), BSL_INVALID_ARG);

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_FLAGS_FUNC_TC002
 * @title  UIO flags interface test
 * @precon
* @brief
*    1. uio new. Expected result 1 is obtained.
*    2. Set two flags A and B. Expected result 2 is obtained.
*    3. Detection mark A. Expected result 3 is obtained.
*    4. Clear mark A. Expected result 4 is obtained.
*    5. Detection mark A. Expected result 5 is obtained.
*    6. Detection mark B. Expected result 6 is obtained.
* @expect
*    1. The success is not null.
*    2. Success
*    3. Successful and flag A detected
*    4. Success
*    5. Succeeded and Flag A Not Detected
*    6. Successful and Mark B detected
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_FLAGS_FUNC_TC002(void)
{
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);

    ASSERT_TRUE(BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_WRITE | BSL_UIO_FLAGS_SHOULD_RETRY) == BSL_SUCCESS);

    uint32_t out = 0;
    ASSERT_TRUE(BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_WRITE, &out) == BSL_SUCCESS);
    ASSERT_TRUE(out == BSL_UIO_FLAGS_WRITE);

    ASSERT_TRUE(BSL_UIO_ClearFlags(uio, BSL_UIO_FLAGS_WRITE) == BSL_SUCCESS);

    ASSERT_TRUE(BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_WRITE, &out) == BSL_SUCCESS);
    ASSERT_TRUE(out == 0);

    ASSERT_TRUE(BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_SHOULD_RETRY, &out) == BSL_SUCCESS);
    ASSERT_TRUE(out == BSL_UIO_FLAGS_SHOULD_RETRY);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_UPREF_API_TC001
 * @title  Input Parameter test
 * @precon  nan
 * @brief
 *    1.The specified uio is empty, invoke UIO_UpRef. Expected result 1 is obtained.
 *    2.Construct the uio object(BSL_UIO_New), invoke UIO_UpRef. Expected result 2 is obtained.
 *    3.BSL_UIO_Free is invoked twice. Expected result 3 is obtained.
 * @expect
 *    1.Expected return failure
 *    2.Expected success
 *    3.It is expected that the program does not have code dump and no memory leakage occurs.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_UPREF_API_TC001(void)
{
#ifndef HITLS_BSL_UIO_SCTP
    SKIP_TEST();
#else
    BSL_UIO *uio = NULL;
    /* The test UIO is empty. */
    int32_t ret = BSL_UIO_UpRef(NULL);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);
    TestErrClear();

    uio = BSL_UIO_New(BSL_UIO_SctpMethod());
    ASSERT_TRUE(uio != NULL);

    ret = BSL_UIO_UpRef(uio);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
    BSL_UIO_Free(uio);
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_WRITE_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_TcpMethod to create a tcp method. Expected result 1 is obtained.
 *    2. The value of the input parameter UIO is NULL when BSL_UIO_Write is invoked. Expected result 2 is obtained.
 *    3. The value of the input parameter data is NULL when BSL_UIO_Write is invoked. Expected result 2 is obtained.
 *    4. The value of the input parameter data len is 0 when BSL_UIO_Write is invoked. Expected result 2 is obtained.
 *    5. The value of the input parameter write len is NULL when BSL_UIO_Write is invoked. Expected result 2 is obtained.
 * @expect
 *    1. The TCP method is successfully created.
 *    2. Return HITLS_INTERNAL_EXCEPTION
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_WRITE_API_TC001(void)
{
#ifdef HITLS_BSL_UIO_TCP
    BSL_UIO *uio = NULL;
    uint8_t data[MAX_BUF_SIZE] = {0};
    const uint32_t len = 1;
    uint32_t writeLen;

    const BSL_UIO_Method *ori = BSL_UIO_TcpMethod();
    BSL_UIO_Method method = {0};
    memcpy(&method, ori, sizeof(method));
    method.uioWrite = STUB_Write;
    method.uioRead = STUB_Read;

    /* The test UIO is empty. */
    int32_t ret = BSL_UIO_Write(NULL, data, len, &writeLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    uio = BSL_UIO_New(&method);
    ASSERT_TRUE(uio != NULL);

    /* The test data is null. */
    ret = BSL_UIO_Write(uio, NULL, len, &writeLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    /* Test the case when the write length is 0. */
    ret = BSL_UIO_Write(uio, data, 0, &writeLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    /* Test that writeLen is NULL. */
    ret = BSL_UIO_Write(uio, data, len, NULL);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);
EXIT:
    BSL_UIO_Free(uio);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_READ_API_TC001
 * @title  Input parameter test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_TcpMethod to create a tcp method. Expected result 1 is obtained.
 *    2. The value of the input parameter UIO is NULL when BSL_UIO_Read is invoked. Expected result 2 is obtained.
 *    3. The value of the input parameter data is NULL when BSL_UIO_Read is invoked. Expected result 3 is obtained.
 *    4. The value of the input parameter data len is 0 when BSL_UIO_Read is invoked. Expected result 4 is obtained.
 *    5. The value of the input parameter write len is NULL when BSL_UIO_Read is invoked. Expected result 4 is obtained.
 * @expect
 *    1. The TCP method is successfully created.
 *    2. Return BSL_INTERNAL_EXCEPTION
 *    3. Return BSL_INTERNAL_EXCEPTION
 *    4. Return BSL_INTERNAL_EXCEPTION
 *    5. Return BSL_INTERNAL_EXCEPTION
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_READ_API_TC001(void)
{
#ifdef HITLS_BSL_UIO_TCP
    BSL_UIO *uio = NULL;
    uint8_t data[MAX_BUF_SIZE] = {0};
    const uint32_t len = 1;
    uint32_t readLen;

    const BSL_UIO_Method *ori = BSL_UIO_TcpMethod();
    BSL_UIO_Method method = {0};
    memcpy(&method, ori, sizeof(method));
    method.uioWrite = STUB_Write;
    method.uioRead = STUB_Read;

    /* The test UIO is empty. */
    int32_t ret = BSL_UIO_Read(NULL, data, len, &readLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    uio = BSL_UIO_New(&method);
    ASSERT_TRUE(uio != NULL);

    /* The test data is null. */
    ret = BSL_UIO_Read(uio, NULL, len, &readLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    /* Test the case when the write length is 0. */
    ret = BSL_UIO_Read(uio, data, 0, &readLen);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);

    /* Test that writeLen is NULL. */
    ret = BSL_UIO_Read(uio, data, len, NULL);
    ASSERT_TRUE(ret == BSL_INTERNAL_EXCEPTION);
EXIT:
    BSL_UIO_Free(uio);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_SET_USERDATA_FREE_TC001
 * @title  Set userData free test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_New to create a tcp uio. Expected result 1 is obtained.
 *    2. Apply for space for userData. Expected result 2 is obtained.
 *    3. Call BSL_UIO_SetUserData to set userData for UIO. Expected result 3 is obtained.
 *    4. Call BSL_UIO_SetUserDataFreeFunc when uio is NULL. Expected result 4 is obtained.
 *    5. Call BSL_UIO_SetUserDataFreeFunc when uio is not null. Expected result 5 is obtained.
 * @expect
 *    1. The TCP UIO is successfully created.
 *    2. The value of userData is not empty.
 *    3. Return BSL_SUCCESS and the userdata of the UIO is not empty.
 *    4. Return BSL_NULL_INPUT
 *    5. Return BSL_SUCCESS
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_SET_USERDATA_FREE_TC001(void)
{
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);
    void *userData = BSL_SAL_Malloc(MAX_BUF_SIZE);
    ASSERT_TRUE(userData != NULL);

    int32_t ret = BSL_UIO_SetUserData(uio, userData);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(uio->userData != NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = BSL_UIO_SetUserDataFreeFunc(NULL, BSL_SAL_Free);
    ASSERT_TRUE(ret == BSL_NULL_INPUT);

    ret = BSL_UIO_SetUserDataFreeFunc(uio, BSL_SAL_Free);
    ASSERT_TRUE(ret == BSL_SUCCESS);
EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_GET_METHOD_TC001
 * @title  Get uio method test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_New to create a tcp uio. Expected result 1 is obtained.
 *    2. Call BSL_UIO_TcpMethod to create a tcp method. Call BSL_UIO_GetMethod to obtain the method of TCP_UIO.
 *       Compare the two methods. Expected result 2 is obtained.
 * @expect
 *    1. The TCP UIO is successfully created.
 *    2. The two methods are equal.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_GET_METHOD_TC001(void)
{
#ifdef HITLS_BSL_UIO_TCP
    const BSL_UIO_Method *ori = BSL_UIO_TcpMethod();
    BSL_UIO *uio = BSL_UIO_New(ori);
    ASSERT_TRUE(uio != NULL);

    const BSL_UIO_Method *method = BSL_UIO_GetMethod(uio);
    int ret = memcmp(method, ori, sizeof(BSL_UIO_Method));
    ASSERT_TRUE(ret == 0);
EXIT:
    BSL_UIO_Free(uio);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_GET_READANDWRITE_NUM_TC001
 * @title  Get read and written num test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_TcpMethod to create a tcp method. Expected result 1 is obtained.
 *    2. Call BSL_UIO_New to create a tcp uio. Expected result 2 is obtained.
 *    3. Call BSL_UIO_Ctrl and transfer the BSL_UIO_GET_WRITE_NUM parameter to obtain the number of written
 *       bytes. Expected result 3 is obtained.
 *    4. Call BSL_UIO_Ctrl and transfer the BSL_UIO_GET_READ_NUM parameter to obtain the number of read bytes.
 *       Expected result 4 is obtained.
 * @expect
 *    1. The TCP METHOD is successfully created.
 *    2. The TCP UIO is successfully created.
 *    3. The value of writeNum is the same as the number of written bytes.
 *    4. The value of readNum is the same as the number of read bytes.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_GET_READANDWRITE_NUM_TC001(void)
{
#ifdef HITLS_BSL_UIO_TCP
    BSL_UIO *uio = NULL;
    uint8_t data[10] = {'0', '1', '2', '3', '4'};
    uint8_t readBuf[10] = {0};
    const uint32_t dataLen = 5;
    uint32_t writeLen = 0;
    uint32_t readLen = 0;
    int64_t writeNum = 0;
    int64_t readNum = 0;

    const BSL_UIO_Method *ori = BSL_UIO_TcpMethod();
    BSL_UIO_Method method = {0};
    memcpy(&method, ori, sizeof(method));
    method.uioWrite = STUB_Write;
    method.uioRead = STUB_Read;

    uio = BSL_UIO_New(&method);
    ASSERT_TRUE(uio != NULL);
    BSL_UIO_SetInit(uio, 1);

    ASSERT_TRUE(BSL_UIO_Write(uio, data, dataLen, &writeLen) == BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_WRITE_NUM, (int32_t)sizeof(writeNum), &writeNum), BSL_SUCCESS);
    ASSERT_EQ(writeNum, writeLen);

    ASSERT_TRUE(BSL_UIO_Read(uio, readBuf, dataLen, &readLen) == BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_READ_NUM, (int32_t)sizeof(readNum), &readNum), BSL_SUCCESS);
    ASSERT_EQ(readNum, readLen);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_SET_FD_TC001
 * @title  Set fd test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_New to create a tcp uio. Expected result 1 is obtained.
 *    2. Call BSL_UIO_SetFD to set fd to uio. Call BSL_UIO_Ctrl and transfer the BSL_UIO_GET_FD parameter to obtain
 *       the fd1 of uio. Compare the two fds. Expected result 2 is obtained.
 * @expect
 *    1. The TCP UIO is successfully created.
 *    2. The two fds are equal.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_SET_FD_TC001(void)
{
    char *filename = "fd_test_file.txt";
    int fd = open(filename, O_RDWR | O_CREAT, 0060);
    const char *data = "012345678\nabcdef";
    write(fd, data, strlen(data));
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);
    BSL_UIO_SetIsUnderlyingClosedByUio(uio, true);

    BSL_UIO_SetFD(uio, fd);
    int32_t fd1 = -1;
    ASSERT_TRUE(BSL_UIO_Ctrl(uio, BSL_UIO_GET_FD, (int32_t)sizeof(fd1), &fd1) == BSL_SUCCESS);
    ASSERT_TRUE(fd == fd1);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
    remove(filename);
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_NEXT_TC001
 * @title  Uio next test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_New to create a tcp uio named tcp1. Expected result 1 is obtained.
 *    2. Call BSL_UIO_New to create a tcp uio named tcp2. Expected result 2 is obtained.
 *    3. Append tcp2 to tcp1. Expected result 3 is obtained.
 *    4. Check the next uio of tcp1 and the next uio of tcp2. Expected result 4 is obtained.
 * @expect
 *    1. The tcp1 is successfully created.
 *    2. The tcp2 is successfully created.
 *    3. Return BSL_SUCCESS.
 *    4. The next uio of tcp1 is tcp2 and the next uio of tcp2 is NULL.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_NEXT_TC001(void)
{
    BSL_UIO *tcp1 = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(tcp1 != NULL);
    BSL_UIO *tcp2 = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(tcp2 != NULL);

    ASSERT_TRUE(BSL_UIO_Append(tcp1, tcp2) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(tcp1) == tcp2);
    ASSERT_TRUE(BSL_UIO_Next(tcp2) == NULL);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(tcp1);
    BSL_UIO_Free(tcp2);
}
/* END_CASE */

/* A buffer large enough for any address family the UIO passes around. The
 * POSIX build includes the Unix-domain address for its size; Winsock has none,
 * and its sockaddr_storage is at least as large. */
typedef union {
    struct sockaddr addr;
    struct sockaddr_in6 addrIn6;
    struct sockaddr_in addrIn;
#ifdef _WIN32
    struct sockaddr_storage addrStorage;
#else
    struct sockaddr_un addrUn;
#endif
} UIO_Addr;

/* Binds the socket to a loopback port chosen by the system and reports it. A
 * port derived from the process id can be in use by another process or by a
 * socket of an earlier run that is still closing. */
static int32_t UioBindLoopbackPort(int32_t fd, uint16_t *port)
{
    struct sockaddr_in addr = {0};
#ifdef _WIN32
    int len = (int)sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (BSL_SAL_SockBind(fd, (BSL_SAL_SockAddr)&addr, sizeof(addr)) != BSL_SUCCESS) {
        return BSL_SAL_ERR_NET_BIND;
    }
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        return BSL_SAL_ERR_NET_BIND;
    }
    *port = ntohs(addr.sin_port);
    return BSL_SUCCESS;
}

/**
 * @test  SDV_BSL_UIO_UDP_API_TC001
 * @title  UDP ctrl test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_UdpMethod to create a UDP method. Expected result 1 is obtained.
 *    2. The input cmd is BSL_UIO_SET_PEER_IP_ADDR when BSL_UIO_Ctrl is invoked. Expected result 2 is obtained.
 *    3. The input cmd is BSL_UIO_GET_PEER_IP_ADDR when BSL_UIO_Ctrl is invoked. Expected result 3 is obtained.
 *    4. The input cmd is BSL_UIO_UDP_SET_CONNECTED when BSL_UIO_Ctrl is invoked. Expected result 3 is obtained.
 * @expect
 *    1. The UDP method is successfully created.
 *    2. Return BSL_SUCCESS
 *    3. Return BSL_SUCCESS
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_UDP_API_TC001(void)
{
#ifndef HITLS_BSL_UIO_UDP
    SKIP_TEST();
#else
    BSL_UIO *uio = NULL;
    int ret;
    UIO_Addr peerAddr = { 0 };
    uint8_t ipv4[IP_V4_LEN] = {0x11, 0x22, 0x33, 0x44};
    peerAddr.addr.sa_family = AF_INET;
    ASSERT_TRUE(IP_V4_LEN <= sizeof(peerAddr.addr.sa_data));
    memcpy(peerAddr.addr.sa_data, ipv4, IP_V4_LEN);

    const BSL_UIO_Method *ori = BSL_UIO_UdpMethod();
    BSL_UIO_Method method = {0};
    memcpy(&method, ori, sizeof(method));
    method.uioWrite = STUB_Write;
    method.uioRead = STUB_Read;

    uio = BSL_UIO_New(&method);
    ASSERT_TRUE(uio != NULL);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_PEER_IP_ADDR, sizeof(peerAddr), &peerAddr);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    UIO_Addr getAddr = { 0 };
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_GET_PEER_IP_ADDR, sizeof(getAddr), &getAddr);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ASSERT_TRUE(memcmp(getAddr.addr.sa_data, ipv4, IP_V4_LEN) == 0);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_CONNECTED, sizeof(peerAddr.addr), &peerAddr);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_CONNECTED, 0, NULL);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_UIO_UDP_MTU_TC001
 * @brief Set and read the UDP payload MTU.
 * @precon UDP and MTU query support are enabled.
 * @expect The MTU starts at zero and only changes after a successful set.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_UDP_MTU_TC001(void)
{
#if !defined(HITLS_BSL_UIO_UDP) || !defined(HITLS_BSL_UIO_MTU_QUERY)
    SKIP_TEST();
#else
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_UdpMethod());
    ASSERT_TRUE(uio != NULL);
    uint32_t mtu = 1200;
    uint32_t actual = 1;
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_GET_MTU, sizeof(actual), &actual), BSL_SUCCESS);
    ASSERT_EQ(actual, 0);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_MTU, sizeof(mtu), &mtu), BSL_SUCCESS);

    mtu = 0;
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_MTU, 0, &mtu), BSL_INVALID_ARG);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_MTU, sizeof(mtu), NULL), BSL_NULL_INPUT);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_GET_MTU, 0, &actual), BSL_INVALID_ARG);
    ASSERT_EQ(actual, 0);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_GET_MTU, sizeof(actual), NULL), BSL_NULL_INPUT);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_GET_MTU, sizeof(actual), &actual), BSL_SUCCESS);
    ASSERT_EQ(actual, 1200);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_SET_MTU, sizeof(mtu), &mtu), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_UDP_GET_MTU, sizeof(actual), &actual), BSL_SUCCESS);
    ASSERT_EQ(actual, 0);
EXIT:
    BSL_UIO_Free(uio);
#endif
}
/* END_CASE */

/**
 * @test SDV_BSL_UIO_UDP_READ_TIMEOUT_TC001
 * @precon UDP UIO and loopback networking are available.
 * @brief Read an idle UDP socket through the SAL and then through the UIO.
 * @expect The SAL reports a timeout. The UIO requests a retry, unlike an empty datagram.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_UDP_READ_TIMEOUT_TC001(void)
{
#ifndef HITLS_BSL_UIO_UDP
    SKIP_TEST();
#else
#ifdef _WIN32
    DWORD timeout = 100;
#else
    struct timeval timeout = {0, 100000};
#endif
    uint16_t port = 0;
    int32_t ret;
    int32_t err;
    uint8_t byte = 0;
    uint32_t readLen = 1;
    uint32_t flags = 0;
    BSL_UIO *uio = NULL;
    int32_t fd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, 0);
    ASSERT_TRUE(fd >= 0);
    ASSERT_EQ(UioBindLoopbackPort(fd, &port), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_SetSockopt(fd, SAL_NET_SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), BSL_SUCCESS);

    ret = BSL_SAL_SockRecv(fd, &byte, sizeof(byte), 0);
    err = BSL_SAL_SockGetLastSocketError();
    ASSERT_EQ(ret, -1);
#ifdef _WIN32
    ASSERT_EQ(err, ETIMEDOUT);
#else
    ASSERT_TRUE(err == EAGAIN || err == EWOULDBLOCK);
#endif

    uio = BSL_UIO_New(BSL_UIO_UdpMethod());
    ASSERT_TRUE(uio != NULL);
    BSL_UIO_SetIsUnderlyingClosedByUio(uio, false);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, sizeof(fd), &fd), BSL_SUCCESS);
    /* UIO reports a timeout as a retryable zero-byte read. */
    ASSERT_EQ(BSL_UIO_Read(uio, &byte, sizeof(byte), &readLen), BSL_SUCCESS);
    ASSERT_EQ(readLen, 0);
    ASSERT_EQ(BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_RWS | BSL_UIO_FLAGS_SHOULD_RETRY, &flags), BSL_SUCCESS);
    ASSERT_EQ(flags, BSL_UIO_FLAGS_READ | BSL_UIO_FLAGS_SHOULD_RETRY);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
    if (fd >= 0) {
        (void)BSL_SAL_SockClose(fd);
    }
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_UDP_READ_EMPTY_DATAGRAM_TC001
 * @title  UDP read zero-length datagram test
 * @precon  nan
 * @brief
 *    1. Create a UDP uio and bind a receiving socket to loopback. Expected result 1 is obtained.
 *    2. Use another UDP socket to send a zero-length datagram to the bound address. Expected result 2 is obtained.
 *    3. Call BSL_UIO_Read on the UDP uio. Expected result 3 is obtained.
 * @expect
 *    1. The UDP uio and socket are created successfully.
 *    2. The zero-length datagram is sent successfully.
 *    3. Return BSL_SUCCESS and readLen is 0.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_UDP_READ_EMPTY_DATAGRAM_TC001(void)
{
#ifndef HITLS_BSL_UIO_UDP
    SKIP_TEST();
#else
    int32_t recvFd = -1;
    int32_t sendFd = -1;
    BSL_UIO *recvUio = NULL;
    BSL_UIO *sendUio = NULL;
    const BSL_UIO_Method *method = BSL_UIO_UdpMethod();
    UIO_Addr bindAddr = {0};
#ifdef _WIN32
    DWORD timeOut = 1000;
#else
    struct timeval timeOut = {1, 0};
#endif
    uint8_t readBuf[1] = {0};
    uint32_t readLen = 1;
    uint32_t writeLen = 1;
    uint32_t flags = 0;
    int32_t ret;

    recvFd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, 0);
    ASSERT_TRUE(recvFd >= 0);
    sendFd = BSL_SAL_Socket(SAL_NET_IPV4, SAL_NET_SOCK_DGRAM, 0);
    ASSERT_TRUE(sendFd >= 0);

    ASSERT_TRUE(BSL_SAL_SetSockopt(recvFd, SAL_NET_SOL_SOCKET, SO_RCVTIMEO,
        (char *)&timeOut, sizeof(timeOut)) == BSL_SUCCESS);

    uint16_t port = 0;
    ASSERT_TRUE(UioBindLoopbackPort(recvFd, &port) == BSL_SUCCESS);
    bindAddr.addrIn.sin_family = AF_INET;
    bindAddr.addrIn.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bindAddr.addrIn.sin_port = htons(port);

    recvUio = BSL_UIO_New(method);
    ASSERT_TRUE(recvUio != NULL);
    BSL_UIO_SetIsUnderlyingClosedByUio(recvUio, true);
    BSL_UIO_SetFD(recvUio, recvFd);
    recvFd = -1;
    ASSERT_TRUE(BSL_UIO_Ctrl(recvUio, BSL_UIO_SET_PEER_IP_ADDR, sizeof(bindAddr.addrIn), &bindAddr.addrIn) == BSL_SUCCESS);

    sendUio = BSL_UIO_New(method);
    ASSERT_TRUE(sendUio != NULL);
    BSL_UIO_SetIsUnderlyingClosedByUio(sendUio, true);
    BSL_UIO_SetFD(sendUio, sendFd);
    sendFd = -1;
    ASSERT_TRUE(BSL_UIO_Ctrl(sendUio, BSL_UIO_SET_PEER_IP_ADDR, sizeof(bindAddr.addrIn), &bindAddr.addrIn) == BSL_SUCCESS);
    ASSERT_TRUE(method->uioWrite(sendUio, "", 0, &writeLen) == BSL_SUCCESS);
    ASSERT_TRUE(writeLen == 0);

    ret = BSL_UIO_Read(recvUio, readBuf, sizeof(readBuf), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readLen == 0);
    /* An empty datagram is a completed read, so no retry is needed. */
    BSL_UIO_TestFlags(recvUio, BSL_UIO_FLAGS_SHOULD_RETRY, &flags);
    ASSERT_TRUE((flags & BSL_UIO_FLAGS_SHOULD_RETRY) == 0);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(recvUio);
    BSL_UIO_Free(sendUio);
    if (recvFd >= 0) {
        BSL_SAL_SockClose(recvFd);
    }
    if (sendFd >= 0) {
        BSL_SAL_SockClose(sendFd);
    }
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_SCTP_API_TC001
 * @title  SCTP ctrl test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_SctpMethod to create a SCTP method. Expected result 1 is obtained.
 *    2. The input cmd is BSL_UIO_SET_PEER_IP_ADDR when BSL_UIO_Ctrl is invoked. Expected result 2 is obtained.
 *    3. The input cmd is BSL_UIO_GET_PEER_IP_ADDR when BSL_UIO_Ctrl is invoked. Expected result 3 is obtained.
 *    4. The input cmd is BSL_UIO_SCTP_SET_APP_STREAM_ID when BSL_UIO_Ctrl is invoked. Expected result 4 is obtained.
 * @expect
 *    1. The SCTP method is successfully created.
 *    2. Return BSL_SUCCESS
 *    3. Return BSL_SUCCESS
 *    4. Return BSL_SUCCESS
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_SCTP_API_TC001(void)
{
#ifndef HITLS_BSL_UIO_SCTP
    SKIP_TEST();
#else
    BSL_UIO *uio = NULL;
    int ret;
    uint8_t ipAddr[256] = {0};
    BSL_UIO_CtrlGetPeerIpAddrParam param = {ipAddr, sizeof(ipAddr)};
    uint8_t data[IP_ADDR_V4_LEN] = {0};
    uint16_t sendAppStreamId = 1;

    const BSL_UIO_Method *ori = BSL_UIO_SctpMethod();
    BSL_UIO_Method method = {0};
    memcpy(&method, ori, sizeof(method));
    method.uioWrite = STUB_Write;
    method.uioRead = STUB_Read;

    uio = BSL_UIO_New(&method);
    ASSERT_TRUE(uio != NULL);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SET_PEER_IP_ADDR, sizeof(data), data);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_GET_PEER_IP_ADDR, sizeof(param), &param);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    ret = BSL_UIO_Ctrl(uio, BSL_UIO_SCTP_SET_APP_STREAM_ID, sizeof(uint16_t), &sendAppStreamId);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_Free(uio);
#endif
}
/* END_CASE */

/**
 * @test  SDV_BSL_UIO_BUFFER_RESET_TC001
 * @title  Buffer reset test
 * @precon  nan
 * @brief
 *    1. Call BSL_UIO_New to create a buffer uio named buffer. Expected result 1 is obtained.
 *    2. Call BSL_UIO_New to create a tcp uio named tcp. Expected result 2 is obtained.
 *    3. Append tcp to buffer. Expected result 3 is obtained.
 *    4. Write 2048-length data to the buffer uio. Expected result 4 is obtained.
 *    5. Call BSL_UIO_Ctrl and transfer the BSL_UIO_RESET parameter to reset the buffer uio. Expected result 5 is
 *       obtained.
 * @expect
 *    1. The buffer is successfully created.
 *    2. The tcp is successfully created.
 *    3. Return BSL_SUCCESS and the next uio of buffer is tcp.
 *    4. Return BSL_SUCCESS and writeLen is 2048.
 *    5. Return BSL_UIO_FAIL.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_BUFFER_RESET_TC001(void)
{
    BSL_UIO *buffer = BSL_UIO_New(BSL_UIO_BufferMethod());
    ASSERT_TRUE(buffer != NULL);
    BSL_UIO *tcp = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(tcp != NULL);

    int32_t ret = BSL_UIO_Append(buffer, tcp);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(buffer) == tcp);
    ASSERT_TRUE(BSL_UIO_Next(tcp) == NULL);

    uint8_t buf[8192];
    uint32_t writeLen = 0;
    ret = BSL_UIO_Write(buffer, buf, 2048, &writeLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(writeLen == 2048);
    ASSERT_TRUE(TestIsErrStackEmpty());

    ret = BSL_UIO_Ctrl(buffer, BSL_UIO_RESET, 0, NULL);
    ASSERT_TRUE(ret = BSL_UIO_FAIL);
EXIT:
    BSL_UIO_Free(buffer);
    BSL_UIO_Free(tcp);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_MEM_BASIC_TC001(void)
{
    TestMemInit();

    // Create memory UIO
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(uio != NULL);

    // Test write operation
    const char testData[] = "Hello World";
    uint32_t writeLen = 0;
    int32_t ret = BSL_UIO_Write(uio, testData, strlen(testData), &writeLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(writeLen == strlen(testData));

    // Test read operation
    char readBuf[20] = {0};
    uint32_t readLen = 0;
    ret = BSL_UIO_Read(uio, readBuf, sizeof(readBuf), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readLen == strlen(testData));
    ASSERT_TRUE(memcmp(readBuf, testData, readLen) == 0);

    // Test pending data length
    uint64_t pendingLen = 0;
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_PENDING, sizeof(uint64_t), &pendingLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(pendingLen == 0); // All data has been read
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_MEM_NEW_BUF_TC001(void)
{
    TestMemInit();

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(uio != NULL);

    // Test MemNewBuf with invalid parameters
    int32_t ret = BSL_UIO_Ctrl(uio, BSL_UIO_MEM_NEW_BUF, -1, NULL);
    ASSERT_TRUE(ret == BSL_NULL_INPUT);

    // Test MemNewBuf with valid parameters
    char testBuf[] = "Test Buffer";
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_MEM_NEW_BUF, strlen(testBuf), testBuf);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    // Verify buffer is in read-only mode
    uint32_t writeLen = 0;
    ret = BSL_UIO_Write(uio, "data", 4, &writeLen);
    ASSERT_TRUE(ret == BSL_UIO_WRITE_NOT_ALLOWED);

    // Test reading from new buffer
    char readBuf[20] = {0};
    uint32_t readLen = 0;
    ret = BSL_UIO_Read(uio, readBuf, sizeof(readBuf), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readLen == strlen(testBuf));
    ASSERT_TRUE(memcmp(readBuf, testBuf, readLen) == 0);
EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_MEM_EOF_TC001(void)
{
    TestMemInit();

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(uio != NULL);

    // Test setting EOF behavior
    int32_t eofValue = 1;
    int32_t ret = BSL_UIO_Ctrl(uio, BSL_UIO_MEM_SET_EOF, sizeof(int32_t), &eofValue);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    // Verify EOF value
    int32_t readEof = 0;
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_MEM_GET_EOF, sizeof(int32_t), &readEof);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readEof == eofValue);

    // Test read behavior with EOF set
    char readBuf[10];
    uint32_t readLen = 0;
    ret = BSL_UIO_Read(uio, readBuf, sizeof(readBuf), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readLen == 0);

    // Verify retry flag is set due to EOF
    uint32_t flags = 0;
    BSL_UIO_TestFlags(uio, BSL_UIO_FLAGS_SHOULD_RETRY, &flags);
    ASSERT_TRUE((flags & BSL_UIO_FLAGS_SHOULD_RETRY) != 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_MEM_PUTS_TC001(void)
{
    char buf[MAX_BUF_SIZE] = {0};
    uint32_t len = 0;
    const char *str = "Hello World";
    bool init = 0;

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(uio != NULL);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_GET_INIT, (int32_t)sizeof(init), &init), BSL_SUCCESS);
    ASSERT_EQ(init, true);

    BSL_UIO_SetInit(uio, false);
    ASSERT_EQ(BSL_UIO_Puts(uio, str, &len), BSL_UIO_UNINITIALIZED);
    ASSERT_EQ(BSL_UIO_Read(uio, buf, sizeof(buf), &len), BSL_UIO_UNINITIALIZED);
    TestErrClear();

    BSL_UIO_SetInit(uio, true);
    ASSERT_EQ(BSL_UIO_Puts(uio, str, &len), BSL_SUCCESS);
    ASSERT_EQ(len, strlen(str));

    len = 0;
    ASSERT_EQ(BSL_UIO_Read(uio, buf, sizeof(buf), &len), BSL_SUCCESS);
    ASSERT_EQ(len, strlen(str));
    buf[len] = '\0';
    ASSERT_EQ(strcmp(buf, str), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_MEM_GETS_TC001(void)
{
    char buf[MAX_BUF_SIZE] = {0};
    uint32_t len = 0;
    const char *data = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK9zf3ZM1EP9N\n-----END PUBLIC KEY-----";
    uint32_t dataLen = strlen(data);

    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(uio != NULL);

    BSL_UIO_SetInit(uio, false);
    ASSERT_EQ(BSL_UIO_Write(uio, data, dataLen, &len), BSL_UIO_UNINITIALIZED);
    ASSERT_EQ(BSL_UIO_Gets(uio, buf, &len), BSL_UIO_UNINITIALIZED);
    TestErrClear();

    BSL_UIO_SetInit(uio, true);
    ASSERT_EQ(BSL_UIO_Write(uio, data, dataLen, &len), BSL_SUCCESS);
    ASSERT_EQ(len, dataLen);

    len = MAX_BUF_SIZE;
    ASSERT_EQ(BSL_UIO_Gets(uio, buf, &len), BSL_SUCCESS);
    const char *str = "-----BEGIN PUBLIC KEY-----\n";
    ASSERT_EQ(len, strlen(str));
    ASSERT_EQ(strcmp(buf, str), 0);

    len = MAX_BUF_SIZE;
    ASSERT_EQ(BSL_UIO_Gets(uio, buf, &len), BSL_SUCCESS);
    const char *str1 = "MCowBQYDK9zf3ZM1EP9N\n";
    ASSERT_EQ(len, strlen(str1));
    ASSERT_EQ(strcmp(buf, str1), 0);

    len = MAX_BUF_SIZE;
    ASSERT_EQ(BSL_UIO_Gets(uio, buf, &len), BSL_SUCCESS);
    const char *str2 = "-----END PUBLIC KEY-----";
    ASSERT_EQ(len, strlen(str2));
    ASSERT_EQ(strcmp(buf, str2), 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_Free(uio);
}
/* END_CASE */

/* BEGIN_CASE */
void SDV_BSL_UIO_APPEND_TC001(void)
{
#ifdef HITLS_TLS_PROTO_TLS12
    HitlsInit();
    HITLS_Config *config = HITLS_CFG_NewTLS12Config();
    ASSERT_TRUE(config != NULL);
    HITLS_Ctx *ctx = HITLS_New(config);
    ASSERT_TRUE(ctx != NULL);
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    ASSERT_TRUE(uio != NULL);
    ASSERT_TRUE(BSL_UIO_Append(uio, BSL_UIO_New(BSL_UIO_BufferMethod())) == BSL_SUCCESS);
    ASSERT_TRUE(HITLS_SetUio(ctx, uio) == BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    BSL_UIO_FreeChain(uio);
    HITLS_CFG_FreeConfig(config);
    HITLS_Free(ctx);
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

/* @
* @test  SDV_BSL_UIO_SET_FLAGS_FROM_NEXT_FUNC_TC001
@ */
/* BEGIN_CASE */
void SDV_BSL_UIO_SET_FLAGS_FROM_NEXT_FUNC_TC001(void)
{
#if !defined(HITLS_BSL_UIO_BASE64) || !defined(HITLS_BSL_UIO_MEM)
    SKIP_TEST();
#else
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_Base64Method());
    ASSERT_TRUE(uio != NULL);
    BSL_UIO *mem = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(mem != NULL);
    ASSERT_TRUE(BSL_UIO_Append(uio, mem) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(uio) == mem);
    ASSERT_TRUE(BSL_UIO_Next(mem) == NULL);

    ASSERT_TRUE(BSL_UIO_SetFlags(mem, BSL_UIO_FLAGS_READ) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_SetFlagsFromNext(uio) == BSL_SUCCESS);
    ASSERT_TRUE(uio->flags == BSL_UIO_FLAGS_READ);
EXIT:
    BSL_UIO_FreeChain(uio);
#endif
}
/* END_CASE */

/* @
* @test  SDV_BSL_UIO_SET_FLAGS_FROM_NEXT_FUNC_TC002
* @spec  -
@ */
/* BEGIN_CASE */
void SDV_BSL_UIO_SET_FLAGS_FROM_NEXT_FUNC_TC002(void)
{
#if !defined(HITLS_BSL_UIO_BASE64) || !defined(HITLS_BSL_UIO_MEM)
    SKIP_TEST();
#else
    // uio is NULL
    BSL_UIO *uio = NULL;
    ASSERT_TRUE(BSL_UIO_SetFlagsFromNext(uio) == BSL_NULL_INPUT);

    uio = BSL_UIO_New(BSL_UIO_Base64Method());
    ASSERT_TRUE(uio != NULL);
    BSL_UIO *mem = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(mem != NULL);
    ASSERT_TRUE(BSL_UIO_Append(uio, mem) == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(uio) == mem);
    ASSERT_TRUE(BSL_UIO_Next(mem) == NULL);
    uio->next = NULL;
    ASSERT_TRUE(BSL_UIO_SetFlagsFromNext(uio) == BSL_NULL_INPUT);
EXIT:
    BSL_UIO_Free(uio);
    BSL_UIO_Free(mem);
#endif
}
/* END_CASE */

#ifdef HITLS_BSL_UIO_BASE64
static struct {
    uint8_t data[1600];
    uint32_t len;
    uint32_t firstLimit;
    uint32_t retries;
    uint32_t flushes;
    bool blocked;
} g_base64RetrySink;

static int32_t Base64RetrySinkCreate(BSL_UIO *uio)
{
    BSL_UIO_SetInit(uio, true);
    return BSL_SUCCESS;
}

static int32_t Base64RetrySinkWrite(BSL_UIO *uio, const void *buf, uint32_t len, uint32_t *written)
{
    *written = 0;
    (void)BSL_UIO_ClearFlags(uio, BSL_UIO_FLAGS_RWS | BSL_UIO_FLAGS_SHOULD_RETRY);
    if (len > sizeof(g_base64RetrySink.data) - g_base64RetrySink.len) {
        return BSL_INVALID_ARG;
    }
    if (g_base64RetrySink.blocked) {
        (void)BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_WRITE | BSL_UIO_FLAGS_SHOULD_RETRY);
        return ++g_base64RetrySink.retries > 4 ? BSL_UIO_IO_EXCEPTION : BSL_SUCCESS;
    }
    uint32_t take = len;
    if (g_base64RetrySink.firstLimit != 0) {
        take = take > g_base64RetrySink.firstLimit ? g_base64RetrySink.firstLimit : take;
        g_base64RetrySink.firstLimit = 0;
        g_base64RetrySink.blocked = true;
    }
    memcpy(g_base64RetrySink.data + g_base64RetrySink.len, buf, take);
    g_base64RetrySink.len += take;
    *written = take;
    return BSL_SUCCESS;
}

static int32_t Base64RetrySinkCtrl(BSL_UIO *uio, int32_t cmd, int32_t larg, void *parg)
{
    (void)uio;
    (void)larg;
    (void)parg;
    if (cmd != BSL_UIO_FLUSH) {
        return BSL_INVALID_ARG;
    }
    g_base64RetrySink.flushes++;
    return BSL_SUCCESS;
}
#endif

/**
 * @test SDV_BSL_UIO_BASE64_WRITE_RETRY_TC001
 * @brief Preserve pending encoding across write retries and stop flush when the downstream makes no progress.
 * @precon Base64 UIO is enabled.
 * @expect Input counts and retry flags are correct, and resumed output is complete without duplication.
 */
/* BEGIN_CASE */
void SDV_BSL_UIO_BASE64_WRITE_RETRY_TC001(int scenario)
{
#ifdef HITLS_BSL_UIO_BASE64
    BSL_UIO *uio = NULL;
    BSL_UIO *sink = NULL;
    BSL_Base64Ctx *encoder = NULL;
    uint8_t input[1034];
    char expected[1600];
    uint32_t inputLen = sizeof(input);
    uint32_t firstWriteLen = scenario == 0 ? inputLen : 1024;
    uint32_t expectedLen = sizeof(expected);
    uint32_t written = 0;
    uint32_t tailLen;
    const BSL_UIO_Method method = {
        .uioType = BSL_UIO_EXTEND,
        .uioWrite = Base64RetrySinkWrite,
        .uioCtrl = Base64RetrySinkCtrl,
        .uioCreate = Base64RetrySinkCreate
    };
    for (uint32_t i = 0; i < sizeof(input); i++) {
        input[i] = (uint8_t)i;
    }
    encoder = BSL_BASE64_CtxNew();
    ASSERT_NE(encoder, NULL);
    ASSERT_EQ(BSL_BASE64_EncodeInit(encoder), BSL_SUCCESS);
    ASSERT_EQ(BSL_BASE64_EncodeUpdate(encoder, input, inputLen, expected, &expectedLen), BSL_SUCCESS);
    tailLen = sizeof(expected) - expectedLen;
    ASSERT_EQ(BSL_BASE64_EncodeFinal(encoder, expected + expectedLen, &tailLen), BSL_SUCCESS);
    expectedLen += tailLen;

    memset(&g_base64RetrySink, 0, sizeof(g_base64RetrySink));
    g_base64RetrySink.firstLimit = 1000;
    uio = BSL_UIO_New(BSL_UIO_Base64Method());
    sink = BSL_UIO_New(&method);
    ASSERT_NE(uio, NULL);
    ASSERT_NE(sink, NULL);
    ASSERT_EQ(BSL_UIO_Append(uio, sink), BSL_SUCCESS);
    sink = NULL;
    ASSERT_EQ(BSL_UIO_Write(uio, input, firstWriteLen, &written), BSL_SUCCESS);
    ASSERT_EQ(written, 1024);
    ASSERT_EQ(BSL_UIO_Write(uio, input + 1024, inputLen - 1024, &written), BSL_SUCCESS);
    ASSERT_EQ(written, 0);
    if (scenario == 2) {
        uint32_t retries = g_base64RetrySink.retries;
        ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_FLUSH, 0, NULL), BSL_UIO_IO_BUSY);
        ASSERT_EQ(g_base64RetrySink.retries, retries + 1);
        ASSERT_EQ(g_base64RetrySink.flushes, 0);
    }
    ASSERT_TRUE((uio->flags & BSL_UIO_FLAGS_SHOULD_RETRY) != 0);
    ASSERT_TRUE((uio->flags & BSL_UIO_FLAGS_WRITE) != 0);
    ASSERT_TRUE(TestIsErrStackEmpty());

    g_base64RetrySink.blocked = false;
    ASSERT_EQ(BSL_UIO_Write(uio, input + 1024, inputLen - 1024, &written), BSL_SUCCESS);
    ASSERT_EQ(written, inputLen - 1024);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_FLUSH, 0, NULL), BSL_SUCCESS);
    ASSERT_TRUE((uio->flags & BSL_UIO_FLAGS_SHOULD_RETRY) == 0);
    ASSERT_TRUE((uio->flags & BSL_UIO_FLAGS_RWS) == 0);
    ASSERT_COMPARE("resumed base64", g_base64RetrySink.data, g_base64RetrySink.len, expected, expectedLen);
    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_FLUSH, 0, NULL), BSL_SUCCESS);
    ASSERT_EQ(g_base64RetrySink.len, expectedLen);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    BSL_UIO_FreeChain(uio);
    BSL_UIO_Free(sink);
    BSL_BASE64_CtxFree(encoder);
#else
    (void)scenario;
    SKIP_TEST();
#endif
}
/* END_CASE */

/* @
* @test  SDV_BSL_UIO_BASE64_FUN_TC001
* @spec  -
@ */
/* BEGIN_CASE */
void SDV_BSL_UIO_BASE64_FUN_TC001(void)
{
#if !defined(HITLS_BSL_UIO_BASE64) || !defined(HITLS_BSL_UIO_MEM)
    SKIP_TEST();
#else
    const char *w = "fu3ye8GHE713264ENDQIYHR89hh89TF73UHFDIUH3298YfNE318hd283ej304Hfe5h";
    uint32_t wLen = strlen(w);
    uint8_t *r = malloc(wLen);
    // uio: base64 filter
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_Base64Method());
    ASSERT_TRUE(uio != NULL);
    // mem: source
    BSL_UIO *mem = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(mem != NULL);
    int32_t eof = 0;
    ASSERT_EQ(BSL_UIO_Ctrl(mem, BSL_UIO_MEM_SET_EOF, sizeof(eof), &eof), BSL_SUCCESS);

    // append to obatin uio-base64 chain: base64-mem
    int32_t ret = BSL_UIO_Append(uio, mem);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(uio) == mem);
    ASSERT_TRUE(BSL_UIO_Next(mem) == NULL);

    ret = BSL_UIO_SetFlags(uio, BSL_UIO_FLAGS_BASE64_NO_NEWLINE);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    uint32_t writeLen = 0;
    ret = BSL_UIO_Write(uio, (const void *)w, wLen, &writeLen);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_FLUSH, 0, NULL);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(writeLen == wLen);

    uint32_t readLen = 0;
    ret = BSL_UIO_Read(uio, (void *)r, HITLS_BASE64_ENCODE_LENGTH(wLen), &readLen);
    ASSERT_EQ(ret, BSL_SUCCESS);
    ASSERT_EQ(readLen, wLen);
EXIT:
    free(r);
    BSL_UIO_FreeChain(uio);
#endif
}
/* END_CASE */

/* @
* @test  SDV_BSL_UIO_BASE64_FUN_TC002
* @spec  -
@ */
/* BEGIN_CASE */
void SDV_BSL_UIO_BASE64_FUN_TC002(void)
{
#if !defined(HITLS_BSL_UIO_BASE64) || !defined(HITLS_BSL_UIO_MEM)
    SKIP_TEST();
#else
    const char *w = "fu3ye8\nGHE713\n264ENDQIYH\nR89hh89TF73UHFDI\nUH3298YfNE318hd28\n3ej304Hfe5h";
    uint32_t wLen = strlen(w);
    uint8_t *r = malloc(wLen);
    BSL_UIO *uio = BSL_UIO_New(BSL_UIO_Base64Method());
    ASSERT_TRUE(uio != NULL);
    BSL_UIO *mem = BSL_UIO_New(BSL_UIO_MemMethod());
    ASSERT_TRUE(mem != NULL);
    int32_t eof = 0;
    ASSERT_EQ(BSL_UIO_Ctrl(mem, BSL_UIO_MEM_SET_EOF, sizeof(eof), &eof), BSL_SUCCESS);

    int32_t ret = BSL_UIO_Append(uio, mem);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(BSL_UIO_Next(uio) == mem);
    ASSERT_TRUE(BSL_UIO_Next(mem) == NULL);

    uint32_t writeLen = 0;
    ret = BSL_UIO_Write(uio, (const void *)w, wLen, &writeLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ret = BSL_UIO_Ctrl(uio, BSL_UIO_FLUSH, 0, NULL);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(writeLen == wLen);

    uint32_t readLen = 0;
    ret = BSL_UIO_Read(uio, (void *)r, HITLS_BASE64_ENCODE_LENGTH(wLen), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_TRUE(readLen == wLen);

    ASSERT_EQ(BSL_UIO_Ctrl(uio, BSL_UIO_RESET, 0, NULL), BSL_SUCCESS);
    readLen = 0;
    ret = BSL_UIO_Read(uio, (void *)r, HITLS_BASE64_ENCODE_LENGTH(wLen), &readLen);
    ASSERT_TRUE(ret == BSL_SUCCESS);
    ASSERT_EQ(readLen, 0);

EXIT:
    free(r);
    BSL_UIO_FreeChain(uio);
#endif
}
/* END_CASE */

/* @test
* @test  SDV_BSL_UIO_BASE64_PEM_FUN_TC001
* @title  base64 uio reads PEM file and decodes to expected DER (72-byte block)
* @brief  1. Open PEM file via BSL_UIO_FileMethod
          2. Append base64 UIO and set BSL_UIO_FLAGS_BASE64_PEM
          3. Read 72 bytes first, then read remaining in a loop
          4. Compare decoded output with expected DER
* @expect BSL_SUCCESS, decoded output matches expected DER
* @prior  Level 1
* @auto  TRUE
*/
/* BEGIN_CASE */
void SDV_BSL_UIO_BASE64_PEM_FUN_TC001(char *path, Hex *expect)
{
    uint8_t hitlsBin[2049] = {0};
    char inbuf[1024];
    uint32_t inlen = 0;
    int binlen = 0;
    BSL_UIO *hitls_b64 = BSL_UIO_New(BSL_UIO_Base64Method());
    BSL_UIO *hitls_file = BSL_UIO_New(BSL_UIO_FileMethod());
    ASSERT_EQ(BSL_UIO_Ctrl(hitls_file, BSL_UIO_FILE_OPEN, BSL_UIO_FILE_READ, path), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Append(hitls_b64, hitls_file), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_SetFlags(hitls_b64, BSL_UIO_FLAGS_BASE64_PEM), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Read(hitls_b64, inbuf, 72, &inlen), BSL_SUCCESS);
    ASSERT_TRUE(inlen == 72);
    memcpy(hitlsBin + binlen, inbuf, inlen);
    binlen += inlen;
    do {
        ASSERT_EQ(BSL_UIO_Read(hitls_b64, inbuf, sizeof(inbuf), &inlen), BSL_SUCCESS);
        ASSERT_TRUE(binlen + (int)inlen <= (int)sizeof(hitlsBin));
        memcpy(hitlsBin + binlen, inbuf, inlen);
        binlen += inlen;
    } while (inlen > 0);
    ASSERT_COMPARE("binlen", hitlsBin, (uint32_t)binlen, expect->x, expect->len);
EXIT:
    BSL_UIO_Free(hitls_b64);
    BSL_UIO_Free(hitls_file);
}
/* END_CASE */

/* @test
* @test  SDV_BSL_UIO_BASE64_PEM_FUN_TC002
* @title  base64 uio reads PEM file and decodes to expected DER (71-byte misaligned block)
* @brief  1. Open PEM file via BSL_UIO_FileMethod
          2. Append base64 UIO and set BSL_UIO_FLAGS_BASE64_PEM
          3. Read 71 bytes first (misaligned), then read remaining in a loop
          4. Compare decoded output with expected DER
* @expect BSL_SUCCESS, decoded output matches expected DER
* @prior  Level 1
* @auto  TRUE
*/
/* BEGIN_CASE */
void SDV_BSL_UIO_BASE64_PEM_FUN_TC002(char *path, Hex *expect)
{
    uint8_t hitlsBin[2049] = {0};
    char inbuf[1024];
    uint32_t inlen = 0;
    int binlen = 0;
    BSL_UIO *hitls_b64 = BSL_UIO_New(BSL_UIO_Base64Method());
    BSL_UIO *hitls_file = BSL_UIO_New(BSL_UIO_FileMethod());
    ASSERT_EQ(BSL_UIO_Ctrl(hitls_file, BSL_UIO_FILE_OPEN, BSL_UIO_FILE_READ, path), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Append(hitls_b64, hitls_file), BSL_SUCCESS);
    ASSERT_EQ(BSL_UIO_Read(hitls_b64, inbuf, 71, &inlen), BSL_SUCCESS);
    ASSERT_TRUE(inlen == 71);
    memcpy(hitlsBin + binlen, inbuf, inlen);
    binlen += inlen;
    do {
        ASSERT_EQ(BSL_UIO_Read(hitls_b64, inbuf, sizeof(inbuf), &inlen), BSL_SUCCESS);
        ASSERT_TRUE(binlen + (int)inlen <= (int)sizeof(hitlsBin));
        memcpy(hitlsBin + binlen, inbuf, inlen);
        binlen += inlen;
    } while (inlen > 0);
    ASSERT_COMPARE("binlen", hitlsBin, (uint32_t)binlen, expect->x, expect->len);
EXIT:
    BSL_UIO_Free(hitls_b64);
    BSL_UIO_Free(hitls_file);
}
/* END_CASE */
