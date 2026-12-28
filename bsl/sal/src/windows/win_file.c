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
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_FILE)

#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#ifdef HITLS_BSL_UI
#include <io.h>
#endif
#include <errno.h>
#include "bsl_errno.h"
#include "sal_file.h"
#include "bsl_sal.h"
#include "sal_fileimpl.h"

#define FILE_SEEK_HITLS_2_WIN(hitlsType) (hitlsType)

static BOOL GetEffectiveUser(TOKEN_USER *user, DWORD size)
{
    HANDLE token;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        if (GetLastError() != ERROR_NO_TOKEN || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return FALSE;
        }
    }
    DWORD needed;
    BOOL ok = GetTokenInformation(token, TokenUser, user, size, &needed);
    CloseHandle(token);
    return ok;
}

static int32_t WritePrivateHandle(HANDLE file, PSID user, PACL acl, const uint8_t *buff, uint32_t len)
{
    BY_HANDLE_FILE_INFORMATION info;
    DWORD flags;
    if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) || info.nNumberOfLinks != 1 ||
        !GetVolumeInformationByHandleW(file, NULL, 0, NULL, NULL, &flags, NULL, 0) || !(flags & FILE_PERSISTENT_ACLS)) {
        return BSL_SAL_ERR_FILE_OPEN;
    }
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL;
    if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL,
        &descriptor) != ERROR_SUCCESS) {
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    BOOL owned = owner != NULL && EqualSid(owner, user);
    LocalFree(descriptor);
    if (!owned || SetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        NULL, NULL, acl, NULL) != ERROR_SUCCESS) {
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    if (!SetEndOfFile(file)) {
        return BSL_SAL_ERR_FILE_WRITE;
    }
    while (len > 0) {
        DWORD count;
        if (!WriteFile(file, buff, len, &count, NULL) || count == 0) {
            return BSL_SAL_ERR_FILE_WRITE;
        }
        buff += count;
        len -= count;
    }
    return BSL_SUCCESS;
}

int32_t SAL_FILE_WritePrivate(const char *path, const uint8_t *buff, uint32_t len)
{
    union {
        TOKEN_USER user;
        BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } token;
    union {
        DWORD align;
        BYTE bytes[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    } storage;
    PACL acl = (PACL)storage.bytes;
    SECURITY_DESCRIPTOR sd;
    if (!GetEffectiveUser(&token.user, sizeof(token)) ||
        !InitializeAcl(acl, sizeof(storage), ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, token.user.User.Sid) ||
        !InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&sd, token.user.User.Sid, FALSE) ||
        !SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    SECURITY_ATTRIBUTES attrs = {sizeof(attrs), &sd, FALSE};
    int chars = MultiByteToWideChar(CP_ACP, 0, path, -1, NULL, 0);
    if (chars <= 0) {
        return BSL_SAL_ERR_FILE_OPEN;
    }
    WCHAR *wide = BSL_SAL_Calloc((uint32_t)chars, sizeof(WCHAR));
    if (wide == NULL) {
        return BSL_MALLOC_FAIL;
    }
    HANDLE file = INVALID_HANDLE_VALUE;
    if (MultiByteToWideChar(CP_ACP, 0, path, -1, wide, chars) == chars) {
        file = CreateFileW(wide, GENERIC_WRITE | READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, 0, &attrs,
            OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    }
    BSL_SAL_Free(wide);
    if (file == INVALID_HANDLE_VALUE) {
        return BSL_SAL_ERR_FILE_OPEN;
    }
    int32_t ret = WritePrivateHandle(file, token.user.User.Sid, acl, buff, len);
    if (!CloseHandle(file) && ret == BSL_SUCCESS) {
        return BSL_SAL_ERR_FILE_WRITE;
    }
    return ret;
}

int32_t SAL_FILE_FLength(const char *path, size_t *len)
{
    int32_t ret;
    __int64 tmp;
    bsl_sal_file_handle stream = NULL;

    if (path == NULL || len == NULL) {
        return BSL_NULL_INPUT;
    }

    ret = BSL_SAL_FileOpen(&stream, path, "rb");
    if (ret != BSL_SUCCESS) {
        return BSL_SAL_ERR_FILE_LENGTH;
    }

    /* long is 32 bits on Windows: the 64-bit calls keep files of 2 GiB and more measurable. */
    ret = _fseeki64(stream, 0, SEEK_END);
    if (ret != BSL_SUCCESS) {
        BSL_SAL_FileClose(stream);
        return BSL_SAL_ERR_FILE_LENGTH;
    }

    tmp = _ftelli64(stream);
    if (tmp < 0) {
        BSL_SAL_FileClose(stream);
        return BSL_SAL_ERR_FILE_LENGTH;
    }

    *len = (size_t)tmp;

    BSL_SAL_FileClose(stream);

    return BSL_SUCCESS;
}

int32_t SAL_FILE_FTell(bsl_sal_file_handle stream, long *pos)
{
    if (stream == NULL || pos == NULL) {
        return BSL_NULL_INPUT;
    }

    /* long is 32 bits on Windows: a position it cannot hold is an error, never a truncated value. */
    __int64 position = _ftelli64(stream);
    if (position < 0 || position > LONG_MAX) {
        *pos = -1L;
        return BSL_SAL_ERR_FILE_TELL;
    }
    *pos = (long)position;
    return BSL_SUCCESS;
}

int32_t SAL_FILE_FSeek(bsl_sal_file_handle stream, long offset, int32_t origin)
{
    if (stream == NULL) {
        return BSL_NULL_INPUT;
    }
    int32_t winOrigin = FILE_SEEK_HITLS_2_WIN(origin);
    if (_fseeki64(stream, (__int64)offset, winOrigin) == 0) {
        return BSL_SUCCESS;
    }

    return BSL_SAL_ERR_FILE_SEEK;
}

#ifdef HITLS_BSL_UI
/* The terminal attributes on Windows are the console mode bits: the UI layer passes a
 * DWORD where the POSIX backend takes a struct termios. cmd (a termios TCSA* action on
 * POSIX) has no Windows counterpart and is ignored. */
static HANDLE SAL_FILE_ConsoleHandle(bsl_sal_file_handle stream)
{
    int fd = _fileno((FILE *)stream);
    return (fd < 0) ? INVALID_HANDLE_VALUE : (HANDLE)_get_osfhandle(fd);
}

int32_t SAL_FILE_FSetAttr(bsl_sal_file_handle stream, int cmd, const void *arg)
{
    (void)cmd;
    if (stream == NULL || arg == NULL) {
        return BSL_NULL_INPUT;
    }
    HANDLE handle = SAL_FILE_ConsoleHandle(stream);
    if (handle == INVALID_HANDLE_VALUE || SetConsoleMode(handle, *(const DWORD *)arg) == FALSE) {
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    return BSL_SUCCESS;
}

int32_t SAL_FILE_FGetAttr(bsl_sal_file_handle stream, void *arg)
{
    if (stream == NULL || arg == NULL) {
        return BSL_NULL_INPUT;
    }
    HANDLE handle = SAL_FILE_ConsoleHandle(stream);
    if (handle == INVALID_HANDLE_VALUE || GetConsoleMode(handle, (DWORD *)arg) == FALSE) {
        return BSL_SAL_ERR_FILE_GET_ATTR;
    }
    return BSL_SUCCESS;
}
#endif

#endif
