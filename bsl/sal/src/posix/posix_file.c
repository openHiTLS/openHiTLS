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

#if defined(__linux__) && (!defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "hitls_build.h"
#if (defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN)) && defined(HITLS_BSL_SAL_FILE)

#include <fcntl.h>
#include <sys/stat.h>
#ifdef HITLS_BSL_SAL_DARWIN
#include <sys/acl.h>
#endif
#include "sal_fileimpl.h"
#include <stdio.h>
#include <stdlib.h>
#ifdef HITLS_BSL_UI
#include <termios.h>
#endif
#include <unistd.h>
#include <errno.h>
#include "bsl_errno.h"
#include "sal_file.h"
#include "bsl_sal.h"

#define FILE_SEEK_HITLS_2_POSIX(hitlsType)        (hitlsType)

int32_t SAL_FILE_WritePrivate(const char *path, const uint8_t *buff, uint32_t len)
{
    int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return BSL_SAL_ERR_FILE_OPEN;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid()) {
        (void)close(fd);
        return BSL_SAL_ERR_FILE_OPEN;
    }
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        (void)close(fd);
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
#ifdef HITLS_BSL_SAL_DARWIN
    acl_t acl = acl_init(0);
    if (acl == NULL || acl_set_fd(fd, acl) != 0) {
        if (acl != NULL) {
            acl_free(acl);
        }
        (void)close(fd);
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    acl_free(acl);
#endif
    if (ftruncate(fd, 0) != 0) {
        (void)close(fd);
        return BSL_SAL_ERR_FILE_WRITE;
    }
    uint32_t written = 0;
    while (written < len) {
        ssize_t count = write(fd, buff + written, len - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            (void)close(fd);
            return BSL_SAL_ERR_FILE_WRITE;
        }
        written += (uint32_t)count;
    }
    return close(fd) == 0 ? BSL_SUCCESS : BSL_SAL_ERR_FILE_WRITE;
}

int32_t SAL_FILE_FLength(const char *path, size_t *len)
{
    int32_t ret;
    long tmp;
    bsl_sal_file_handle stream = NULL;

    if (path == NULL || len == NULL) {
        return BSL_NULL_INPUT;
    }

    ret = BSL_SAL_FileOpen(&stream, path, "rb");
    if (ret != BSL_SUCCESS) {
        return BSL_SAL_ERR_FILE_LENGTH;
    }

    ret = fseek(stream, 0, SEEK_END);
    if (ret != BSL_SUCCESS) {
        BSL_SAL_FileClose(stream);
        return BSL_SAL_ERR_FILE_LENGTH;
    }

    tmp = ftell(stream);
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

    *pos = ftell(stream);
    return (*pos < 0) ? BSL_SAL_ERR_FILE_TELL : BSL_SUCCESS;
}

int32_t SAL_FILE_FSeek(bsl_sal_file_handle stream, long offset, int32_t origin)
{
    if (stream == NULL) {
        return BSL_NULL_INPUT;
    }
    int32_t posixOrigin = FILE_SEEK_HITLS_2_POSIX(origin);
    if (fseek(stream, offset, posixOrigin) == 0) {
        return BSL_SUCCESS;
    }

    return BSL_SAL_ERR_FILE_SEEK;
}

#ifdef HITLS_BSL_UI
int32_t SAL_FILE_FSetAttr(bsl_sal_file_handle stream, int cmd, const void *arg)
{
    if (stream == NULL || arg == NULL) {
        return BSL_NULL_INPUT;
    }
    if (tcsetattr(fileno(stream), cmd, (const struct termios *)arg) != 0) {
        return BSL_SAL_ERR_FILE_SET_ATTR;
    }
    return BSL_SUCCESS;
}

int32_t SAL_FILE_FGetAttr(bsl_sal_file_handle stream, void *arg)
{
    if (stream == NULL || arg == NULL) {
        return BSL_NULL_INPUT;
    }
    if (tcgetattr(fileno(stream), (struct termios *)arg) != 0) {
        return BSL_SAL_ERR_FILE_GET_ATTR;
    }
    return BSL_SUCCESS;
}
#endif

#endif