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
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_DL)

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "bsl_errno.h"
#include "bsl_err_internal.h"
#include "sal_dlimpl.h"

/*
 * The current directory and PATH are not implicit search directories: a name
 * without a directory is looked up in the directory of the application and in System32, and the
 * libraries a DLL depends on are looked up next to it and in those directories. The
 * LOAD_LIBRARY_SEARCH_* flags need Windows 8, or Windows 7 with update KB2533623.
 */
static HMODULE SalLoadBareName(const char *fileName)
{
    return LoadLibraryExA(fileName, NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
}

static HMODULE SalLoadPath(const char *fullPath)
{
    return LoadLibraryExA(fullPath, NULL,
                          LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
                              LOAD_LIBRARY_SEARCH_SYSTEM32);
}

int32_t SAL_LoadLib(const char *fileName, void **handle)
{
    HMODULE tempHandle = NULL;
    if (strpbrk(fileName, "/\\:") == NULL) {
        tempHandle = SalLoadBareName(fileName);
        if (tempHandle == NULL) {
            DWORD error = GetLastError();
            int32_t ret = (error == ERROR_MOD_NOT_FOUND) ? BSL_SAL_ERR_DL_NOT_FOUND : BSL_SAL_ERR_DL_LOAD_FAIL;
            BSL_ERR_PUSH_ERROR(ret);
            return ret;
        }
        *handle = (void *)tempHandle;
        return BSL_SUCCESS;
    }

    /* LoadLibrary wants backslashes and, for the search next to the DLL, an absolute path;
     * GetFullPathName provides both. */
    char fullPath[MAX_PATH];
    DWORD len = GetFullPathNameA(fileName, MAX_PATH, fullPath, NULL);
    /* Pre-check that the file exists to distinguish "not found" from "load failure". */
    DWORD attributes = (len == 0 || len >= MAX_PATH) ? INVALID_FILE_ATTRIBUTES : GetFileAttributesA(fullPath);
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_DL_NOT_FOUND);
        return BSL_SAL_ERR_DL_NOT_FOUND;
    }

    tempHandle = SalLoadPath(fullPath);
    if (tempHandle == NULL) {
        BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_DL_LOAD_FAIL);
        return BSL_SAL_ERR_DL_LOAD_FAIL;
    }
    *handle = (void *)tempHandle;
    return BSL_SUCCESS;
}

int32_t SAL_UnLoadLib(void *handle)
{
    if (FreeLibrary((HMODULE)handle) == FALSE) {
        BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_DL_UNLOAAD_FAIL);
        return BSL_SAL_ERR_DL_UNLOAAD_FAIL;
    }
    return BSL_SUCCESS;
}

int32_t SAL_GetFunc(void *handle, const char *funcName, void **func)
{
    FARPROC tempFunc = GetProcAddress((HMODULE)handle, funcName);
    if (tempFunc == NULL) {
        if (GetLastError() == ERROR_PROC_NOT_FOUND) {
            BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_DL_NON_FUNCTION);
            return BSL_SAL_ERR_DL_NON_FUNCTION;
        }
        BSL_ERR_PUSH_ERROR(BSL_SAL_ERR_DL_LOOKUP_METHOD);
        return BSL_SAL_ERR_DL_LOOKUP_METHOD;
    }
    *func = (void *)(uintptr_t)tempFunc;
    return BSL_SUCCESS;
}

#endif
