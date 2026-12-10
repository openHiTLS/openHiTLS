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

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include "stub_utils.h"

static FARPROC SdvFindEntry(const char *prefix, const char *name)
{
    static const char *const modules[] = {"libhitls_bsl.dll", "libhitls_crypto.dll", "libhitls_pki.dll",
                                          "libhitls_tls.dll", "libhitls_auth.dll",   "libhitls.dll"};
    char symbol[160];
    int len = snprintf(symbol, sizeof(symbol), "%s%s", prefix, name);
    if (len < 0 || len >= (int)sizeof(symbol)) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(modules) / sizeof(modules[0]); i++) {
        HMODULE module = GetModuleHandleA(modules[i]);
        FARPROC entry = module == NULL ? NULL : GetProcAddress(module, symbol);
        if (entry != NULL) {
            return entry;
        }
    }
    return NULL;
}

SdvRealProc SdvLookupReal(const char *name)
{
    /* Prefer the unwrapped export to avoid calling the stub recursively. */
    FARPROC real = SdvFindEntry("SdvReal_", name);
    if (real == NULL) {
        real = SdvFindEntry("", name);
    }
    if (real == NULL) {
        fprintf(stderr, "No loaded SDV DLL exports %s\n", name);
        abort();
    }
    return (SdvRealProc)real;
}

void SdvSetHook(const char *name, SdvRealProc hook)
{
    typedef void (*SetStub)(SdvRealProc);
    SetStub setter = (SetStub)(void *)SdvFindEntry("SdvSet_", name);
    if (setter == NULL) {
        fprintf(stderr, "Missing Windows SDV hook for %s; check win_stubs.txt and rebuild the test DLL\n", name);
        abort();
    }
    setter(hook);
}
