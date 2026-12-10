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
#include "bsl_sal.h"
#include "stub_utils.h"

STUB_DEFINE_RET1(void *, BSL_SAL_Malloc, uint32_t);
STUB_DEFINE_VOID1(BSL_SAL_Free, void *);

static int g_mallocCalls;
static int g_freeCalls;

static void *FailMalloc(uint32_t size)
{
    (void)size;
    g_mallocCalls++;
    return NULL;
}

static void CountFree(void *ptr)
{
    g_freeCalls++;
    get_real_BSL_SAL_Free()(ptr);
}
/* END_HEADER */

/**
 * @test SDV_WIN_STUB_HOOKS_TC001
 * @precon Windows SDV DLLs with SAL memory hooks.
 * @brief Exercise scoped and explicit hooks through calls made inside the DLL.
 * @expect Both the executable and the DLL observe each replacement and restoration.
 */
/* BEGIN_CASE */
void SDV_WIN_STUB_HOOKS_TC001(void)
{
    void *ptr = NULL;
    g_mallocCalls = 0;
    g_freeCalls = 0;
    WITH_STUB_SCOPED(BSL_SAL_Malloc, FailMalloc)
    {
        ASSERT_TRUE(BSL_SAL_Malloc(1) == NULL);
        ASSERT_TRUE(BSL_SAL_Calloc(1, 1) == NULL);
    }
    ASSERT_EQ(g_mallocCalls, 2);
    WITH_STUB_SCOPED(BSL_SAL_Malloc, FailMalloc)
    {
        break;
    }
    ptr = BSL_SAL_Calloc(1, 1);
    ASSERT_TRUE(ptr != NULL);
    BSL_SAL_Free(ptr);
    ptr = NULL;

    STUB_REPLACE(BSL_SAL_Malloc, FailMalloc);
    ASSERT_TRUE(BSL_SAL_Calloc(1, 1) == NULL);
    BSL_SAL_Malloc_restore();
    ptr = BSL_SAL_Calloc(1, 1);
    ASSERT_TRUE(ptr != NULL);
    ASSERT_EQ(g_mallocCalls, 3);

    STUB_REPLACE(BSL_SAL_Free, CountFree);
    BSL_SAL_ClearFree(ptr, 1);
    ptr = NULL;
    ASSERT_EQ(g_freeCalls, 1);
    BSL_SAL_Free_restore();
    ptr = BSL_SAL_Malloc(1);
    ASSERT_TRUE(ptr != NULL);
    BSL_SAL_ClearFree(ptr, 1);
    ptr = NULL;
    ASSERT_EQ(g_freeCalls, 1);
EXIT:
    STUB_RESTORE(BSL_SAL_Malloc);
    STUB_RESTORE(BSL_SAL_Free);
    BSL_SAL_Free(ptr);
}
/* END_CASE */
