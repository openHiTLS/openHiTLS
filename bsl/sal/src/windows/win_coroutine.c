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

#if defined(HITLS_BSL_ASYNC_FIBER) && defined(HITLS_BSL_SAL_WINDOWS)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "bsl_errno.h"
#include "bsl_sal.h"
#include "sal_coroutineimpl.h"

/*
 * Win32 fiber coroutine backend.
 *
 * Same thin primitive layer as the ucontext backend: it only creates,
 * switches and releases fibers and checks its own arguments. The dispatch
 * layer (sal_coroutine.c) owns the NULL-input checks and the error stack; the
 * call-site conditions (running on 'from', same thread, destroying only
 * inactive coroutines, the host last) are guaranteed by the bsl async core.
 * The system adds the guard page of a fiber stack itself and rounds the
 * reserved size up to its allocation granularity.
 */

typedef struct SAL_FIBER_Coroutine {
    LPVOID fiber;
    bool isHost; /* wraps the calling thread, owns no stack */
    LPVOID convertedFiber; /* set when this backend turned the thread into a fiber */
    BSL_SAL_CoroutineEntry entry;
    void *arg;
} SAL_FIBER_Coroutine;

/* Address of the fiber the calling thread runs on. On x86_64 this is the FiberData
 * field of the thread information block, addressed through the gs segment; it is read
 * here directly because the winnt.h inline for it does not build warning-free with
 * every MinGW-w64 header release. */
#if defined(__x86_64__)
typedef char SalFiberDataOffsetCheck[(offsetof(NT_TIB, FiberData) == 0x20) ? 1 : -1];
#endif

static LPVOID SAL_FIBER_Current(void)
{
#if defined(__x86_64__)
    LPVOID fiber;
    __asm__ __volatile__("movq %%gs:0x20, %0" : "=r"(fiber));
    return fiber;
#else
    return GetCurrentFiber();
#endif
}

static VOID CALLBACK SAL_FIBER_EntryShim(LPVOID param)
{
    SAL_FIBER_Coroutine *impl = (SAL_FIBER_Coroutine *)param;
    impl->entry(impl->arg);
    /* The resident entry must never return. */
    abort();
}

bool SAL_CoroutineIsSupported(void)
{
    return true;
}

int32_t SAL_CoroutineInitCurrent(BSL_ASYNC_Coroutine **co)
{
    SAL_FIBER_Coroutine *impl = BSL_SAL_Calloc(1, sizeof(SAL_FIBER_Coroutine));
    if (impl == NULL) {
        return BSL_MALLOC_FAIL;
    }
    impl->isHost = true;
    if (IsThreadAFiber()) {
        /* The application already runs this thread as a fiber: reuse it and leave it converted. */
        impl->fiber = SAL_FIBER_Current();
    } else {
        impl->fiber = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
        impl->convertedFiber = impl->fiber;
    }
    if (impl->fiber == NULL) {
        BSL_SAL_FREE(impl);
        return BSL_SAL_ERR_NO_MEMORY;
    }
    *co = (BSL_ASYNC_Coroutine *)impl;
    return BSL_SUCCESS;
}

int32_t SAL_CoroutineCreate(BSL_ASYNC_Coroutine **co, uint32_t stackSize, BSL_SAL_CoroutineEntry entry, void *arg)
{
    uint32_t finalStackSize = stackSize;
    if (stackSize == 0) {
        finalStackSize = BSL_SAL_COROUTINE_DEFAULT_STACK_SIZE;
    }
    if (finalStackSize < BSL_SAL_COROUTINE_MIN_STACK_SIZE || finalStackSize > BSL_SAL_COROUTINE_MAX_STACK_SIZE) {
        return BSL_INVALID_ARG;
    }

    SAL_FIBER_Coroutine *impl = BSL_SAL_Calloc(1, sizeof(SAL_FIBER_Coroutine));
    if (impl == NULL) {
        return BSL_MALLOC_FAIL;
    }
    impl->entry = entry;
    impl->arg = arg;
    /* Commit size 0 takes the executable default: the stack is committed on demand up to the reserved size. */
    impl->fiber = CreateFiberEx(0, finalStackSize, FIBER_FLAG_FLOAT_SWITCH, SAL_FIBER_EntryShim, impl);
    if (impl->fiber == NULL) {
        BSL_SAL_FREE(impl);
        return BSL_SAL_ERR_NO_MEMORY;
    }
    *co = (BSL_ASYNC_Coroutine *)impl;
    return BSL_SUCCESS;
}

int32_t SAL_CoroutineSwitch(BSL_ASYNC_Coroutine *from, BSL_ASYNC_Coroutine *to)
{
    SAL_FIBER_Coroutine *src = (SAL_FIBER_Coroutine *)from;
    SAL_FIBER_Coroutine *dst = (SAL_FIBER_Coroutine *)to;

    if (src == dst) {
        return BSL_ASYNC_ERR_STATE_CONFLICT;
    }
    if (src->isHost) {
        /* An application that runs its own fibers may call in from any of them: the host is
         * resumed on the fiber that issued this switch, as swapcontext does in the POSIX backend. */
        src->fiber = SAL_FIBER_Current();
    }
    /* SwitchToFiber cannot fail; it returns when another switch resumes 'from'. */
    SwitchToFiber(dst->fiber);
    return BSL_SUCCESS;
}

void SAL_CoroutineDestroy(BSL_ASYNC_Coroutine *co)
{
    SAL_FIBER_Coroutine *impl = (SAL_FIBER_Coroutine *)co;

    if (impl == NULL) {
        return;
    }
    if (!impl->isHost) {
        DeleteFiber(impl->fiber);
    } else if (impl->convertedFiber != NULL && impl->convertedFiber == SAL_FIBER_Current()) {
        /* The host is destroyed last and on its own thread (core-guaranteed). The thread stays
         * a fiber if the application has moved it to a fiber of its own in the meantime. */
        (void)ConvertFiberToThread();
    }
    BSL_SAL_FREE(impl);
}

#endif
