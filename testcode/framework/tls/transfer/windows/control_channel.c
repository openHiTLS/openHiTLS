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

#include <winsock2.h>
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "control_channel.h"

/* One pair of private anonymous pipes per child. Only the two child endpoints
 * are inherited. No command listener is registered in a public namespace. */
typedef struct Peer {
    char name[DOMAIN_PATH_LEN];
    HANDLE input;
    HANDLE output;
    HANDLE process;
    struct Peer *next;
} Peer;

static Peer *g_peers;
static HANDLE g_job;
static SRWLOCK g_listLock = SRWLOCK_INIT;
static SRWLOCK g_writeLock = SRWLOCK_INIT;

static void CloseIfOpen(HANDLE h)
{
    if (h != NULL) {
        CloseHandle(h);
    }
}

static HANDLE MakeJob(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job == NULL || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        CloseIfOpen(job);
        return NULL;
    }
    return job;
}

static BOOL StartHelper(HANDLE childIn, HANDLE childOut, wchar_t *args, PROCESS_INFORMATION *pi)
{
    wchar_t file[32768];
    const size_t cap = sizeof(file) / sizeof(file[0]);
    DWORD n = GetModuleFileNameW(NULL, file, (DWORD)cap);
    if (n == 0 || n >= cap) {
        return FALSE;
    }
    wchar_t *leaf = wcsrchr(file, L'\\');
    if (leaf == NULL || (size_t)(leaf + 1 - file) + wcslen(L"process.exe") >= cap) {
        return FALSE;
    }
    wcscpy(leaf + 1, L"process.exe");
    SIZE_T len = 0;
    STARTUPINFOEXW si = {0};
    si.StartupInfo.cb = sizeof(si);
    InitializeProcThreadAttributeList(NULL, 1, 0, &len);
    si.lpAttributeList = malloc(len);
    if (si.lpAttributeList == NULL || !InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &len)) {
        free(si.lpAttributeList);
        return FALSE;
    }
    HANDLE allow[] = {childIn, childOut};
    BOOL ok =
        UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, allow, sizeof(allow), NULL,
                                  NULL) &&
        CreateProcessW(file, args, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
                       NULL, NULL, &si.StartupInfo, pi);
    DeleteProcThreadAttributeList(si.lpAttributeList);
    free(si.lpAttributeList);
    return ok;
}

int WinControlStart(int tlsType, const char *parent, const char *name)
{
    Peer *peer = calloc(1, sizeof(*peer));
    SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
    HANDLE in = NULL, out = NULL;
    PROCESS_INFORMATION pi = {0};
    wchar_t args[512];
    int rc = -1;
    if (peer == NULL || strlen(name) >= sizeof(peer->name)) {
        free(peer);
        return -1;
    }
    strcpy(peer->name, name);
    AcquireSRWLockExclusive(&g_listLock);
    if (g_job == NULL) {
        g_job = MakeJob();
    }
    if (g_job == NULL || !CreatePipe(&in, &peer->output, &sa, 65536) || !CreatePipe(&peer->input, &out, &sa, 65536) ||
        !SetHandleInformation(peer->output, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(peer->input, HANDLE_FLAG_INHERIT, 0)) {
        goto END;
    }
    /* Logical names are generated from the PID and peer index in process.c. */
    int n = swprintf(args, sizeof(args) / sizeof(*args), L"process.exe %d %hs %hs 0 %llu %llu", tlsType, name, parent,
                     (unsigned long long)(uintptr_t)in, (unsigned long long)(uintptr_t)out);
    if (n < 0 || (size_t)n >= sizeof(args) / sizeof(*args) || !StartHelper(in, out, args, &pi)) {
        goto END;
    }
    /* Attach the helper to the job before resuming it so parent exit stops it. */
    if (!AssignProcessToJobObject(g_job, pi.hProcess) || ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateProcess(pi.hProcess, EXIT_FAILURE);
        CloseHandle(pi.hProcess);
        goto END;
    }
    peer->process = pi.hProcess;
    peer->next = g_peers;
    g_peers = peer;
    rc = 0;
END:
    CloseIfOpen(pi.hThread);
    CloseIfOpen(in);
    CloseIfOpen(out);
    if (rc != 0) {
        CloseIfOpen(peer->input);
        CloseIfOpen(peer->output);
        free(peer);
    }
    ReleaseSRWLockExclusive(&g_listLock);
    return rc;
}

static HANDLE ParsePipe(const char *arg)
{
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(arg, &end, 10);
    HANDLE h = (HANDLE)(uintptr_t)v;
    if (arg[0] < '0' || arg[0] > '9' || errno != 0 || *end != '\0' || v > UINTPTR_MAX ||
        GetFileType(h) != FILE_TYPE_PIPE || !SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0)) {
        return NULL;
    }
    return h;
}

int WinControlAttach(const char *name, const char *input, const char *output)
{
    Peer *peer = calloc(1, sizeof(*peer));
    if (peer == NULL || strlen(name) >= sizeof(peer->name)) {
        free(peer);
        return -1;
    }
    peer->input = ParsePipe(input);
    peer->output = ParsePipe(output);
    if (peer->input == NULL || peer->output == NULL || peer->input == peer->output) {
        free(peer);
        return -1;
    }
    strcpy(peer->name, name);
    g_peers = peer;
    return 0;
}

bool WinControlParentAlive(void)
{
    DWORD bytes = 0;
    return g_peers != NULL && PeekNamedPipe(g_peers->input, NULL, 0, NULL, &bytes, NULL);
}

int ControlChannelInit(ControlChannelRes *info)
{
    /* On Windows endpoints are registered at process creation. */
    return info != NULL ? 0 : -1;
}

int ControlChannelWrite(int32_t fd, char *name, ControlChannelBuf *buf)
{
    (void)fd;
    if (buf->dataLen == 0 || buf->dataLen >= sizeof(buf->data)) {
        return -1;
    }
    /* Pipes carry bytes, so each command needs a length prefix. */
    unsigned char frame[sizeof(uint32_t) + CONTROL_CHANNEL_MAX_MSG_LEN];
    DWORD written = 0, size = sizeof(uint32_t) + buf->dataLen;
    memcpy(frame, &buf->dataLen, sizeof(uint32_t));
    memcpy(frame + sizeof(uint32_t), buf->data, buf->dataLen);
    int rc = -1;
    AcquireSRWLockExclusive(&g_writeLock);
    AcquireSRWLockShared(&g_listLock);
    for (Peer *p = g_peers; p != NULL; p = p->next) {
        if (strcmp(name, p->name) == 0) {
            rc = WriteFile(p->output, frame, size, &written, NULL) && written == size ? 0 : -1;
            break;
        }
    }
    ReleaseSRWLockShared(&g_listLock);
    ReleaseSRWLockExclusive(&g_writeLock);
    return rc;
}

int ControlChannelRead(int32_t fd, ControlChannelBuf *buf)
{
    (void)fd;
    int rc = 1; /* no complete frame yet */
    AcquireSRWLockShared(&g_listLock);
    for (Peer *p = g_peers; p != NULL; p = p->next) {
        DWORD copied = 0, avail = 0, got = 0;
        uint32_t size = 0;
        if (!PeekNamedPipe(p->input, &size, sizeof(size), &copied, &avail, NULL) || copied != sizeof(size)) {
            continue;
        }
        if (size == 0 || size >= sizeof(buf->data)) {
            rc = -1;
            break;
        }
        /* Leave partial frames queued so other peers can make progress. */
        if (avail - copied < size) {
            continue;
        }
        if (ReadFile(p->input, &size, sizeof(size), &got, NULL) && got == sizeof(size) &&
            ReadFile(p->input, buf->data, size, &got, NULL) && got == size) {
            buf->dataLen = size;
            buf->data[size] = '\0';
            rc = 0;
        } else {
            rc = -1;
        }
        break;
    }
    ReleaseSRWLockShared(&g_listLock);
    if (rc != 0) {
        Sleep(1);
    }
    return rc;
}

void WinControlClose(void)
{
    AcquireSRWLockExclusive(&g_listLock);
    while (g_peers != NULL) {
        Peer *p = g_peers;
        g_peers = p->next;
        CloseHandle(p->output);
        CloseHandle(p->input);
        if (p->process != NULL) {
            WaitForSingleObject(p->process, 1000);
            CloseHandle(p->process);
        }
        free(p);
    }
    CloseIfOpen(g_job);
    g_job = NULL;
    ReleaseSRWLockExclusive(&g_listLock);
}
