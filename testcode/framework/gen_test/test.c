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

#include <string.h>
#include <errno.h>
#include <limits.h>
#include <inttypes.h>
#include "helper.h"
#include "test.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static HANDLE g_caseTimer;

static VOID CALLBACK TestTimeout(PVOID context, BOOLEAN expired)
{
    (void)context;
    (void)expired;
    fputs("SDV case timed out\n", stderr);
    _exit(1);
}

void TestSetAlarm(unsigned seconds)
{
    if (g_caseTimer != NULL) {
        /* Wait for the old timer so it cannot abort the next test. */
        if (!DeleteTimerQueueTimer(NULL, g_caseTimer, INVALID_HANDLE_VALUE)) {
            abort();
        }
        g_caseTimer = NULL;
    }
    if (seconds != 0 && !CreateTimerQueueTimer(&g_caseTimer, NULL, TestTimeout, NULL,
        seconds * 1000u, 0, WT_EXECUTEONLYONCE)) {
        abort();
    }
}
#endif

TestInfo g_testResult;

int ConvertInt(const char *intStr, int *outNum)
{
    /* The .data format also uses unsigned 32-bit literals for bit patterns. */
    size_t i = (intStr[0] == '-') ? 1u : 0u;
    if (intStr[i] == '\0') {
        return 1;
    }
    for (; intStr[i] != '\0'; i++) {
        if (intStr[i] < '0' || intStr[i] > '9') {
            return 1;
        }
    }
    errno = 0;
    int64_t value = strtoll(intStr, NULL, 10);
    if (errno == ERANGE || value < INT32_MIN || value > UINT32_MAX) {
        return 1;
    }
    uint32_t bits = (uint32_t)value;
    _Static_assert(sizeof(bits) == sizeof(*outNum), "SDV integer arguments require 32 bits");
    memcpy(outNum, &bits, sizeof(bits));

    return 0;
}

int ConvertString(char **str)
{
    if ((*str)[0] != '"') {
        return 1;
    }
    uint32_t back = strlen(*str) - 1;
    if ((*str)[back] != '"') {
        back--;
        if ((*str)[back] != '"') {
            return 1;
        }
    }
    (*str)[back] = '\0';
    (*str)++;

    return 0;
}

int IsValidHexChar(char c)
{
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
        return 0;
    }
    return 1;
}

int ConvertHex(const char *str, Hex *output)
{
    uint32_t len = strlen(str);
    if (len == 0) {
        output->x = NULL;
        output->len = 0;
        return 0;
    }
    // The length of a hex string must be a multiple of 2.
    if (len % 2 != 0) {
        return 1;
    }
    // Length of the hex string/2 = Length of the byte stream
    len = len / 2;
    output->x = (uint8_t *)malloc(len * sizeof(uint8_t));
    if (output->x == NULL) {
        return 1;
    }
    output->len = len;

    // Every 2 bytes in a group
    for (uint32_t i = 0; i < 2 * len; i += 2) {
        if ((IsValidHexChar(str[i]) == 1) || (IsValidHexChar(str[i + 1]) == 1)) {
            goto ERR;
        }
        // hex to int formulas: (Hex % 32 + 9) % 25 = int, hex
        output->x[i / 2] = (str[i] % 32 + 9) % 25 * 16 + (str[i + 1] % 32 + 9) % 25;
    }
    return 0;

ERR:
    free(output->x);
    output->len = 0;
    return 1;
}

void RecordFailure(const char *test, const char *filename)
{
    g_testResult.result = TEST_RESULT_FAILED;
    if (strlen(test) >= sizeof(g_testResult.test)) {
        Print("failure log failed: message too long\n");
    } else {
        strcpy(g_testResult.test, test);
    }
    if (strlen(filename) >= sizeof(g_testResult.filename)) {
        Print("failure log failed: filename too long\n");
    } else {
        strcpy(g_testResult.filename, filename);
    }
}

void SkipTest(const char *filename)
{
    g_testResult.result = TEST_RESULT_SKIPPED;
    if (strlen(filename) >= sizeof(g_testResult.filename)) {
        Print("failure log failed: filename too long\n");
    } else {
        strcpy(g_testResult.filename, filename);
    }
}
void PrintResult(bool showDetail, char *vectorName, uint64_t useTime)
{
    if (showDetail) {
        if (g_testResult.result == TEST_RESULT_SUCCEED) {
            Print("pass. use ms: %" PRIu64 "\n", useTime);
        } else if (g_testResult.result == TEST_RESULT_SKIPPED) {
            Print("skip\n");
        } else {
            Print("failed\n");
            Print("at: (%s) in %s\n", g_testResult.test, g_testResult.filename);
        }
    } else if (g_testResult.result == TEST_RESULT_FAILED) {
        Print("\nfailed at vector: %s\n", vectorName);
        Print("at: (%s) in %s\n", g_testResult.test, g_testResult.filename);
    }
}

void PrintLog(FILE *logFile)
{
    int ret;
    if (g_testResult.result == TEST_RESULT_SUCCEED) {
        ret = fprintf(logFile, "pass\n");
        if (ret < 0) {
            Print("write to log file failed\n");
        }
    } else if (g_testResult.result == TEST_RESULT_SKIPPED) {
        ret = fprintf(logFile, "skip\n");
        if (ret < 0) {
            Print("write to log file failed\n");
        }
    } else {
        ret = fprintf(logFile, "failed\n");
        if (ret < 0) {
            Print("write to log file failed\n");
        }
        ret = fprintf(logFile, "at: (%s) in in %s\n", g_testResult.test, g_testResult.filename);
        if (ret < 0) {
            Print("write to log file failed\n");
        }
    }
}

void PrintDiff(const uint8_t *str1, uint32_t size1, const uint8_t *str2, uint32_t size2)
{
    Print("\nCompare different:\nstr1: ");
    uint32_t i;
    for (i = 0; i < size1; i++) {
        Print("%02X ", str1[i]);
    }
    Print("\nstr2: ");
    for (i = 0; i < size2; i++) {
        Print("%02X ", str2[i]);
    }
    Print("\n");
}