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
#if defined(HITLS_BSL_SAL_WINDOWS) && defined(HITLS_BSL_SAL_TIME)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdio.h>
#include <time.h>
#include "bsl_sal.h"
#include "sal_time.h"
#include "bsl_errno.h"
#include "sal_timeimpl.h"

/* Offset between the FILETIME epoch (1601-01-01) and the Unix epoch (1970-01-01) in 100 ns units. */
#define WIN_EPOCH_TO_UNIX_EPOCH_100NS 116444736000000000ULL
#define WIN_100NS_PER_SEC             10000000ULL
#define WIN_100NS_PER_MS              10000ULL
#define WIN_100NS_PER_US              10ULL
#define WIN_MS_PER_SEC                1000ULL
#define WIN_NS_PER_SEC                1000000000ULL
#define WIN_SLEEP_MAX_MS              0xFFFFFFFEUL /* 0xFFFFFFFF is INFINITE */

/* Proleptic Gregorian calendar: days of a 400-year cycle and the day number of
 * 0000-03-01 relative to the Unix epoch. */
#define WIN_DAYS_PER_400_YEARS       146097
#define WIN_DAYS_PER_100_YEARS       36524
#define WIN_DAYS_PER_4_YEARS         1460
#define WIN_DAYS_0000_03_01_TO_EPOCH 719468
#define WIN_ASCTIME_LEN              26 /* "Sun Jan  1 00:00:00 1970\n" and the terminator */

int64_t SAL_TIME_GetSysTime(void)
{
    return (int64_t)time(NULL);
}

uint32_t TIME_DateToStrConvert(const BSL_TIME *dateTime, char *timeStr, size_t len)
{
    /* Same text as asctime_r in the POSIX backend, which leaves the day of the week at its
     * zero value. asctime_s is avoided: it aborts the process on out-of-range fields. */
    static const char *monthName[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    if (len < WIN_ASCTIME_LEN || dateTime->month < 1 || dateTime->month > 12) {
        return BSL_INTERNAL_EXCEPTION;
    }
    int ret = snprintf(timeStr, len, "Sun %s %2u %02u:%02u:%02u %u\n", monthName[dateTime->month - 1],
                       (unsigned int)dateTime->day, (unsigned int)dateTime->hour, (unsigned int)dateTime->minute,
                       (unsigned int)dateTime->second, (unsigned int)dateTime->year);
    return (ret > 0 && (size_t)ret < len) ? BSL_SUCCESS : BSL_INTERNAL_EXCEPTION;
}

int32_t SAL_TIME_SysTimeGet(BSL_TIME *sysTime)
{
    FILETIME fileTime;
    ULARGE_INTEGER fileTime64;
    GetSystemTimeAsFileTime(&fileTime);
    fileTime64.LowPart = fileTime.dwLowDateTime;
    fileTime64.HighPart = fileTime.dwHighDateTime;
    if (fileTime64.QuadPart < WIN_EPOCH_TO_UNIX_EPOCH_100NS) {
        return BSL_SAL_TIME_SYS_ERROR;
    }
    uint64_t unixTime100Ns = fileTime64.QuadPart - WIN_EPOCH_TO_UNIX_EPOCH_100NS;

    int32_t ret = BSL_SAL_UtcTimeToDateConvert((int64_t)(unixTime100Ns / WIN_100NS_PER_SEC), sysTime);
    if (ret == BSL_SUCCESS) {
        uint64_t rem100Ns = unixTime100Ns % WIN_100NS_PER_SEC;
        sysTime->millSec = (uint16_t)(rem100Ns / WIN_100NS_PER_MS);
        sysTime->microSec = (uint16_t)((rem100Ns / WIN_100NS_PER_US) % WIN_MS_PER_SEC);
    }

    return ret;
}

int32_t SAL_TIME_UtcTimeToDateConvert(int64_t utcTime, BSL_TIME *sysTime)
{
    /* The gmtime family of the Windows C runtime rejects times before 1970, which are
     * valid here, so the civil date is computed directly. */
    int64_t days = utcTime / BSL_TIME_SECS_PER_DAY;
    int64_t secOfDay = utcTime % BSL_TIME_SECS_PER_DAY;
    if (secOfDay < 0) {
        secOfDay += BSL_TIME_SECS_PER_DAY;
        days--;
    }

    /* Count from 0000-03-01 so that the leap day is the last day of a (shifted) year. */
    int64_t shifted = days + WIN_DAYS_0000_03_01_TO_EPOCH;
    int64_t era = ((shifted >= 0) ? shifted : shifted - (WIN_DAYS_PER_400_YEARS - 1)) / WIN_DAYS_PER_400_YEARS;
    uint32_t dayOfEra = (uint32_t)(shifted - era * WIN_DAYS_PER_400_YEARS);
    uint32_t yearOfEra = (dayOfEra - dayOfEra / WIN_DAYS_PER_4_YEARS + dayOfEra / WIN_DAYS_PER_100_YEARS -
                          dayOfEra / (WIN_DAYS_PER_400_YEARS - 1)) /
                         BSL_TIME_DAY_PER_NONLEAP_YEAR;
    uint32_t dayOfYear = dayOfEra - (BSL_TIME_DAY_PER_NONLEAP_YEAR * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
    uint32_t shiftedMonth = (5 * dayOfYear + 2) / 153; /* 0 is March, 11 is February */
    uint32_t day = dayOfYear - (153 * shiftedMonth + 2) / 5 + 1;
    uint32_t month = (shiftedMonth < 10) ? shiftedMonth + 3 : shiftedMonth - 9;
    int64_t year = (int64_t)yearOfEra + era * 400 + ((month <= 2) ? 1 : 0);
    if (year < 0 || year > UINT16_MAX) {
        return BSL_SAL_TIME_BAD_PARAM;
    }

    sysTime->year = (uint16_t)year;
    sysTime->month = (uint8_t)month;
    sysTime->day = (uint8_t)day;
    sysTime->hour = (uint8_t)(secOfDay / 3600);
    sysTime->minute = (uint8_t)((secOfDay % 3600) / 60);
    sysTime->second = (uint8_t)(secOfDay % 60);
    sysTime->millSec = 0U;
    sysTime->microSec = 0U;
    return BSL_SUCCESS;
}

void SAL_TIME_Sleep(uint32_t time)
{
    /* Sleep takes milliseconds in a DWORD: split long waits so the product cannot wrap. */
    uint64_t leftMs = (uint64_t)time * WIN_MS_PER_SEC;
    while (leftMs > 0) {
        DWORD chunk = (leftMs > WIN_SLEEP_MAX_MS) ? WIN_SLEEP_MAX_MS : (DWORD)leftMs;
        Sleep(chunk);
        leftMs -= chunk;
    }
}

long SAL_TIME_Tick(void)
{
    /* Milliseconds since boot; long is 32 bits on Windows, so the value wraps like any tick counter. */
    return (long)(GetTickCount64() & 0x7FFFFFFFULL);
}

long SAL_TIME_TicksPerSec(void)
{
    return (long)WIN_MS_PER_SEC;
}

// Get time in nanoseconds.
uint64_t SAL_TIME_GetNSec(void)
{
    LARGE_INTEGER frequency;
    LARGE_INTEGER counter;
    /* Neither call fails on Windows XP or later. */
    (void)QueryPerformanceFrequency(&frequency);
    (void)QueryPerformanceCounter(&counter);
    uint64_t freq = (uint64_t)frequency.QuadPart;
    uint64_t ticks = (uint64_t)counter.QuadPart;
    /* Split the conversion so that ticks * 1e9 cannot overflow. */
    return (ticks / freq) * WIN_NS_PER_SEC + (ticks % freq) * WIN_NS_PER_SEC / freq;
}
#endif
