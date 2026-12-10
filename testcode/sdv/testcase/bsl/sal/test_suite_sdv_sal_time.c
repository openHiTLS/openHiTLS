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

#include <unistd.h>
#include <sys/time.h>
#include <time.h>
#ifndef _WIN32
#include <sys/times.h>
#endif
#include "bsl_sal.h"
#include "sal_time.h"
#include "bsl_errno.h"

static int64_t TestBslSysTimeFunc(void)
{
    return (time_t)1;
}

static int64_t TestBslSysTimeFunc1(void)
{
    return time(NULL);
}

static void TestBslSysTimeInit(BSL_TIME *dateTime)
{
    dateTime->year = 1990;
    dateTime->month = 6;
    dateTime->day = 12;
    dateTime->hour = 10;
    dateTime->minute = 3;
    dateTime->microSec = 1;
    dateTime->millSec = 1;
}

#ifndef _WIN32
static void TestBslSysTimeAndTmCompare(BSL_TIME *dateTime, struct tm *tempTime)
{
    ASSERT_EQ(dateTime->year, tempTime->tm_year + 1900); /* 1900 is base year */
    ASSERT_EQ(dateTime->month, tempTime->tm_mon + 1U);
    ASSERT_EQ(dateTime->day, tempTime->tm_mday);
    ASSERT_EQ(dateTime->hour, tempTime->tm_hour);
    ASSERT_EQ(dateTime->minute, tempTime->tm_min);
    ASSERT_EQ(dateTime->second, tempTime->tm_sec);
EXIT:
    return;
}
#else
/*
 * UCRT64 provides no gmtime_r, and the Windows C runtime gmtime family rejects
 * times before 1970, which are exactly the vectors under test. The expected
 * civil dates below are derived independently from proleptic Gregorian day
 * arithmetic (they are not obtained from the function under test).
 */
typedef struct {
    int64_t utcTime;
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
} TestUtcDateVector;

static const TestUtcDateVector g_winUtcDateVectors[] = {
    {0, 1970, 1, 1, 0, 0, 0},
    {-1, 1969, 12, 31, 23, 59, 59},
    {2147483647LL, 2038, 1, 19, 3, 14, 7},  /* INT32_MAX */
    {2147483646LL, 2038, 1, 19, 3, 14, 6},  /* INT32_MAX - 1 */
    {2147483648LL, 2038, 1, 19, 3, 14, 8},  /* INT32_MAX + 1 */
    {2005949145599LL, 65535, 12, 31, 23, 59, 59}, /* BSL_UTCTIME_MAX */
};

static void TestBslUtcDateCompare(const BSL_TIME *dateTime, const TestUtcDateVector *expect)
{
    ASSERT_EQ(dateTime->year, expect->year);
    ASSERT_EQ(dateTime->month, expect->month);
    ASSERT_EQ(dateTime->day, expect->day);
    ASSERT_EQ(dateTime->hour, expect->hour);
    ASSERT_EQ(dateTime->minute, expect->minute);
    ASSERT_EQ(dateTime->second, expect->second);
EXIT:
    return;
}
#endif
/* END_HEADER */

/**
 * @test SDV_BSL_TIME_FUNC_REGISTER_TC001
 * @title Obtaining the current system time
 * @precon
 * @brief
 *    1. Registering System Time Hooks, obtain the Unix time. Expected result 1 is obtained.
 *    2. Unregistered system time hook, Obtain the Unix time. Expected result 2 is obtained.
 *    3. Unregister System Time Hook, Obtain the Unix time. Expected result 3 is obtained.
 * @expect
 *    1. The operation is successful, 0 is returned.
 *    2. The operation is successful, 0 is returned. The hook has not changed
 *    3. The operation is successful, a non-zero value is returned.
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_FUNC_REGISTER_TC001(void)
{
    /* 1.Registering System Time Hooks */
    BSL_SAL_SysTimeFuncReg(TestBslSysTimeFunc);
    ASSERT_EQ(BSL_SAL_CurrentSysTimeGet(), 1);

    /* 2.Unregistered system time hook */
    BSL_SAL_SysTimeFuncReg(NULL);
    ASSERT_EQ(BSL_SAL_CurrentSysTimeGet(), 1);

    BSL_SysTimeFuncUnReg();

    ASSERT_NE(BSL_SAL_CurrentSysTimeGet(), 1);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_SAL_TIME_CMP_TIME_API_TC001
 * @title Time comparison function test
 * @precon
 * @brief
 *    1. The existence time is invalid. Expected result 1 is obtained.
 *    2. The two dates are consistent. Expected result 2 is obtained.
 *    3. The first date is before the second date. Expected result 3 is obtained.
 *    4. The first date is after the second. Expected result 3 is obtained.
 * @expect
 *    1. Fail, return BSL_TIME_CMP_ERROR
 *    2. Success, return BSL_TIME_CMP_EQUAL
 *    3. Success, return BSL_TIME_DATE_BEFORE
 *    4. Success, return BSL_TIME_DATE_AFTER
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_TIME_CMP_TIME_API_TC001(void)
{
    int64_t diffSec;
    BSL_TIME dateA = {0};
    BSL_TIME dateB = {0};

    dateA.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateA.month = 1;
    dateA.day = 1;

    dateB.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateB.month = 1;
    dateB.day = 1;

    /* 1.The existence time is invalid */
    ASSERT_EQ(BSL_SAL_DateTimeCompare(NULL, &dateB, &diffSec), BSL_TIME_CMP_ERROR);

    /* 2.The two dates are consistent */
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&dateA, &dateB, &diffSec), BSL_TIME_CMP_EQUAL);
    ASSERT_EQ(diffSec, 0);

    /* 3.The first date is before the second date */
    dateB.second = 1;
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&dateA, &dateB, &diffSec), BSL_TIME_DATE_BEFORE);
    ASSERT_EQ(diffSec, -1);
    dateB.second = 0;

    /* 4.The first date is after the second */
    dateA.second = 1;
    ASSERT_EQ(BSL_SAL_DateTimeCompare(&dateA, &dateB, &diffSec), BSL_TIME_DATE_AFTER);
    ASSERT_EQ(diffSec, 1);
    dateA.second = 0;
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_SAL_TIME_CMP_TIME_API_TC002
 * @title Time comparison function test
 * @precon
 * @brief
 *    1. The existence time is invalid. Expected result 1 is obtained.
 *    2. The two dates are consistent. Expected result 2 is obtained.
 *    3. The first date is before the second date. Expected result 3 is obtained.
 *    4. The first date is after the second. Expected result 3 is obtained.
 * @expect
 *    1. Fail, return BSL_TIME_CMP_ERROR
 *    2. Success, return BSL_TIME_CMP_EQUAL
 *    3. Success, return BSL_TIME_DATE_BEFORE
 *    4. Success, return BSL_TIME_DATE_AFTER
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_TIME_CMP_TIME_API_TC002(void)
{
    BSL_TIME dateA = {0};
    BSL_TIME dateB = {0};

    dateA.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateA.month = 1;
    dateA.day = 1;
    dateA.millSec = 2;
    dateA.microSec = 3;

    dateB.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateB.month = 1;
    dateB.day = 1;
    dateB.millSec = 2;
    dateB.microSec = 3;

    /* 1.The existence time is invalid. */
    ASSERT_EQ(BSL_SAL_DateTimeCompareByUs(NULL, &dateB), BSL_TIME_CMP_ERROR);

    /* 2.The two dates are consistent. */
    ASSERT_EQ(BSL_SAL_DateTimeCompareByUs(&dateA, &dateB), BSL_TIME_CMP_EQUAL);

    /* 3.The first date is before the second date. */
    dateB.millSec = 1;
    ASSERT_EQ(BSL_SAL_DateTimeCompareByUs(&dateA, &dateB), BSL_TIME_DATE_AFTER);
    dateB.millSec = 2;

    /* 4.The first date is after the second */
    dateA.microSec = 1;
    ASSERT_EQ(BSL_SAL_DateTimeCompareByUs(&dateA, &dateB), BSL_TIME_DATE_BEFORE);
    dateA.microSec = 0;
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_SYSTIME_API_TC001
 * @title Obtaining the System Time
 * @precon
 * @brief
 *    1. Call BSL_SAL_SysTimeGet to transfer the NULL parameter. Expected result 1 is obtained.
 *    2. Call BSL_SAL_SysTimeGet to transfer the normal parameter. Expected result 2 is obtained.
 * @expect
 *    1. Return BSL_SAL_ERR_BAD_PARAM.
 *    2. The obtained time is the same as the expected value. Return BSL_SUCCESS.
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_SYSTIME_API_TC001(void)
{
    BSL_TIME systime;
    uint32_t ret;

    /* The time obtaining interface is registered as time. */
    BSL_SAL_SysTimeFuncReg(TestBslSysTimeFunc1);

    ret = BSL_SAL_SysTimeGet(NULL);
    ASSERT_EQ(ret, BSL_SAL_TIME_BAD_PARAM);

    ret = BSL_SAL_SysTimeGet(&systime);
    ASSERT_TRUE(ret == BSL_SUCCESS);

    /* Get the current time. */
    int64_t curtime = time(NULL);

    int64_t timestamp = 0;
    ret = BSL_SAL_DateToUtcTimeConvert(&systime, &timestamp);
    ASSERT_LT(abs((int)(curtime - timestamp)), 5);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_CONVERT_TIME_FUNC_TC001
 * @title UTC time conversion
 * @precon
 * @brief
 *    1. Call BSL_SAL_DateToUtcTimeConvert to transfer the NULL parameter. Expected result 1 is obtained.
 *    2. Call BSL_SAL_DateToUtcTimeConvert to transfer an exception parameter. Expected result 1 is obtained.
 *    3. Call BSL_SAL_DateToUtcTimeConvert to transfer normal parameters. Expected result 2 is obtained.
 * @expect
 *    1. Fail, return BSL_ERR
 *    2. Fail, return BSL_ERR
 *    3. Success, return BSL_SUCCESS
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_CONVERT_TIME_FUNC_TC001(void)
{
    int64_t utcTime;
    BSL_TIME dateTime = {0};

    /* 1.The input parameter dateTime or utcTime is empty. */
    ASSERT_TRUE(BSL_SAL_DateToUtcTimeConvert(NULL, &utcTime) == BSL_INTERNAL_EXCEPTION);
    ASSERT_TRUE(BSL_SAL_DateToUtcTimeConvert(&dateTime, NULL) == BSL_INTERNAL_EXCEPTION);

    /* 2.Failed to convert the time. */
    ASSERT_TRUE(BSL_SAL_DateToUtcTimeConvert(&dateTime, &utcTime) != BSL_SUCCESS);
    TestErrClear();

    /* 3.Time conversion succeeded. */
    dateTime.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateTime.month = 1;
    dateTime.day = 1;
    dateTime.hour = 0;
    dateTime.minute = 0;
    dateTime.second = 0;
    ASSERT_TRUE(BSL_SAL_DateToUtcTimeConvert(&dateTime, &utcTime) == (uint32_t)BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_SAL_CONVERT_TIME_API_TC002
 * @title Converting BslSysTime to BslUnixTime
 * @precon
 * @brief
 *    1. The value of utcTime is 0. Expected result 1 is obtained.
 *    2. The value of utcTime is a negative number. Expected result 2 is obtained.
 *    3. The value of utcTime is INT32_MAX - 1. Expected result 3 is obtained.
 *    4. The value of utcTime is INT32_MAX. Expected result 4 is obtained.
 *    5. The value of utcTime is INT32_MAX + 1. Expected result 5 is obtained.
 *    6. The value of utcTime is BSL_UTCTIME_MAX. Expected result 6 is obtained.
 *    7. The value of sysTime is NULL. Expected result 7 is obtained.
 *    8. The value of utcTime is greater than BSL_UTCTIME_MAX. Expected result 8 is obtained.
 *    9. The value of utcTime is -86400. Expected result 9 is obtained.
 *    10. The value of utcTime is the UTC time of 1900-01-01 00:00:00. Expected result 10 is obtained.
 *    11. The value of utcTime is the UTC time of 0000-01-01 00:00:00. Expected result 11 is obtained.
 *    12. The value of utcTime is the UTC time of -0001-01-01 00:00:00. Expected result 12 is obtained.
 * @expect
 *    1. Success, return BSL_SUCCESS
 *    2. Success, return BSL_SUCCESS
 *    3. Success, return BSL_SUCCESS
 *    4. Success, return BSL_SUCCESS
 *    5. Success, return BSL_SUCCESS
 *    6. Success, return BSL_SUCCESS
 *    7. Failed, return BSL_SAL_TIME_BAD_PARAM
 *    8. Failed, return BSL_SAL_TIME_BAD_PARAM
 *    9. Success, return BSL_SUCCESS, and date is 1969-12-31 00:00:00.
 *    10. Success, return BSL_SUCCESS, and date is 1900-01-01 00:00:00.
 *    11. Success, return BSL_SUCCESS, and date is 0000-01-01 00:00:00.
 *    12. Failed, return BSL_SAL_TIME_BAD_PARAM.
 */
/* BEGIN_CASE */
void SDV_BSL_SAL_CONVERT_TIME_API_TC001(void)
{
    int64_t utcTime;
    BSL_TIME dateTime = {0};

#ifdef _WIN32
    /* 1 to 6: every vector is compared with an independently derived civil date. */
    for (size_t i = 0; i < sizeof(g_winUtcDateVectors) / sizeof(g_winUtcDateVectors[0]); i++) {
        const TestUtcDateVector *expect = &g_winUtcDateVectors[i];
        utcTime = expect->utcTime;
        ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
        TestBslUtcDateCompare(&dateTime, expect);
    }
#else
    struct tm tempTime;

    utcTime = 0;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);

    utcTime = -1;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);

    utcTime = INT32_MAX;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);

    utcTime = INT32_MAX - 1;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);

    utcTime = (int64_t)INT32_MAX + 1;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);

    utcTime = BSL_UTCTIME_MAX;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_TRUE(gmtime_r((const time_t *)&utcTime, &tempTime) != NULL);
    TestBslSysTimeAndTmCompare(&dateTime, &tempTime);
#endif

    ASSERT_EQ(BSL_SAL_UtcTimeToDateConvert(0, NULL), BSL_SAL_TIME_BAD_PARAM);

    utcTime = BSL_UTCTIME_MAX + 1;
    ASSERT_EQ(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime), BSL_SAL_TIME_BAD_PARAM);

    utcTime = -BSL_TIME_SECS_PER_DAY;
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_EQ(dateTime.year, 1969);
    ASSERT_EQ(dateTime.month, 12);
    ASSERT_EQ(dateTime.day, 31);
    ASSERT_EQ(dateTime.hour, 0);
    ASSERT_EQ(dateTime.minute, 0);
    ASSERT_EQ(dateTime.second, 0);

    utcTime = -2208988800LL; /* 1900-01-01 00:00:00 */
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_EQ(dateTime.year, 1900);
    ASSERT_EQ(dateTime.month, 1);
    ASSERT_EQ(dateTime.day, 1);
    ASSERT_EQ(dateTime.hour, 0);
    ASSERT_EQ(dateTime.minute, 0);
    ASSERT_EQ(dateTime.second, 0);

    utcTime = -62167219200LL; /* 0000-01-01 00:00:00, tm_year = -1900 -> year = 0 */
    ASSERT_TRUE(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime) == BSL_SUCCESS);
    ASSERT_EQ(dateTime.year, 0);
    ASSERT_EQ(dateTime.month, 1);
    ASSERT_EQ(dateTime.day, 1);
    ASSERT_EQ(dateTime.hour, 0);
    ASSERT_EQ(dateTime.minute, 0);
    ASSERT_EQ(dateTime.second, 0);

    /* 365 days before 0000-01-01 00:00:00, i.e. -0001-12-31 00:00:00 in the
     * proleptic calendar (0000 is a leap year, so that year has 366 days).
     * The year is negative, which the BSL_TIME year field cannot represent. */
    utcTime = -62198755200LL;
    ASSERT_EQ(BSL_SAL_UtcTimeToDateConvert(utcTime, &dateTime), BSL_SAL_TIME_BAD_PARAM);

    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_FUNC_DATETIME_CHECK_TC001
 * @title BSL_DateTimeCheck the test of the year
 * @precon nan
 * @brief
 *    1.Year illegal (<1970). Expected result 1 is obtained.
 *    2.Year legal (1990). Expected result 2 is obtained.
 * @expect
 *    1.Return false
 *    2.Return true
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_DATETIME_CHECK_FUNC_TC001(void)
{
    bool ret;
    BSL_TIME dateTime = {0};

    TestBslSysTimeInit(&dateTime);

    /* 1.Year illegal (<1970) */
    dateTime.year = 1969;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 2.Year legal (=1970) */
    dateTime.year = 1970;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_FUNC_DATETIME_CHECK_TC002
 * @title   BSL_DateTimeCheck the test of the month
 * @precon nan
 * @brief
 *    1.Month illegal (== 0 or > 12). Expected result 1 is obtained.
 *    2.Month legal (== 1 or == 12). Expected result 2 is obtained.
 * @expect
 *    1.Return false
 *    2.Return true
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_DATETIME_CHECK_FUNC_TC002(void)
{
    bool ret;
    BSL_TIME dateTime = {0};

    TestBslSysTimeInit(&dateTime);

    /* 1.Month illegal (== 0 or > 12) */
    dateTime.month = 0;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);
    dateTime.month = 13;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 2.Month legal (== 1 or == 12) */
    dateTime.month = 1;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);
    dateTime.month = 12;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_FUNC_DATETIME_CHECK_TC003
 * @title   BSL_DateTimeCheck the test of the day
 * @precon
 * @brief
 *    1.Day illegal (== 0). Expected result 1 is obtained.
 *    2.Day legal (== 1). Expected result 2 is obtained.
 *    3.Day illegal (More than 28 days in February). Expected result 3 is obtained.
 *    4.Day legal (February equals 28 days). Expected result 4 is obtained.
 *    5.Day illegal (More than 31 days in January). Expected result 5 is obtained.
 *    6.Day legal (January equals 31 days). Expected result 6 is obtained.
 *    7.Day illegal (More than 30 in April). Expected result 7 is obtained.
 *    8.Day legal (April equals 30 days). Expected result 8 is obtained.
 *    9.Day illegal (Leap year February greater than 29 days). Expected result 9 is obtained.
 *    10.Day legal (Leap year February equals 29 days). Expected result 10 is obtained.
 * @expect
 *    1.Return false
 *    2.Return true
 *    3.Return false
 *    4.Return true
 *    5.Return false
 *    6.Return true
 *    7.Return false
 *    8.Return true
 *    9.Return false
 *    10.Return true
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_DATETIME_CHECK_FUNC_TC003(void)
{
    bool ret;
    BSL_TIME dateTime = {0};

    TestBslSysTimeInit(&dateTime);

    /* 1.Day illegal (== 0) */
    dateTime.day = 0;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 2.Day legal (== 1) */
    dateTime.day = 1;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 3.Day illegal (More than 28 days in February) */
    dateTime.month = 2;
    dateTime.day = 29;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 4.Day legal (February equals 28 days) */
    dateTime.month = 2;
    dateTime.day = 28;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 5.Day illegal (More than 31 days in January) */
    dateTime.month = 1;
    dateTime.day = 32;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 6.Day legal (January equals 31 days) */
    dateTime.month = 1;
    dateTime.day = 31;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 7.Day illegal (More than 30 days in April) */
    dateTime.month = 4;
    dateTime.day = 31;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 8.Day legal (April equals 30 days) */
    dateTime.month = 4;
    dateTime.day = 30;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 9.Day illegal (Leap year February greater than 29) */
    dateTime.year = 2020;
    dateTime.month = 2;
    dateTime.day = 30;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 10.Day legal (Leap year February equals 29) */
    dateTime.year = 2020;
    dateTime.month = 2;
    dateTime.day = 29;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_FUNC_DATETIME_CHECK_TC004
 * @title BSL_DateTimeCheck hour minute second test
 * @precon nan
 * @brief
 *    1. hour is illegal ( > 23). Expected result 1 is obtained.
 *    2. hour is legal ( == 23). Expected result 2 is obtained.
 *    3. minute is illegal ( > 59). Expected result 3 is obtained.
 *    4. minute is legal ( == 59). Expected result 4 is obtained.
 *    5. second is illegal( > 59). Expected result 5 is obtained.
 *    6. second is legal ( == 59). Expected result 6 is obtained.
 *    7. millisecond is illegal ( > 999). Expected result 7 is obtained.
 *    8. millisecond is legal ( == 999). Expected result 8 is obtained.
 * @expect
 *    1. Return false
 *    2. Return true
 *    3. Return false
 *    4. Return true
 *    5. Return false
 *    6. Return true
 *    7. Return false
 *    8. Return true
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_DATETIME_CHECK_FUNC_TC004(void)
{
    bool ret;
    BSL_TIME dateTime = {0};

    TestBslSysTimeInit(&dateTime);

    /* 1.hour is illegal ( > 23) */
    dateTime.hour = 24;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 2.hour is legal ( == 23) */
    dateTime.hour = 23;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 3.minute is illegal ( > 59) */
    dateTime.minute = 60;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 4.minute is legal ( == 59) */
    dateTime.minute = 59;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 5.second is illegal ( > 59) */
    dateTime.second = 60;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 6.second is legal ( == 59) */
    dateTime.second = 59;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);

    /* 7.millisecond is illegal ( > 999) */
    dateTime.millSec = 1000;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, false);

    /* 8.millisecond is legal ( == 999) */
    dateTime.millSec = 59;
    ret = BSL_DateTimeCheck(&dateTime);
    ASSERT_EQ(ret, true);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_FUNC_TICK_TC001
 * @title Test of functions related to the number of ticks in the system
 * @precon
 * @brief
 *    1. Call BSL_SAL_Tick to obtain the number of ticks that the system has experienced since startup.
 *       Expected result 1 is obtained.
 *    2. Call BSL_SAL_TicksPerSec to obtain the number of system ticks per second. Expected result 2 is obtained.
 * @expect
 *    1. Succeeded in obtaining the number of ticks that have been experienced since the system is started.
 *    2. Succeeded in obtaining the number of system ticks per second.
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_FUNC_TICK_TC001(void)
{
    long res = BSL_SAL_Tick();
    ASSERT_TRUE(res != 0);
    res = BSL_SAL_TicksPerSec();
#ifdef _WIN32
    ASSERT_EQ(res, 1000L); /* GetTickCount64 reports milliseconds. */
#else
    ASSERT_EQ(res, sysconf(_SC_CLK_TCK));
#endif
    BSL_SAL_Sleep(1);
EXIT:
    return;
}
/* END_CASE */

/**
 * @test SDV_BSL_TIME_ADD_TIME_TC001
 * @title   Time comparison function test.
 * @tprecon
 * @brief    1.Adding succeeded.
 *           2.The two dates are consistent.
 *           3.One of them is empty. Adding failed.
 * @texpect  1.Sucessful, return BSL_SUCCESS
 *           2.Sucessful, return BSL_TIME_CMP_EQUAL
 *           3.Fail, return BSL_ERR
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_ADD_TIME_TC001(void)
{
    BSL_TIME dateA = {0};
    BSL_TIME dateB = {0};
    BSL_TIME dateC = {0};

    dateA.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateA.month = 1;
    dateA.day = 1;
    dateA.millSec = 1;

    dateB.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateB.month = 2;
    dateB.day = 1;
    dateB.millSec = 2;

    dateC.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    dateC.month = 1;
    dateC.day = 1;
    dateC.millSec = 3;

    /* Dates add up */
    ASSERT_TRUE(BSL_DateTimeAddUs(&dateA, &dateC, 0) == BSL_SUCCESS);

    /* 2.Comparison of two dates */
    ASSERT_NE(BSL_SAL_DateTimeCompareByUs(&dateA, &dateB), BSL_TIME_CMP_EQUAL);
    ASSERT_EQ(BSL_SAL_DateTimeCompareByUs(&dateA, &dateC), BSL_TIME_CMP_EQUAL);

    /* Exceptions */
    ASSERT_TRUE(BSL_DateTimeAddUs(&dateA, NULL, 0) == BSL_INTERNAL_EXCEPTION);
EXIT:
    return;
}
/* END_CASE */

/* The Linux, Darwin and Windows SAL time backends all convert UTC values to and
 * from civil dates with the proleptic Gregorian calendar, so this case, which
 * only uses the platform-independent date arithmetic, applies to each of them. */
#if defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN) || defined(HITLS_BSL_SAL_WINDOWS)
#define TEST_SAL_TIME_HAS_DATE_ARITH
#endif

/**
 * @test SDV_BSL_TIME_ADD_DAY_SECOND_TC001
 * @title   Test of BSL_DateTimeAddDaySecond.
 * @precon
 * @brief    1.Add day/second with positive offsets succeeds.
 *           2.Add day/second with negative offsets succeeds even when dateR == dateA.
 *           3.Overflow parameters trigger error handling.
 *           4.Add negative offsets across the Unix epoch succeeds.
 *           5.Invalid input pointer fails.
 * @expect   1.Succeed, return BSL_SUCCESS and keep sub-second fields.
 *           2.Succeed, return BSL_SUCCESS and keep sub-second fields.
 *           3.Fail, return BSL_INTERNAL_EXCEPTION.
 *           4.Succeed, return BSL_SUCCESS and convert to 1969-12-31.
 *           5.Fail, return BSL_INTERNAL_EXCEPTION.
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_ADD_DAY_SECOND_TC001(void)
{
#ifdef TEST_SAL_TIME_HAS_DATE_ARITH
    BSL_TIME base = {0};
    BSL_TIME result = {0};
    BSL_TIME inPlace;

    base.year = 2020;
    base.month = 1;
    base.day = 15;
    base.hour = 10;
    base.minute = 20;
    base.second = 30;
    base.millSec = 123;
    base.microSec = 456;

    inPlace = base;

    /* 1.Add positive offsets. */
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&result, &base, 2000, 30), BSL_SUCCESS);
    ASSERT_EQ(result.year, 2025);
    ASSERT_EQ(result.month, 7);
    ASSERT_EQ(result.day, 7);
    ASSERT_EQ(result.hour, 10);
    ASSERT_EQ(result.minute, 21);
    ASSERT_EQ(result.second, 0);
    ASSERT_EQ(result.millSec, base.millSec);
    ASSERT_EQ(result.microSec, base.microSec);

    /* 2.Add negative offsets and operate in-place. */
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&inPlace, &inPlace, -730, -90), BSL_SUCCESS);
    ASSERT_EQ(inPlace.year, 2018);
    ASSERT_EQ(inPlace.month, 1);
    ASSERT_EQ(inPlace.day, 15);
    ASSERT_EQ(inPlace.hour, 10);
    ASSERT_EQ(inPlace.minute, 19);
    ASSERT_EQ(inPlace.second, 0);
    ASSERT_EQ(inPlace.millSec, base.millSec);
    ASSERT_EQ(inPlace.microSec, base.microSec);

    /* 3.Overflow guard */
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&result, &base, 1, INT64_MAX), BSL_INTERNAL_EXCEPTION);
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&result, &base, -1, INT64_MIN), BSL_INTERNAL_EXCEPTION);
    int64_t utcBase = 0;
    ASSERT_EQ(BSL_SAL_DateToUtcTimeConvert(&base, &utcBase), BSL_SUCCESS);
    int64_t overflowSecond = INT64_MAX - utcBase;
    overflowSecond += 1;
    ASSERT_TRUE(overflowSecond > 0);
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&result, &base, 0, overflowSecond), BSL_INTERNAL_EXCEPTION);

    BSL_TIME epoch = {0};
    epoch.year = BSL_TIME_SYSTEM_EPOCH_YEAR;
    epoch.month = BSL_MONTH_JAN;
    epoch.day = 1;
    ASSERT_EQ(BSL_DateTimeAddDaySecond(&result, &epoch, -1, 0), BSL_SUCCESS);
    ASSERT_EQ(result.year, 1969);
    ASSERT_EQ(result.month, BSL_MONTH_DEC);
    ASSERT_EQ(result.day, 31);
    ASSERT_EQ(result.hour, 0);
    ASSERT_EQ(result.minute, 0);
    ASSERT_EQ(result.second, 0);

    /* 5.Invalid parameter */
    ASSERT_EQ(BSL_DateTimeAddDaySecond(NULL, &base, 0, 0), BSL_INTERNAL_EXCEPTION);
    ASSERT_TRUE(TestIsErrStackEmpty());

EXIT:
    return;
#else
    SKIP_TEST();
#endif
}
/* END_CASE */

static uint64_t TestTimeGetNSec(void)
{
    return 0x1122334455667788;
}

/* The Linux, Darwin and Windows SAL backends read a monotonic nanosecond clock. */
#if defined(HITLS_BSL_SAL_LINUX) || defined(HITLS_BSL_SAL_DARWIN) || defined(HITLS_BSL_SAL_WINDOWS)
#define TEST_SAL_TIME_HAS_NSEC
#endif

/**
 * @test   SDV_BSL_TIME_GET_NSEC_FUNC_TC001
 * @title  Test of BSL_SAL_TIME_GetNSec.
 * @precon nan
 */
/* BEGIN_CASE */
void SDV_BSL_TIME_GET_NSEC_FUNC_TC001(void)
{
#ifdef TEST_SAL_TIME_HAS_NSEC
    ASSERT_TRUE(BSL_SAL_TIME_GetNSec() > 0);
#else
    ASSERT_EQ(BSL_SAL_TIME_GetNSec(), 0);
#endif

    ASSERT_EQ(BSL_SAL_CallBack_Ctrl(BSL_SAL_TIME_GET_TIME_IN_NS, TestTimeGetNSec), BSL_SUCCESS);
    ASSERT_EQ(BSL_SAL_TIME_GetNSec(), TestTimeGetNSec());
    ASSERT_EQ(BSL_SAL_CallBack_Ctrl(BSL_SAL_TIME_GET_TIME_IN_NS, NULL), BSL_SUCCESS);
    ASSERT_TRUE(TestIsErrStackEmpty());
EXIT:
    return;
}
/* END_CASE */
