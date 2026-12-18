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

#ifndef HS_MSG_DUMP_H
#define HS_MSG_DUMP_H

#include "hitls_build.h"
#include "hs_msg.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef HITLS_TLS_MSG_DUMP

#if !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define HS_MSG_DUMP_LOCAL __attribute__((visibility("hidden")))
#else
#define HS_MSG_DUMP_LOCAL
#endif

HS_MSG_DUMP_LOCAL void HS_DumpRecvMsg(const HS_Msg *msg);
HS_MSG_DUMP_LOCAL void HS_DumpSendRaw(HS_MsgType type, const uint8_t *data, uint32_t len);

#else

#define HS_DumpRecvMsg(msg) ((void)0)
#define HS_DumpSendRaw(type, data, len) ((void)0)

#endif /* HITLS_TLS_MSG_DUMP */

#ifdef __cplusplus
}
#endif

#endif /* HS_MSG_DUMP_H */
