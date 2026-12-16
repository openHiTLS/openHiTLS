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

/*
 * MTC TLS 1.3 three-way adaptive server.
 *
 * ONE server, THREE certificate sets loaded at once. The certificate sent is chosen
 * PER CONNECTION purely from the client's ClientHello — specifically the trust_anchors
 * extension it advertises:
 *
 *   - client sends NO trust_anchors                         -> plain X.509 cert
 *   - client sends trust_anchors NOT matching a landmark    -> standalone MTC cert
 *   - client sends trust_anchors matching the server's      -> landmark-relative MTC cert
 *     configured landmark range
 *
 * Usage:
 *   mtc_tls13_adaptive_server [--port N] [--no-x509] [--status-page]
 *                             [--accept-once | --max-conns N]
 *                             [--standalone FILE] [--landmark-cert FILE] [--key FILE]
 *                             [--x509-cert FILE] [--x509-key FILE]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#if defined(__has_include)
#if __has_include("hitls_build.h")
#include "hitls_build.h"
#endif
#endif
#include "bsl_sal.h"
#include "bsl_types.h"
#include "crypt_eal_init.h"
#include "hitls_error.h"
#include "hitls_config.h"
#include "hitls.h"
#include "hitls_cert_init.h"
#include "hitls_cert.h"
#include "hitls_cert_type.h"
#include "hitls_crypt_init.h"
#include "hitls_crypt_type.h"
#include "hitls_debug.h"

#define LISTEN_BACKLOG       16
#define DEMO_CH_CAP          8192u
#define STATUS_PAGE_BODY_CAP 81920u
#define STATUS_PAGE_HDR_CAP  256u
#define TLS_REC_TYPE_HS      22
#define TLS_HS_CLIENT_HELLO  1u

static volatile sig_atomic_t g_stop = 0;

static void HandleStopSignal(int sig)
{
    (void)sig;
    g_stop = 1;
}

typedef struct {
    uint16_t port;
    bool loadX509;
    bool statusPage;
    uint32_t maxConns; /* 0 = unlimited */
    const char *standaloneCert;
    const char *landmarkCert;
    const char *mtcKey;
    const char *x509Cert;
    const char *x509Key;
} Opts;

/* Per-connection ClientHello capture used ONLY when --status-page is explicitly enabled. */
typedef struct {
    uint8_t buf[DEMO_CH_CAP];
    uint32_t len;
} MtcClientHelloCapture;

#ifdef HITLS_TLS_FEATURE_INDICATOR
static void AdaptiveStatusPageMsgCb(int32_t writePoint, int32_t tlsVersion, int32_t contentType,
    const void *msg, uint32_t msgLen, HITLS_Ctx *ctx, void *arg)
{
    (void)tlsVersion;
    (void)ctx;
    if (writePoint != 0 || contentType != TLS_REC_TYPE_HS || msg == NULL || msgLen < 1u || arg == NULL) {
        return;
    }
    const uint8_t *bytes = (const uint8_t *)msg;
    if (bytes[0] != TLS_HS_CLIENT_HELLO) {
        return;
    }
    MtcClientHelloCapture *capture = (MtcClientHelloCapture *)arg;
    uint32_t copyLen = (msgLen < DEMO_CH_CAP) ? msgLen : DEMO_CH_CAP;
    (void)memcpy(capture->buf, bytes, copyLen);
    capture->len = copyLen;
}
#endif

/* ── MTC demo status page ─────────────────────────────────────────────
 * Rendered per connection: the lane matching the negotiated certificate
 * mode (X.509 / standalone MTC / landmark MTC) lights up. Self-contained:
 * inline CSS, data: favicon, no external resources (the demo server is
 * single-connection, so every extra request would occupy the accept loop).
 * i18n: markup carries the English copy; a tail <script> holds the en/zh
 * dictionary and swaps text client-side (default en, persisted choice). */
static const char g_mtcPageHead[] =
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    "<link rel=\"icon\" href=\"data:,\">"
    "<title>Merkle Tree Certificates Adaptive Demo · openHiTLS</title><style>"
    ":root{--bg:#0e1420;--surface:#151f2e;--line:#243449;--ink:#d8e2ee;--mut:#7e90a8;"
    "--x509:#e0b35c;--sa:#4fd1a5;--lm:#5fa8ec;"
    "--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    "*{margin:0;padding:0;box-sizing:border-box}html{-webkit-text-size-adjust:100%}"
    "body{background:var(--bg);color:var(--ink);"
    "font:16px/1.7 system-ui,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;"
    "background-image:radial-gradient(1100px 500px at 70% -10%,#18263a 0%,transparent 60%)}"
    ".wrap{max-width:880px;margin:0 auto;padding:56px 24px 72px;position:relative}"
    ".eyebrow{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;"
    "letter-spacing:.22em;color:var(--mut);text-transform:uppercase;margin-bottom:14px}"
    ".eyebrow a{color:var(--mut);text-decoration:none;border-bottom:1px dotted var(--mut)}"
    "h1{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
    "font-size:clamp(26px,4.6vw,40px);font-weight:600;letter-spacing:-.01em;line-height:1.25;"
    "text-align:center}"
    ".sub{color:var(--mut);margin:10px auto 0;max-width:56ch;text-align:center}"
    ".flow{margin:46px 0 8px}.ch{display:flex;justify-content:center}"
    ".ch-node{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;"
    "color:var(--ink);border:1px solid var(--line);background:var(--surface);border-radius:999px;"
    "padding:7px 22px;letter-spacing:.08em}"
    ".rails{height:36px;display:grid;grid-template-columns:1fr 1fr 1fr;max-width:760px;"
    "margin:0 auto;position:relative}"
    ".rails::before{content:\"\";position:absolute;left:16.66%;right:16.66%;top:14px;height:1px;"
    "background:var(--line)}"
    ".rail{position:relative}"
    ".rail::before{content:\"\";position:absolute;left:50%;top:14px;bottom:-1px;width:1px;"
    "background:var(--line)}"
    ".rail.mid::before{top:0}"
    ".rail.lit::before{background:var(--lane-c);box-shadow:0 0 8px var(--lane-c)}"
    ".lanes{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px;max-width:760px;margin:0 auto}"
    ".lane{--lane-c:var(--mut);border:1px solid var(--line);border-radius:10px;"
    "background:var(--surface);padding:18px 16px 16px;position:relative;opacity:.55}"
    ".lane.active{opacity:1;border-color:var(--lane-c);"
    "box-shadow:0 0 0 1px var(--lane-c),0 0 30px -6px var(--lane-c);animation:land .6s ease-out}"
    "@keyframes land{from{box-shadow:0 0 0 1px var(--lane-c),0 0 0 transparent;opacity:.4}}"
    ".lane.x509{--lane-c:var(--x509)}.lane.sa{--lane-c:var(--sa)}.lane.lm{--lane-c:var(--lm)}"
    /* try-it side card: NOT part of the cert-path flow. On wide screens it is
     * absolutely positioned against .wrap, floating to the right of the lanes;
     * on narrow screens it falls back to a normal block after the lanes.
     * Dashed border + no glow + smaller type mark it as meta info. */
    ".try-card{border:1px dashed var(--line);border-radius:10px;padding:14px 14px 12px;"
    "background:rgba(21,31,46,.5);font-size:12.5px;line-height:1.55;width:260px;margin:18px auto 0}"
    ".try-card .tt{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
    "font-size:11px;letter-spacing:.16em;color:var(--sa);"
    "margin-bottom:8px}"
    ".try-card ol{list-style:none;counter-reset:st;margin:0;padding:0}"
    ".try-card li{counter-increment:st;position:relative;padding:0 0 10px 26px;color:var(--mut)}"
    ".try-card li:last-child{padding-bottom:0}"
    ".try-card li::before{content:counter(st);position:absolute;left:0;top:1px;width:17px;"
    "height:17px;border:1px solid var(--line);border-radius:50%;background:var(--surface);"
    "color:var(--sa);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
    "font-size:10px;font-weight:700;display:flex;align-items:center;justify-content:center}"
    ".try-card b{color:var(--ink);font-weight:600}"
    ".try-card code{display:block;margin-top:3px;padding:3px 7px;background:var(--bg);"
    "border:1px solid var(--line);border-radius:5px;font-family:ui-monospace,SFMono-Regular,"
    "Menlo,Consolas,monospace;font-size:11px;color:var(--sa);word-break:break-all;"
    "user-select:all;cursor:text}"
    /* wide screens: float the card just outside .wrap's right edge so it never
     * overlaps the lanes, vertically aligned with the lane row. Breakpoint
     * 1280px = .wrap 880 + card 260 + side gaps. */
    "@media (min-width:1280px){.try-card{position:absolute;left:100%;top:368px;"
    "margin:0 0 0 14px}}"
    ".lane .tag{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;"
    "letter-spacing:.14em;color:var(--lane-c);text-transform:uppercase}"
    ".lane h2{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:17px;"
    "font-weight:600;margin:6px 0 8px}"
    ".lane p{font-size:13px;color:var(--mut);line-height:1.6}"
    ".hit{display:none;position:absolute;top:-11px;right:12px;background:var(--lane-c);"
    "color:#0b1119;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;"
    "font-weight:700;letter-spacing:.1em;border-radius:999px;padding:2px 10px}"
    ".lane.active .hit{display:inline-block}"
    ".info{margin-top:42px;border:1px solid var(--line);border-radius:10px;overflow:hidden}"
    ".info dl{display:grid;grid-template-columns:max-content 1fr}"
    ".info dt,.info dd{padding:11px 18px;border-top:1px solid var(--line);font-size:14px}"
    ".info dt{color:var(--mut);background:var(--surface);"
    "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    ".info dd{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    ".info dt:first-of-type,.info dd:first-of-type{border-top:0}"
    ".info .mode{color:var(--mode-c,var(--ink));font-weight:700}"
    "section{margin-top:52px}"
    "section>h3{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;"
    "letter-spacing:.2em;text-transform:uppercase;color:var(--mut);margin-bottom:14px;"
    "display:flex;align-items:center;gap:12px}"
    "section>h3::after{content:\"\";flex:1;height:1px;background:var(--line)}"
    ".prose{max-width:64ch;color:#b9c7d8}.prose a{color:var(--sa)}"
    "table.anchors{width:100%;border-collapse:collapse;margin-top:14px;font-size:13px}"
    "table.anchors th,table.anchors td{padding:9px 12px;border-top:1px solid var(--line);"
    "text-align:left;vertical-align:top}"
    "table.anchors thead th{color:var(--mut);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
    "font-weight:600;font-size:11px;letter-spacing:.06em;text-transform:uppercase}"
    "table.anchors td{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    "table.anchors td.oid{color:var(--mut);white-space:nowrap}"
    "table.anchors tbody tr:first-child td{border-top:0}"
    ".info dd.wr,table.anchors td.wr{word-break:break-all}"
    ".ext-hl td{background:rgba(79,209,165,.07)}"
    ".ext-hl td:nth-child(2){color:var(--sa);font-weight:700}"
    ".brand-logo{position:fixed;top:16px;left:16px;z-index:10;display:flex;align-items:center;text-decoration:none;cursor:pointer;"
    "opacity:.92}.brand-logo svg{display:block;width:128px;height:auto}"
    "footer.contact{margin-top:64px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap;"
    "color:var(--mut);font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    "footer.contact a{color:var(--sa);text-decoration:none}"
    "footer.contact a:hover{text-decoration:underline}"
    "footer.contact .sep{color:var(--line)}"
    "footer.contact .ct{color:var(--mut);margin-right:2px}"
    ".lang-switch{position:fixed;top:16px;right:16px;z-index:10;display:flex;"
    "border:1px solid var(--line);border-radius:999px;background:rgba(21,31,46,.85);"
    "backdrop-filter:blur(6px);overflow:hidden;"
    "font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    ".lang-switch button{appearance:none;border:0;background:transparent;color:var(--mut);"
    "font:inherit;font-size:12px;letter-spacing:.08em;padding:6px 14px;cursor:pointer}"
    ".lang-switch button.active{background:var(--surface);color:var(--ink);font-weight:700}"
    ".lang-switch button:not(.active):hover{color:var(--ink)}"
    /* fallback-negotiation explainer: sequence diagram */
    ".seqbox{overflow-x:auto;border:1px solid var(--line);border-radius:12px;"
    "background:var(--surface);margin-top:14px}"
    ".seq{min-width:660px;position:relative;padding:22px 0 30px}"
    ".actors{display:flex;justify-content:space-between;padding:0 6%}"
    ".actor{font-family:var(--mono);font-size:13px;letter-spacing:.08em;"
    "border:1px solid var(--line);background:var(--bg);border-radius:999px;"
    "padding:7px 22px;position:relative;z-index:2}"
    ".actor small{display:block;font-size:10px;color:var(--mut);letter-spacing:.05em;"
    "text-align:center}"
    ".seq .rail-l,.seq .rail-r{position:absolute;top:56px;bottom:22px;width:1px;z-index:0;"
    "background:linear-gradient(var(--line) 60%,transparent 0) top/1px 8px repeat-y}"
    ".seq .rail-l{left:calc(6% + 52px)}.seq .rail-r{right:calc(6% + 52px)}"
    ".msgs{position:relative;z-index:1;display:flex;flex-direction:column;gap:26px;"
    "margin-top:30px;padding:0 calc(6% + 52px)}"
    ".msg{position:relative;padding-bottom:14px}"
    ".msg .lbl{font-family:var(--mono);font-size:13px;text-align:center;padding:0 30px 5px}"
    ".msg .lbl b{font-weight:600;color:var(--ink)}"
    ".msg .lbl span{color:var(--mut);font-size:12px}"
    ".msg .arrow{position:absolute;left:0;right:0;bottom:8px;height:1px;background:var(--ac,#54677f);z-index:2}"
    ".msg .arrow::after{content:\"\";position:absolute;top:-5px;width:9px;height:11px;"
    "background:var(--ac,#54677f);z-index:2}"
    ".msg.to-s .arrow::after{right:0;clip-path:polygon(0 0,100% 50%,0 100%)}"
    ".msg.to-c .arrow::after{left:0;clip-path:polygon(100% 0,0 50%,100% 100%)}"
    ".msg.hl{--ac:var(--sa)}.msg.hl .lbl b{color:var(--sa)}"
    ".note{align-self:flex-end;max-width:430px;margin-right:32px;border:1px solid var(--line);"
    "border-left:3px solid var(--sa);border-radius:8px;background:var(--bg);padding:12px 16px}"
    ".note .nt{font-family:var(--mono);font-size:11px;letter-spacing:.14em;"
    "text-transform:uppercase;color:var(--sa);margin-bottom:6px}"
    ".note ol,.note ul{list-style:none;font-size:13px;color:var(--mut);margin:0;padding:0}"
    ".note li{padding:3px 0;line-height:1.5}"
    ".note li::before{content:\"→ \";font-family:var(--mono);color:var(--mut);margin-right:4px}"
    ".note li b{font-family:var(--mono);font-weight:600}"
    ".note li.a b{color:var(--lm)}.note li.b b{color:var(--sa)}.note li.c b{color:var(--x509)}"
    ".chips{display:flex;justify-content:center;gap:8px;flex-wrap:wrap;padding:4px 30px 8px}"
    ".chip{font-family:var(--mono);font-size:11px;letter-spacing:.04em;border:1px solid var(--c);"
    "color:var(--c);border-radius:999px;padding:2px 12px;background:var(--bg)}"
    ".chip.lm{--c:var(--lm)}.chip.sa{--c:var(--sa)}.chip.x509{--c:var(--x509)}"
    ".rtt{font-family:var(--mono);font-size:12px;color:var(--mut);text-align:center;"
    "letter-spacing:.08em;padding-top:6px}.rtt b{color:var(--sa)}"
    /* fallback-negotiation explainer: decision tree */
    ".secnote{font-size:12.5px;color:var(--mut);margin:0 0 16px;font-family:var(--mono)}"
    ".tree{overflow-x:auto;padding-bottom:8px;scrollbar-width:thin;scrollbar-color:var(--line) transparent}"
    ".tree::-webkit-scrollbar{height:6px}"
    ".tree::-webkit-scrollbar-track{background:transparent}"
    ".tree::-webkit-scrollbar-thumb{background:var(--line);border-radius:3px}"
    ".tree::-webkit-scrollbar-thumb:hover{background:var(--mut)}"
    ".treenote{font-size:12.5px;color:var(--mut);margin:18px 0 0;font-family:var(--mono);max-width:760px}"
    ".tree-in{min-width:720px;display:flex;flex-direction:column;align-items:center}"
    ".q{font-family:var(--mono);font-size:12.5px;border:1px solid var(--line);"
    "background:var(--surface);border-radius:10px;padding:8px 16px;text-align:center;"
    "position:relative;z-index:1;max-width:280px}"
    ".q code{color:var(--sa);font-family:inherit}"
    ".q small{display:block;font-size:11px;color:var(--mut);font-weight:400}"
    ".split{display:flex;width:100%;position:relative;gap:16px;margin-top:20px}"
    ".split::after{content:\"\";position:absolute;top:-20px;left:50%;width:1px;height:20px;"
    "background:var(--line);transform:translateX(-50%)}"
    ".split.skew>.branch:first-child{flex:2}"
    ".split.skew>.branch:last-child{flex:1}"
    ".branch{flex:1;display:flex;flex-direction:column;align-items:center;position:relative;"
    "padding-top:26px}"
    ".branch::before{content:\"\";position:absolute;top:0;left:50%;width:1px;height:26px;"
    "background:var(--line);transform:translateX(-50%)}"
    ".split>.branch::after{content:\"\";position:absolute;top:0;height:1px;background:var(--line)}"
    ".split>.branch:first-child::after{left:50%;right:-8px}"
    ".split>.branch:last-child::after{left:-8px;right:50%}"
    ".branch .yn{font-family:var(--mono);font-size:11px;letter-spacing:.12em;"
    "color:var(--mut);text-transform:uppercase;position:absolute;top:8px;left:calc(50% + 8px)}"
    ".leaf{--c:var(--mut);font-family:var(--mono);font-size:12.5px;font-weight:600;color:var(--c);"
    "border:1px solid var(--c);border-radius:10px;padding:10px 14px;background:var(--surface);"
    "box-shadow:0 0 22px -8px var(--c);text-align:center;width:auto;max-width:220px;min-width:180px}"
    ".leaf small{display:block;font-weight:400;font-size:11px;color:var(--mut);"
    "letter-spacing:.02em;margin:2px auto 0}"
    ".leaf.lm{--c:var(--lm)}.leaf.sa{--c:var(--sa)}.leaf.x509{--c:var(--x509)}"
    "@media (max-width:640px){.lanes,.rails{grid-template-columns:1fr}.rails{display:none}"
    ".try-card{width:100%;max-width:340px}"
    ".wrap{padding-top:64px}}"
    "@media (prefers-reduced-motion:reduce){.lane.active{animation:none}}"
    "</style></head><body>"
    "<a class=\"brand-logo\" href=\"https://www.trustasia.com/index-en\" target=\"_blank\" rel=\"noopener\" aria-label=\"TrustAsia\"><svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 135 30\"><path d=\"M28,28.1 C28.4,27.8 28.6,27.5 28.7,26.9 C29.5,23.1 29.9,19 29.9,15 C29.9,10.9 29.5,7 28.7,3.1 C28.6,2.6 28.4,2.2 28,1.8 C27.7,1.5 27.3,1.3 26.8,1.2 C23,0.4 19,7.6e-15 15,7.6e-15 C10.9,7.6e-15 6.9,0.4 3.1,1.2 C2.6,1.3 2.2,1.6 1.9,1.9 C1.6,2.2 1.3,2.6 1.2,3.1 C0.4,7 -1.9e-15,11 -1.9e-15,15 C-1.9e-15,19.1 0.4,23.1 1.2,26.9 C1.3,27.4 1.5,27.8 1.9,28.2 C2.2,28.5 2.5,28.7 3.1,28.8 C6.9,29.6 10.9,30 14.9,30 C19,30 23,29.6 26.8,28.8 C27.3,28.7 27.7,28.5 28,28.1 Z\" fill=\"#C6272A\"/><path d=\"M8.4,4.1 C8.6,4.1 8.9,4.3 9,4.6 C9.1,5.7 9.3,8.3 9.4,8.6 C9.4,9.2 9.4,9.9 9.4,10.5 C9.4,10.8 9.4,11.2 9.5,11.5 C9.5,12.1 9.5,12.7 9.5,13.2 C9.5,13.6 9.5,14 9.5,14.3 C9.4,14.9 9.4,15.4 9.4,16 C9.3,16.2 9.3,16.6 9.3,16.6 C9,19.6 8.6,22.5 7.8,25.3 C7.7,25.9 7.2,25.9 7.1,25.9 L7.1,25.9 L4.5,25.9 C4.3,25.9 3.9,25.7 4,25.3 C4.6,23.2 5.1,20.6 5.5,17.9 C5.5,17.3 5.8,15.3 6,13.5 C6,13.2 6.1,11.3 6.1,10.8 C6.1,10.5 6.1,10.2 6.1,9.9 C6.2,9.1 6.2,8.3 6.2,7.5 C6.2,7.3 6,7 5.6,7 L5.6,7 L5.1,7 C4.8,7 4.6,6.8 4.5,6.5 L4.5,6.5 L4.3,4.9 C4.2,4.6 4.2,4.4 4.3,4.3 C4.5,4.1 4.5,4.1 4.9,4.1 L4.9,4.1 Z M11,16.7 L23.4,16.7 C23.7,16.7 23.9,17 23.9,17.2 C24.4,20.6 25.2,23.2 26,25.2 C26.1,25.5 25.8,25.9 25.4,25.9 L25.4,25.9 L22.6,25.9 C22.4,25.9 22.1,25.8 22,25.4 C21.5,23.9 21.1,21.5 20.8,19.5 C20.8,19.1 20.5,18.9 20.2,18.9 L20.2,18.9 L13.8,18.9 C13.5,18.9 13.3,19.2 13.2,19.4 C13.2,19.5 13.1,21.1 13.1,21.1 C13,21.4 13.2,21.7 13.6,21.7 L13.6,21.7 L19.3,21.7 C19.8,21.7 20.1,22 20.2,22.4 L20.2,22.4 L20.4,23.6 C20.4,23.8 20.2,24.3 19.8,24.3 L19.8,24.3 L10.1,24.3 C9.7,24.3 9.4,23.9 9.5,23.5 C9.8,22.1 10.3,18.6 10.4,17.2 C10.4,17 10.6,16.7 11,16.7 L11,16.7 Z M23.1,12.9 C23.4,12.9 23.6,13.2 23.6,13.4 C23.6,13.9 23.6,14.5 23.7,14.9 C23.7,15.1 23.5,15.4 23.2,15.4 L23.2,15.4 L11,15.4 L11,15.4 C10.8,15.4 10.6,15.2 10.6,14.9 C10.6,14.9 10.6,14.6 10.6,14.3 L10.6,14 C10.6,13.7 10.6,13.4 10.6,13.3 C10.6,13.2 10.8,12.9 11,12.9 L11,12.9 Z M23.1,9.2 C23.3,9.2 23.6,9.4 23.6,9.7 C23.6,10.2 23.6,10.9 23.6,11.3 C23.6,11.5 23.4,11.7 23.2,11.7 L23.2,11.7 L11,11.7 C10.8,11.7 10.6,11.5 10.6,11.4 C10.6,11.3 10.6,10.9 10.6,10.4 L10.6,10.1 C10.6,9.9 10.6,9.7 10.6,9.6 C10.6,9.4 10.7,9.2 10.9,9.2 L10.9,9.2 Z M23.4,4 L23.5,4 C23.7,4.1 24,4.3 23.9,4.6 C23.9,5.4 23.8,6.4 23.8,7.2 C23.8,7.5 23.5,7.9 23,7.9 L23,7.9 L10.9,7.9 C10.6,7.9 10.5,7.7 10.5,7.6 C10.5,7.2 10.4,6.5 10.3,6 C10.3,5.8 10.5,5.5 10.8,5.5 L10.8,5.5 L19.9,5.5 C20.1,5.5 20.2,5.3 20.2,5.2 L20.2,5.2 L20.3,4.4 C20.3,4.3 20.4,4 20.7,4 L20.7,4 L23.4,4 Z\" fill=\"#FFFFFF\"/><path d=\"M74.7,1.5 L74.7,1.5 C74.7,2.1 74.7,2.6 74.7,3.2 L74.8,3.6 L77.3,3.6 L77.3,4.6 L74.8,4.6 C74.8,5 74.9,6.5 75,9 C75.4,8.2 75.8,7.4 76.1,6.5 L76.2,6 L76.2,5.9 L77.1,6.4 L77.1,6.5 C76.6,7.9 76,9.3 75.3,10.4 C75.4,10.9 75.5,11.2 75.6,11.5 C75.9,11.9 76.1,12 76.1,12 C76.2,11.9 76.3,11.8 76.3,11.7 C76.4,11.4 76.4,10.9 76.5,10.3 L76.5,10 L76.5,9.9 L76.5,10 C76.8,10.1 77,10.1 77.1,10.2 L77.3,10.3 L77.4,10.3 L77.4,10.3 C77.2,11.3 77.2,11.8 77.1,12.1 C77,12.8 76.7,13.1 76.3,13.2 C75.7,13.2 75.2,12.8 74.8,12 C74.7,11.8 74.6,11.7 74.6,11.4 C74.1,12 73.6,12.5 73.1,12.9 L72.8,13.2 L72.8,13.2 L72.7,13.2 C72.6,13 72.5,12.8 72.3,12.7 L72.2,12.5 L72.1,12.4 L72.2,12.4 C73,11.8 73.7,11 74.3,10.2 C74.1,9.2 74,7.4 73.9,5 L73.8,4.6 L71.2,4.6 L71.2,6.3 L73.3,6.3 L73.3,6.4 C73.3,8.1 73.3,9.3 73.3,10 C73.3,10.5 73.1,11 72.9,11.2 C72.7,11.4 72.4,11.5 72,11.5 L71.9,11.5 L71.2,11.5 L71.2,11.5 C71.1,11.1 71.1,10.8 71,10.6 L71,10.6 L71,10.5 L70.9,10.9 C70.8,11.7 70.5,12.5 70.1,13.1 L69.9,13.3 L69.9,13.4 L69.8,13.3 C69.7,13.1 69.5,13 69.4,12.8 L69.2,12.7 L69.2,12.6 L69.2,12.6 C69.3,12.6 69.3,12.5 69.3,12.5 L69.4,12.4 L67.3,12.4 L67.3,13.1 L66.5,13.1 L66.5,8.7 L69.6,8.7 L69.6,12 C70.1,11.2 70.3,9.9 70.4,8.4 L70.4,8 L70.4,3.6 L73.9,3.6 L73.8,2.6 L73.8,2.6 L73.8,1.5 L73.8,1.5 L74.7,1.5 Z M91.6,8.9 L91.6,13.3 L90.7,13.3 L90.7,12.6 L86.1,12.6 L86.1,13.3 L85.2,13.3 L85.2,8.9 L91.6,8.9 Z M83.7,1.5 L84.6,1.7 L84.6,1.8 C84.3,2.7 84,3.5 83.7,4.3 L83.5,4.8 L83.5,13.3 L82.6,13.3 L82.6,6.7 C82.4,7.1 82.1,7.5 81.9,7.9 L81.6,8.3 L81.6,8.3 L81.5,8.3 C81.4,8 81.4,7.8 81.3,7.6 L81.2,7.3 L81.2,7.3 L81.2,7.2 C82.2,5.7 82.9,3.9 83.5,2.1 L83.7,1.5 L83.7,1.5 Z M56,1.7 L56,5.5 C56,7.7 55.9,9.3 55.6,10.2 C55.3,11.2 54.8,12.1 54,13 L53.7,13.3 L53.7,13.3 L53.7,13.3 C53.5,13.1 53.4,12.9 53.2,12.8 L53,12.5 L53,12.5 L53,12.5 C53.8,11.7 54.4,10.7 54.7,9.7 C54.9,8.9 55.1,7.7 55.1,5.9 L55.1,5.6 L55.1,5.6 L55.1,1.7 L56,1.7 Z M61.5,1.7 L61.5,13.2 L60.6,13.2 L60.6,1.7 L61.5,1.7 Z M52.1,8.1 L52.2,8.2 C52.4,8.2 52.6,8.3 52.7,8.4 L53,8.5 L53.1,8.5 L53.1,8.6 C52.8,9.7 52.5,11 52.2,12.3 L52,13.1 L52,13.2 L51,12.8 L51.1,12.8 C51.4,11.5 51.7,10.2 52,8.9 L52.1,8.2 L52.1,8.1 Z M46.5,2.2 L46.5,3.2 L43.2,3.2 L43.2,5.2 L46.1,5.2 L46.1,9.4 L43.2,9.4 L43.2,11.8 L46.8,11.8 L46.8,12.7 L35.7,12.7 L35.7,11.8 L39.3,11.8 L39.3,9.4 L36.4,9.4 L36.4,5.2 L39.3,5.2 L39.3,3.1 L36,3.1 L36,2.2 L46.5,2.2 Z M58.8,2.2 L58.8,12.5 L57.9,12.5 L57.9,2.2 L58.8,2.2 Z M42.2,3.2 L40.2,3.2 L40.2,6.1 L37.4,6.1 L37.4,8.5 L40.2,8.5 L40.2,11.8 L42.3,11.8 L42.3,8.5 L45.1,8.5 L45.1,6.1 L42.2,6.1 L42.2,3.2 Z M90.7,9.8 L86.1,9.8 L86.1,11.7 L90.7,11.7 L90.7,9.8 Z M68.7,9.6 L67.3,9.6 L67.3,11.5 L68.7,11.5 L68.7,9.6 Z M72.5,7.3 L71.2,7.3 L71.2,8.3 C71.2,9 71.2,9.6 71.1,10.2 L71.1,10.5 L71.1,10.5 C71.4,10.5 71.7,10.6 71.8,10.6 C72,10.6 72.2,10.5 72.3,10.4 C72.4,10.3 72.4,10.1 72.4,9.8 C72.5,8.9 72.5,8 72.5,7.3 Z M54,4.9 L54.9,5.1 L54.9,5.2 C54.6,6.2 54.4,7 54.1,7.8 L54,8.2 L54,8.2 L53.9,8.2 C53.8,8.1 53.6,8.1 53.4,8 L53.2,7.9 L53.1,7.9 L53.2,7.8 C53.5,7.1 53.7,6.3 53.9,5.4 L54,4.9 L54,4.9 Z M59.6,5 L59.6,5.1 C59.8,5.7 60,6.4 60.2,7.2 L60.4,7.7 L60.4,7.8 L59.6,8.1 L59.6,8 C59.4,7.3 59.2,6.6 59,6 L58.9,5.3 L58.8,5.3 L59.6,5 Z M56.8,4.9 L56.9,5 C57.1,5.7 57.4,6.4 57.6,7.2 L57.7,7.7 L57.7,7.7 L56.9,8 L56.9,7.9 C56.7,7.2 56.5,6.5 56.3,5.8 L56.1,5.2 L56.1,5.2 L56.8,4.9 Z M91.8,6.9 L91.8,7.9 L85,7.9 L85,6.9 L91.8,6.9 Z M69.7,6.9 L69.7,7.8 L66.4,7.8 L66.4,6.9 L69.7,6.9 Z M51.3,4.7 L51.4,4.7 C51.8,5.1 52.3,5.4 52.7,5.8 L53.2,6.2 L53.2,6.2 L53.2,6.2 C53.1,6.4 53,6.5 52.9,6.6 C52.8,6.7 52.7,6.8 52.6,6.9 L52.6,7 L52.6,7 L52.5,7 C52,6.5 51.6,6.1 51.1,5.7 L50.8,5.4 L50.8,5.4 L51.3,4.7 Z M96.7,1.9 C97.8,1.9 98.7,2.8 98.7,4 C98.7,5.2 97.8,6.1 96.7,6.1 C95.6,6.1 94.7,5.2 94.7,4 C94.7,2.8 95.6,1.9 96.7,1.9 Z M96.7,2 C95.7,2 94.8,2.9 94.8,4 C94.8,5.1 95.7,6 96.7,6 C97.8,6 98.6,5.1 98.6,4 C98.6,2.9 97.8,2 96.7,2 Z M69.7,5 L69.7,5.9 L66.4,5.9 L66.4,5 L69.7,5 Z M91.8,5 L91.8,5.9 L85,5.9 L85,5 L91.8,5 Z M96.6,2.7 C96.9,2.7 97.1,2.8 97.3,2.9 C97.4,3 97.5,3.2 97.5,3.4 C97.5,3.7 97.3,3.9 97.1,4 L97,4.1 C97.2,4.1 97.3,4.3 97.4,4.6 L97.4,4.8 C97.5,5.1 97.5,5.2 97.6,5.3 L97.2,5.3 C97.2,5.2 97.2,5 97.1,4.7 C97,4.3 96.9,4.2 96.6,4.2 L96.3,4.2 L96.3,5.3 L96,5.3 L96,2.8 C96.2,2.7 96.4,2.7 96.6,2.7 Z M51.9,1.7 L51.9,1.7 C52.4,2.1 52.8,2.5 53.3,2.9 L53.7,3.3 L53.8,3.4 L53.7,3.4 C53.6,3.6 53.5,3.7 53.3,3.9 L53.2,4 L53.1,4.2 L53,4.1 C52.4,3.5 51.9,3 51.4,2.5 L51.3,2.4 L51.3,2.4 L51.9,1.7 Z M67.9,1.4 L67.9,1.4 C68.1,1.8 68.3,2.2 68.5,2.5 L68.7,2.9 L68.7,2.9 L68.3,3.2 L70.1,3.2 L70.1,4.1 L66,4.1 L66,3.2 L67.7,3.2 C67.5,2.9 67.4,2.6 67.2,2.3 L67,1.9 L67,1.9 L67.9,1.4 Z M88.2,1.4 L88.2,1.5 C88.4,1.7 88.6,2 88.7,2.3 L89,2.8 L89,2.9 L88.7,3.1 L92.4,3.1 L92.4,4 L84.4,4 L84.4,3.1 L88.1,3.1 C87.9,2.8 87.8,2.6 87.6,2.3 L87.4,1.9 L87.4,1.9 L88.2,1.4 Z M96.6,3 C96.5,3 96.4,3 96.3,3 L96.3,3.9 L96.6,3.9 C97,3.9 97.2,3.7 97.2,3.4 C97.2,3.1 97,3 96.6,3 Z M75.5,1.5 L75.5,1.6 C75.9,1.9 76.4,2.3 76.8,2.8 L76.9,2.8 L76.3,3.5 L76.2,3.5 C75.9,3.1 75.6,2.8 75.3,2.5 L75,2.2 L75,2.2 L75.5,1.5 Z\" fill=\"#FFFFFF\"/><path d=\"M122.9,15.7 L122.9,28.4 L119.5,28.4 L119.5,15.7 L122.9,15.7 Z M78.1,15.8 C78.8,15.8 79.6,15.9 80.3,16.1 C81,16.3 81.6,16.4 82,16.7 L82,19.7 C81.1,18.9 79.2,18.3 78.1,18.3 C77.5,18.3 77.1,18.4 76.7,18.6 C76.1,18.9 75.9,19.6 76.4,20 C76.5,20.2 77,20.3 77.6,20.4 C77.9,20.5 78.3,20.6 78.7,20.7 C79.1,20.8 79.5,20.9 79.9,21 C80.8,21.2 81.4,21.6 81.8,22.2 C82.3,22.7 82.5,23.4 82.5,24.3 C82.5,25.5 82,26.5 81.1,27.3 C80.1,28 78.7,28.4 77.1,28.4 C76.1,28.4 75.3,28.3 74.5,28.1 C73.7,27.9 73.1,27.7 72.7,27.4 L72.7,24.3 C74.1,25.1 75.5,25.9 77.1,25.9 C77.8,25.9 78.3,25.8 78.6,25.6 C79.1,25.3 79.3,24.6 78.8,24.2 C78.6,24.1 78.2,24 77.7,23.9 C77.5,23.8 77.1,23.7 76.7,23.7 C76.3,23.6 75.9,23.5 75.5,23.4 C74.5,23.1 73.8,22.7 73.4,22.1 C72.9,21.5 72.7,20.7 72.7,19.8 C72.7,18.7 73.1,17.7 74.1,17 C75.1,16.2 76.4,15.8 78.1,15.8 Z M113.4,15.8 C114.2,15.8 115,15.9 115.7,16.1 C116.4,16.3 117,16.4 117.4,16.7 L117.4,19.7 C116.5,18.9 114.6,18.3 113.4,18.3 C112.9,18.3 112.5,18.4 112.1,18.6 C111.5,18.9 111.3,19.6 111.8,20 C111.9,20.2 112.3,20.3 113,20.4 C113.3,20.5 113.7,20.6 114.1,20.7 C114.5,20.8 114.9,20.9 115.3,21 C116.2,21.2 116.8,21.6 117.3,22.2 C117.7,22.7 117.9,23.4 117.9,24.3 C117.9,25.5 117.4,26.5 116.4,27.3 C115.5,28 114.1,28.4 112.4,28.4 C111.5,28.4 110.6,28.3 109.9,28.1 C109.1,27.9 108.5,27.7 108,27.4 L108,24.3 C109.4,25.1 110.8,25.9 112.5,25.9 C113.1,25.9 113.6,25.8 114,25.6 C114.4,25.3 114.6,24.6 114.1,24.2 C114,24.1 113.6,24 113.1,23.9 C112.8,23.8 112.5,23.7 112,23.7 C111.6,23.6 111.2,23.5 110.9,23.4 C109.9,23.1 109.2,22.7 108.8,22.1 C108.3,21.5 108.1,20.7 108.1,19.8 C108.1,18.7 108.5,17.7 109.5,17 C110.5,16.2 111.8,15.8 113.4,15.8 Z M107.6,11 L108.3,12.2 L104.1,18.8 L107.2,28.4 L103.5,28.4 C103,26.9 102.1,23.9 101.7,22.6 L101.7,22.6 L99.3,26.4 L94.1,20.4 L92.9,20.6 L94.5,18.9 L95.6,19.5 L97.9,12.5 L102.1,12.5 L103.2,16.1 L100.7,19.3 L99.9,16.6 C99.3,18.5 98.9,19.9 98.5,21.2 L98.5,21.2 L99.3,21.6 L107.6,11 Z M94.8,22 L97.4,25 C97.1,26 96.8,27 96.4,28.4 L96.4,28.4 L92.7,28.4 L94.8,22 Z M133.8,16.8 C134.6,17.5 135,18.5 135,19.9 L135,28.1 C131.7,26.1 128.2,30.2 125.5,27.4 C124.8,26.7 124.5,25.7 124.5,24.7 C124.5,23.8 124.6,23.1 125,22.5 C125.3,22 125.8,21.5 126.4,21.2 C127.1,20.9 127.8,20.7 128.8,20.5 C129.4,20.4 130,20.4 130.6,20.3 L130.6,22.6 C130.5,22.6 130.3,22.6 130.1,22.7 C129.6,22.7 129.2,22.8 128.9,22.9 C128.6,23 128.4,23.2 128.2,23.5 C128,23.7 127.9,24 127.9,24.4 C127.9,24.6 127.9,24.8 127.9,25 C128,25.2 128.1,25.3 128.2,25.5 C128.4,25.6 128.5,25.7 128.7,25.8 C128.9,25.9 129.2,25.9 129.7,25.9 C130,25.9 130.3,25.8 130.7,25.6 C131.1,25.5 131.4,25.2 131.6,25 L131.6,20.4 L131.6,20.4 C131.8,17.3 126.9,18.4 125.4,19.2 L125.4,16.4 C127.7,15.7 131.9,15.2 133.8,16.8 Z M46.3,15.9 L46.3,19 L42.8,19 L42.8,28.3 L39.2,28.3 L39.2,19 L35.7,19 L35.7,15.9 L46.3,15.9 Z M94.2,15.9 L94.2,19 L90.7,19 L90.7,28.3 L87.1,28.3 L87.1,19 L83.7,19 L83.7,15.9 L94.2,15.9 Z M53.6,16 C54.4,16 55.1,16 55.7,16.1 C56.2,16.2 56.8,16.4 57.2,16.7 C57.8,16.9 58.1,17.3 58.4,17.7 C58.7,18.2 58.9,18.7 58.9,19.4 C58.9,20.3 58.6,21 58.2,21.6 C57.7,22.1 57.1,22.6 56.2,23 L60.7,28.2 L56.5,28.2 L52.9,23.7 L51.3,23.7 L51.3,28.2 L47.9,28.2 L47.9,16 L53.6,16 Z M71.1,16 L71.1,28 L71.1,28 C67.9,26.5 63.6,29.7 61.4,27.2 C60.8,26.4 60.5,25.3 60.5,23.8 L60.5,16 L63.9,16 L63.9,22 C63.9,22.5 63.9,23.1 63.9,23.5 C64,23.9 64.1,24.2 64.2,24.5 C64.3,24.7 64.5,24.9 64.7,25 C65,25.2 65.3,25.2 65.7,25.2 C66,25.2 66.4,25.2 66.7,25 C67.1,24.9 67.4,24.7 67.7,24.5 L67.7,16 L71.1,16 Z M52.8,18.2 L51.3,18.2 L51.3,21.5 L52.3,21.5 C52.9,21.5 53.4,21.5 53.7,21.4 C54.1,21.4 54.4,21.3 54.6,21.1 C54.9,21 55,20.8 55.2,20.6 C55.3,20.3 55.3,20.1 55.3,19.7 C55.3,19.4 55.2,19.2 55.1,18.9 C55,18.7 54.7,18.6 54.4,18.4 C54.2,18.3 53.9,18.3 53.6,18.3 C53.4,18.2 53.1,18.2 52.8,18.2 Z\" fill=\"#FFFFFF\"/></svg></a>"
    "<nav class=\"lang-switch\" aria-label=\"Language\">"
    "<button type=\"button\" data-lang=\"en\" class=\"active\">EN</button>"
    "<button type=\"button\" data-lang=\"zh\">中文</button></nav>"
    "<div class=\"wrap\">"
    "<h1 data-i18n=\"h1\">Merkle Tree Certificates<br>Adaptive Certificate Demo</h1>"
    "<p class=\"sub\" data-i18n=\"sub\">One server holds three certificate types at the "
    "same time. On every handshake it reads the trust_anchors extension in the ClientHello "
    "and picks which one to send on the fly — your connection just took the path "
    "highlighted below.</p>";

/* Dynamic flow diagram: %s slots are " lit"/"" for rails and " active"/"" for lanes. */
static const char g_mtcPageFlowFmt[] =
    "<div class=\"flow\">"
    "<div class=\"ch\"><span class=\"ch-node\">ClientHello · trust_anchors?</span></div>"
    "<div class=\"rails\">"
    "<div class=\"rail%s\" style=\"--lane-c:var(--lm)\"></div>"
    "<div class=\"rail mid%s\" style=\"--lane-c:var(--sa)\"></div>"
    "<div class=\"rail%s\" style=\"--lane-c:var(--x509)\"></div></div>"
    "<div class=\"lanes\">"
    "<div class=\"lane lm%s\"><span class=\"hit\" data-i18n=\"hit\">THIS CONNECTION</span>"
    "<span class=\"tag\">Path A</span><h2>Landmark-Relative MTC</h2>"
    "<p data-i18n=\"laneLm\">Matched a landmark ID or landmark group usable for this "
    "certificate. Sends a landmark-relative MTC without cosignatures — usually the "
    "smallest total size.</p></div>"
    "<div class=\"lane sa%s\"><span class=\"hit\" data-i18n=\"hit\">THIS CONNECTION</span>"
    "<span class=\"tag\">Path B</span><h2>Standalone MTC</h2>"
    "<p data-i18n=\"laneSa\">Matched this MTC CA's CA ID or group, but no usable "
    "landmark-relative MTC. Sends a standalone MTC carrying an inclusion proof and "
    "enough cosignatures.</p></div>"
    "<div class=\"lane x509%s\"><span class=\"hit\" data-i18n=\"hit\">THIS CONNECTION</span>"
    "<span class=\"tag\">Path C</span><h2>X.509</h2>"
    "<p data-i18n=\"laneX509\">No acceptable MTC trust anchor matched, including missing "
    "extension or no match. Sends a traditional X.509 chain, compatible with existing "
    "clients.</p></div>"
    "</div>"
    /* Side card: how to make your own browser take the Standalone MTC path.
     * Sits outside .lanes so it is not part of the cert-path flow. chrome://
     * URLs cannot be <a> links from an https page (blocked), so they are
     * <code> blocks the user copies into the address bar. */
    "<aside class=\"try-card\">"
    "<div class=\"tt\" data-i18n=\"tryTitle\">Enable MTC in Chrome</div>"
    "<ol>"
    "<li data-i18n=\"tryS1\">Open <code>chrome://flags/#tls-trust-anchor-ids</code> "
    "and set it to <b>Enabled</b>.</li>"
    "<li data-i18n=\"tryS2\">Open <code>chrome://flags/#verify-mtcs</code> "
    "and set it to <b>Enabled</b>, then restart Chrome.</li>"
    "<li data-i18n=\"tryS3\">Open <code>chrome://components</code>, find "
    "<b>PKI Metadata Fastpush</b> and click <b>Check for update</b> until it reports "
    "up to date. Restart Chrome again.</li>"
    "</ol>"
    "</aside>"
    "</div>";

/* Info table: mode color var, mode name, protocol version, cipher. */
static const char g_mtcPageInfoFmt[] =
    "<div class=\"info\" style=\"--mode-c:var(%s)\"><dl>"
    "<dt data-i18n=\"certMode\">Certificate mode</dt><dd class=\"mode\">%s</dd>"
    "<dt data-i18n=\"proto\">Protocol</dt><dd>%s</dd>"
    "<dt data-i18n=\"cipher\">Cipher suite</dt><dd>%s</dd>"
    "</dl><meta id=\"sigscheme\" content=\"%s\"></div>";

/* Fallback-negotiation explainer: TLS 1.3 handshake sequence diagram plus the
 * certificate-selection decision tree (ported from the standalone
 * mtc-fallback-negotiation.html page). Static markup — the per-connection
 * outcome is already shown by the lanes above, so no format slots. */
static const char g_mtcPageFallback[] =
    "<section><h3 data-i18n=\"seqTitle\">Fallback negotiation — handshake sequence</h3>"
    "<p class=\"prose\" data-i18n=\"seqIntro\">How one server holds a landmark MTC "
    "certificate, a standalone MTC certificate and a classic X.509 chain at the same "
    "time — and picks the right one for every client inside this TLS 1.3 handshake, "
    "with no extra round trips.</p>"
    "<div class=\"seqbox\"><div class=\"seq\">"
    "<div class=\"rail-l\"></div><div class=\"rail-r\"></div>"
    "<div class=\"actors\">"
    "<span class=\"actor\">Client<small data-i18n=\"actorC\">browser / MTC-aware</small></span>"
    "<span class=\"actor\">Server<small>mtcdemo.trustasia.cn</small></span></div>"
    "<div class=\"msgs\">"
    "<div class=\"msg to-s hl\"><div class=\"lbl\"><b>ClientHello</b> <span>+ key_share</span><br>"
    "<span data-i18n=\"mCh\">optional <b style=\"color:var(--sa)\">trust_anchors</b> "
    "(0xCA34, experimental codepoint) — anchor IDs this client can verify</span></div>"
    "<div class=\"arrow\"></div></div>"
    "<div class=\"note\"><div class=\"nt\" data-i18n=\"noteTitle\">server certificate selection:</div><ul>"
    "<li class=\"a\" data-i18n=\"noteA\">matches a trust anchor or group declared by the client</li>"
    "<li class=\"b\" data-i18n=\"noteB\">when both Landmark-relative and Standalone are usable, prefer Landmark-relative</li>"
    "<li class=\"c\" data-i18n=\"noteC\">when no path matches, fall back to the fallback path or return handshake_failure</li>"
    "<li class=\"c\" data-i18n=\"noteD\">without trust_anchors, falls back to classic X.509 (or returns handshake_failure if no fallback path is configured); without a matching landmark signal it must not send Landmark-relative MTC</li></ul></div>"
    "<div class=\"msg to-c\"><div class=\"lbl\"><b>ServerHello</b> <span>+ key_share</span></div>"
    "<div class=\"arrow\"></div></div>"
    "<div class=\"msg to-c\"><div class=\"lbl\"><b>EncryptedExtensions</b><br>"
    "<span data-i18n=\"mEe\">may carry <b>trust_anchors</b>: the server's "
    "<b>AvailableTrustAnchorList</b> — candidate anchors a client can retry with; not "
    "the \"MTC selected\" signal</span></div><div class=\"arrow\"></div></div>"
    "<div class=\"msg to-c hl\"><div class=\"lbl\"><b>Certificate</b> "
    "<span data-i18n=\"mCert\">— exactly one of:</span></div>"
    "<div class=\"chips\"><span class=\"chip lm\">Landmark-relative MTC</span>"
    "<span class=\"chip sa\">Standalone MTC</span>"
    "<span class=\"chip x509\" data-i18n=\"chipX509\">X.509 certificate</span></div>"
    "<div class=\"lbl\"><span data-i18n=\"mCertSig\">on the MTC paths, the first "
    "CertificateEntry carries an <b style=\"color:var(--sa)\">empty trust_anchors "
    "extension</b> — \"selected because you declared trust_anchors\"</span></div>"
    "<div class=\"arrow\"></div></div>"
    "<div class=\"msg to-c\"><div class=\"lbl\"><b>CertificateVerify</b><br>"
    "<span data-i18n=\"mCv\">signed with the private key of the selected certificate.</span></div><div class=\"arrow\"></div></div>"
    "<div class=\"msg to-c\"><div class=\"lbl\"><b>Finished</b></div><div class=\"arrow\"></div></div>"
    "<div class=\"msg to-s\"><div class=\"lbl\"><b>Finished</b></div><div class=\"arrow\"></div></div>"
    "</div>"
    "<p class=\"rtt\" data-i18n=\"rtt\"><b>1-RTT</b> · fallback never adds a round trip · "
    "no HelloRetryRequest</p>"
    "</div></div></section>"
    "<section><h3 data-i18n=\"treeTitle\">Selection logic</h3>"
    "<p class=\"secnote\" data-i18n=\"treeNote\">per draft-ietf-plants-merkle-tree-certs-09</p>"
    "<div class=\"tree\"><div class=\"tree-in\">"
    "<div class=\"q\" data-i18n=\"q1\">ClientHello carries <code>trust_anchors</code>?</div>"
    "<div class=\"split skew\">"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"yes\">yes</span>"
    "<div class=\"q\" data-i18n=\"q2\">any ID a usable landmark ID / landmark group for this certificate?</div>"
    "<div class=\"split skew\">"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"yes\">yes</span>"
    "<div class=\"leaf lm\">Landmark-relative MTC<small data-i18n=\"leafLm\">no cosignatures — usually the smallest total size</small></div></div>"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"no\">no</span>"
    "<div class=\"q\" data-i18n=\"q3\">any ID matches this MTC CA's CA ID / a group containing it?</div>"
    "<div class=\"split skew\">"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"yes\">yes</span>"
    "<div class=\"leaf sa\">Standalone MTC<small data-i18n=\"leafSa\">carries an inclusion proof and enough cosignatures</small></div></div>"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"no\">no</span>"
    "<div class=\"leaf x509\">X.509 chain<small data-i18n=\"leafX\">no acceptable MTC anchor matched — compatible with existing clients</small></div></div>"
    "</div></div>"
    "</div></div>"
    "<div class=\"branch\"><span class=\"yn\" data-i18n=\"no\">no</span>"
    "<div class=\"leaf x509\">X.509 chain<small data-i18n=\"leafX\">no acceptable MTC anchor matched — compatible with existing clients</small></div></div>"
    "</div>"
    "</div>"
    "<p class=\"treenote\" data-i18n=\"standaloneNote\">Note: carrying trust_anchors alone does not force standalone MTC — the server selects Landmark-relative MTC on a usable landmark match, Standalone MTC on a CA match, and falls back to X.509 when no MTC anchor matches.</p>"
    "</div></section>";

/* ClientHello section: summary fields via HITLS APIs, then a container the
 * tail script fills with a structural decode of the raw message (embedded
 * below as the CH_RAW hex string). Raw bytes are never displayed; without
 * JS the summary above still renders. */
static const char g_mtcPageChFmt[] =
    "<section><h3 data-i18n=\"chTitle\">ClientHello (this connection)</h3>"
    "<div class=\"info\"><dl>"
    "<dt data-i18n=\"chLegacyVer\">Legacy version</dt><dd>%s</dd>"
    "<dt data-i18n=\"chRandom\">Client random</dt><dd class=\"wr\">%s</dd>"
    "<dt data-i18n=\"chGroup\">Negotiated group</dt><dd>%s</dd>"
    "<dt data-i18n=\"chCiphers\">Offered cipher suites</dt><dd>%s</dd>"
    "</dl></div>"
    "<div id=\"chparse\"></div>"
    "<script>var CH_RAW='%s';</script></section>";

/* Static reference table: bundled local demo fixture OIDs (44494.3.1.3) plus
 * external TrustAsia staging MTC CA reference OIDs and discovery links.
 * Identical on every connection (not derived from the negotiated session),
 * so it's plain markup, no format slots. */
static const char g_mtcPageAnchors[] =
    "<section><h3 data-i18n=\"anchorsTitle\">Trust Anchors (demo fixtures &amp; staging reference)</h3>"
    "<p class=\"prose\" data-i18n=\"anchorsIntro\">The bundled default demo certificates use "
    "the local test CA 44494.3.1.3 (log #1, landmark #42); external TrustAsia staging MTC CA "
    "OIDs are listed below for reference.</p>"
    "<table class=\"anchors\"><thead><tr>"
    "<th data-i18n=\"anchorEntity\">Entity</th>"
    "<th data-i18n=\"anchorRelOid\">Relative OID</th>"
    "<th data-i18n=\"anchorFullOid\">Full OID</th>"
    "<th data-i18n=\"anchorNotes\">Notes</th></tr></thead><tbody>"
    "<tr><td data-i18n=\"anchorDemoCa\">Local demo test CA</td><td class=\"oid\">44494.3.1.3</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.3</td>"
    "<td data-i18n=\"anchorNoteDemoCa\">Bundled standalone/landmark demo fixtures (CA ID advertised by --mtc)</td></tr>"
    "<tr><td data-i18n=\"anchorDemoLm\">Local demo landmark group #42</td><td class=\"oid\">44494.3.1.3.2.1.42</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.3.2.1.42</td>"
    "<td data-i18n=\"anchorNoteDemoLm\">Bundled landmark fixture (log #1, landmark #42; advertised by --mtc-landmark)</td></tr>"
    "<tr><td>Staging 7-day CA (ref)</td><td class=\"oid\">44494.3.1.1</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.1</td>"
    "<td data-i18n=\"anchorNote0\">External TrustAsia staging ref: certs ≤ 7 days, revocation-exempt class</td></tr>"
    "<tr><td>Staging 47-day CA (ref)</td><td class=\"oid\">44494.3.1.2</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.2</td>"
    "<td data-i18n=\"anchorNote1\">External TrustAsia staging ref: certs ≤ 47 days, revocation via CQRP</td></tr>"
    "<tr><td>Staging 7-day log #1 (ref)</td><td class=\"oid\">44494.3.1.1.0.1</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.1.0.1</td>"
    "<td data-i18n=\"anchorNote2\">External TrustAsia staging ref: checkpoint origin oid/1.3.6.1.4.1.44494.3.1.1.0.1</td></tr>"
    "<tr><td>Staging 47-day log #1 (ref)</td><td class=\"oid\">44494.3.1.2.0.1</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.1.2.0.1</td>"
    "<td data-i18n=\"anchorNote3\">External TrustAsia staging ref: checkpoint origin oid/1.3.6.1.4.1.44494.3.1.2.0.1</td></tr>"
    "<tr><td>Staging mirror cosigner (ref)</td><td class=\"oid\">44494.3.2.1</td>"
    "<td class=\"oid\">1.3.6.1.4.1.44494.3.2.1</td>"
    "<td data-i18n=\"anchorNote4\">External TrustAsia staging ref: signed-note name oid/1.3.6.1.4.1.44494.3.2.1</td></tr>"
    "</tbody></table>"
    "<p class=\"prose\"><span data-i18n=\"acmeClient\">MTC-enabled ACME client: "
    "</span><a href=\"https://github.com/trustasia-com/acme.sh/tree/feat/mtc-certificate-support\" "
    "rel=\"noopener\">https://github.com/trustasia-com/acme.sh/tree/feat/mtc-certificate-support</a></p>"
    "<p class=\"prose\"><span data-i18n=\"anchorsLandmark\">MTC CA staging environment: "
    "</span><a href=\"https://acme.mtc-staging.trustasia.com/acme/v2/directory\" "
    "rel=\"noopener\">https://acme.mtc-staging.trustasia.com/acme/v2/directory</a></p>"
    "</section>";

/* Structural ClientHello decoder, runs in the browser against the CH_RAW hex
 * string embedded by g_mtcPageChFmt. Renders the handshake fields the C-side
 * summary lacks (session id, offered suite names, compression) plus an
 * extensions table into #chparse (trust_anchors highlighted). Client-side on
 * purpose: a decode bug can only break the page, never the serving process. */
static const char g_mtcPageChParser[] =
    "<script>(function(){'use strict';"
    "if(typeof CH_RAW==='undefined'||!CH_RAW||CH_RAW.length<80)return;"
    "var b=[];for(var i=0;i+1<CH_RAW.length;i+=2)b.push(parseInt(CH_RAW.substr(i,2),16));"
    "var p=0;"
    "function u8(){return b[p++];}"
    "function u16(){var v=(b[p]<<8)|b[p+1];p+=2;return v;}"
    "function u24(){var v=(b[p]<<16)|(b[p+1]<<8)|b[p+2];p+=3;return v;}"
    "function hx(n){var s='';for(var j=0;j<n;j++)s+=('0'+b[p+j].toString(16)).slice(-2);p+=n;return s;}"
    "function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');}"
    "function h4(v){return '0x'+('000'+v.toString(16)).slice(-4);}"
    "function gr(v){return((v>>8)===(v&255))&&((v&15)===10);}"
    "var VER={769:'TLSv1.0',770:'TLSv1.1',771:'TLSv1.2',772:'TLSv1.3'};"
    "var CS={4865:'TLS_AES_128_GCM_SHA256',4866:'TLS_AES_256_GCM_SHA384',"
    "4867:'TLS_CHACHA20_POLY1305_SHA256',49195:'ECDHE-ECDSA-AES128-GCM-SHA256',"
    "49196:'ECDHE-ECDSA-AES256-GCM-SHA384',49199:'ECDHE-RSA-AES128-GCM-SHA256',"
    "49200:'ECDHE-RSA-AES256-GCM-SHA384',52392:'ECDHE-RSA-CHACHA20-POLY1305',"
    "52393:'ECDHE-ECDSA-CHACHA20-POLY1305',156:'AES128-GCM-SHA256',"
    "157:'AES256-GCM-SHA384',60:'AES128-SHA256',47:'AES128-SHA',53:'AES256-SHA',"
    "10:'DES-CBC3-SHA',49171:'ECDHE-RSA-AES128-SHA',49172:'ECDHE-RSA-AES256-SHA'};"
    "var GRP={23:'secp256r1',24:'secp384r1',25:'secp521r1',29:'x25519',30:'x448',"
    "256:'ffdhe2048',257:'ffdhe3072',4587:'SecP256r1MLKEM768',4588:'X25519MLKEM768',"
    "25497:'X25519Kyber768Draft00'};"
    "var SIG={1027:'ecdsa_secp256r1_sha256',1283:'ecdsa_secp384r1_sha384',"
    "1539:'ecdsa_secp521r1_sha512',2052:'rsa_pss_rsae_sha256',2053:'rsa_pss_rsae_sha384',"
    "2054:'rsa_pss_rsae_sha512',1025:'rsa_pkcs1_sha256',1281:'rsa_pkcs1_sha384',"
    "1537:'rsa_pkcs1_sha512',2055:'ed25519',2056:'ed448',513:'rsa_pkcs1_sha1',"
    "515:'ecdsa_sha1',2308:'mldsa44',2309:'mldsa65',2310:'mldsa87'};"
    "var EXT={0:'server_name',1:'max_fragment_length',5:'status_request',"
    "10:'supported_groups',11:'ec_point_formats',13:'signature_algorithms',16:'alpn',"
    "18:'signed_certificate_timestamp',21:'padding',22:'encrypt_then_mac',"
    "23:'extended_master_secret',27:'compress_certificate',28:'record_size_limit',"
    "35:'session_ticket',41:'pre_shared_key',42:'early_data',43:'supported_versions',"
    "44:'cookie',45:'psk_key_exchange_modes',47:'certificate_authorities',"
    "49:'post_handshake_auth',50:'signature_algorithms_cert',51:'key_share',"
    "17513:'application_settings',17613:'application_settings',"
    "65037:'encrypted_client_hello',"
    "65281:'renegotiation_info',51764:'trust_anchors (MTC)'};"
    "function nm(m,v){return gr(v)?'GREASE':(m[v]||h4(v));}"
    "var hl,ver,rnd,sid,suites=[],comp,exts=[];"
    "try{"
    "u8();hl=u24();ver=u16();rnd=hx(32);sid=hx(u8());"
    "var csl=u16();for(i=0;i+1<csl;i+=2)suites.push(nm(CS,u16()));"
    "comp=hx(u8());"
    "if(p+2<=b.length){var el=u16(),end=Math.min(p+el,b.length);"
    "while(p+4<=end){var et=u16(),elen=u16(),ep=p+elen,d='';"
    "try{"
    "if(et===43){var n=u8(),vs=[];for(var k=0;k+1<n;k+=2)vs.push(nm(VER,u16()));d=vs.join(', ');}"
    "else if(et===51){u16();var ks=[];while(p+4<=ep){var g=u16(),gl=u16();p+=gl;"
    "ks.push(nm(GRP,g)+' ('+gl+'B)');}d=ks.join(', ');}"
    "else if(et===10){var gl2=u16(),gs=[];for(k=0;k+1<gl2;k+=2)gs.push(nm(GRP,u16()));d=gs.join(', ');}"
    "else if(et===13){var sl2=u16(),ss=[];for(k=0;k+1<sl2;k+=2)ss.push(nm(SIG,u16()));d=ss.join(', ');}"
    "else if(et===0){p+=3;var nl2=u16(),s2='';for(k=0;k<nl2;k++)s2+=String.fromCharCode(u8());d=s2;}"
    "else if(et===16){u16();var as=[];while(p<ep){var pl=u8(),s3='';"
    "for(k=0;k<pl;k++)s3+=String.fromCharCode(u8());as.push(s3);}d=as.join(', ');}"
    "else if(et===45){var ml=u8(),ms=[];for(k=0;k<ml;k++){var m2=u8();"
    "ms.push(m2===0?'psk_ke':m2===1?'psk_dhe_ke':'0x'+m2.toString(16));}d=ms.join(', ');}"
    "else if(et===27){var cal=u8(),cs2=[];for(k=0;k+1<cal;k+=2){var a2=u16();"
    "cs2.push(a2===1?'zlib':a2===2?'brotli':a2===3?'zstd':h4(a2));}d=cs2.join(', ');}"
    "else if(et===51764){u16();var ids=[];while(p<ep){var ih=hx(u8()),oc=[],oa=0;"
    "for(k=0;k<ih.length;k+=2){var ob=parseInt(ih.substr(k,2),16);oa=oa*128+(ob&127);"
    "if(!(ob&128)){oc.push(oa);oa=0;}}"
    "ids.push(oc.length?oc.join('.')+' ('+ih+')':ih);}d='IDs: '+ids.join(', ');}"
    "else if(elen>0){d=(elen<=24)?hx(elen):elen+' bytes';}"
    "}catch(e2){d='(parse error)';}"
    "p=ep;exts.push([et,elen,d]);}}"
    "}catch(e3){return;}"
    "var h='<div class=\"info\"><dl>';"
    "function row(l,v){h+='<dt>'+l+'</dt><dd class=\"wr\">'+v+'</dd>';}"
    "row('legacy_session_id',sid||'(empty)');"
    "row('cipher_suites ('+suites.length+')',esc(suites.join(', ')));"
    "row('compression',comp==='00'?'null (00)':comp);"
    "h+='</dl></div>';"
    "h+='<table class=\"anchors\"><thead><tr><th data-i18n=\"extType\">Type</th>"
    "<th data-i18n=\"extName\">Extension</th><th data-i18n=\"extLen\">Len</th>"
    "<th data-i18n=\"extDetail\">Details</th></tr></thead><tbody>';"
    "for(i=0;i<exts.length;i++){var e=exts[i];"
    "if(!gr(e[0])&&!EXT[e[0]])continue;"
    "h+='<tr'+(e[0]===51764?' class=\"ext-hl\"':'')+'><td class=\"oid\">'+h4(e[0])+'</td>"
    "<td>'+esc(gr(e[0])?'GREASE':EXT[e[0]])+'</td><td>'+e[1]+'</td>"
    "<td class=\"wr\">'+esc(e[2])+'</td></tr>';}"
    "h+='</tbody></table>';"
    "var cp=document.getElementById('chparse');if(cp)cp.innerHTML=h;"
    "})();</script>";

/* Tail: static English copy plus the client-side i18n dictionary. The script
 * only swaps [data-i18n] text nodes, so the per-connection dynamic values
 * (mode, cipher, ...) rendered by the format strings above are untouched. */
static const char g_mtcPageTail[] =
    "<section><h3 data-i18n=\"whatIsMtc\">What is MTC</h3>"
    "<p class=\"prose\" data-i18n=\"prose\">Merkle Tree Certificates (MTC) is an "
    "experimental draft from the IETF PLANTS working group: a CA batches certificates "
    "into a Merkle tree, so issuance only needs the hash path from a leaf to the root. "
    "Compared with traditional X.509 signature chains, verification is cheaper and "
    "certificates can be far smaller — a natural fit for post-quantum signatures with "
    "large public keys. This demo implements the draft-09 X.509-compatible envelope "
    "and the TLS 1.3 negotiation extension.</p></section>"
    "<footer class=\"contact\"><span class=\"ct\" data-i18n=\"contactUs\">How to contact us?</span>"
    "<span><a href=\"https://www.trustasia.com/index-en\" target=\"_blank\" rel=\"noopener\">trustasia.com</a></span>"
    "<span class=\"sep\">·</span>"
    "<span><a href=\"mailto:mtc@trustasia.com\">mtc@trustasia.com</a></span></footer>"
    "</div>"
    "<script>(function(){'use strict';"
    "var I18N={"
    "en:{_lang:'en',_title:'Merkle Tree Certificates Adaptive Demo · openHiTLS',"
    "h1:'Merkle Tree Certificates<br>Adaptive Certificate Demo',"
    "sub:'One server holds three certificate types at the same time. On every handshake "
    "it reads the trust_anchors extension in the ClientHello and picks which one to send "
    "on the fly — your connection just took the path highlighted below.',"
    "hit:'THIS CONNECTION',"
    "laneLm:'Matched a landmark ID or landmark group usable for this certificate. Sends "
    "a landmark-relative MTC without cosignatures — usually the smallest total size.',"
    "laneSa:'Matched this MTC CA\\'s CA ID or group, but no usable landmark-relative MTC. "
    "Sends a standalone MTC carrying an inclusion proof and enough cosignatures.',"
    "laneX509:'No acceptable MTC trust anchor matched, including missing extension or no "
    "match. Sends a traditional X.509 chain, compatible with existing clients.',"
    "certMode:'Certificate mode',proto:'Protocol',cipher:'Cipher suite',"
    "chTitle:'ClientHello (this connection)',chLegacyVer:'Legacy version',"
    "chRandom:'Client random',chGroup:'Negotiated group',"
    "chCiphers:'Offered cipher suites',"
    "extType:'Type',extName:'Extension',extLen:'Len',extDetail:'Details',"
    "seqTitle:'Fallback negotiation — handshake sequence',"
    "seqIntro:'How one server holds a landmark MTC certificate, a standalone MTC "
    "certificate and a classic X.509 chain at the same time — and picks the right one "
    "for every client inside this TLS 1.3 handshake, with no extra round trips.',"
    "actorC:'browser / MTC-aware',"
    "mCh:'optional <b style=\"color:var(--sa)\">trust_anchors</b> (0xCA34, experimental "
    "codepoint) — trust anchor / group IDs for this request; may be empty or a subset',"
    "noteTitle:'server certificate selection:',"
    "noteA:'matches a trust anchor or group declared by the client',"
    "noteB:'when both Landmark-relative and Standalone are usable, prefer Landmark-relative',"
    "noteC:'when no path matches, fall back to the fallback path or return handshake_failure',"
    "noteD:'without trust_anchors, falls back to classic X.509 (or returns handshake_failure if no fallback path is configured); without a matching landmark signal it must not send Landmark-relative MTC',"
    "mEe:'if ClientHello carries trust_anchors and the server has candidate paths with "
    "Trust Anchor IDs, it returns a non-empty <b>AvailableTrustAnchorList</b>, ordered "
    "by server preference. The client retries from this list over a new connection only "
    "when this connection fails or the certificate is not trusted.',"
    "mCert:'— exactly one of:',chipX509:'X.509 certificate',"
    "mCertSig:'on the MTC paths, the first CertificateEntry carries an "
    "<b style=\"color:var(--sa)\">empty trust_anchors extension</b> — \"selected because "
    "you declared trust_anchors\"',"
    "mCv:'signed with the private key of the selected certificate — signature scheme this "
    "connection: <b>{scheme}</b>',"
    "mCvFallback:'signed with the private key of the selected certificate.',"
    "rtt:'single handshake · certificate selection does not trigger HelloRetryRequest',"
    "treeTitle:'Selection logic',"
    "treeNote:'per draft-ietf-plants-merkle-tree-certs-09',"
    "q1:'ClientHello carries <code>trust_anchors</code>?',"
    "q2:'any ID a usable landmark ID / landmark group for this certificate?',"
    "q3:'any ID matches this MTC CA\\'s CA ID / a group containing it?',"
    "yes:'yes',no:'no',"
    "leafLm:'no cosignatures — usually the smallest total size',"
    "leafSa:'carries an inclusion proof and enough cosignatures',"
    "leafX:'no acceptable MTC anchor matched — compatible with existing clients',"
    "standaloneNote:'Note: carrying trust_anchors alone does not force standalone MTC — the server selects Landmark-relative MTC on a usable landmark match, Standalone MTC on a CA match, and falls back to X.509 when no MTC anchor matches.',"
    "anchorsTitle:'Trust Anchors (demo fixtures & staging reference)',"
    "anchorsIntro:'The bundled default demo certificates use the local test CA 44494.3.1.3 "
    "(log #1, landmark #42); external TrustAsia staging MTC CA OIDs are listed below for reference.',"
    "anchorEntity:'Entity',anchorRelOid:'Relative OID',anchorFullOid:'Full OID',"
    "anchorNotes:'Notes',"
    "anchorDemoCa:'Local demo test CA',"
    "anchorDemoLm:'Local demo landmark group #42',"
    "anchorNoteDemoCa:'Bundled standalone/landmark demo fixtures (CA ID advertised by --mtc)',"
    "anchorNoteDemoLm:'Bundled landmark fixture (log #1, landmark #42; advertised by --mtc-landmark)',"
    "anchorNote0:'External TrustAsia staging ref: certs ≤ 7 days, revocation-exempt class',"
    "anchorNote1:'External TrustAsia staging ref: certs ≤ 47 days, revocation via CQRP',"
    "anchorNote2:'External TrustAsia staging ref: checkpoint origin oid/1.3.6.1.4.1.44494.3.1.1.0.1',"
    "anchorNote3:'External TrustAsia staging ref: checkpoint origin oid/1.3.6.1.4.1.44494.3.1.2.0.1',"
    "anchorNote4:'External TrustAsia staging ref: signed-note name oid/1.3.6.1.4.1.44494.3.2.1',"
    "acmeClient:'MTC-enabled ACME client: ',"
    "anchorsLandmark:'MTC CA staging environment: ',"
    "tryTitle:'Enable MTC in Chrome',"
    "tryS1:'Open <code>chrome://flags/#tls-trust-anchor-ids</code> and set it to "
    "<b>Enabled</b>.',"
    "tryS2:'Open <code>chrome://flags/#verify-mtcs</code> and set it to <b>Enabled</b>, "
    "then restart Chrome.',"
    "tryS3:'Open <code>chrome://components</code>, find <b>PKI Metadata Fastpush</b> and "
    "click <b>Check for update</b> until it reports up to date. Restart Chrome again.',"
    "contactUs:'How to contact us?',"
    "whatIsMtc:'What is MTC',"
    "prose:'Merkle Tree Certificates (MTC) is an experimental draft from the IETF PLANTS "
    "working group: a CA batches certificates into a Merkle tree, so issuance only needs "
    "the hash path from a leaf to the root. Compared with traditional X.509 signature "
    "chains, verification is cheaper and certificates can be far smaller — a natural fit "
    "for post-quantum signatures with large public keys. This demo implements the "
    "draft-09 X.509-compatible envelope and the TLS 1.3 negotiation extension.'},"
    "zh:{_lang:'zh-CN',_title:'Merkle Tree Certificates 自适应演示 · openHiTLS',"
    "h1:'Merkle Tree Certificates<br>三套证书自适应演示',"
    "sub:'同一个服务端同时持有三套证书。每个连接握手时，服务端读取 ClientHello 中的 "
    "trust_anchors 扩展，即时选择发送哪一种 —— 你刚才的这次连接就走了下面点亮的那条路径。',"
    "hit:'本次连接',"
    "laneLm:'匹配到可用于当前证书的 landmark ID 或 landmark group。发送不含 cosignatures 的 landmark-relative mtc，通常证书总体积最小。',"
    "laneSa:'匹配到本 MTC CA 的 CA ID 或对应 group，但没有匹配到可用的 landmark-relative mtc。发送携带 inclusion proof 和足够 cosignatures 的 standalone mtc。',"
    "laneX509:'没有匹配到可接受的 MTC 信任锚，包括扩展缺失或无匹配。发送传统 X.509 证书链，兼容现有客户端。',"
    "certMode:'证书模式',proto:'协议版本',cipher:'密码套件',"
    "chTitle:'ClientHello（本次连接）',chLegacyVer:'声明版本号',"
    "chRandom:'客户端随机数',chGroup:'协商密钥交换组',"
    "chCiphers:'客户端提供的密码套件数',"
    "extType:'类型',extName:'扩展',extLen:'长度',extDetail:'内容',"
    "seqTitle:'Fallback 协商 —— 握手时序',"
    "seqIntro:'同一台服务端同时持有 landmark MTC 证书、standalone MTC 证书和经典 X.509 "
    "证书链 —— 在本次 TLS 1.3 握手内为每个客户端即时选出正确的一套，不增加额外往返。',"
    "actorC:'浏览器 / 支持 MTC 的客户端',"
    "mCh:'可选 <b style=\"color:var(--sa)\">trust_anchors</b>（0xCA34，实验码点）—— "
    "客户端本次请求的 trust anchor / group ID 列表，可为空或子集',"
    "noteTitle:'服务端证书选择：',"
    "noteA:'匹配客户端声明的 trust anchor 或 group',"
    "noteB:'Landmark-relative 与 Standalone 均可用时，优先 Landmark-relative',"
    "noteC:'无匹配路径时，选择 fallback path 或返回 handshake_failure',"
    "noteD:'未携带 trust_anchors 时，回退发送经典 X.509 证书（若未配置回退路径则返回 handshake_failure）；无匹配的 landmark 信号时不得发送 Landmark-relative MTC',"
    "mEe:'若 ClientHello 携带 trust_anchors，且服务端存在带 Trust Anchor ID 的候选路径，"
    "则返回非空的 <b>AvailableTrustAnchorList</b>，按服务端偏好排序。客户端仅在连接失败"
    "或证书不受信时，依据该列表建立新连接重试。',"
    "mCert:'—— 三选一：',chipX509:'X.509 证书',"
    "mCertSig:'走 MTC 路径时，第一个 CertificateEntry 携带<b style=\"color:var(--sa)\">"
    "空 trust_anchors 扩展</b> —— 表示\"此证书是响应你声明的 trust_anchors 而选出的\"',"
    "mCv:'使用所选证书对应的私钥完成握手签名。本次连接的 signature scheme：<b>{scheme}</b>',"
    "mCvFallback:'使用所选证书对应的私钥完成 CertificateVerify 签名。',"
    "rtt:'单次握手内完成 · 证书选择不触发 HelloRetryRequest',"
    "treeTitle:'选择逻辑',"
    "treeNote:'依据 draft-ietf-plants-merkle-tree-certs-09',"
    "q1:'ClientHello 是否携带 <code>trust_anchors</code>？',"
    "q2:'是否匹配可用于当前证书的 landmark ID / landmark group？',"
    "q3:'是否匹配本 MTC CA 的 CA ID / 包含该 CA ID 的 group？',"
    "yes:'是',no:'否',"
    "leafLm:'不含 cosignatures，通常证书总体积最小',"
    "leafSa:'携带 inclusion proof 及足够的 cosignatures',"
    "leafX:'未匹配可接受的 MTC 锚点，兼容现有客户端',"
    "standaloneNote:'注：仅携带 trust_anchors 并不保证返回 standalone MTC —— 服务端仅在匹配可用 landmark 锚点时返回 Landmark-relative MTC，匹配 CA 锚点时返回 Standalone MTC，无匹配 MTC 锚点时回退到 X.509。',"
    "anchorsTitle:'信任锚点（本地演示测试证书与 Staging 参考）',"
    "anchorsIntro:'本演示默认内置的测试证书使用本地测试 CA 44494.3.1.3（log #1，landmark #42）；下方同时列出外部 TrustAsia staging MTC CA 的参考 OID。',"
    "anchorEntity:'实体',anchorRelOid:'相对 OID',anchorFullOid:'完整 OID',"
    "anchorNotes:'说明',"
    "anchorDemoCa:'本地演示测试 CA',"
    "anchorDemoLm:'本地演示 landmark 组 #42',"
    "anchorNoteDemoCa:'内置 standalone/landmark 演示证书所用 CA（--mtc 声明该 CA ID）',"
    "anchorNoteDemoLm:'内置 landmark 演示证书（log #1，landmark #42；--mtc-landmark 声明该组 ID）',"
    "anchorNote0:'外部 TrustAsia staging 参考：证书有效期 ≤ 7 天，属免吊销类别',"
    "anchorNote1:'外部 TrustAsia staging 参考：证书有效期 ≤ 47 天，通过 CQRP 吊销',"
    "anchorNote2:'外部 TrustAsia staging 参考：Checkpoint 来源 oid/1.3.6.1.4.1.44494.3.1.1.0.1',"
    "anchorNote3:'外部 TrustAsia staging 参考：Checkpoint 来源 oid/1.3.6.1.4.1.44494.3.1.2.0.1',"
    "anchorNote4:'外部 TrustAsia staging 参考：签名笔记（signed-note）名称 oid/1.3.6.1.4.1.44494.3.2.1',"
    "acmeClient:'支持 MTC 的 ACME 客户端：',"
    "anchorsLandmark:'MTC CA staging 环境：',"
    "tryTitle:'怎么在Chrome中开启MTC',"
    "tryS1:'在地址栏打开 <code>chrome://flags/#tls-trust-anchor-ids</code>，"
    "设置为 <b>Enabled</b>。',"
    "tryS2:'在地址栏打开 <code>chrome://flags/#verify-mtcs</code>，设置为 <b>Enabled</b>，"
    "然后重启 Chrome。',"
    "tryS3:'在地址栏打开 <code>chrome://components</code>，找到 <b>PKI Metadata Fastpush</b> "
    "组件，点击<b>检查更新</b>直到显示已是最新。再次重启 Chrome。',"
    "contactUs:'如何联系我们？',"
    "whatIsMtc:'什么是 MTC',"
    "prose:'Merkle Tree Certificates（MTC）是 IETF PLANTS 工作组的实验草案：CA "
    "将一批证书组成 Merkle 树，签发时只需给出叶子到树根的哈希路径。相比传统 X.509 "
    "签名链，验证开销更低、证书体积可以更小，也天然适配后量子签名的大公钥场景。"
    "本演示实现了草案 draft-09 的 X.509 兼容封装与 TLS 1.3 协商扩展。'}};"
    "var HTML_KEYS={h1:true,mCh:true,mEe:true,mCertSig:true,mCv:true,rtt:true,"
    "noteA:true,noteB:true,noteC:true,noteD:true,q1:true,q2:true,"
    "tryS1:true,tryS2:true,tryS3:true};"
    "var KEY='mtcdemo-lang';"
    "function readLang(){try{var v=window.localStorage.getItem(KEY);"
    "return v==='zh'||v==='en'?v:null;}catch(e){return null;}}"
    "function storeLang(l){try{window.localStorage.setItem(KEY,l);}catch(e){}}"
    "function setLang(l){var d=I18N[l]||I18N.en;"
    "var ns=document.querySelectorAll('[data-i18n]');"
    "for(var i=0;i<ns.length;i++){var k=ns[i].getAttribute('data-i18n');"
    "if(!Object.prototype.hasOwnProperty.call(d,k))continue;"
    "var v=d[k];"
    "if(k==='mCv'){var m=document.getElementById('sigscheme');"
    "var sc=m?m.getAttribute('content'):'';"
    "if(sc){v=v.replace('{scheme}',sc);}"
    "else{v=d['mCvFallback']||v;}}"
    "if(HTML_KEYS[k]){ns[i].innerHTML=v;}else{ns[i].textContent=v;}}"
    "document.documentElement.lang=d._lang;document.title=d._title;"
    "var bs=document.querySelectorAll('.lang-switch button');"
    "for(var j=0;j<bs.length;j++){bs[j].classList.toggle('active',"
    "bs[j].getAttribute('data-lang')===l);}"
    "storeLang(l);}"
    "document.querySelector('.lang-switch').addEventListener('click',function(ev){"
    "var t=ev.target.closest('button[data-lang]');"
    "if(t)setLang(t.getAttribute('data-lang'));});"
    "setLang(readLang()||'en');"
    "})();</script>"
    "</body></html>";

/* Render the demo status page for this connection. Returns body length, or -1. */
static int BuildMtcDemoPage(HITLS_Ctx *ctx, const MtcClientHelloCapture *capture, char *body, size_t cap)
{
    bool useMtc = false;
    bool useLandmark = false;
    (void)HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark);
    int mode = useMtc ? (useLandmark ? 2 : 1) : 0; /* 0=x509 1=standalone 2=landmark */

    const char *verStr = "Unknown";
    char cipherStr[64] = "Unknown";
    char sigSchemeStr[40] = "";
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    uint16_t version = 0;
    if (HITLS_GetNegotiatedVersion(ctx, &version) == HITLS_SUCCESS) {
        switch (version) {
            case HITLS_VERSION_TLS12: verStr = "TLSv1.2"; break;
            case HITLS_VERSION_TLS13: verStr = "TLSv1.3"; break;
            case HITLS_VERSION_DTLS12: verStr = "DTLSv1.2"; break;
            case HITLS_VERSION_TLCP_DTLCP11: verStr = "TLCP v1.1"; break;
            default: break;
        }
    }
#ifdef HITLS_TLS_CONFIG_CIPHER_SUITE
    const HITLS_Cipher *cipher = HITLS_GetCurrentCipher(ctx);
    const uint8_t *cipherName = (cipher != NULL) ? HITLS_CFG_GetCipherSuiteName(cipher) : NULL;
    if (cipherName != NULL) {
        if (strncmp((const char *)cipherName, "HITLS_", 6) == 0) {
            (void)snprintf(cipherStr, sizeof(cipherStr), "TLS_%s", (const char *)cipherName + 6);
        } else {
            (void)snprintf(cipherStr, sizeof(cipherStr), "%s", (const char *)cipherName);
        }
    }
#endif

    {
        HITLS_SignHashAlgo sch = CERT_SIG_SCHEME_UNKNOWN;
        if (HITLS_GetLocalSignScheme(ctx, &sch) == HITLS_SUCCESS) {
            const char *nm = NULL;
            switch (sch) {
                case CERT_SIG_SCHEME_ED25519: nm = "ed25519"; break;
                case CERT_SIG_SCHEME_ED448: nm = "ed448"; break;
                case CERT_SIG_SCHEME_ECDSA_SECP256R1_SHA256: nm = "ecdsa_secp256r1_sha256"; break;
                case CERT_SIG_SCHEME_ECDSA_SECP384R1_SHA384: nm = "ecdsa_secp384r1_sha384"; break;
                case CERT_SIG_SCHEME_ECDSA_SECP521R1_SHA512: nm = "ecdsa_secp521r1_sha512"; break;
                case CERT_SIG_SCHEME_RSA_PSS_RSAE_SHA256: nm = "rsa_pss_rsae_sha256"; break;
                case CERT_SIG_SCHEME_RSA_PSS_RSAE_SHA384: nm = "rsa_pss_rsae_sha384"; break;
                case CERT_SIG_SCHEME_RSA_PSS_RSAE_SHA512: nm = "rsa_pss_rsae_sha512"; break;
                case CERT_SIG_SCHEME_RSA_PKCS1_SHA256: nm = "rsa_pkcs1_sha256"; break;
                case CERT_SIG_SCHEME_RSA_PKCS1_SHA384: nm = "rsa_pkcs1_sha384"; break;
                case CERT_SIG_SCHEME_RSA_PKCS1_SHA512: nm = "rsa_pkcs1_sha512"; break;
                case CERT_SIG_SCHEME_SM2_SM3: nm = "sm2_sm3"; break;
                case CERT_SIG_SCHEME_MLDSA44: nm = "mldsa44"; break;
                case CERT_SIG_SCHEME_MLDSA65: nm = "mldsa65"; break;
                case CERT_SIG_SCHEME_MLDSA87: nm = "mldsa87"; break;
                default: break;
            }
            if (nm != NULL) {
                (void)snprintf(sigSchemeStr, sizeof(sigSchemeStr), "%s", nm);
            }
        }
    }
#endif

    static const char *modeNames[] = {"X.509", "Standalone MTC", "Landmark MTC"};
    static const char *modeColors[] = {"--x509", "--sa", "--lm"};
    const char *lit[] = {"", "", ""};
    const char *act[] = {"", "", ""};
    lit[mode] = " lit";
    act[mode] = " active";

    size_t off = strlen(g_mtcPageHead);
    if (off >= cap) {
        return -1;
    }
    (void)memcpy(body, g_mtcPageHead, off);

    int n = snprintf(body + off, cap - off, g_mtcPageFlowFmt,
        lit[2], lit[1], lit[0], act[2], act[1], act[0]);
    if (n < 0 || (size_t)n >= cap - off) {
        return -1;
    }
    off += (size_t)n;

    n = snprintf(body + off, cap - off, g_mtcPageInfoFmt,
        modeColors[mode], modeNames[mode], verStr, cipherStr, sigSchemeStr);
    if (n < 0 || (size_t)n >= cap - off) {
        return -1;
    }
    off += (size_t)n;

    size_t fallbackLen = strlen(g_mtcPageFallback);
    if (off + fallbackLen >= cap) {
        return -1;
    }
    (void)memcpy(body + off, g_mtcPageFallback, fallbackLen);
    off += fallbackLen;

    char legacyVerStr[16] = "Unknown";
    char randomHex[65] = "Unknown";
    char groupStr[48] = "Unknown";
    char clientCipherStr[32] = "Unknown";
#ifdef HITLS_TLS_CONNECTION_INFO_NEGOTIATION
    uint16_t clientVersion = 0;
    if (HITLS_GetClientVersion(ctx, &clientVersion) == HITLS_SUCCESS) {
        switch (clientVersion) {
            case HITLS_VERSION_TLS12: (void)snprintf(legacyVerStr, sizeof(legacyVerStr), "TLSv1.2"); break;
            case HITLS_VERSION_TLS13: (void)snprintf(legacyVerStr, sizeof(legacyVerStr), "TLSv1.3"); break;
            default: (void)snprintf(legacyVerStr, sizeof(legacyVerStr), "0x%04x", clientVersion); break;
        }
    }

    uint8_t randomBuf[32];
    uint32_t randomLen = sizeof(randomBuf);
    if (HITLS_GetHsRandom(ctx, randomBuf, &randomLen, true) == HITLS_SUCCESS && randomLen > 0) {
        size_t hoff = 0;
        uint32_t hexBytes = (randomLen < sizeof(randomBuf)) ? randomLen : sizeof(randomBuf);
        for (uint32_t i = 0; i < hexBytes && hoff + 2u < sizeof(randomHex); i++) {
            hoff += (size_t)snprintf(randomHex + hoff, sizeof(randomHex) - hoff, "%02x", randomBuf[i]);
        }
        randomHex[hoff] = '\0';
    }

    uint16_t negGroup = 0;
    if (HITLS_GetNegotiateGroup(ctx, &negGroup) == HITLS_SUCCESS) {
        const char *groupName = NULL;
        switch (negGroup) {
            case 23: groupName = "secp256r1"; break;
            case 24: groupName = "secp384r1"; break;
            case 25: groupName = "secp521r1"; break;
            case 29: groupName = "x25519"; break;
            case HITLS_HYBRID_ECDH_NISTP256_MLKEM768: groupName = "SecP256r1MLKEM768"; break;
            case HITLS_HYBRID_X25519_MLKEM768: groupName = "X25519MLKEM768"; break;
            default: break;
        }
        if (groupName != NULL) {
            (void)snprintf(groupStr, sizeof(groupStr), "0x%04x (%s)", negGroup, groupName);
        } else {
            (void)snprintf(groupStr, sizeof(groupStr), "0x%04x", negGroup);
        }
    }

    uint32_t clientCipherCount = 0;
    uint16_t clientCiphers[64];
    int32_t csRet = HITLS_GetClientCipherSuites(ctx, clientCiphers,
        sizeof(clientCiphers) / sizeof(clientCiphers[0]), &clientCipherCount);
    if (csRet == HITLS_CONFIG_INVALID_LENGTH) {
        for (uint32_t csCap = 256u; csCap <= 32768u; csCap *= 2u) {
            uint16_t *bigCiphers = (uint16_t *)BSL_SAL_Malloc(csCap * sizeof(uint16_t));
            if (bigCiphers == NULL) {
                break;
            }
            csRet = HITLS_GetClientCipherSuites(ctx, bigCiphers, csCap, &clientCipherCount);
            BSL_SAL_FREE(bigCiphers);
            if (csRet != HITLS_CONFIG_INVALID_LENGTH) {
                break;
            }
        }
    }
    if (csRet == HITLS_SUCCESS) {
        (void)snprintf(clientCipherStr, sizeof(clientCipherStr), "%u", clientCipherCount);
    }
#endif

    char *rawHex = (char *)BSL_SAL_Malloc(DEMO_CH_CAP * 2u + 1u);
    if (rawHex == NULL) {
        return -1;
    }
    size_t rh = 0;
    if (capture != NULL) {
        uint32_t chLen = (capture->len <= DEMO_CH_CAP) ? capture->len : DEMO_CH_CAP;
        for (uint32_t i = 0; i < chLen; i++) {
            rawHex[rh++] = "0123456789abcdef"[capture->buf[i] >> 4];
            rawHex[rh++] = "0123456789abcdef"[capture->buf[i] & 0x0Fu];
        }
    }
    rawHex[rh] = '\0';

    n = snprintf(body + off, cap - off, g_mtcPageChFmt,
        legacyVerStr, randomHex, groupStr, clientCipherStr, rawHex);
    BSL_SAL_FREE(rawHex);
    if (n < 0 || (size_t)n >= cap - off) {
        return -1;
    }
    off += (size_t)n;

    size_t anchorsLen = strlen(g_mtcPageAnchors);
    if (off + anchorsLen >= cap) {
        return -1;
    }
    (void)memcpy(body + off, g_mtcPageAnchors, anchorsLen);
    off += anchorsLen;

    size_t parserLen = strlen(g_mtcPageChParser);
    if (off + parserLen >= cap) {
        return -1;
    }
    (void)memcpy(body + off, g_mtcPageChParser, parserLen);
    off += parserLen;

    size_t tailLen = strlen(g_mtcPageTail);
    if (off + tailLen >= cap) {
        return -1;
    }
    (void)memcpy(body + off, g_mtcPageTail, tailLen);
    off += tailLen;
    body[off] = '\0';
    return (int)off;
}

#define DEMO_IO_DEADLINE_MS    2000
#define DEMO_POLL_SLICE_MS     100
#define DEMO_MAX_FALLBACK_ITER 200u

static bool GetMonotonicMs(int64_t *msOut)
{
    struct timespec ts;
    if (msOut == NULL || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return false;
    }
    *msOut = (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
    return true;
}

static bool SetFdNonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    if ((flags & O_NONBLOCK) != 0) {
        return true;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

/* Returns 1 if ready to retry, 0 on timeout, -1 on poll error. */
static int WaitSocketIo(int fd, int32_t ret, bool hasClock, int64_t deadlineMs, uint32_t *fallbackIters)
{
    int waitMs = DEMO_POLL_SLICE_MS;
    if (hasClock) {
        int64_t nowMs = 0;
        if (!GetMonotonicMs(&nowMs) || nowMs >= deadlineMs) {
            return 0;
        }
        int64_t remainMs = deadlineMs - nowMs;
        waitMs = (remainMs > DEMO_POLL_SLICE_MS) ? DEMO_POLL_SLICE_MS : (int)remainMs;
    } else {
        if (*fallbackIters >= DEMO_MAX_FALLBACK_ITER) {
            return 0;
        }
        (*fallbackIters)++;
        waitMs = 10;
    }
    struct pollfd pfd = {
        .fd = fd,
        .events = (ret == HITLS_REC_NORMAL_IO_BUSY) ? (POLLIN | POLLOUT) : POLLIN,
    };
    int pr = poll(&pfd, 1, waitMs);
    if (pr < 0 && errno != EINTR) {
        return -1;
    }
    if (pr > 0 && (pfd.revents & POLLNVAL) != 0) {
        return -1;
    }
    return 1;
}

static int WriteAllTls(HITLS_Ctx *ctx, int fd, const uint8_t *buf, uint32_t totalLen)
{
    uint32_t maxWrite = 0;
    if (HITLS_GetMaxWriteSize(ctx, &maxWrite) != HITLS_SUCCESS || maxWrite == 0) {
        maxWrite = 16384u;
    }
    uint32_t writtenTotal = 0;
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    while (writtenTotal < totalLen) {
        uint32_t chunkLen = totalLen - writtenTotal;
        if (chunkLen > maxWrite) {
            chunkLen = maxWrite;
        }
        uint32_t wl = 0;
        int32_t ret = HITLS_Write(ctx, buf + writtenTotal, chunkLen, &wl);
        if (ret == HITLS_SUCCESS && wl > 0 && wl <= chunkLen) {
            writtenTotal += wl;
            continue;
        }
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            if (WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters) <= 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static HITLS_Config *BuildConfig(const Opts *o)
{
    HITLS_Config *config = HITLS_CFG_NewTLS13Config();
    if (config == NULL) {
        return NULL;
    }
    if (HITLS_CFG_SetMtcSupport(config, true) != HITLS_SUCCESS ||
        HITLS_CFG_SetClientVerifySupport(config, false) != HITLS_SUCCESS) {
        goto ERR;
    }

    if (o->loadX509) {
        int32_t xret = HITLS_CFG_LoadCertFile(config, o->x509Cert, TLS_PARSE_FORMAT_PEM);
        if (xret != HITLS_SUCCESS) {
            printf("[SERVER] load X.509 cert failed: 0x%x\n", xret);
            goto ERR;
        }
        xret = HITLS_CFG_LoadKeyFile(config, o->x509Key, TLS_PARSE_FORMAT_PEM);
        if (xret != HITLS_SUCCESS) {
            printf("[SERVER] load X.509 key failed: 0x%x (%s)\n", xret,
                (xret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "x509_key_load_fail" :
                ((xret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "x509_key_mismatch" : "other"));
            goto ERR;
        }
        xret = HITLS_CFG_CheckPrivateKey(config);
        if (xret != HITLS_SUCCESS) {
            printf("[SERVER] X.509 cert/key mismatch: 0x%x (x509_key_mismatch)\n", xret);
            goto ERR;
        }
    }
    int32_t mret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_STANDALONE,
        o->standaloneCert, TLS_PARSE_FORMAT_PEM, o->mtcKey, TLS_PARSE_FORMAT_PEM);
    if (mret != HITLS_SUCCESS) {
        printf("[SERVER] load MTC standalone cert/key failed: 0x%x (%s)\n", mret,
            (mret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
            ((mret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other"));
        goto ERR;
    }
    mret = HITLS_CFG_LoadMtcCertAndKeyFile(config, HITLS_MTC_CERT_MODE_LANDMARK,
        o->landmarkCert, TLS_PARSE_FORMAT_PEM, o->mtcKey, TLS_PARSE_FORMAT_PEM);
    if (mret != HITLS_SUCCESS) {
        printf("[SERVER] load MTC landmark cert/key failed: 0x%x (%s)\n", mret,
            (mret == HITLS_CFG_ERR_LOAD_KEY_FILE) ? "key_load_fail" :
            ((mret == HITLS_CERT_ERR_CHECK_CERT_AND_KEY) ? "key_mismatch" : "other"));
        goto ERR;
    }
    return config;
ERR:
    HITLS_CFG_FreeConfig(config);
    return NULL;
}

static bool HasHttpHeaderEnd(const uint8_t *buf, uint32_t len)
{
    for (uint32_t i = 0; i + 4u <= len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            return true;
        }
    }
    return false;
}

/* Returns 1 on complete headers, 0 on deadline timeout, -1 on error/EOF/overflow. */
static int ReadHttpRequestHeaders(HITLS_Ctx *ctx, int fd, uint8_t *buf, uint32_t cap, uint32_t *outLen)
{
    uint32_t total = 0;
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    while (total < cap) {
        uint32_t rl = 0;
        int32_t ret = HITLS_Read(ctx, buf + total, cap - total, &rl);
        if (ret == HITLS_SUCCESS) {
            if (rl == 0 || rl > cap - total) {
                return -1;
            }
            total += rl;
            if (HasHttpHeaderEnd(buf, total)) {
                *outLen = total;
                return 1;
            }
            continue;
        }
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            int w = WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters);
            if (w == 0) {
                return 0;
            }
            if (w < 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
    return -1;
}

static int AcceptWithDeadline(HITLS_Ctx *ctx, int fd)
{
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + DEMO_IO_DEADLINE_MS;
    uint32_t fallbackIters = 0;
    for (;;) {
        int32_t ret = HITLS_Accept(ctx);
        if (ret == HITLS_SUCCESS) {
            return 1;
        }
        if (ret == HITLS_REC_NORMAL_RECV_BUF_EMPTY || ret == HITLS_REC_NORMAL_IO_BUSY) {
            int w = WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters);
            if (w == 0) {
                return 0;
            }
            if (w < 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }
}

static void CloseWithBriefRetry(HITLS_Ctx *ctx, int fd)
{
    int64_t startMs = 0;
    bool hasClock = GetMonotonicMs(&startMs);
    int64_t deadlineMs = startMs + 200;
    uint32_t fallbackIters = 0;
    for (;;) {
        int32_t ret = HITLS_Close(ctx);
        if (ret != HITLS_REC_NORMAL_IO_BUSY) {
            break;
        }
        if (WaitSocketIo(fd, ret, hasClock, deadlineMs, &fallbackIters) <= 0) {
            break;
        }
    }
}

static int ServeConnection(int connFd, HITLS_Config *config, bool statusPage)
{
    int rc = -1;
    bool handshakeOk = false;
    BSL_UIO *uio = NULL;
    MtcClientHelloCapture *capture = NULL;
    char *pageBuf = NULL;
    char *respBuf = NULL;

    if (!SetFdNonblock(connFd)) {
        printf("[SERVER] failed to set non-blocking mode\n");
        return -1;
    }
    HITLS_Ctx *ctx = HITLS_New(config);
    if (ctx == NULL) {
        printf("[SERVER] HITLS_New failed\n");
        return -1;
    }
    uio = BSL_UIO_New(BSL_UIO_TcpMethod());
    if (uio == NULL ||
        BSL_UIO_Ctrl(uio, BSL_UIO_SET_FD, (int32_t)sizeof(connFd), &connFd) != 0 ||
        HITLS_SetUio(ctx, uio) != HITLS_SUCCESS) {
        printf("[SERVER] UIO setup failed\n");
        goto EXIT;
    }
    BSL_UIO_Free(uio);
    uio = NULL;

    if (statusPage) {
#ifdef HITLS_TLS_FEATURE_INDICATOR
        capture = (MtcClientHelloCapture *)BSL_SAL_Calloc(1u, sizeof(*capture));
        if (capture == NULL) {
            printf("[SERVER] failed to allocate ClientHello capture buffer\n");
            goto EXIT;
        }
        if (HITLS_SetMsgCb(ctx, AdaptiveStatusPageMsgCb) != HITLS_SUCCESS ||
            HITLS_SetMsgCbArg(ctx, capture) != HITLS_SUCCESS) {
            printf("[SERVER] failed to register per-connection msgCb\n");
            goto EXIT;
        }
#endif
    }

    int acceptRes = AcceptWithDeadline(ctx, connFd);
    if (acceptRes == 0) {
        printf("[SERVER] handshake timed out\n");
        goto EXIT;
    }
    if (acceptRes < 0) {
        printf("[SERVER] handshake FAILED: 0x%x (no servable cert for this ClientHello?)\n",
            HITLS_GetErrorCode(ctx));
        goto EXIT;
    }
    handshakeOk = true;

    bool useMtc = false;
    bool useLandmark = false;
    (void)HITLS_GetMtcNegotiatedInfo(ctx, &useMtc, &useLandmark);
    const uint8_t *peerIds = NULL;
    uint32_t peerIdsLen = 0;
    (void)HITLS_GetPeerTrustAnchorIds(ctx, &peerIds, &peerIdsLen);
    const char *sent = !useMtc ? "X.509" : (useLandmark ? "landmark-relative MTC" : "standalone MTC");
    printf("[SERVER] ClientHello -> sent %-22s (useMtc=%d useLandmark=%d peerAnchorsLen=%u)\n",
        sent, useMtc, useLandmark, peerIdsLen);

    uint8_t req[4096] = {0};
    uint32_t reqLen = 0;
    int hdrRes = ReadHttpRequestHeaders(ctx, connFd, req, (uint32_t)(sizeof(req) - 1u), &reqLen);
    if (hdrRes == 0) {
        printf("[SERVER] HTTP request read timed out\n");
        goto EXIT;
    }
    if (hdrRes < 0) {
        printf("[SERVER] incomplete or failed HTTP request\n");
        goto EXIT;
    }
    req[reqLen] = '\0';

    if (statusPage) {
        pageBuf = (char *)BSL_SAL_Malloc(STATUS_PAGE_BODY_CAP);
        respBuf = (char *)BSL_SAL_Malloc(STATUS_PAGE_BODY_CAP + STATUS_PAGE_HDR_CAP);
        if (pageBuf == NULL || respBuf == NULL) {
            printf("[SERVER] failed to allocate status page buffers\n");
            goto EXIT;
        }
        int bodyLen = BuildMtcDemoPage(ctx, capture, pageBuf, STATUS_PAGE_BODY_CAP);
        if (bodyLen <= 0) {
            printf("[SERVER] failed to render status page\n");
            goto EXIT;
        }
        int httpLen = snprintf(respBuf, STATUS_PAGE_BODY_CAP + STATUS_PAGE_HDR_CAP,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
            "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
            bodyLen, pageBuf);
        if (httpLen <= 0 || (size_t)httpLen >= STATUS_PAGE_BODY_CAP + STATUS_PAGE_HDR_CAP) {
            printf("[SERVER] status page HTTP response overflow\n");
            goto EXIT;
        }
        if (WriteAllTls(ctx, connFd, (const uint8_t *)respBuf, (uint32_t)httpLen) != 0) {
            printf("[SERVER] failed to send status page\n");
            goto EXIT;
        }
    } else {
        char body[192];
        int blen = snprintf(body, sizeof(body),
            "<h1>openHiTLS MTC adaptive</h1><p>server sent: <b>%s</b></p>", sent);
        if (blen <= 0 || (size_t)blen >= sizeof(body)) {
            goto EXIT;
        }
        uint8_t rsp[384];
        int n = snprintf((char *)rsp, sizeof(rsp),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n"
            "Connection: close\r\n\r\n%s",
            blen, body);
        if (n <= 0 || (size_t)n >= sizeof(rsp) || WriteAllTls(ctx, connFd, rsp, (uint32_t)n) != 0) {
            goto EXIT;
        }
    }
    rc = 0;

EXIT:
    BSL_SAL_FREE(respBuf);
    BSL_SAL_FREE(pageBuf);
    BSL_UIO_Free(uio);
    if (handshakeOk) {
        CloseWithBriefRetry(ctx, connFd);
    }
    HITLS_Free(ctx);
    BSL_SAL_FREE(capture);
    return rc;
}

int main(int argc, char *argv[])
{
    setvbuf(stdout, NULL, _IONBF, 0);
    Opts o = {
        .port = 14433,
        .loadX509 = true,
        .statusPage = false,
        .maxConns = 0,
        .standaloneCert = "mtc_data/standalone_mtc.pem",
        .landmarkCert = "mtc_data/landmark_mtc.pem",
        .mtcKey = "mtc_data/mtc_server.key",
        .x509Cert = "mtc_data/x509.crt",
        .x509Key = "mtc_data/x509.key",
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p <= 0 || p > 65535) {
                printf("[SERVER] invalid --port\n");
                return 1;
            }
            o.port = (uint16_t)p;
        } else if (strcmp(argv[i], "--no-x509") == 0) {
            o.loadX509 = false;
        } else if (strcmp(argv[i], "--status-page") == 0) {
            o.statusPage = true;
        } else if (strcmp(argv[i], "--accept-once") == 0) {
            o.maxConns = 1u;
        } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v <= 0) {
                printf("[SERVER] invalid --max-conns\n");
                return 1;
            }
            o.maxConns = (uint32_t)v;
        } else if (strcmp(argv[i], "--standalone") == 0 && i + 1 < argc) {
            o.standaloneCert = argv[++i];
        } else if (strcmp(argv[i], "--landmark-cert") == 0 && i + 1 < argc) {
            o.landmarkCert = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            o.mtcKey = argv[++i];
        } else if (strcmp(argv[i], "--x509-cert") == 0 && i + 1 < argc) {
            o.x509Cert = argv[++i];
        } else if (strcmp(argv[i], "--x509-key") == 0 && i + 1 < argc) {
            o.x509Key = argv[++i];
        } else {
            printf("[SERVER] unknown or incomplete option: %s\n", argv[i]);
            return 1;
        }
    }

    if (CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL) != 0 || HITLS_CertMethodInit() != HITLS_SUCCESS) {
        printf("[SERVER] Crypto/TLS init failed\n");
        CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
        return 1;
    }
    HITLS_CryptMethodInit();

    struct sigaction sa = {0};
    sa.sa_handler = HandleStopSignal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int exitCode = 1;
    int listenFd = -1;
    HITLS_Config *config = BuildConfig(&o);
    if (config == NULL) {
        printf("[SERVER] failed to build config\n");
        goto CLEANUP;
    }

    listenFd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd < 0) {
        printf("[SERVER] socket() failed\n");
        goto CLEANUP;
    }
    int opt = 1;
    (void)setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(o.port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(listenFd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listenFd, LISTEN_BACKLOG) != 0) {
        printf("[SERVER] bind/listen(port=%u) failed\n", o.port);
        goto CLEANUP;
    }
    printf("[SERVER] adaptive MTC server on https://127.0.0.1:%u/ (status_page=%s)\n",
        o.port, o.statusPage ? "on" : "off");
    printf("[SERVER] loaded certs: %sstandalone-MTC + landmark-MTC\n", o.loadX509 ? "X.509 + " : "");
    printf("[SERVER] cert chosen per ClientHello (trust_anchors). Waiting...\n");

    exitCode = 0;
    uint32_t served = 0;
    while (!g_stop && (o.maxConns == 0 || served < o.maxConns)) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int connFd = accept(listenFd, (struct sockaddr *)&peer, &plen);
        if (connFd < 0) {
            if (errno == EINTR && g_stop) {
                break;
            }
            continue;
        }
        if (o.maxConns > 0) {
            int ret = ServeConnection(connFd, config, o.statusPage);
            close(connFd);
            if (ret != 0) {
                exitCode = 1;
            }
            served++;
            continue;
        }
        pid_t pid = fork();
        if (pid < 0) {
            printf("[SERVER] fork() failed\n");
            close(connFd);
            continue;
        }
        if (pid == 0) {
            close(listenFd);
            int ret = ServeConnection(connFd, config, o.statusPage);
            close(connFd);
            HITLS_CFG_FreeConfig(config);
            CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
            _exit(ret == 0 ? 0 : 1);
        }
        close(connFd);
    }

CLEANUP:
    if (listenFd >= 0) {
        close(listenFd);
    }
    HITLS_CFG_FreeConfig(config);
    CRYPT_EAL_Cleanup(CRYPT_EAL_INIT_ALL);
    return exitCode;
}
