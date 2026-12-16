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

/**
 * @defgroup hitls_config
 * @ingroup tls
 * @brief    TLS parameter configuration
 */

#ifndef HITLS_CONFIG_H
#define HITLS_CONFIG_H

#include <stdbool.h>
#include <stdint.h>
#if defined(__has_include)
#if __has_include("hitls_feature_config.h")
#include "hitls_feature_config.h"
#endif
#endif
#include "hitls_type.h"
#include "hitls_crypt_type.h"
#include "hitls_cert_type.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
* @ingroup hitls_config
* @brief   (D)TLCP 1.1 version
*/
#define HITLS_VERSION_TLCP_DTLCP11 0x0101u

/**
 * @ingroup  hitls_config
 * @brief    TLS any version
*/
#define HITLS_TLS_ANY_VERSION 0x03ffu

/**
 * @ingroup  hitls_config
 * @brief    SSL3.0 version number
*/
#define HITLS_VERSION_SSL30 0x0300u

/**
 * @ingroup  hitls_config
 * @brief    TLS1.0 version number
*/
#define HITLS_VERSION_TLS10 0x0301u

/**
 * @ingroup  hitls_config
 * @brief    TLS1.1 version number
*/
#define HITLS_VERSION_TLS11 0x0302u

/**
  * @ingroup  hitls_config
  * @brief    TLS1.2 version
 */
#define HITLS_VERSION_TLS12 0x0303u

/**
  * @ingroup  config
  * @brief    TLS 1.3 version
 */
#define HITLS_VERSION_TLS13 0x0304u

/**
  * @ingroup  config
  * @brief    Prefix of SSL 3.0 or later
 */
#define HITLS_VERSION_TLS_MAJOR 0x03u

/**
 * @ingroup  hitls_config
 * @brief    DTLS any version
*/
#define HITLS_DTLS_ANY_VERSION 0xfe00u

/**
  * @ingroup hitls_config
  * @brief   DTLS 1.2 version
 */
#define HITLS_VERSION_DTLS12 0xfefdu

/**
  * @ingroup hitls_config
  * @brief   DTLS 1.3 version
 */
#define HITLS_VERSION_DTLS13 0xfefcu

/**
  * @ingroup hitls_config
  * @brief Maximum size of the configuration data
 */
#define HITLS_CFG_MAX_SIZE 1024

/**
  * @ingroup hitls_config
  * @brief Configure the maximum size of the TLS1_3 cipher suite
 */
#define TLS13_CIPHERSUITES_MAX_LEN 80

/**
  * @ingroup hitls_config
  * @brief   enumerate ciphersuites supported by HITLS with IANA coding
 * */
typedef enum {
    HITLS_RSA_WITH_AES_128_CBC_SHA = 0x002F,
    HITLS_DHE_DSS_WITH_AES_128_CBC_SHA = 0x0032,
    HITLS_DHE_RSA_WITH_AES_128_CBC_SHA = 0x0033,
    HITLS_DH_ANON_WITH_AES_128_CBC_SHA = 0x0034,
    HITLS_RSA_WITH_AES_256_CBC_SHA = 0x0035,
    HITLS_DHE_DSS_WITH_AES_256_CBC_SHA = 0x0038,
    HITLS_DHE_RSA_WITH_AES_256_CBC_SHA = 0x0039,
    HITLS_DH_ANON_WITH_AES_256_CBC_SHA = 0x003A,
    HITLS_RSA_WITH_AES_128_CBC_SHA256 = 0x003C,
    HITLS_RSA_WITH_AES_256_CBC_SHA256 = 0x003D,
    HITLS_DHE_DSS_WITH_AES_128_CBC_SHA256 = 0x0040,
    HITLS_DHE_RSA_WITH_AES_128_CBC_SHA256 = 0x0067,
    HITLS_DHE_DSS_WITH_AES_256_CBC_SHA256 = 0x006A,
    HITLS_DHE_RSA_WITH_AES_256_CBC_SHA256 = 0x006B,
    HITLS_DH_ANON_WITH_AES_128_CBC_SHA256 = 0x006C,
    HITLS_DH_ANON_WITH_AES_256_CBC_SHA256 = 0x006D,
    HITLS_PSK_WITH_AES_128_CBC_SHA = 0x008C,
    HITLS_PSK_WITH_AES_256_CBC_SHA = 0x008D,
    HITLS_DHE_PSK_WITH_AES_128_CBC_SHA = 0x0090,
    HITLS_DHE_PSK_WITH_AES_256_CBC_SHA = 0x0091,
    HITLS_RSA_PSK_WITH_AES_128_CBC_SHA = 0x0094,
    HITLS_RSA_PSK_WITH_AES_256_CBC_SHA = 0x0095,
    HITLS_RSA_WITH_AES_128_GCM_SHA256 = 0x009C,
    HITLS_RSA_WITH_AES_256_GCM_SHA384 = 0x009D,
    HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256 = 0x009E,
    HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384 = 0x009F,
    HITLS_DHE_DSS_WITH_AES_128_GCM_SHA256 = 0x00A2,
    HITLS_DHE_DSS_WITH_AES_256_GCM_SHA384 = 0x00A3,
    HITLS_DH_ANON_WITH_AES_128_GCM_SHA256 = 0x00A6,
    HITLS_DH_ANON_WITH_AES_256_GCM_SHA384 = 0x00A7,
    HITLS_PSK_WITH_AES_128_GCM_SHA256 = 0x00A8,
    HITLS_PSK_WITH_AES_256_GCM_SHA384 = 0x00A9,
    HITLS_DHE_PSK_WITH_AES_128_GCM_SHA256 = 0x00AA,
    HITLS_DHE_PSK_WITH_AES_256_GCM_SHA384 = 0x00AB,
    HITLS_RSA_PSK_WITH_AES_128_GCM_SHA256 = 0x00AC,
    HITLS_RSA_PSK_WITH_AES_256_GCM_SHA384 = 0x00AD,
    HITLS_PSK_WITH_AES_128_CBC_SHA256 = 0x00AE,
    HITLS_PSK_WITH_AES_256_CBC_SHA384 = 0x00AF,
    HITLS_DHE_PSK_WITH_AES_128_CBC_SHA256 = 0x00B2,
    HITLS_DHE_PSK_WITH_AES_256_CBC_SHA384 = 0x00B3,
    HITLS_RSA_PSK_WITH_AES_128_CBC_SHA256 = 0x00B6,
    HITLS_RSA_PSK_WITH_AES_256_CBC_SHA384 = 0x00B7,
    HITLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA = 0xC009,
    HITLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA = 0xC00A,
    HITLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = 0xC013,
    HITLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = 0xC014,
    HITLS_ECDH_ANON_WITH_AES_128_CBC_SHA = 0xC018,
    HITLS_ECDH_ANON_WITH_AES_256_CBC_SHA = 0xC019,
    HITLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 = 0xC023,
    HITLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 = 0xC024,
    HITLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0xC027,
    HITLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 = 0xC028,
    HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B,
    HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C,
    HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F,
    HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030,
    HITLS_ECDHE_PSK_WITH_AES_128_CBC_SHA = 0xC035,
    HITLS_ECDHE_PSK_WITH_AES_256_CBC_SHA = 0xC036,
    HITLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 = 0xC037,
    HITLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 = 0xC038,
    HITLS_RSA_WITH_AES_128_CCM = 0xC09C,
    HITLS_RSA_WITH_AES_256_CCM = 0xC09D,
    HITLS_DHE_RSA_WITH_AES_128_CCM = 0xC09E,
    HITLS_DHE_RSA_WITH_AES_256_CCM = 0xC09F,
    HITLS_RSA_WITH_AES_128_CCM_8 = 0xC0A0,
    HITLS_RSA_WITH_AES_256_CCM_8 = 0xC0A1,
    HITLS_PSK_WITH_AES_256_CCM = 0xC0A5,
    HITLS_DHE_PSK_WITH_AES_128_CCM = 0xC0A6,
    HITLS_DHE_PSK_WITH_AES_256_CCM = 0xC0A7,
    HITLS_ECDHE_ECDSA_WITH_AES_128_CCM = 0xC0AC,
    HITLS_ECDHE_ECDSA_WITH_AES_256_CCM = 0xC0AD,
    HITLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8,
    HITLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9,
    HITLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAA,
    HITLS_PSK_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAB,
    HITLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAC,
    HITLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAD,
    HITLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 = 0xCCAE,
    HITLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 = 0xD001,
    HITLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 = 0xD002,
    HITLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256 = 0xD005,

    /* TLS1.3 cipher suite */
    HITLS_AES_128_GCM_SHA256 = 0x1301,
    HITLS_AES_256_GCM_SHA384 = 0x1302,
    HITLS_CHACHA20_POLY1305_SHA256 = 0x1303,
    HITLS_AES_128_CCM_SHA256 = 0x1304,
    HITLS_AES_128_CCM_8_SHA256 = 0x1305,
    /* RFC 8998 */
    HITLS_SM4_GCM_SM3 = 0x00C6,
    HITLS_SM4_CCM_SM3 = 0x00C7,
    /* TLCP 1.1 cipher suite */
    HITLS_ECDHE_SM4_CBC_SM3 = 0xE011,
    HITLS_ECC_SM4_CBC_SM3 = 0xE013,
    HITLS_ECDHE_SM4_GCM_SM3 = 0xE051,
    HITLS_ECC_SM4_GCM_SM3 = 0xE053,
} HITLS_CipherSuite;

/**
 * @ingroup hitls_config
 * @brief   Create DTLS12 configuration items, including the default settings. The user can call the
 *          HITLS_CFG_SetXXX interface to modify the settings.
 * @attention The default configuration is as follows:
    Version number: HITLS_VERSION_DTLS12
    Algorithm suite: HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        HITLS_DHE_DSS_WITH_AES_256_GCM_SHA384, HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        HITLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        HITLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        HITLS_DHE_DSS_WITH_AES_128_GCM_SHA256, HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:secp256r1, secp384r1, secp521r1, x25519, x448
    Extended Master Key: Not Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    Renegotiation: Not supported
    This API is a version-specific API. After the configuration context is created,
    the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport, HITLS_CFG_SetVersionSupport,
    HITLS_SetMinProtoVersion, or HITLS_SetMaxProtoVersion interface cannot be used to set other supported versions.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewDTLS12Config(void);

/**
 * @ingroup hitls_config
 * @brief   Create DTLS12 configuration items with provider, including the default settings.
 * Same as HITLS_CFG_NewDTLS12Config except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewDTLS12Config(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create DTLS1.3 configuration items, including the default settings.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, failed to apply for the object.
 */
HITLS_Config *HITLS_CFG_NewDTLS13Config(void);

/**
 * @ingroup hitls_config
 * @brief   Same as HITLS_CFG_NewDTLS13Config except that it requires libCtx and attribute parameters.
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 */
HITLS_Config *HITLS_CFG_ProviderNewDTLS13Config(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create TLCP configuration items, including default settings.
 * The user can call the HITLS_CFG_SetXXX interface to modify the settings.
 * @attention   The default configuration is as follows:
    Version number: HITLS_VERSION_TLCP_DTLCP11
    Algorithm suite: HITLS_ECDHE_SM4_CBC_SM3, HITLS_ECC_SM4_CBC_SM3
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:sm2
    Extended Master Key: Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    Renegotiation: Not supported
    This API is a version-specific API. After the configuration context is created,
    the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport, HITLS_CFG_SetVersionSupport,
    HITLS_SetMinProtoVersion, or HITLS_SetMaxProtoVersion interface cannot be used to set other supported versions.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, object application failed.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewTLCPConfig(void);

/**
 * @ingroup hitls_config
 * @brief   Create TLCP configuration items with provider, including the default settings.
 * Same as HITLS_CFG_NewTLCPConfig except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewTLCPConfig(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create DTLCP configuration items, including the default settings. The user can call the
 *          HITLS_CFG_SetXXX interface to modify the settings.
 *
 * @attention The default configuration is as follows:
    Version number: HITLS_VERSION_TLCP_DTLCP11
    Algorithm suite: HITLS_ECDHE_SM4_CBC_SM3, HITLS_ECC_SM4_CBC_SM3, HITLS_ECDHE_SM4_GCM_SM3, HITLS_ECC_SM4_GCM_SM3
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:sm2
    Extended Master Key: Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    Renegotiation: Not supported
    This API is a version-specific API. After the configuration context is created,
    the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport, HITLS_CFG_SetVersionSupport,
    HITLS_SetMinProtoVersion, or HITLS_SetMaxProtoVersion interface cannot be used to set other supported versions.
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, object application failed.
 */
HITLS_Config *HITLS_CFG_NewDTLCPConfig(void);

/**
 * @ingroup hitls_config
 * @brief   Create DTLCP configuration items with provider, including the default settings. Same as
 * HITLS_CFG_NewDTLCPConfig except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewDTLCPConfig(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create a TLS12 configuration item, including the default configuration.
 * The user can call the HITLS_CFG_SetXXX interface to modify the configuration.
 * @attention   The default configuration is as follows:
    Version number: HITLS_VERSION_TLS12
    Algorithm suite: HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        HITLS_DHE_DSS_WITH_AES_256_GCM_SHA384, HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        HITLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        HITLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        HITLS_DHE_DSS_WITH_AES_128_GCM_SHA256, HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:secp256r1, secp384r1, secp521r1, x25519, x448
    Extended Master Key: Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    Renegotiation: Not supported
    This API is a version-specific API. After the configuration context is created,
    the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport, HITLS_CFG_SetVersionSupport,
    HITLS_SetMinProtoVersion, or HITLS_SetMaxProtoVersion interface cannot be used to set other supported versions.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, object application failed.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewTLS12Config(void);

/**
 * @ingroup hitls_config
 * @brief   Create TLS12 configuration items with provider, including the default settings.
 * Same as HITLS_CFG_NewTLS12Config, except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewTLS12Config(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Creates the default TLS13 configuration.
 * The HITLS_CFG_SetXXX interface can be used to modify the default TLS13 configuration.
 * @attention   The default configuration is as follows:
    Version number: HITLS_VERSION_TLS13
    Algorithm suite: HITLS_AES_128_GCM_SHA256, HITLS_CHACHA20_POLY1305_SHA256, HITLS_AES_128_GCM_SHA256
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:secp256r1, secp384r1, secp521r1, x25519, x448
    Extended Master Key: Enabled
    Signature algorithm: rsa, ecdsa, eddsa
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    This API is a version-specific API. After the configuration context is created,
    the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport,
    HITLS_CFG_SetVersionSupport, HITLS_SetMinProtoVersion, and HITLS_SetMaxProtoVersion
    interface cannot be used to set other supported versions.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewTLS13Config(void);

/**
 * @ingroup hitls_config
 * @brief   Create TLS13 configuration items with provider, including the default settings.
 * Same as HITLS_CFG_NewTLS13Config, except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewTLS13Config(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create full TLS configurations. The HITLS_CFG_SetXXX interface can be used to modify the configurations.
 * @attention   The default configuration is as follows:
    Version number: HITLS_VERSION_SSL30, HITLS_VERSION_TLS10,
                    HITLS_VERSION_TLS11, HITLS_VERSION_TLS12, HITLS_VERSION_TLS13
    Algorithm suite: HITLS_AES_128_GCM_SHA256, HITLS_CHACHA20_POLY1305_SHA256, HITLS_AES_128_GCM_SHA256
            HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            HITLS_DHE_DSS_WITH_AES_256_GCM_SHA384, HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
            HITLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            HITLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, HITLS_DHE_DSS_WITH_AES_128_GCM_SHA256,
            HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            HITLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, HITLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
            HITLS_DHE_RSA_WITH_AES_256_CBC_SHA, HITLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            HITLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, HITLS_DHE_RSA_WITH_AES_128_CBC_SHA,
            HITLS_RSA_WITH_AES_256_CBC_SHA, HITLS_RSA_WITH_AES_128_CBC_SHA,
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:secp256r1, secp384r1, secp521r1, x25519, x448, brainpool256r1, brainpool384r1, brainpool521r1
    Extended Master Key: Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    This interface is a unified configuration interface. After a configuration context is created,
    it can be used with the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport,
    HITLS_CFG_SetVersionSupport, HITLS_SetMinProtoVersion, and HITLS_SetMaxProtoVersion are used together,
    Set the supported version. However, only the TLS configuration item is configured in this interface.
    Therefore, the DTLS version cannot be set.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, object application failed.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewTLSConfig(void);

/**
 * @ingroup hitls_config
 * @brief   Create TLS configuration items with provider, including the default settings. Same as HITLS_CFG_NewTLSConfig
 * except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewTLSConfig(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Create full DTLS configurations. The HITLS_CFG_SetXXX interface can be called
 * to modify the DTLS configuration.
 * @attention   The default configuration is as follows:
    Version number: HITLS_VERSION_DTLS10, HITLS_VERSION_DTLS12
    Algorithm suite: HITLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, HITLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            HITLS_DHE_DSS_WITH_AES_256_GCM_SHA384, HITLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
            HITLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            HITLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, HITLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            HITLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, HITLS_DHE_DSS_WITH_AES_128_GCM_SHA256,
            HITLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    EC point format: HITLS_POINT_FORMAT_UNCOMPRESSED
    groups:secp256r1, secp384r1, secp521r1, x25519, x448, brainpool256r1, brainpool384r1, brainpool521r1
    Extended Master Key: Enabled
    Signature algorithm: All signature algorithms in the HITLS_SignHashAlgo table
    Dual-ended check: Disabled
    Allow Client No Certificate: Not Allowed
    This interface is a unified configuration interface. After a configuration context is created,
    it can be used with the HITLS_SetVersion, HITLS_CFG_SetVersion, HITLS_SetVersionSupport,
    HITLS_CFG_SetVersionSupport, HITLS_SetMinProtoVersion, and HITLS_SetMaxProtoVersion are used together,
    Set the supported version. However, only the DTLS configuration item is configured in this interface.
    Therefore, the TLS version cannot be set.
 * @return  HITLS_Config, object pointer succeeded.
 * @return  NULL, Object application failed.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_NewDTLSConfig(void);

/**
 * @ingroup hitls_config
 * @brief   Create DTLS configuration items with provider, including the default settings.
 * Same as HITLS_CFG_NewDTLSConfig, except that it requires libCtx and attribute parameters.
 *
 * @param[in] libCtx: The library context.
 * @param[in] attrName: The attribute name.
 *
 * @retval  HITLS_Config, object pointer succeeded.
 * @retval  NULL, failed to apply for the object.
 * @see HITLS_CFG_FreeConfig
 */
HITLS_Config *HITLS_CFG_ProviderNewDTLSConfig(HITLS_Lib_Ctx *libCtx, const char *attrName);

/**
 * @ingroup hitls_config
 * @brief   Release the config file.
 *
 * @param   config [OUT] Config handle.
 * @return  void
 */
void HITLS_CFG_FreeConfig(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   The reference counter of config increases by 1.
 *
 * @param   config [OUT] Config handle.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_UpRef(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Set the supported version number range.
 * @param   config      [OUT] Config handle
 * @param   minVersion  [IN] Minimum version number
 * @param   maxVersion  [IN] Maximum version number
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS.
 * Currently, only DTLS 1.2.
 * HITLS_CFG_NewDTLSConfig, HITLS_CFG_NewTLSConfig can be used with full configuration interfaces.
 * If TLS full configuration is configured, only the TLS version can be set.
 * If DTLS full configuration is configured, only the DTLS version can be set.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetVersion(HITLS_Config *config, uint16_t minVersion, uint16_t maxVersion);

/**
 * @ingroup hitls_config
 * @brief   Setting the disabled version number.
 *
 * @param   config  [OUT] Config handle
 * @param   noversion [IN] Disabled version number.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetVersionForbid(HITLS_Config *config, uint32_t noVersion);

/**
 * @ingroup hitls_config
 * @brief   Set whether to support renegotiation.
 *
 * @param   config   [OUT] Config handle
 * @param   support  [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @attention If you enable this feature, it is recommended to also set HITLS_CFG_SetLegacyRenegotiateSupport
 *            to false and HITLS_CFG_GetExtendedMasterSecretMode to HITLS_EMS_MODE_FORCE, otherwise renegotiation
 *            attacks and triple handshake attacks may be possible.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetRenegotiationSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Set whether to automatically perform KeyUpdate near the record key usage limit.
 *
 * @param   config   [OUT] Config handle
 * @param   support  [IN] Whether to enable automatic KeyUpdate. The options are as follows: True: yes; False: no.
 * @attention This setting takes effect only for TLS 1.3 and future DTLS 1.3 implementations.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetAutoKeyUpdateSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Query whether automatic KeyUpdate is enabled.
 *
 * @param   config    [IN] Config handle
 * @param   isSupport [OUT] Whether automatic KeyUpdate is enabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config or isSupport is null.
 */
int32_t HITLS_CFG_GetAutoKeyUpdateSupport(const HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set whether to allow a renegotiate request from the client
 * @param   config   [OUT] Config handle
 * @param   support  [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetClientRenegotiateSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Set whether to abort handshake when server doesn't support SecRenegotiation
 * @param   config   [OUT] Config handle
 * @param   support  [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetLegacyRenegotiateSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Set whether to abort handshake when client doesn't support SecRenegotiation
 * @param   config   [OUT] Config handle
 * @param   forbid   [IN] Whether to forbid the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetForbidLegacyClientRenegotiate(HITLS_Config *config, bool forbid);

/**
 * @ingroup hitls_config
 * @brief   Set whether to support session restoration during renegotiation.
 * By default, session restoration is not supported.
 * @param   config   [OUT] Config handle
 * @param   support  [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetResumptionOnRenegoSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Sets whether to verify the client certificate.
            Client: This setting has no impact
            Server: The certificate request will be sent.
 * @param   config  [OUT] Config handle
 * @param   support [IN] Indicates whether the client certificate can be verified.True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, The config parameter is empty.
 * @attention The settings on the client are invalid. Only the settings on the server take effect.
 * If this parameter is not set, single-ended verification is used by default.
 */
int32_t HITLS_CFG_SetClientVerifySupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Sets whether to allow the client certificate to be empty.
 *          This parameter takes effect only when client certificate verification is enabled.
            Client: This setting has no impact
            Server: Check whether the certificate passes the verification when receiving an empty
               certificate from the client. The verification passes by default.
 * @param   config  [OUT] Config handle
 * @param   support [IN] Indicates whether the authentication is successful when no client certificate is available.
            true: The server still passes the verification when the certificate sent by the client is empty.
            false: The server fails to pass the verification when the certificate sent by the client is empty.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, The config parameter is empty.
 */
int32_t HITLS_CFG_SetNoClientCertSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Sets whether to forcibly support extended master keys.
 *
 * @param   config  [OUT] Config handle
 * @param   support [IN] Indicates whether to forcibly support extended master keys.
 The options are as follows: True: yes; False: no. The default value is true.
 * @retval  HITLS_SUCCESS.
 * @retval  HITLS_NULL_INPUT, config is NULL
 */
int32_t HITLS_CFG_SetExtendedMasterSecretSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Set whether the DH parameter can be automatically selected by users.
 * If the value is true, the DH parameter is automatically selected based on the length of the
 * certificate private key. If the value is false, the DH parameter needs to be set.
 *
 * @param   config  [OUT] Config handle
 * @param   support [IN] Whether to support the function. The options are as follows: True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetDhAutoSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Set the DH parameter specified by the user.
 *
 * @param   config  [OUT] Config handle
 * @param   dhPkey [IN] User-specified DH key.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is empty, or dhPkey is empty.
 */
int32_t HITLS_CFG_SetTmpDh(HITLS_Config *config, HITLS_CRYPT_Key *dhPkey);

/**
 * @ingroup hitls_config
 * @brief   Query whether renegotiation is supported.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Whether to support renegotiation
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetRenegotiationSupport(const HITLS_Config *config, bool *isSupport);


/**
 * @ingroup hitls_config
 * @brief   Query whether the client certificate can be verified.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether to verify the client certificate.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetClientVerifySupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Query whether support there is no client certificate. This parameter takes effect
 * only when the client certificate is verified.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether to support the function of not having a client certificate.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetNoClientCertSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Query whether extended master keys are supported.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether to support the extended master key.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetExtendedMasterSecretSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set extended master secret mode.
 *
 * @param   config [IN] TLS config handle
 * @param   mode   [IN] EMS mode. See HITLS_EMS_MODE_*.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, if config is NULL.
 * @retval  HITLS_INVALID_INPUT, if mode is invalid.
 */
int32_t HITLS_CFG_SetExtendedMasterSecretMode(HITLS_Config *config, int32_t mode);

/**
 * @ingroup hitls_config
 * @brief   Get extended master secret mode.
 *
 * @param   config [IN] TLS config handle
 * @param   mode   [OUT] EMS mode. See HITLS_EMS_MODE_*.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, if config or mode is NULL.
 */
int32_t HITLS_CFG_GetExtendedMasterSecretMode(HITLS_Config *config, int32_t *mode);

/**
 * @ingroup hitls_config
 * @brief   Query whether the DH parameter can be automatically selected by the user. If yes,
 * the DH parameter will be automatically selected based on the length of the certificate private key.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether to support the function of automatically selecting the DH parameter.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetDhAutoSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Setting whether to support post-handshake auth takes effect only for TLS1.3.
            client: If the client supports pha, the client sends pha extensions.
            Server: Whether send certificate request in first handshake if client has sent pha extension.
 * @param   config  [OUT] Config handle
 * @param   support [IN] Whether to support pha
            True: pha is supported.
            False: pha is not supported.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, The config parameter is empty.
 * @attention Before enabling this function on the server, enable HITLS_CFG_SetClientVerifySupport.
 * Otherwise, the configuration does not take effect.
 * @attention HITLS_QUIC_TLS_SetQuicTlsMethod disables this setting on the connection because QUIC forbids PHA.
 */
int32_t HITLS_CFG_SetPostHandshakeAuthSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Query whether the post-handshake AUTH function is supported.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether to support post-handshake AUTH.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetPostHandshakeAuthSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set whether to continue the handshake when certificate verification fails.
 *
 * @param   config  [IN] Config handle
 * @param   support [IN] True: continue on verification failure; False: terminate on failure
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetVerifyNoneSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Query whether to continue the handshake when certificate verification fails.
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether continuing on verification failure is supported
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetVerifyNoneSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set whether request client certificate only once is supported
 *
 * @param   config  [OUT] TLS link configuration
 * @param   support [IN] True: yes; False: no.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetClientOnceVerifySupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Query whether request client certificate only once is supported
 *
 * @param   config   [IN] Config handle
 * @param   isSupport   [OUT] Indicates whether the client certificate can be requested only once.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetClientOnceVerifySupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief  Set the supported cipher suites. The sequence of the cipher suites affects the priority of the selected
 * cipher suites. The cipher suite with the highest priority is the first.
 * @attention This setting will automatically filter out unsupported cipher suites.
 * @param   config [OUT] Config handle.
 * @param   cipherSuites [IN] cipher suite array, corresponding to the HITLS_CipherSuite enumerated value.
 * @param   cipherSuitesSize [IN] cipher suite array length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetCipherSuites(HITLS_Config *config, const uint16_t *cipherSuites, uint32_t cipherSuitesSize);

/**
 * @ingroup hitls_config
 * @brief  Get the supported cipher suites array.
 * @param   config [IN] Config handle.
 * @param   data [OUT] Array for storing cipher suites.
 * @param   dataLen [IN] Array length.
 * @param   cipherSuitesSize [OUT] cipher suite array length.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetCipherSuites(HITLS_Config *config, uint16_t *data, uint32_t dataLen, uint32_t *cipherSuitesSize);

/**
 * @ingroup hitls_config
 * @brief   Clear the TLS1.3 cipher suite.
 *
 * @param   config [IN] Config handle.
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_ClearTLS13CipherSuites(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Set the format of the ec point.
 * @attention Currently, this parameter can only be set to HITLS_ECPOINTFORMAT_UNCOMPRESSED.
 *
 * @param   config [OUT] Config context.
 * @param   pointFormats [IN] EC point format, corresponding to the HITLS_ECPointFormat enumerated value.
 * @param   pointFormatsSize [IN] EC point format length
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetEcPointFormats(HITLS_Config *config, const uint8_t *pointFormats, uint32_t pointFormatsSize);

/**
 * @ingroup hitls_config
 * @brief   Set the group supported during key exchange. The group supported
 * by HiTLS can be queried in HITLS_NamedGroup.
 * @attention If a group is not supported, an error will be reported during configuration check.
 * @param   config [OUT] Config context.
 * @param   groups [IN] Key exchange group. Corresponds to the HITLS_NamedGroup enumerated value.
 * @param   groupsSize [IN] Group length
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetGroups(HITLS_Config *config, const uint16_t *groups, uint32_t groupsSize);

/**
 * @ingroup hitls_config
 * @brief   Set the group supported during key exchange. The group supported
 * by HiTLS can be queried in HITLS_NamedGroup.
 * @attention If a group is not supported, an error will be reported during configuration check.
 * @param   config [OUT] Config context.
 * @param   groupNames [IN] Key exchange group. Separate with colons,
 * for example, "HITLS_EC_GROUP_SECP256R1:HITLS_EC_GROUP_SECP384R1"
 * @param   groupNamesLen [IN] Key exchange group string length
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetGroupList(HITLS_Config *config, const char *groupNames, uint32_t groupNamesLen);

/**
 * @ingroup hitls_config
 * @brief   Set the signature algorithms supported during negotiation. The signature algorithms supported
 * by the HiTLS can be queried in the HITLS_SignHashAlgo file.
 * @attention If an unsupported signature algorithm is set, an error will be reported during configuration check.
 * @param   config      [OUT] Config context
 * @param   signAlgs    [IN] Signature algorithm array, that is, the enumerated value of HITLS_SignHashAlgo.
 * @param   signAlgsSize [IN] Signature algorithm array length
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetSignature(HITLS_Config *config, const uint16_t *signAlgs, uint16_t signAlgsSize);

/**
 * @ingroup hitls_config
 * @brief   Get the IANA signature scheme codepoint by its configured signature algorithm name.
 * @param   config      [IN] Config context
 * @param   name        [IN] Signature algorithm name
 * @param   id          [OUT] IANA-defined signature scheme value
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetSignatureSchemeId(const HITLS_Config *config, const char *name, uint16_t *id);

/**
 * @ingroup hitls_config
 * @brief   Add the CA indicator, which is used when the peer certificate is requested.
 *
 * @param   config  [OUT] TLS link configuration
 * @param   caType  [IN] CA indication type
 * @param   data [IN] CA indication data
 * @param   len [IN] Data length
 * @return  HITLS_SUCCESS, if successful.
 *          For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_AddCAIndication(HITLS_Config *config, HITLS_TrustedCAType caType, const uint8_t *data, uint32_t len);

/**
 * @ingroup hitls_config
 * @brief   Obtain the CA list.
 *
 * @param   config [OUT] TLS link configuration
 * @return  CA list
 */
HITLS_TrustedCAList *HITLS_CFG_GetCAList(const HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Set the CA list.
 *
 * @param   config [in] TLS link configuration
 * @param   list [in] CA list
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetCAList(HITLS_Config *config, HITLS_TrustedCAList *list);

/**
 * @ingroup hitls_config
 * @brief   Clear the CA list.
 * @param   config [OUT] TLS link configuration
 * @return  CA list
 */
void HITLS_CFG_ClearCAList(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Set the key exchange mode, which is used by TLS1.3.
 *
 * @param   config  [OUT] TLS link configuration
 * @param   mode  [IN] TLS 1.3 handshake-profile bitmap. The supported bits are TLS13_KE_MODE_PSK_ONLY,
 * TLS13_KE_MODE_PSK_WITH_DHE, and, when RFC 9973 support is built in, TLS13_CERT_AUTH_WITH_EXTERNAL_PSK.
 * TLS13_CERT_AUTH_WITH_EXTERNAL_PSK maps to psk_dhe_ke on the wire; it is not a PskKeyExchangeMode value.
 * Unsupported bits are ignored when at least one supported bit is present. The RFC 9973 mode must be combined
 * with TLS13_KE_MODE_PSK_WITH_DHE; otherwise the configuration is rejected and remains unchanged.
 * @return  HITLS_SUCCESS, if successful; HITLS_CONFIG_INVALID_SET if no supported mode is selected or if
 *          TLS13_CERT_AUTH_WITH_EXTERNAL_PSK is used without TLS13_KE_MODE_PSK_WITH_DHE. For details about other
 *          error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetKeyExchMode(HITLS_Config *config, uint32_t mode);

/**
 * @ingroup hitls_config
 * @brief   Obtain the key exchange mode, which is used by TLS1.3.
 *
 * @param   config  [OUT] TLS link configuration
 * @return  Key exchange mode
 */
uint32_t HITLS_CFG_GetKeyExchMode(HITLS_Config *config);

/* If the ClientHello callback is successfully executed, the handshake continues */
#define HITLS_CLIENT_HELLO_SUCCESS 1
/* The  ClientHello callback fails. Send an alert message and terminate the handshake */
#define HITLS_CLIENT_HELLO_FAILED 0
/* The ClientHello callback is suspended. The handshake process is suspended and the callback is called again */
#define HITLS_CLIENT_HELLO_RETRY (-1)

/**
 * @ingroup hitls_config
 * @brief   ClientHello callback prototype for the server to process the callback.
 *
 * @param   ctx  [IN] Ctx context
 * @param   alert   [OUT] The callback that returns a failure should indicate the alert value to be sent in al.
 * @param   arg  [IN] Product input context
 * @retval  HITLS_CLIENT_HELLO_SUCCESS: successful.
 * @retval  HITLS_CLIENT_HELLO_RETRY: suspend the handshake process
 * @retval  HITLS_CLIENT_HELLO_FAILED: failed, send an alert message and terminate the handshake
 */
typedef int32_t (*HITLS_ClientHelloCb)(HITLS_Ctx *ctx, int32_t *alert, void *arg);

/**
 * @ingroup hitls_config
 * @brief   Set the cookie verification callback on the server.
 * @param   config [OUT] Config context
 * @param   callback [IN] ClientHello callback
 * @param   arg  [IN] Product input context
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetClientHelloCb(HITLS_Config *config, HITLS_ClientHelloCb callback, void *arg);

/**
 * @ingroup hitls_config
 * @brief   DTLS callback prototype for obtaining the timeout interval
 * @param   ctx  [IN] Ctx context
 * @param   us   [IN] Current timeout interval, Unit: microsecond
 * @return  Obtained timeout interval
 */
typedef uint32_t (*HITLS_DtlsTimerCb)(HITLS_Ctx *ctx, uint32_t us);

/**
 * @ingroup hitls_config
 * @brief   Set the DTLS obtaining timeout interval callback.
 * @param   config [OUT] Config context
 * @param   callback [IN] DTLS callback for obtaining the timeout interval
 * @return  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetDtlsTimerCb(HITLS_Config *config, HITLS_DtlsTimerCb callback);

/**
 * @ingroup hitls_config
 * @brief   Obtaining the Minimum Supported Version Number
 *
 * @param   config  [IN] Config context
 * @param   minVersion  [OUT] Minimum version supported
 * @return  HITLS_SUCCESS is obtained successfully.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetMinVersion(const HITLS_Config *config, uint16_t *minVersion);

/**
 * @ingroup hitls_config
 * @brief   Obtaining the Maximum supported version number
 *
 * @param   config  [IN] Config context
 * @param   maxVersion  [OUT] Maximum supported version
 * @return  HITLS_SUCCESS is obtained successfully.
 *          For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetMaxVersion(const HITLS_Config *config, uint16_t *maxVersion);

/**
 * @ingroup hitls_config
 * @brief   Obtain the symmetric encryption algorithm type based on the cipher suite.
 *
 * @param   cipher[IN] Cipher suite
 * @param   cipherAlg [OUT] Obtained symmetric encryption algorithm type.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetCipherId(const HITLS_Cipher *cipher, HITLS_CipherAlgo *cipherAlg);

/**
 * @ingroup hitls_config
 * @brief   Obtain the hash algorithm type based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @param   hashAlg [OUT] Obtained hash algorithm type.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetHashId(const HITLS_Cipher *cipher, HITLS_HashAlgo *hashAlg);

/**
 * @ingroup hitls_config
 * @brief   Obtain the MAC algorithm type based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @param   macAlg [OUT] Obtained MAC algorithm type.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetMacId(const HITLS_Cipher *cipher, HITLS_MacAlgo *macAlg);

/**
 * @ingroup hitls_config
 * @brief   Obtain the server authorization algorithm type based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @param   authAlg [OUT] Obtained server authorization type.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetAuthId(const HITLS_Cipher *cipher, HITLS_AuthAlgo *authAlg);

/**
 * @ingroup hitls_config
 * @brief   Obtain the key exchange algorithm type based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @param   kxAlg [OUT] Obtained key exchange algorithm type.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetKeyExchId(const HITLS_Cipher *cipher, HITLS_KeyExchAlgo *kxAlg);

/**
 * @ingroup hitls_config
 * @brief   Obtain the cipher suite name based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @return  "(NONE)" Invalid cipher suite.
 * @return  Name of the given cipher suite
 */
const uint8_t* HITLS_CFG_GetCipherSuiteName(const HITLS_Cipher *cipher);

/**
 * @ingroup hitls_config
 * @brief   Obtain the RFC standard name of the cipher suite based on the cipher suite.
 *
 * @param   cipherSuite [IN] cipher suite
 *
 * @return  "(NONE)" Invalid cipher suite.
 * @return  RFC standard name for the given cipher suite
 */
const uint8_t* HITLS_CFG_GetCipherSuiteStdName(const HITLS_Cipher *cipher);

/**
 * @ingroup hitls_config
 * @brief Obtain the corresponding cipher suite pointer based on the RFC Standard Name.
 *
 * @param stdName [IN] RFC Standard Name
 *
 * @return NULL. Failed to obtain the cipher suite.
 * @return Pointer to the obtained cipher suite information.
 */
const HITLS_Cipher* HITLS_CFG_GetCipherSuiteByStdName(const uint8_t* stdName);

/**
 * @ingroup hitls_config
 * @brief   Determine whether to use the AEAD algorithm based on the cipher suite information.
 *
 * @param   cipher [IN] Cipher suite information
 * @param   isAead [OUT] Indicates whether to use the AEAD algorithm.
 * @return  HITLS_SUCCESS, obtained successfully.
 *          HITLS_NULL_INPUT, the input parameter pointer is null.
 */
int32_t HITLS_CIPHER_IsAead(const HITLS_Cipher *cipher, bool *isAead);

/**
 * @ingroup hitls_config
 * @brief   Obtain the earliest TLS version supported by the cipher suite based on the cipher suite.
 *
 * @param   cipher [IN] Cipher suite
 * @param   version [OUT] Obtain the earliest TLS version supported by the cipher suite.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetCipherVersion(const HITLS_Cipher *cipher, int32_t *version);

/**
 * @ingroup hitls_config
 * @brief   Obtain the cipher suite pointer based on the cipher suite ID.
 *
 * @param   cipherSuite [IN] Cipher suite ID
 *
 * @return  HITLS_CONFIG_UNSUPPORT_CIPHER_SUITE, Unsupported cipher suites
 * @return  Pointer to the obtained cipher suite information.
 */
const HITLS_Cipher *HITLS_CFG_GetCipherByID(uint16_t cipherSuite);

/**
 * @ingroup hitls_config
 * @brief   Obtain the encryption ID in the cipher suite.
 *
 * @param   cipher [IN] Cipher suite.
 * @param   cipherSuite [OUT] Cipher suite ID.
 *
 * @retval  HITLS_CONFIG_UNSUPPORT_CIPHER_SUITE, Unsupported cipher suites.
 * @retval  Minimum TLS version supported by the given cipher suite.
 */
int32_t HITLS_CFG_GetCipherSuite(const HITLS_Cipher *cipher, uint16_t *cipherSuite);

/**
 * @ingroup hitls_config
 * @brief   Obtain the supported version number.
 *
 * @param   config  [IN] Config handle
 * @param   version [OUT] Supported version number.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_GetVersionSupport(const HITLS_Config *config, uint32_t *version);

/**
 * @ingroup hitls_config
 * @brief   Set the supported version number.
 * @param   config [OUT] Config handle
 * @param   version [IN] Supported version number.
 * @attention   The maximum version number and minimum version number must be both TLS and DTLS.
 * Currently, DTLS 1.3 and DTLS 1.2 are supported. This function is used together with the full configuration interfaces,
 * such as HITLS_CFG_NewDTLSConfig and HITLS_CFG_NewTLSConfig.
 * If the TLS full configuration is configured, only the TLS version can be set.
 * If full DTLS configuration is configured, only the DTLS version can be set.
 * The versions must be consecutive. By default, the minimum and maximum versions are supported.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetVersionSupport(HITLS_Config *config, uint32_t version);

/**
 * @ingroup hitls_config
 * @brief   This interface is used to verify the version in the premaster secret.
 * This interface takes effect on the server. The version must be earlier than 1.0, including 1.0.
 *
 * @param   config  [OUT] Config handle.
 * @param   needCheck [IN] Indicates whether to perform verification.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetNeedCheckPmsVersion(HITLS_Config *config, bool needCheck);

/**
 * @ingroup hitls_config
 * @brief   Set the function to support the specified feature.
 * @param   config  [OUT] Config handle.
 * @param   mode  [IN] Mode features to be enabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_SetModeSupport(HITLS_Config *config, uint32_t mode);

/**
 * @ingroup hitls_config
 * @brief   Disable the specified feature.
 * @param   config  [OUT] Config handle.
 * @param   mode  [IN] Mode features to be disabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
 */
int32_t HITLS_CFG_ClearModeSupport(HITLS_Config *config, uint32_t mode);

/**
 * @ingroup hitls_config
 * @brief   Obtain the mode of the function feature in the config file.
 * @param   config  [OUT] Config handle
 * @param   mode  [OUT] Mode obtains the output parameters of the mode.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is null.
*/
int32_t HITLS_CFG_GetModeSupport(const HITLS_Config *config, uint32_t *mode);

/**
 * @ingroup hitls_config
 * @brief   Set the quiet disconnection mode.
 *
 * @param   config [IN] TLS link configuration
 * @param   mode [IN] Mode type. The value 0 indicates that the quiet disconnection mode is disabled,
 * and the value 1 indicates that the quiet disconnection mode is enabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetQuietShutdown(HITLS_Config *config, int32_t mode);

/**
 * @ingroup hitls_config
 * @brief   Obtain the current quiet disconnection mode.
 *
 * @param   config [IN] TLS link configuration
 * @param   mode [OUT] Current quiet disconnection mode
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetQuietShutdown(const HITLS_Config *config, int32_t *mode);

/**
 * @ingroup hitls_config
 * @brief   Set the timeout period after the DTLS over UDP connection is complete.
 * If the timer expires, the system does not receive the finished message resent by the peer end.
 * If this parameter is set to 0, the default value 240 seconds is used.
 *
 * @param   config [IN] TLS link configuration
 * @param   timeoutVal [IN] Timeout time
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetDtlsPostHsTimeoutVal(HITLS_Config *config, uint32_t timeoutVal);

/**
 * @ingroup hitls_config
 * @brief   Configure automatic MTU queries for new DTLS connections.
 * @param   config [IN] TLS configuration.
 * @param   noQueryMtu [IN] True to disable automatic MTU queries. Defaults to false.
 * @retval  HITLS_SUCCESS on success, HITLS_NULL_INPUT for a null configuration.
 */
int32_t HITLS_CFG_SetNoQueryMtu(HITLS_Config *config, bool noQueryMtu);

/**
 * @ingroup hitls_config
 * @brief   Get the configured DTLS MTU query setting.
 * @param   config [IN] TLS configuration.
 * @param   noQueryMtu [OUT] True if automatic MTU queries are disabled.
 * @retval  HITLS_SUCCESS on success, HITLS_NULL_INPUT for a null argument.
 */
int32_t HITLS_CFG_GetNoQueryMtu(const HITLS_Config *config, bool *noQueryMtu);

/**
 * @ingroup hitls_config
 * @brief   Set the Encrypt-Then-Mac mode.
 *
 * @param   config [IN] TLS link configuration
 * @param   encryptThenMacType [IN] Current Encrypt-Then-Mac mode.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetEncryptThenMac(HITLS_Config *config, bool encryptThenMacType);

/**
 * @ingroup hitls_config
 * @brief   Obtain the Encrypt-Then-Mac type.
 *
 * @param   config [IN] TLS link configuration
 * @param   encryptThenMacType [OUT] Current Encrypt-Then-Mac mode
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetEncryptThenMac(const HITLS_Config *config, bool *encryptThenMacType);

/**
 * @ingroup hitls_config
 * @brief   Obtain the user data from the HiTLS Config object.
 * Generally, this function is called during the callback registered with the HiTLS.
 * @attention must be called before HITLS_Connect and HITLS_Accept.
 *            The life cycle of the user identifier must be longer than that of the TLS object.
 * @param   config [OUT] TLS connection handle.
 * @return  HITLS_SUCCESS, if successful.
 * @return  HITLS_NULL_INPUT, The TLS object pointer of the input parameter is null.
 */
void *HITLS_CFG_GetConfigUserData(const HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   User data is stored in the HiTLS Config. The user data can be obtained
 * from the callback registered with the HiTLS.
 * @attention  must be called before HITLS_Connect and HITLS_Accept.
 * The life cycle of the user identifier must be longer than that of the TLS object.
 * If the user data needs to be cleared, the HITLS_SetUserData(ctx, NULL) interface can be called directly.
 * The Clean interface is not provided separately.
 * @param   config [OUT] TLS connection handle.
 * @param   userData [IN] User identifier.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, The TLS object pointer of the input parameter is null.
 */
int32_t HITLS_CFG_SetConfigUserData(HITLS_Config *config, void *userData);

/**
 * @ingroup hitls_config
 * @brief   UserData free callback
 * @param  userData [IN] Pointer to user data to be freed.
 * @return void
 */
typedef void (*HITLS_ConfigUserDataFreeCb)(void *);

/**
 * @ingroup hitls_config
 * @brief   Sets the UserData free callback
 *
 * @param   config [OUT] TLS connection handle
 * @param   userData [IN] User Data
 * @retval  HITLS_SUCCESS
 * @retval  HITLS_NULL_INPUT The input pointer is null
 */
int32_t HITLS_CFG_SetConfigUserDataFreeCb(HITLS_Config *config, HITLS_ConfigUserDataFreeCb callback);

/**
 * @ingroup hitls_config
 * @brief   Determine whether to use DTLS.
 *
 * @param   config [IN] TLS link configuration.
 * @param   isDtls [OUT] Indicates whether to use DTLS.
 * @return  HITLS_SUCCESS, obtained successfully.
 *          HITLS_NULL_INPUT, the input parameter pointer is null.
 */
int32_t HITLS_CFG_IsDtls(const HITLS_Config *config, bool *isDtls);

/**
 * @ingroup hitls_config
 * @brief   cipher suites are preferentially selected from the list of algorithms supported by the server.This interface
 *          can only be invoked by the server.
 *
 * @param   config [IN] TLS link configuration.
 * @param   isSupport [IN] Support or not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetCipherServerPreference(HITLS_Config *config, bool isSupport);

/**
 * @ingroup hitls_config
 * @brief   Obtains whether the current cipher suite supports preferential selection from the list of
 * algorithms supported by the server.
 *
 * @param   config [IN] TLS link configuration
 * @param   isSupport [OUT] Support or not
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetCipherServerPreference(const HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set whether to send handshake messages by route. DTLS over SCTP does not support this ability.
 *
 * @param   config [IN/OUT] TLS link configuration
 * @param   isEnable [IN] Indicates whether to enable the function of sending handshake information by range.
 * 0 indicates that the function is disabled. Other values indicate that the function is enabled.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetFlightTransmitSwitch(HITLS_Config *config, bool isEnable);

/**
 * @ingroup hitls_config
 * @brief   Obtains the status of whether to send handshake information according to the route.
 *
 * @param   config [IN] TLS link configuration.
 * @param   isEnable [OUT] Indicates whether to send handshake information by route.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetFlightTransmitSwitch(const HITLS_Config *config, bool *isEnable);

/**
 * @ingroup hitls_config
 * @brief   Set whether the DTLS performs cookie exchange.
 *
 * @param   config [IN] TLS link configuration
 * @param   isSupport [IN] Indicates whether to perform cookie exchange.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetDtlsCookieExchangeSupport(HITLS_Config *config, bool isSupport);

/**
 * @ingroup hitls_config
 * @brief   Return whether the DTLS performs cookie exchange.
 *
 * @param   config [IN] TLS link configuration.
 * @param   isSupport [OUT] Support or not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetDtlsCookieExchangeSupport(const HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Set the max empty records number can be received
 *
 * @param   config [IN/OUT] TLS link configuration
 * @param   emptyNum [IN] Indicates the max number of empty records can be received
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetEmptyRecordsNum(HITLS_Config *config, uint32_t emptyNum);

/**
 * @ingroup hitls_config
 * @brief   Obtain the max empty records number can be received
 *
 * @param   config [IN] TLS link configuration.
 * @param   emptyNum [OUT] Indicates the max number of empty records can be received
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetEmptyRecordsNum(const HITLS_Config *config, uint32_t *emptyNum);

/**
 * @ingroup hitls_config
 * @brief   Set the max send fragment to restrict the amount of plaintext bytes in any record
 *
 * @param   config [IN/OUT] TLS link configuration
 * @param   maxSendFragment [IN] Indicates the max send fragment to restrict the amount of plaintext bytes in any record
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_CONFIG_INVALID_LENGTH, the maxSendFragment is less than 64 or greater than 16384.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetMaxSendFragment(HITLS_Config *config, uint16_t maxSendFragment);

/**
 * @ingroup hitls_config
 * @brief   Obtain the max send fragment to restrict the amount of plaintext bytes in any record
 *
 * @param   config [IN] TLS link configuration.
 * @param   maxSendFragment [OUT] Indicates the max send fragment
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetMaxSendFragment(const HITLS_Config *config, uint16_t *maxSendFragment);

/**
 * @ingroup hitls_config
 * @brief   Set the rec inbuffer inital size
 *
 * @param   config [IN/OUT] TLS link configuration
 * @param   recInbufferSize [IN] Indicates the rec inbuffer inital size
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_CONFIG_INVALID_LENGTH, the recInbufferSize is less than 512 or greater than 18432.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetRecInbufferSize(HITLS_Config *config, uint32_t recInbufferSize);

/**
 * @ingroup hitls_config
 * @brief   Obtain the rec inbuffer inital size
 *
 * @param   config [IN] TLS link configuration.
 * @param   recInbufferSize [OUT] Indicates the rec inbuffer inital size
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetRecInbufferSize(const HITLS_Config *config, uint32_t *recInbufferSize);

/**
 * @ingroup hitls_config
 * @brief   Set the maximum size of the certificate chain that can be sent by the peer end.
 *
 * @param   config [IN/OUT] TLS link configuration.
 * @param   maxSize [IN] Set the maximum size of the certificate chain that can be sent by the peer end.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetMaxCertList(HITLS_Config *config, uint32_t maxSize);

/**
 * @ingroup hitls_config
 * @brief   Obtain the maximum size of the certificate chain that can be sent by the peer end.
 *
 * @param   config [IN] TLS link configuration
 * @param   maxSize [OUT] Maximum size of the certificate chain that can be sent by the peer end.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetMaxCertList(const HITLS_Config *config, uint32_t *maxSize);

/**
 * @ingroup hitls_config
 * @brief   Generate temporary DH key.
 *
 * @param  ctx  [IN] Ctx context
 * @param  isExport [IN] Flag indicating whether the key is for export.
 * @param  keyLen [IN] Length of the key to generate.
 * @return HITLS_CRYPT_Key, The memory created by this interface is released using SAL_CRYPT_FreeDhKey.
 */
typedef HITLS_CRYPT_Key *(*HITLS_DhTmpCb)(HITLS_Ctx *ctx, int32_t isExport, uint32_t keyLen);

/**
 * @ingroup hitls_config
 * @brief   Set the TmpDh callback, cb can be NULL.
 * @param   config [OUT] Config Context.
 * @param   callback [IN] TmpDh Callback.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetTmpDhCb(HITLS_Config *config, HITLS_DhTmpCb callback);

/**
 * @ingroup hitls_config
 * @brief   Callback function for handling TLS record padding.
 *
 * @param  ctx  [IN] Ctx context
 * @param  type [IN] Record type
 * @param  length [IN] Original record length.
 * @param arg [IN] User-defined argument for padding.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
typedef uint64_t (*HITLS_RecordPaddingCb)(HITLS_Ctx *ctx, int32_t type, uint64_t length, void *arg);

/**
 * @ingroup hitls_config
 * @brief   Set the RecordPadding callback.
 *
 * @param   config [OUT] Config context
 * @param   callback [IN] RecordPadding Callback
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetRecordPaddingCb(HITLS_Config *config, HITLS_RecordPaddingCb callback);

/**
 * @ingroup hitls_config
 * @brief   Obtains the RecordPadding callback function.
 *
 * @param   config [OUT] Config context
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
HITLS_RecordPaddingCb HITLS_CFG_GetRecordPaddingCb(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Sets the parameters arg required by the RecordPadding callback function.
 *
 * @param   config [OUT] Config context
 * @param   arg [IN] Related parameters arg
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetRecordPaddingCbArg(HITLS_Config *config, void *arg);

/**
 * @ingroup hitls_config
 * @brief   Obtains the parameter arg required by the RecordPadding callback function.
 *
 * @param   config [OUT] Config context
 * @return  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @return  HITLS_SUCCESS, if successful.
 */
void *HITLS_CFG_GetRecordPaddingCbArg(HITLS_Config *config);

/**
 * @ingroup hitls_config
 * @brief   Disables the verification of keyusage in the certificate. This function is enabled by default.
 *
 * @param   config [OUT] Config context
 * @param   isCheck [IN] Sets whether to check key usage.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetCheckKeyUsage(HITLS_Config *config, bool isCheck);

/**
 * @ingroup hitls_config
 * @brief   Enable or disable strict chain certificate signature algorithm check.
 *          When enabled, all certificates in the chain (except self-signed/trust anchors in TLS1.3)
 *          must be signed by an algorithm listed in the peer's signature_algorithms extension.
 *          This function is disabled by default for compatibility.
 *
 * @param   config [OUT] Config context
 * @param   isCheck [IN] Sets whether to check chain certificate signature algorithms.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetChainSigAlgCheck(HITLS_Config *config, bool isCheck);

/**
 * @ingroup hitls_config
 * @brief   Get whether strict chain certificate signature algorithm check is enabled.
 *
 * @param   config [IN] Config context
 * @param   isCheck [OUT] Whether chain certificate signature algorithm check is enabled.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is null.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetChainSigAlgCheck(const HITLS_Config *config, bool *isCheck);

/**
 * @ingroup hitls_config
 * @brief   Set read ahead flag to indicate whether read more data than user required to buffer in advance
 * @param   config [OUT] Hitls config
 * @param   onOff [IN] Read ahead flag, nonzero value indicates open, zero indicates close
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_CFG_SetReadAhead(HITLS_Config *config, int32_t onOff);

/**
 * @ingroup hitls_config
 * @brief   Get whether reading ahead has been set or not
 *
 * @param   config [IN] Hitls config
 * @param   onOff [OUT] Read ahead flag
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_CFG_GetReadAhead(HITLS_Config *config, int32_t *onOff);

/**
 * @ingroup hitls_config
 * @brief   Set whether to save the peer certificate.
 * @param   config [IN] Hitls config.
 * @param   isKeepPeerCert [IN] Set whether to save the peer certificate.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetKeepPeerCertificate(HITLS_Config *config, bool isKeepPeerCert);

/**
 * @ingroup hitls_config
 * @brief   The default record size limit is 0 to unsupport the record size limit extension (RFC 8449).
 *          If negotiated, it is used only to limit the size of records sent by the peer in the receive direction.
 *          However, the record size sent to the peer is limited by the record size limit value of the peer.
 * @param   config [OUT] Hitls config
 * @param   recordSize [IN] Set the default record size limit value to be negotiated (64 to 16385)
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_CFG_SetRecordSizeLimit(HITLS_Config *config, uint16_t recordSize);

/**
 * @ingroup hitls_config
 * @brief   Obtains the record size limit value of ctx.
 *
 * @param   config [OUT] Hitls config
 * @param   recordSize [IN] the currently in config configured record size limit value
 * @retval  HITLS_NULL_INPUT
 * @retval  HITLS_SUCCESS
 */
int32_t HITLS_CFG_GetRecordSizeLimit(HITLS_Config *config, uint16_t *recordSize);

/**
 * @ingroup tls
 * @brief   Sets whether to support middle box compat mode.
 * @param   config [OUT] Config context
 * @param   isMiddleBox [IN] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_SetMiddleBoxCompat(HITLS_Config *config, bool isMiddleBox);

/**
 * @ingroup tls
 * @brief   Obtain whether middle box compat mode is supported.
 * @param   config [IN] Config context
 * @param   isMiddleBox [OUT] Support or Not.
 * @retval  HITLS_NULL_INPUT, the input parameter pointer is NULL.
 * @retval  HITLS_SUCCESS, if successful.
 */
int32_t HITLS_CFG_GetMiddleBoxCompat(HITLS_Config *config, bool *isMiddleBox);

/**
 * @ingroup hitls_config
 * @brief   Set whether the current configuration is a client configuration.
 *
 * @param   config [OUT] Config context.
 * @param   isClient [IN] Indicates whether it is a client configuration.
 * @retval  HITLS_SUCCESS, if successful.
 *          For details about other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetEndPoint(HITLS_Config *config, bool isClient);

/**
 * @ingroup hitls_config
 * @brief   Get whether to support session restoration during renegotiation.
 * By default, session restoration is not supported.
 * @param   config   [IN] Config handle
 * @param   isSupport  [OUT] Indicates whether to support session restoration during renegotiation.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetResumptionOnRenegoSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Get whether to allow a renegotiate request from the client
 * @param   config   [IN] Config handle
 * @param   isSupport  [OUT] Indicates whether to allow a renegotiate request from the client
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetClientRenegotiateSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Get whether to abort handshake when server doesn't support SecRenegotiation
 * @param   config   [IN] Config handle
 * @param   isSupport  [OUT] Indicates whether to abort handshake when server doesn't support SecRenegotiation
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetLegacyRenegotiateSupport(HITLS_Config *config, bool *isSupport);

/**
 * @ingroup hitls_config
 * @brief   Get whether to abort handshake when client doesn't support SecRenegotiation
 * @param   config   [IN] Config handle
 * @param   isForbid  [OUT] Indicates whether to abort handshake when client doesn't support SecRenegotiation
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetForbidLegacyClientRenegotiate(HITLS_Config *config, bool *isForbid);

/**
 * @ingroup hitls_config
 * @brief   Set enable support tls1.3 SM
 * @param   config   [IN] Config handle
 * @param   isOnlySupportSM  [OUT] Indicates whether to only support tls1.3 SM
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_EnableTls13SM(HITLS_Config *config, bool isOnlySupportSM);

/**
 * @ingroup hitls_config
 * @brief   Set whether DTLS 1.3 Connection ID support is enabled. Takes effect at the next handshake.
 * @param   config   [IN] Config handle
 * @param   support  [IN] true: enable CID; false: disable CID.
 * @attention Connection ID is governed by version-sensing gating:
 *            - As a client, connection_id is offered in ClientHello only when the config's active
 *              version mask is pure DTLS 1.3. Obtain a pure-1.3 config via HITLS_CFG_NewDTLS13Config(),
 *              or via HITLS_CFG_NewDTLSConfig() followed by
 *              HITLS_CFG_SetVersionForbid(config, DTLS12_VERSION_BIT). On a config that still
 *              supports DTLS 1.2, the client will not offer connection_id even if this flag is true,
 *              because the handshake could otherwise downgrade to DTLS 1.2 where CID cannot be served.
 *            - As a server, connection_id is honored based on the negotiated version: the extension
 *              is echoed when DTLS 1.3 is negotiated and ignored when DTLS 1.2 is negotiated. A
 *              dual-version server may therefore enable CID; it takes effect on connections that
 *              negotiate DTLS 1.3.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config is NULL.
 */
int32_t HITLS_CFG_SetDtlsCidSupport(HITLS_Config *config, bool support);

/**
 * @ingroup hitls_config
 * @brief   Query whether DTLS 1.3 Connection ID support is enabled.
 * @param   config    [IN] Config handle
 * @param   isSupport [OUT] Whether CID support is enabled.
 * @retval  HITLS_SUCCESS, if successful.
 * @retval  HITLS_NULL_INPUT, config or isSupport is NULL.
 */
int32_t HITLS_CFG_GetDtlsCidSupport(const HITLS_Config *config, bool *isSupport);

#ifdef HITLS_TLS_MTC
/**
 * @ingroup hitls_config
 * @brief   Enable or disable MTC (Merkle Tree Certificate) support.
 * @param   config [IN/OUT] TLS configuration
 * @param   enable [IN]     true to enable, false to disable
 * @retval  HITLS_SUCCESS on success
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetMtcSupport(HITLS_Config *config, bool enable);

/**
 * @ingroup hitls_config
 * @brief   Get MTC support status.
 * @param   config [IN]  TLS configuration
 * @param   enable [OUT] current MTC support status
 * @retval  HITLS_SUCCESS on success
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_GetMtcSupport(const HITLS_Config *config, bool *enable);

/**
 * @ingroup hitls_config
 * @brief   Configure the client's requested trust_anchors list for ClientHello
 *          (draft-ietf-tls-trust-anchor-ids).
 * @details Client-only setting; ignored on servers (servers derive AvailableTrustAnchorList
 *          automatically from their usable configured MTC certificates).
 *          Input uses the inner list encoding `{uint8 idLen, uint8 id[idLen]}*` without the outer
 *          2-byte list length prefix. The 65529-byte limit reserves space for the extension header and list length.
 *          Each ID must be a 1..32-byte canonical relative-OID per draft-ietf-tls-trust-anchor-ids.
 *          Invalid input or allocation failure leaves the existing configuration unchanged.
 *          - ids == NULL && idsLen == 0: clear setting (ClientHello omits trust_anchors extension).
 *          - ids != NULL && idsLen == 0: send empty trust_anchors extension to query server anchors.
 *          - ids != NULL && idsLen > 0: validate and send the requested trust anchor ID list.
 *
 * @param   config [IN/OUT] TLS configuration
 * @param   ids    [IN]     Inner wire-format trust anchor ID list (copied internally)
 * @param   idsLen [IN]     Length of ids in bytes (0..65529)
 * @retval  HITLS_SUCCESS on success
 * @retval  For other error codes, see hitls_error.h.
 */
int32_t HITLS_CFG_SetRequestedTrustAnchorIds(HITLS_Config *config, const uint8_t *ids, uint32_t idsLen);
#endif /* HITLS_TLS_MTC */

#ifdef __cplusplus
}
#endif

#endif /* HITLS_CONFIG_H */
