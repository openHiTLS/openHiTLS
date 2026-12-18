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

#ifndef HITLS_PKI_TYPES_H
#define HITLS_PKI_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include "bsl_obj.h"
#include "bsl_types.h"
#include "bsl_list.h"
#include "crypt_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void HITLS_PKI_LibCtx;

#define HITLS_X509_List BslList

#define HITLS_X509_VERSION_1 0
#define HITLS_X509_VERSION_2 1
#define HITLS_X509_VERSION_3 2

/* Key usage */
#define HITLS_X509_EXT_KU_DIGITAL_SIGN          0x0080
#define HITLS_X509_EXT_KU_NON_REPUDIATION       0x0040
#define HITLS_X509_EXT_KU_KEY_ENCIPHERMENT      0x0020
#define HITLS_X509_EXT_KU_DATA_ENCIPHERMENT     0x0010
#define HITLS_X509_EXT_KU_KEY_AGREEMENT         0x0008
#define HITLS_X509_EXT_KU_KEY_CERT_SIGN         0x0004
#define HITLS_X509_EXT_KU_CRL_SIGN              0x0002
#define HITLS_X509_EXT_KU_ENCIPHER_ONLY         0x0001
#define HITLS_X509_EXT_KU_DECIPHER_ONLY         0x8000

typedef enum {
    HITLS_X509_REF_UP = 0,             /** Increase the reference count of the object */

    HITLS_X509_GET_ENCODELEN = 0x0100, /** Get the length in bytes of the ASN.1 DER encoded cert/csr */
    HITLS_X509_GET_ENCODE,             /** Get the ASN.1 DER encoded cert/csr data */
    HITLS_X509_GET_PUBKEY,             /** Get the public key contained in the cert/csr */
    HITLS_X509_GET_SIGNALG,            /** Get the signature algorithm used to sign the cert/csr */
    HITLS_X509_GET_SUBJECT_DN_STR,     /** Get the subject distinguished name as a formatted string */
    HITLS_X509_GET_ISSUER_DN_STR,      /** Get the issuer distinguished name as a formatted string */
    HITLS_X509_GET_SERIALNUM_STR,      /** Get the serial number as a string */
    HITLS_X509_GET_BEFORE_TIME_STR,    /** Get the validity start time as a string */
    HITLS_X509_GET_AFTER_TIME_STR,     /** Get the validity end time as a string */
    HITLS_X509_GET_SUBJECT_DN,         /** Get the list of subject distinguished name components.
                                           Note: The list is read-only and should not be modified. */
    HITLS_X509_GET_ISSUER_DN,          /** Get the list of issuer distinguished name components.
                                           Note: The list is read-only and should not be modified. */
    HITLS_X509_GET_VERSION,            /** Get the version from cert or crl. */
    HITLS_X509_GET_REVOKELIST,         /** Get the certificate revoke list from the crl. */
    HITLS_X509_GET_SERIALNUM,          /** Get the serial number of the cert, shallow copy. */
    HITLS_X509_GET_BEFORE_TIME,        /** Get the validity start time */
    HITLS_X509_GET_AFTER_TIME,         /** Get the validity end time */
    HITLS_X509_GET_SIGN_MDALG,         /** Get the hash algorithm of signature algorithm used to sign the cert/ */
    HITLS_X509_GET_ENCODE_SUBJECT_DN,  /** Get the ASN.1 DER encoded subject distinguished name */
    HITLS_X509_IS_SELF_SIGNED,         /** Determine whether the certificate is a self-signed certificate */
    HITLS_X509_GET_SUBJECT_CN_STR,     /** Get the CN from the subject distinguished name */
    HITLS_X509_GET_ENCODE_ISSUER_DN,   /** Get the ASN.1 DER encoded issuer distinguished name
                                           (appended at the end to keep existing command values stable). */

    HITLS_X509_SET_VERSION = 0x0200,   /** Set the version for the cert. */
    HITLS_X509_SET_SERIALNUM,          /** Set the serial number for the cert, the length range is 1 to 20. */
    HITLS_X509_SET_BEFORE_TIME,        /** Set the before time for the cert. */
    HITLS_X509_SET_AFTER_TIME,         /** Set the after time for the cert. */
    HITLS_X509_SET_PUBKEY,             /** Set the public key for the cert/csr. */
    HITLS_X509_SET_SUBJECT_DN,         /** Set the subject name list. */
    HITLS_X509_SET_ISSUER_DN,          /** Set the issuer name list. */
    HITLS_X509_SET_CSR_EXT,            /** Replace the cert's ext with csr's */
    HITLS_X509_ADD_SUBJECT_NAME,       /** Add the subject name for the cert/csr. */
    HITLS_X509_CRL_ADD_REVOKED_CERT,   /** Add the revoke cert to crl. */

    HITLS_X509_EXT_SET_SKI = 0x0400,            /** Set the subject key identifier extension. */
    HITLS_X509_EXT_SET_AKI,                     /** Set the authority key identifier extension. */
    HITLS_X509_EXT_SET_KUSAGE,                  /** Set the key usage extension. */
    HITLS_X509_EXT_SET_SAN,                     /** Set the subject alternative name extension. */
    HITLS_X509_EXT_SET_BCONS,                   /** Set the basic constraints extension. */
    HITLS_X509_EXT_SET_EXKUSAGE,                /** Set the extended key usage extension. */
    HITLS_X509_EXT_SET_CRLNUMBER,               /** Set the crlnumber extension. */
    HITLS_X509_EXT_SET_GENERIC,                 /** Set a generic extension by OID.
                                                    Note: Only supported for custom extensions. */
    HITLS_X509_EXT_SET_DELTA_CRL,               /** Set the delta CRL indicator extension. */
    HITLS_X509_EXT_SET_IDP,                     /** Set the issuing distribution point extension. */
    HITLS_X509_EXT_SET_CDP,                     /** Set the cRLDistributionPoints extension. */
    HITLS_X509_EXT_SET_OCSP_NONCE,              /** Set the ocsp nonce. */

    HITLS_X509_EXT_GET_SKI = 0x0500,            /** Get Subject Key Identifier from extensions.
                                                    Note: Kid is a shallow copy. */
    HITLS_X509_EXT_GET_CRLNUMBER,               /** get the crlnumber form the crl. */
    HITLS_X509_EXT_GET_AKI,                     /** get the Authority Key Identifier form the crl/cert/csr. */
    HITLS_X509_EXT_GET_KUSAGE,                  /** get the key usage form the cert/csr.
                                                    Note: If key usage is not set, return 0xffff. */
    HITLS_X509_EXT_GET_BCONS,                   /** Get the basic constraints extension. */
    HITLS_X509_EXT_GET_SAN,                     /** Get Subject Alternative Name from extensions.
                                                    Note: Returns a list of HITLS_X509_GeneralName.
                                                    Call HITLS_X509_ClearSubjectAltName to clean the output. */
    HITLS_X509_EXT_GET_GENERIC,                 /** Get a generic extension by OID.
                                                    Note: Only supported for custom extensions. */
    HITLS_X509_EXT_GET_DELTA_CRL,               /** Get the delta CRL indicator extension. */
    HITLS_X509_EXT_GET_IDP,                     /** Get the issuing distribution point extension. */
    HITLS_X509_EXT_GET_CDP,                     /** Get cRLDistributionPoints from extensions. */
    HITLS_X509_EXT_GET_AIA,                     /** Get the authority information access extension.
                                                    Note: Call HITLS_X509_ClearAia to clean the output.
                                                    The oid and location.value pointers are borrowed
                                                    from the extension storage; they are valid only
                                                    while the certificate/extension is alive. */
    HITLS_X509_EXT_GET_TLSFEATURE,              /** Get the TLS Feature extension.
                                                    Note: Call HITLS_X509_ClearTlsFeature to clean the output. */
    HITLS_X509_EXT_GET_OCSP_NONCE,              /** Get the ocsp nonce.
                                                    Note: nonce is a borrowed pointer, do not free. */
    HITLS_X509_EXT_GET_EXKUSAGE,                /** Get the extended key usage extension.
                                                    Note: Returns a list of OID buffers
                                                    (HITLS_X509_ExtExKeyUsage). Call
                                                    HITLS_X509_ClearExtendedKeyUsage to clean the output. */

    HITLS_X509_EXT_CHECK_SKI = 0x0600,          /** Check if ski is exists. */
    HITLS_X509_EXT_CHECK_OCSP_NOCHECK,          /** Check whether the certificate carries the OCSP No Check extension. */

    HITLS_X509_CSR_GET_ATTRIBUTES = 0x0700,     /** Get the attributes from the csr. */

    HITLS_X509_SET_VFY_SM2_USER_ID = 0x800,             /** Set sm2 user Id when verify cert/csr/crl. */
} HITLS_X509_Cmd;

typedef enum {
    HITLS_X509_ATTR_SET_REQUESTED_EXTENSIONS = 0x0100,
    HITLS_X509_ATTR_GET_REQUESTED_EXTENSIONS = 0x0200,
} HITLS_X509_AttrCmd;

/**
 * GeneralName types defined in RFC 5280 Section 4.2.1.6
 * Reference: https://tools.ietf.org/html/rfc5280#section-4.2.1.6
 * GeneralName ::= CHOICE {
 *   otherName                       [0]     OtherName,
 *   rfc822Name                      [1]     IA5String,
 *   dNSName                         [2]     IA5String,
 *   x400Address                     [3]     ORAddress,
 *   directoryName                   [4]     Name,
 *   ediPartyName                    [5]     EDIPartyName,
 *   uniformResourceIdentifier       [6]     IA5String,
 *   iPAddress                       [7]     OCTET STRING,
 *   registeredID                    [8]     OBJECT IDENTIFIER }
 */

typedef enum {
    HITLS_X509_GN_EMAIL,  // rfc822Name                [1] IA5String
    HITLS_X509_GN_DNS,    // dNSName                   [2] IA5String
    HITLS_X509_GN_DNNAME, // directoryName             [4] Name
    HITLS_X509_GN_URI,    // uniformResourceIdentifier [6] IA5String
    HITLS_X509_GN_IP,     // iPAddress                 [7] Octet String
    HITLS_X509_GN_SRV,    // otherName SRVName         [0] IA5String

    // Other types are not supported yet
    HITLS_X509_GN_MAX
} HITLS_X509_GeneralNameType;

/* Distinguish name */
typedef struct {
    BslCid cid;
    uint8_t *data;
    uint32_t dataLen;
} HITLS_X509_DN;

/**
 * GenernalName
 */
typedef struct {
    HITLS_X509_GeneralNameType type;
    BSL_Buffer value;
} HITLS_X509_GeneralName;

/**
 * Authority Key identifier
 */
typedef struct {
    bool critical;
    BSL_Buffer kid;       // keyIdentifier: optional
    BslList *issuerName;  // Not supported. authorityCertIssuer: optional, List of HITLS_X509_GeneralName
    BSL_Buffer serialNum; // Not supported. authorityCertSerialNumber: optional
} HITLS_X509_ExtAki;

/**
 * Subject Key identifier
 */
typedef struct {
    bool critical;
    BSL_Buffer kid;
} HITLS_X509_ExtSki;

/**
 * Key Usage
 */
typedef struct {
    bool critical;
    uint32_t keyUsage;
} HITLS_X509_ExtKeyUsage;

/**
 * Extended Key Usage
 */
typedef struct {
    bool critical;
    BslList *oidList; // Object Identifier: list of BSL_Buffer
} HITLS_X509_ExtExKeyUsage;

/**
 * @ingroup hitls_pki_types
 * @brief X.509 Distinguished Name opaque handle (shared by AR-003 ServiceLocator extension and
 *        AR-005 X.509 OCSP extension parsing).
 */
typedef struct HITLS_X509_Name_St HITLS_X509_Name;

/**
 * @ingroup hitls_pki_types
 * @brief Authority Information Access single access description (RFC 5280 Section 4.2.2.1).
 */
typedef struct {
    BSL_Buffer oid;                      /**< DER-encoded accessMethod OID */
    HITLS_X509_GeneralName location;     /**< Access location (OCSP: HITLS_X509_GN_URI) */
} HITLS_X509_AccessDescription;

/**
 * @ingroup hitls_pki_types
 * @brief Authority Information Access extension. descriptions is a list of HITLS_X509_AccessDescription.
 */
typedef struct {
    bool critical;
    BslList *descriptions;   /**< List of HITLS_X509_AccessDescription * */
} HITLS_X509_ExtAia;

/**
 * @ingroup hitls_pki_types
 * @brief TLS Feature (rfc7633) status_request feature value.
 */
#define HITLS_X509_TLSFEATURE_STATUS_REQUEST 5

/**
 * @ingroup hitls_pki_types
 * @brief TLS Feature extension. features is a list of int32_t * feature values.
 */
typedef struct {
    bool critical;
    BslList *features;       /**< List of int32_t * */
} HITLS_X509_ExtTlsFeature;

typedef struct {
    bool critical;
    BSL_Buffer nonce;       /**< OCSP nonce bytes (borrowed pointer, do not free) */
} HITLS_X509_ExtOcspNonce;

/**
 * Subject Alternative Name
 */
typedef struct {
    bool critical;
    BslList *names; // List of HITLS_X509_GeneralName
} HITLS_X509_ExtSan;

/**
 * Basic Constraints
 */
typedef struct {
    bool critical;
    bool isCa;          // Default to false.
    int32_t maxPathLen; // Greater than or equal to 0. -1: no check, 0: no intermediate certificate
} HITLS_X509_ExtBCons;

/**
 * @brief Signature algorithm parameters.
 */
typedef struct {
    int32_t algId;    /**< Algorithm identifier */
    union {
        CRYPT_RSA_PssPara rsaPss;       /**< RSA PSS padding parameters */
        BSL_Buffer sm2UserId;
    };
} HITLS_X509_SignAlgParam;

/**
 * Crl number
 */
typedef struct {
    bool critical;        // Default to false.
    BSL_Buffer crlNumber; // crlNumber
} HITLS_X509_ExtCrlNumber;

/**
 * Delta CRL indicator
 * id-ce-deltaCRLIndicator OBJECT IDENTIFIER ::= { id-ce 27 }
 * BaseCRLNumber ::= CRLNumber
 */
typedef HITLS_X509_ExtCrlNumber HITLS_X509_ExtDeltaCrl;

typedef enum {
    HITLS_X509_DP_FULLNAME = 0,
    HITLS_X509_DP_RELATIVENAME = 1,
} HITLS_X509_DistPointNameType;

/**
 * ASN.1: DistributionPointName ::= CHOICE {
 *   fullName                [0] GeneralNames,
 *   nameRelativeToCRLIssuer [1] RelativeDistinguishedName }
 */
typedef struct {
    HITLS_X509_DistPointNameType type;
    BslList *name; // FULLNAME: list of HITLS_X509_GeneralName, RELATIVENAME: list of HITLS_X509_NameNode
} HITLS_X509_DistPointName;

/**
 * IssuingDistributionPoint ::= SEQUENCE {
 *   distributionPoint          [0] DistributionPointName OPTIONAL,
 *   onlyContainsUserCerts      [1] BOOLEAN DEFAULT FALSE,
 *   onlyContainsCACerts        [2] BOOLEAN DEFAULT FALSE,
 *   onlySomeReasons            [3] ReasonFlags OPTIONAL,
 *   indirectCRL                [4] BOOLEAN DEFAULT FALSE,
 *   onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
 */
typedef struct {
    bool critical;
    bool onlyContainsUserCerts;
    bool onlyContainsCACerts;
    bool onlyContainsAttributeCerts;
    bool indirectCrl;
    bool hasReasons; // ReasonFlags OPTIONAL presence
    uint16_t onlySomeReasons; // ReasonFlags value, valid when hasReasons is true
    HITLS_X509_DistPointName *distPoint; // DistributionPointName OPTIONAL, NULL if omitted
} HITLS_X509_ExtIdp;

#define HITLS_X509_REASON_FLAG_UNUSED                 0x0080
#define HITLS_X509_REASON_FLAG_KEY_COMPROMISE         0x0040
#define HITLS_X509_REASON_FLAG_CA_COMPROMISE          0x0020
#define HITLS_X509_REASON_FLAG_AFFILIATION_CHANGED    0x0010
#define HITLS_X509_REASON_FLAG_SUPERSEDED             0x0008
#define HITLS_X509_REASON_FLAG_CESSATION_OPERATION    0x0004
#define HITLS_X509_REASON_FLAG_CERTIFICATE_HOLD       0x0002
#define HITLS_X509_REASON_FLAG_PRIVILEGE_WITHDRAWN    0x0001
#define HITLS_X509_REASON_FLAG_AA_COMPROMISE          0x8000
#define HITLS_X509_REASON_FLAG_ALL                    0x807F

/**
 * ASN.1: DistributionPoint ::= SEQUENCE {
 *     distributionPoint [0] DistributionPointName OPTIONAL,
 *     reasons           [1] ReasonFlags OPTIONAL,
 *     cRLIssuer         [2] GeneralNames OPTIONAL
 * }
 */
typedef struct {
    HITLS_X509_DistPointName *distPointName; // distributionPoint [0] DistributionPointName OPTIONAL
    bool hasReasons; // true if reasons [1] ReasonFlags OPTIONAL is present
    uint16_t reasons; // valid only when hasReasons is true
    BslList *crlIssuer; // cRLIssuer [2] GeneralNames OPTIONAL
} HITLS_X509_CrlDistPoint;

/**
 * ASN.1: CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint
 */
typedef struct {
    bool critical; // X.509 extension critical flag, not part of the ASN.1 value
    BslList *points; // CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
} HITLS_X509_ExtCdp;

/**
 * Generic extension for setting/getting arbitrary extensions by OID
 *
 * For SET operation (HITLS_X509_EXT_SET_GENERIC):
 *   - oid: Input, DER-encoded OID buffer (can be converted from dot-notation using BSL_OBJ_GetOidFromNumericString)
 *   - value: Input, DER-encoded extension value
 *   - critical: Input, critical flag
 *
 * For GET operation (HITLS_X509_EXT_GET_GENERIC):
 *   - oid: Input, DER-encoded OID buffer (used to search for the extension)
 *   - value: Must be NULL on input (function will allocate memory and fill it
 *            with DER-encoded extension value)
 *   - critical: Output, critical flag
 *
 * Note: After GET operation, caller must free the memory allocated for value
 *       field using the appropriate buffer free function.
 */
typedef struct {
    bool critical;      /**< Critical flag of the extension */
    BSL_Buffer oid;     /**< DER-encoded OID buffer */
    BSL_Buffer value;   /**< DER-encoded extension value */
} HITLS_X509_ExtGeneric;

typedef struct {
    bool critical;
    BSL_TIME time;
} HITLS_X509_RevokeExtTime;

typedef enum {
    HITLS_X509_CRL_SET_REVOKED_SERIALNUM = 0,       /** Set the revoked serial number. */
    HITLS_X509_CRL_SET_REVOKED_REVOKE_TIME,         /** Set the revoke time. */
    HITLS_X509_CRL_SET_REVOKED_INVALID_TIME,        /** Set the invalid time extension. */
    HITLS_X509_CRL_SET_REVOKED_REASON,              /** Set the revoke reason extension. */
    HITLS_X509_CRL_SET_REVOKED_CERTISSUER,          /** Set the revoke cert issuer extension. */

    HITLS_X509_CRL_GET_REVOKED_SERIALNUM = 0x0100,  /** Get the revoked serial number. */
    HITLS_X509_CRL_GET_REVOKED_REVOKE_TIME,         /** Get the revoke time. */
    HITLS_X509_CRL_GET_REVOKED_INVALID_TIME,        /** Get the invalid time extension. */
    HITLS_X509_CRL_GET_REVOKED_REASON,              /** Get the revoke reason extension. */
    HITLS_X509_CRL_GET_REVOKED_CERTISSUER,          /** Get the revoke cert issuer extension. */
} HITLS_X509_RevokeCmd;

#define HITLS_X509_REVOKED_REASON_UNSPECIFIED               0   /** CRLReason: Unspecified. */
#define HITLS_X509_REVOKED_REASON_KEY_COMPROMISE            1   /** CRLReason: Key compromise. */
#define HITLS_X509_REVOKED_REASON_CA_COMPROMISE             2   /** CRLReason: CA compromise. */
#define HITLS_X509_REVOKED_REASON_AFFILIATION_CHANGED       3   /** CRLReason: Affiliation changed. */
#define HITLS_X509_REVOKED_REASON_SUPERSEDED                4   /** CRLReason: Superseded. */
#define HITLS_X509_REVOKED_REASON_CESSATION_OF_OPERATION    5   /** CRLReason: Cessation of operation. */
#define HITLS_X509_REVOKED_REASON_CERTIFICATE_HOLD          6   /** CRLReason: Certificate hold. */
#define HITLS_X509_REVOKED_REASON_REMOVE_FROM_CRL           8   /** CRLReason: Remove from CRL. */
#define HITLS_X509_REVOKED_REASON_PRIVILEGE_WITHDRAWN       9   /** CRLReason: Privilege withdrawn. */
#define HITLS_X509_REVOKED_REASON_AA_COMPROMISE             10  /** CRLReason: aA compromise. */

typedef struct {
    bool critical;
    int32_t reason;
} HITLS_X509_RevokeExtReason;

typedef struct {
    bool critical;
    BslList *issuerName; // List of HITLS_X509_GeneralName
} HITLS_X509_RevokeExtCertIssuer;

typedef enum {
    HITLS_X509_EXT_TYPE_CSR,
} HITLS_X509_ExtType;

typedef enum {
    HITLS_X509_VFY_FLAG_CRL_ALL =            1 << 0,
    HITLS_X509_VFY_FLAG_CRL_DEV =            1 << 1,

    HITLS_X509_VFY_FLAG_PARTIAL_CHAIN =      1 << 2,    /** not support certificate chains with a single trusted
                                                            and non-self-signed certificate. */

    HITLS_X509_VFY_FLAG_DISABLE_TIME_CHECK = 1 << 3,    /** Disable the check on whether the cert and crl validity
                                                            periods are within the current time. */
    HITLS_X509_VFY_FLAG_CRL_LITE = 1 << 4,         /** Lite CRL verification mode: performs issuer name, AKI/SKI,
                                                       time validity, critical extension, signature and
                                                       revocation checks, but skips IDP/CDP scope/reason
                                                       matching and delta CRL processing. */

    HITLS_X509_VFY_FLAG_CRL_USE_DELTA = 1 << 5,    /** use delta crl */
} HITLS_X509_VFY_FLAGS;

typedef enum {
    HITLS_X509_VFY_PURPOSE_TLS_SERVER = 1,
    HITLS_X509_VFY_PURPOSE_TLS_CLIENT = 2,
    HITLS_X509_VFY_PURPOSE_EMAIL_SIGN = 3,
    HITLS_X509_VFY_PURPOSE_EMAIL_ENCRYPT = 4,
    HITLS_X509_VFY_PURPOSE_CODE_SIGN = 5,
    HITLS_X509_VFY_PURPOSE_OCSP_SIGN = 6,
    HITLS_X509_VFY_PURPOSE_TIMESTAMPING = 7,
    HITLS_X509_VFY_PURPOSE_ANY = 8
} HITLS_X509_VFY_PURPOSE;

/**
 * @ingroup hitls_pki_types
 * @brief Commands for manipulating the X509 store context
 * Enumeration Value Segmentation Principle:
 *  0x0~0x0100: Enumeration values must be set before constructing a certificate chain or verification.
 *  0x0100~0x0200: Enumeration values corresponding to capabilities can be used at any time.
 *  0x0200~0x0300: Enumeration values corresponding to capabilities can only be used during signature verification or
 *                 certificate chain construction.
 *  Others: To be determined.
 */
typedef enum {
    HITLS_X509_STORECTX_SET_PARAM_DEPTH = 0x0,
    HITLS_X509_STORECTX_SET_PARAM_FLAGS,
    HITLS_X509_STORECTX_SET_TIME,
    HITLS_X509_STORECTX_SET_SECBITS,
    /* clear flag */
    HITLS_X509_STORECTX_CLR_PARAM_FLAGS,
    HITLS_X509_STORECTX_DEEP_COPY_SET_CA,
    HITLS_X509_STORECTX_SHALLOW_COPY_SET_CA,/**< After a successful shallow copy, the ownership of the certificate
                                                pointer is transferred, and it is no longer held. The same certificate
                                                pointer cannot be set twice. Otherwise, an error is reported. */
    HITLS_X509_STORECTX_SET_CRL,
    HITLS_X509_STORECTX_SET_VFY_SM2_USERID,
    HITLS_X509_STORECTX_SET_VERIFY_CB,
    HITLS_X509_STORECTX_SET_USR_DATA,
    HITLS_X509_STORECTX_ADD_CA_PATH,       /**< Add additional CA path for on-demand loading */
    HITLS_X509_STORECTX_CLEAR_CRL,
    HITLS_X509_STORECTX_SET_DEFAULT_PATH,  /**< Add the platform's configured default CA directory. */
    HITLS_X509_STORECTX_SET_PURPOSE,
    HITLS_X509_STORECTX_SET_PEER_CERT_CHAIN,    /**< shallow copy peer cert chain to storeCtx */
    HITLS_X509_STORECTX_SET_HOST_FLAG,
    HITLS_X509_STORECTX_SET_HOST,
    HITLS_X509_STORECTX_ADD_HOST,
    HITLS_X509_STORECTX_SET_URI_ID,
    HITLS_X509_STORECTX_ADD_URI_ID,
    HITLS_X509_STORECTX_SET_SRV_ID,
    HITLS_X509_STORECTX_ADD_SRV_ID,

    HITLS_X509_STORECTX_REF_UP = 0x0100,
    HITLS_X509_STORECTX_GET_PARAM_DEPTH,
    HITLS_X509_STORECTX_GET_VERIFY_CB,
    HITLS_X509_STORECTX_GET_USR_DATA,
    HITLS_X509_STORECTX_GET_PARAM_FLAGS,
    HITLS_X509_STORECTX_GET_PEER_CERT_CHAIN,    /**< shallow copy storeCtx peerCertChain to certList */
    HITLS_X509_STORECTX_GET_PEERNAME,

    /* New commands for the added fields */
    HITLS_X509_STORECTX_SET_ERROR = 0x0200,
    HITLS_X509_STORECTX_GET_ERROR,
    HITLS_X509_STORECTX_GET_CUR_CERT,
    /*
     * Indicates the depth of certificate chain verification, starting from 0, representing the entity certificate,
     * CA certificate,..., root certificate respectively.
     */
    HITLS_X509_STORECTX_SET_CUR_DEPTH,
    HITLS_X509_STORECTX_GET_CUR_DEPTH,
    HITLS_X509_STORECTX_GET_CERT_CHAIN,
    /**< Enable/disable keeping the built cert chain after verification.
     * val = int32_t * (0 = disable (default), non-zero = enable).
     * When enabled, the chain built by a successful HITLS_X509_CertVerify is retained in
     * storeCtx and can be read with HITLS_X509_STORECTX_GET_CERT_CHAIN; it is released by
     * HITLS_X509_StoreCtxFree. The chain returned by HITLS_X509_STORECTX_GET_CERT_CHAIN is a
     * borrowed pointer: it is invalidated by the next HITLS_X509_CertVerify call on the same
     * storeCtx (the previous retained chain is released when a new chain is built) or by
     * HITLS_X509_StoreCtxFree. */
    HITLS_X509_STORECTX_SET_KEEP_CERT_CHAIN,

    HITLS_X509_STORECTX_MAX
} HITLS_X509_StoreCtxCmd;

/* Flags for HITLS_X509_VerifyHostname */
#define HITLS_X509_FLAG_VFY_WITH_PARTIAL_WILDCARD   0x01  /**< For compatibility purposes, ref RFC6125 to support
                                                           * match rules similar to  *.a.com matches foo.a.com,
                                                           * f*.com matches foo.com */

/**
 * @ingroup hitls_pki_types
 * @brief Flags for printing Distinguished Names (DNs) in X509 certificates
 */
#define HITLS_PKI_PRINT_DN_ONELINE     0
#define HITLS_PKI_PRINT_DN_MULTILINE   1
#define HITLS_PKI_PRINT_DN_RFC2253     2  // default flag

/**
 * @ingroup hitls_pki_types
 * @brief Commands for printing X509 certificate and DN information
 */
typedef enum {
    HITLS_PKI_SET_PRINT_FLAG,       // The default flag is rfc2253. Multi-threading is not supported.

    HITLS_PKI_PRINT_DNNAME,
    HITLS_PKI_PRINT_DNNAME_HASH,

    HITLS_PKI_PRINT_CERT,
    HITLS_PKI_PRINT_NEXTUPDATE,
    HITLS_PKI_PRINT_CSR,
    HITLS_PKI_PRINT_CRL,
    HITLS_PKI_PRINT_CERT_BRIEF,
    HITLS_PKI_PRINT_OCSP_REQ,   /* val: HITLS_OCSP_Req*  */
    HITLS_PKI_PRINT_OCSP_RESP,  /* val: HITLS_OCSP_Resp* */
} HITLS_PKI_PrintCmd;

/**
 * @ingroup hitls_pki_types
 * @brief Structure for PKCS12 password parameters
 * Only characters in the ASCii code table can be used as input parameters of the password. According to RFC7292,
 * the bottom-layer p12 implementation does not limit the password length unless the password length + salt length
 * exceeds the upper limit of int32.
 */
typedef struct {
    BSL_Buffer *macPwd;
    BSL_Buffer *encPwd;
} HITLS_PKCS12_PwdParam;

/**
 * While the standard imposes no constraints on password length, (pwdLen + saltLen) should be kept below 2^31
 * to avoid integer overflow in internal calculations.
*/
typedef struct {
    uint32_t saltLen;
    uint32_t itCnt;
    uint32_t macId;
    uint8_t *pwd;
    uint32_t pwdLen;
} HITLS_PKCS12_KdfParam;

typedef struct {
    void *para;
    int32_t algId;
} HITLS_PKCS12_MacParam;

/**
 * Parameters for p12 file generation.
 * Only PBES2 is supported, but different symmetric encryption algorithms can be used within certificates and keys.
 */
typedef struct {
    CRYPT_EncodeParam encParam;
    HITLS_PKCS12_MacParam macParam;
} HITLS_PKCS12_EncodeParam;

typedef enum {
    HITLS_PKCS12_GEN_LOCALKEYID = 0x01,          /** Gen and set localKeyId of entity-key and entity-cert in p12-ctx. */
    HITLS_PKCS12_SET_ENTITY_KEYBAG,             /** Set entity key-Bag to p12-ctx. */
    HITLS_PKCS12_SET_ENTITY_CERTBAG,            /** Set entity cert-Bag to p12-ctx. */
    HITLS_PKCS12_ADD_CERTBAG,                   /** Set other cert-Bag to p12-ctx. */
    HITLS_PKCS12_GET_ENTITY_CERT,               /** Obtain entity cert from p12-ctx. */
    HITLS_PKCS12_GET_ENTITY_KEY,                /** Obtain entity pkey from p12-ctx. */
    HITLS_PKCS12_GET_SECRETBAGS,                /** Get secret-Bags from p12-ctx.
                                                    The list is read-only and should not be modified. */
    HITLS_PKCS12_ADD_SECRETBAG,                 /** Add secret-Bag to p12-ctx. */
    HITLS_PKCS12_GET_ENTITY_CERTBAG,            /** Obtain entity cert-Bag from p12-ctx. */
    HITLS_PKCS12_GET_ENTITY_KEYBAG,             /** Obtain entity key-Bag from p12-ctx. */
    HITLS_PKCS12_ADD_KEYBAG,                    /** Add key-Bag to p12-ctx. */
    HITLS_PKCS12_GET_KEYBAGS,                   /** Get key-Bags from p12-ctx.
                                                    The list is read-only and should not be modified. */
    HITLS_PKCS12_GET_CERTBAGS,                  /** Get cert-Bags from p12-ctx.
                                                    The list is read-only and should not be modified. */
    HITLS_PKCS12_ADD_CRLBAG,                    /** Add CRL-Bag to p12-ctx. */
    HITLS_PKCS12_GET_CRLBAGS,                   /** Get CRL-Bags from p12-ctx.
                                                    The list is read-only and should not be modified. */
} HITLS_PKCS12_Cmd;

typedef enum {
    HITLS_PKCS12_BAG_ADD_ATTR,                  /** Add attribute to safeBag. */
    HITLS_PKCS12_BAG_GET_ATTR,                  /** Get attribute from safeBag. */
    HITLS_PKCS12_BAG_GET_VALUE,                 /** Get value from safeBag. */
    HITLS_PKCS12_BAG_GET_ID,                    /** Get id from safeBag. */
    HITLS_PKCS12_BAG_GET_TYPE,                  /** Get type from safeBag. */
} HITLS_PKCS12_BagCmd;

typedef enum {
    HITLS_CMS_ADD_CERT = 0,                  /** Add certificate to cms struct. */
    HITLS_CMS_ADD_CRL,                       /** Add CRL to cms struct. */

    HITLS_CMS_SET_MSG_MD          = 0x0101,           /** set SignedData message digest alg */

    /* ---- read: SignedData container ---- */
    HITLS_CMS_GET_VERSION        = 0x0201, /**< Get SignedData version (int32_t). */
    HITLS_CMS_GET_DIGEST_ALGS,             /**< Get digest algorithm set (BSL_Buffer of int32_t BslCid). */
    HITLS_CMS_GET_CERTS,                   /**< Get embedded certificate list (borrowed HITLS_X509_List*). */
    HITLS_CMS_GET_SIGNER_CERTS,            /**< Get signer certificates matched by SignerInfo
                                                (new list, borrowed certs). */
    HITLS_CMS_GET_CRLS,                    /**< Get embedded CRL list (borrowed HITLS_X509_List*). */
} HITLS_CMS_Cmd;

/**
 * @brief Option values for HITLS_CMS_Init
 */
typedef enum {
    HITLS_CMS_OPT_SIGN   = 0x01,  /**< Initialize for signing */
    HITLS_CMS_OPT_VERIFY  = 0x02,  /**< Initialize for verification */
} HITLS_CMS_Option;

#ifdef __cplusplus
}
#endif

#endif // HITLS_PKI_TYPES_H
