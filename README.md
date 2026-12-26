[简体中文](./README-zh.md) | English

# openHiTLS

[![OpenSSF Best Practices](https://bestpractices.coreinfrastructure.org/projects/14666/badge)](https://bestpractices.coreinfrastructure.org/projects/14666)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/openHiTLS/openHiTLS/badge)](https://scorecard.dev/viewer/?uri=github.com/openHiTLS/openHiTLS)

Welcome to visit the openHiTLS Code Repository, which is under the openHiTLS community: <https://openhitls.net>. openHiTLS aims to provide highly efficient and agile open-source SDKs for Cryptography and Transport Layer Security in all scenarios. openHiTLS is developing and supports some common standard cryptographic algorithms, (D)TLS, (D)TLCP protocols currently. More features are to be planned.

## Overview

The architecture of openHiTLS is highly modular, and openHiTLS can be configured in modules and features. The RAM/ROM footprint depends on the features selected. It provides the optimal performance optimization for cryptographic algorithms. Currently, 5 components and cryptographic algorithms are configured, ISO19790 certified, and the performance optimization of ShangMi cryptographic algorithms on ARM, x86 is ready. More architectures and features are to be planned.

## Feature Introduction

### Functional Features

- Protocols:
   - TLS: Support TLS1.3, DTLS1.3, TLS1.3-Hybrid-Key-Exchange, TLS-Provider, TLS-Multi-KeyShare, TLS-Custom-Extension, TLCP, DTLCP, TLS1.2, DTLS1.2. Experimental TLS 1.3 Merkle Tree Certificates (MTC draft-09 / TAI draft-08) support is disabled by default and not yet supported in production environments.
   - Authentication: Support Privacy Pass token, HOTP, TOTP.
- Algorithms:
   - Post-quantum algorithms: ML-DSA, ML-KEM, SLH-DSA, XMSS, Classic McEliece, FrodoKEM.
   - Symmetric algorithms: AES, SM4, Chacha20, and various symmetric encryption modes.
   - Traditional asymmetric algorithms: RSA, RSA-Bind, DSA, ECDSA, EDDSA, ECDH, DH, SM2, SM9, Paillier, ElGamal.
   - Random: DRBG, DRBG-GM.
   - Key derivation: HKDF, SCRYPT, PBKDF2.
   - Hash: SHA series, MD5, SM3.
   - Message authentication code: HMAC, CMAC.
   - Others: HPKE.
   - Password-authenticated key exchange: PAKE (SPAKE2+).
   - Mobile network authentication: MILENAGE and MILENAGE-256 (3GPP AKA functions f1 to f5**).
- PKI:
   - Post-quantum capabilities: Support XMSS, ML-DSA, ML-KEM, SLH-DSA certificate capabilities, ML-DSA CMS SignedData capability.
   - Traditional certificate capabilities: Support X509 parsing and verification, CRL parsing and verification, CSR request generation, certificate chain generation, partial/full certificate chain validation
   - PKCS7, PKCS8, PKCS12, etc.
- Command line: Support basic commands, random numbers, encryption and decryption, key and parameter management, certificates and so on.

### DFX Features

- Highly modular features, support trimming features as required.
- Algorithm performance optimization based on ARMv8, ARMv7, x86_64 CPU.
- Support for maintainability and testability based on logging and error stack functionality.

## Component Introduction

Currently, openHiTLS has 5 components. The BSL component will be used with other components.
- BSL is short for Base Support Layer, which provides the base C standard enhanced functions and OS adapter. It will be used with other modules.
- Crypto provides the full cryptographic functions with high performance. It will be used by tls, and can also be used with bsl.
- TLS is short for Transport Layer Security, which covers TLS1.3, DTLS1.3, TLS1.2, and DTLS1.2. It will be used with crypto, bsl and other third-party cryptographic components or PKI libraries.
- PKI component provides functions such as certificate and CRL parsing, certificate and CRL validation, as well as certificate request and generation.
- Auth authentication component provides authentication functions. Currently, it provides Privacy Pass token, TOTP/HOTP.

## Development

### Quick Start

```bash
git clone https://gitcode.com/openhitls/openhitls.git
cd openhitls
mkdir -p build && cd build
cmake .. && make && make install
```

### For Application Developers

Source code mirroring of the official releases is pending for planning.


The official source code repository is located at <https://gitcode.com/openhitls>. A local copy of the git repository can be obtained by cloning it using:
```
git clone https://gitcode.com/openhitls/openhitls.git
```
If you are going to contribute, you need to fork the openhitls repository on gitcode and clone your public fork instead:
```
git clone https://gitcode.com/"your gitcode name"/openhitls.git
```

## Document
This document is designed to improve the learning efficiency of developers and contributors on openHiTLS. Refer to the [docs](docs/index/index.md).

## Build and Installation
The major steps in Linux are as follows. Refer to [build & install](docs/en/4_User%20Guide/1_Build%20and%20Installation%20Guide.md)
Windows (x86_64) is supported with the MinGW-w64 GCC toolchain; the Windows steps and limitations are described in the same guide.
The major steps in Linux:

Step 1 (Prepare the build directory):
```bash
cd openhitls && mkdir -p ./build && cd ./build
```
Step 2 (Configure, choose as needed):

* Default build (all standard features enabled, builds static libraries and shared libraries; experimental features such as MTC are opt-in and disabled by default):
```bash
cmake ..
```

* Full build using preset:
```bash
cmake .. -DHITLS_BUILD_PROFILE=full
```

* Manual feature selection:
```bash
cmake .. -DHITLS_BUILD_PROFILE=none -DHITLS_CRYPTO_SHA256=ON
```

* Enable assembly optimizations (auto-detect platform type):
```bash
cmake .. -DHITLS_ASM=ON
```

* Full build with x86_64 assembly optimizations:
```bash
cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_ASM_X8664=ON
```

* Build the command line tool:
```bash
cmake .. -DHITLS_BUILD_EXE=ON
```

* Bundle all modules into a single library:
```bash
cmake .. -DHITLS_BUNDLE_LIB=ON
```

* Enable experimental Merkle Tree Certificates (MTC draft-09 / TAI draft-08, disabled by default; run from the `openhitls` source root, or run `cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_TLS_MTC=ON` from `./build`):
```bash
cmake -S . -B build -DHITLS_BUILD_PROFILE=full -DHITLS_TLS_MTC=ON
```
  > **Experimental feature notice**: Merkle Tree Certificates (MTC, `draft-ietf-plants-merkle-tree-certs-09` with `draft-ietf-tls-trust-anchor-ids-08`) is an experimental feature that is disabled by default (`HITLS_TLS_MTC`, `HITLS_PKI_MTC`, and `HITLS_CRYPTO_MERKLE` are all `OFF`) and is **not yet supported in production environments**. Public API/ABI and certificate, handshake, and session ticket formats are not guaranteed to be compatible across versions (standard X.509 TLS sessions remain compatible between `OFF` and `ON` builds of the same version). Passing `-DHITLS_TLS_MTC=ON` automatically enables the required dependencies (`HITLS_PKI_MTC`, `HITLS_CRYPTO_MERKLE`, and `HITLS_PKI_X509_CRT_AUTH`).
  > To use MTC in TLS handshakes, build openHiTLS with `-DHITLS_TLS_MTC=ON`. If you only use the PKI MTC APIs, set `-DHITLS_PKI_MTC=ON`.


More options are described in [Build Installation Guide](docs/en/4_User%20Guide/1_Build%20and%20Installation%20Guide.md)

Step 3 (Build and install):
```bash
make && make install
```

## Contribution

If you plan to contribute to the openHiTLS community, please visit the link [CLA Signing](https://cla.openhitls.net)  to complete CLA signing.
