[English](./README.md) | 简体中文

# openHiTLS

[![OpenSSF Best Practices](https://bestpractices.coreinfrastructure.org/projects/14666/badge)](https://bestpractices.coreinfrastructure.org/projects/14666)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/openHiTLS/openHiTLS/badge)](https://scorecard.dev/viewer/?uri=github.com/openHiTLS/openHiTLS)

欢迎访问openHiTLS代码仓，该代码仓的项目官网是openHiTLS社区<https://openhitls.net>，openHiTLS的目标是提供高效、敏捷的全场景开源密码学开发套件。openHiTLS已支持通用的标准密码算法、(D)TLS、(D)TLCP等安全通信协议，更多特性待规划。

## 概述

openHiTLS架构高度模块化，可通过模块和特性配置。RAM/ROM尺寸取决于所选的特性。openHiTLS为密码算法提供最佳性能优化。当前已支持5个组件和算法特性可按需配置，已经通过ISO19790认证，支持ARM、x86架构CPU上的算法性能优化，更多架构和特性待规划。

## 特性简介

### 功能特性

- 协议：
   - TLS: 支持TLS1.3，DTLS1.3，TLS1.3-Hybrid-Key-Exchange，TLS-Provider，TLS-Multi-KeyShare，TLS-Custom-Extension，TLCP，DTLCP，TLS1.2，DTLS1.2；实验性支持 TLS 1.3 Merkle Tree Certificates（MTC draft-09 / TAI draft-08，默认关闭，暂时不支持在生产环境中使用）；
   - 认证：支持 Privacy Pass token，HOTP，TOTP 等认证协议；
- 算法：
   - 后量子算法：ML-DSA，ML-KEM，SLH-DSA，XMSS，Classic McEliece，FrodoKEM；
   - 对称算法：AES，SM4，Chacha20 以及各类对称加密模式；
   - 传统非对称算法：RSA，RSA-Bind，DSA，ECDSA，EDDSA，ECDH，DH，SM2，SM9，Paillier，ElGamal；
   - 随机数：DRBG，GM-DRBG；
   - 密钥派生：HKDF，SCRYPT，PBKDF2；
   - 哈希算法：SHA系列，MD5，SM3；
   - 消息认证码：HMAC，CMAC；
   - 其他：HPKE；
   - 口令认证密钥交换：PAKE（SPAKE2+）；
   - 移动网络认证：MILENAGE、MILENAGE-256（3GPP AKA 算法 f1～f5**）；
- PKI：
   - 后量子能力：支持XMSS，ML-DSA，ML-KEM，SLH-DSA证书能力，ML-DSA CMS SignedData能力；
   - 传统证书能力：支持X509解析验证，CRL解析验证，CSR请求生成，证书链生成，部分/全部证书链验证
   - PKCS7，PKCS8，PKCS12等；
- 命令行：支持基础命令，随机数，加解密，密钥和参数管理，证书等；

### DFX特性

- 特性高度模块化，支持按需裁剪特性；
- 基于ARMv8、ARMv7、x86_64 CPU算法性能优化；
- 支持基于日志和错误堆栈功能维测；

## 组件简介

目前，openHiTLS有5个组件，其中BSL组件需和其他组件一起使用。
- BSL是Base Support Layer的缩写，提供基础C类标准的增强功能和OS适配器，需与其他模块一起使用；
- Crypto提供了完整的密码功能，且性能较优。该组件既可以被TLS使用，也可与BSL一起使用；
- TLS是Transport Layer Security的缩写，涵盖了TLS1.3、DTLS1.3、TLS1.2和DTLS1.2，会与Crypto、BSL以及其他三方密码组件或PKI库一起使用；
- PKI组件提供证书、CRL解析，证书、CRL验证以及证书请求、生成等功能；
- Auth认证组件提供了认证功能，当前提供Privacy Pass token认证功能，TOTP/HOTP等协议；

## 开发

### 快速开始

```bash
git clone https://gitcode.com/openhitls/openhitls.git
cd openhitls
mkdir -p build && cd build
cmake .. && make && make install
```

### 致应用开发人员

正式版本的源码镜像尚未正式开放，还在规划当中。


官方代码仓库托管在<https://gitcode.com/openhitls>，您可以通过如下命令将Git库克隆为一个本地副本进行使用： 
```
git clone https://gitcode.com/openhitls/openhitls.git
```
如果您有意贡献代码，请在gitcode上复制openhitls库，再克隆您的公共副本： 
```
git clone https://gitcode.com/"your gitcode name"/openhitls.git
```

## 文档

本文档旨在帮助开发者和贡献者更快地上手openHiTLS，详情参考[文档列表](docs/index/index.md) 。

## 构建与安装

在Linux系统中进行构建与安装时，可参考[构建安装指导](docs/zh/4_使用指南/1_构建及安装指导.md)
Windows（x86_64）平台支持使用 MinGW-w64 GCC 工具链构建，构建步骤和限制详见上述构建安装指导。
Linux系统中的主要步骤有：

1. 准备构建目录:
```bash
cd openhitls && mkdir -p ./build && cd ./build
```
2. 配置（按需选择）:

* 默认构建（启用所有标准特性，同时生成静态库和共享库；MTC 等实验特性默认关闭，需显式开启）：
```bash
cmake ..
```

* 全量构建（使用预设）：
```bash
cmake .. -DHITLS_BUILD_PROFILE=full
```

* 手动选择特性：
```bash
cmake .. -DHITLS_BUILD_PROFILE=none -DHITLS_CRYPTO_SHA256=ON
```

* 启用汇编优化（自动检测平台类型）：
```bash
cmake .. -DHITLS_ASM=ON
```

* x86_64 汇编优化全量构建：
```bash
cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_ASM_X8664=ON
```

* 构建命令行工具：
```bash
cmake .. -DHITLS_BUILD_EXE=ON
```

* 打包为单个库：
```bash
cmake .. -DHITLS_BUNDLE_LIB=ON
```

* 启用实验性 Merkle Tree Certificates 特性（MTC draft-09 / TAI draft-08，默认关闭；在 `openhitls` 源码根目录执行，或在 `./build` 目录下执行 `cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_TLS_MTC=ON`）：
```bash
cmake -S . -B build -DHITLS_BUILD_PROFILE=full -DHITLS_TLS_MTC=ON
```
  > **实验特性说明**：Merkle Tree Certificates（MTC，基于 `draft-ietf-plants-merkle-tree-certs-09` 与 `draft-ietf-tls-trust-anchor-ids-08`）当前为实验特性，默认关闭（`HITLS_TLS_MTC`、`HITLS_PKI_MTC` 与 `HITLS_CRYPTO_MERKLE` 均为 `OFF`），**暂时不支持在生产环境中使用**。其公开 API/ABI 以及证书、握手和会话票据格式不保证跨版本兼容（同一版本下，普通 X.509 TLS 会话在默认关闭与开启 MTC 两档之间保持兼容）。传入 `-DHITLS_TLS_MTC=ON` 将自动联动开启所需依赖（`HITLS_PKI_MTC`、`HITLS_CRYPTO_MERKLE` 与 `HITLS_PKI_X509_CRT_AUTH`）。
  > 在 TLS 握手中使用 MTC 时，构建 openHiTLS 需设置 `-DHITLS_TLS_MTC=ON`。仅使用 PKI 的 MTC 接口时，设置 `-DHITLS_PKI_MTC=ON` 即可。


更多选项介绍可参考[构建安装指导](docs/zh/4_使用指南/1_构建及安装指导.md)

3. 执行构建和安装:
```bash
make && make install
```

## 贡献

如果您有意为openHiTLS社区做贡献，请先在[CLA签署](https://cla.openhitls.net)平台上完成CLA签署。
