# Build and Installation Guide

## 1. Preparing the Build Environment

Check whether the build tools have been installed in the system and can be used properly.

| **Name**| **Recommended Version**| **Description**|
| -------- | ------------ | -------- |
| Gcc        | ≥ 7.3.0      | Linux    |
| CMake    | ≥ 3.16        | Linux / Windows |
| Sctp        | No restriction on versions   | Linux    |
| MinGW-w64 GCC | GCC 13 + mingw-w64 11 or newer recommended | x86_64 Windows; both compiler and runtime headers matter |

Note: The DTLS feature depends on sctp. sctp is disabled by default. To enable it, install the sctp dependency in advance.

## 2. Preparing the Source Code

Method 1

1. Download the openHiTLS code, including the service code, build script, and test code.

   Repository address: https://gitcode.com/openhitls/openhitls.git

Method 2

Run the **git clone** command :

```
git clone https://gitcode.com/openhitls/openhitls.git
```

## 3. Building and Installing openHiTLS

The openHiTLS code directory structure is as follows:

```
└── openHiTLS
   ├── bsl
   ├── CMakeLists.txt
   ├── cmake
   ├── config
   ├── crypto
   ├── docs
   ├── include
   ├── LICENSE
   ├── platform
   ├── README-zh.md
   ├── README.md
   ├── testcode
   ├── tls
   ├── pki
   └── auth
```
Where:

- CMakeLists.txt: build entry file
- cmake: CMake build modules, feature option definitions, platform presets, and toolchain files
- config: stores the configuration header files used during the build
- bsl: stores the code related to basic functions
- crypto: stores the code related to cryptographic algorithm capabilities
- tls: stores the code related to secure transmission
- platform: stores other dependent codes
- testcode: stores the test project code
- pki: stores the PKI related code
- auth: stores the auth related code

**Call CMake directly to build the source code. The detailed method is as follows:**

### 3.1 CMake Build

openHiTLS uses a pure CMake build system. All build options are controlled directly via `-D` parameters. You are advised to create a **build** directory to store temporary files generated during the build process, then go to the **build** directory and run `cmake .. && make` to complete the build.

The overall CMake build procedure is as follows:

```bash
cd openHiTLS
mkdir -p ./build
cd ./build
cmake .. [options]  # Configure, see section 3.1.1 for details
make -j
```

The build result is stored in the **openHiTLS/build** directory.

Common CMake parameters are as follows:

| **CMake Parameter** | **Description** | **Example** |
| ------------- | ------------ | -------- |
| `HITLS_BUILD_PROFILE` | Use a build profile. Options: `full`, `iso19790`, `none`. The `none` profile skips built-in preset loading and uses explicitly supplied feature flags. | `cmake .. -DHITLS_BUILD_PROFILE=full` |
| `HITLS_FEATURE_CONFIG_FILE` | Replaces the built-in profile on initial configuration. After editing or switching feature files, use a new build directory or clear the CMake cache, then configure again with this option. | `-DHITLS_FEATURE_CONFIG_FILE=feature_config.cmake` |
| `HITLS_COMPILE_CONFIG_FILE` | Compile and link options file | `-DHITLS_COMPILE_CONFIG_FILE=compile_config.cmake` |
| `HITLS_BSL` / `HITLS_CRYPTO` / `HITLS_TLS` / `HITLS_PKI` / `HITLS_AUTH` | Enable or disable the corresponding component (ON/OFF). | `cmake .. -DHITLS_TLS=OFF` |
| `HITLS_CRYPTO_<ALGO>` | Enable or disable a specific algorithm feature. Refer to [Feature Description](./4_Configuration%20guide.md#1-Feature-Description). | `cmake .. -DHITLS_CRYPTO_SHA256=ON` |
| `HITLS_BUILD_STATIC` | Build static libraries (ON by default). | `cmake .. -DHITLS_BUILD_STATIC=ON` |
| `HITLS_BUILD_SHARED` | Build shared libraries (ON by default). | `cmake .. -DHITLS_BUILD_SHARED=ON` |
| `HITLS_BUNDLE_LIB` | Bundle all modules into a single library. | `cmake .. -DHITLS_BUNDLE_LIB=ON` |
| `HITLS_BUILD_EXE` | Build the executable command line tool. | `cmake .. -DHITLS_BUILD_EXE=ON` |
| `HITLS_ASM` | Auto-detect platform and enable assembly optimizations (x86_64 / ARMv8 / ARMv7). | `cmake .. -DHITLS_ASM=ON` |
| `HITLS_ASM_X8664` | Enable x86_64 assembly optimizations. | `cmake .. -DHITLS_ASM_X8664=ON` |
| `HITLS_ASM_ARMV8` | Enable ARMv8 assembly optimizations. | `cmake .. -DHITLS_ASM_ARMV8=ON` |
| `HITLS_ASM_ARMV7` | Enable ARMv7 assembly optimizations. | `cmake .. -DHITLS_ASM_ARMV7=ON` |
| `HITLS_ASM_X8664_AVX512` | Enable x86_64 AVX512 assembly optimizations. Enabling this automatically enables `HITLS_ASM_X8664` as the fallback optimization for features where AVX512 is not yet implemented. | `cmake .. -DHITLS_ASM_X8664_AVX512=ON` |
| `HITLS_COMPILE_OPTIONS` | Override compile options completely (semicolon-separated CMake list). | `cmake .. -DHITLS_COMPILE_OPTIONS="-O0;-g"` |
| `HITLS_SHARED_LINKER_FLAGS` | Override shared library link flags completely (semicolon-separated CMake list). | `cmake .. -DHITLS_SHARED_LINKER_FLAGS="-shared;-Wl,-z,now"` |
| `HITLS_EXE_LINKER_FLAGS` | Override executable link flags completely (semicolon-separated CMake list). | `cmake .. -DHITLS_EXE_LINKER_FLAGS="-pie;-Wl,-z,now"` |
| `HITLS_COMPILE_OPTIONS_ADD` / `HITLS_COMPILE_OPTIONS_DEL` | Append or remove compile options. | `cmake .. -DHITLS_COMPILE_OPTIONS_ADD="-O1 -g" -DHITLS_COMPILE_OPTIONS_DEL="-O2"` |
| `HITLS_LINKER_FLAGS_ADD` / `HITLS_LINKER_FLAGS_DEL` | Append or remove link flags for both shared libraries and executables. | `cmake .. -DHITLS_LINKER_FLAGS_ADD="-Wl,--gc-sections" -DHITLS_LINKER_FLAGS_DEL="-Wl,--build-id=none"` |
| `HITLS_BUILD_GEN_INFO` | Generate build information files (macros.txt, sources.txt, include_dirs.txt). | `cmake .. -DHITLS_BUILD_GEN_INFO=ON` |
| `HITLS_PLATFORM_ENDIAN` | Manually specify the endianness (auto-detected by default). | `cmake .. -DHITLS_PLATFORM_ENDIAN=little` |
| `HITLS_PLATFORM_BITS` | Manually specify the platform bit width (auto-detected by default). | `cmake .. -DHITLS_PLATFORM_BITS=64` |
| `HITLS_PLATFORM_INT128` | Whether the target compiler supports 128-bit integers (detected by default; forcing ON without support fails configuration). | `cmake .. -DHITLS_PLATFORM_INT128=OFF` |

> **Note:** `HITLS_ASM_X8664` (and `HITLS_ASM` when it auto-detects x86_64) requires a CPU supporting AVX, AVX2, BMI1, BMI2, AES-NI, MOVBE, and SSE2, i.e. Intel Haswell (4th-generation Core) or later, or a CPU with equivalent instruction support. On older CPUs, `CRYPT_EAL_Init(CRYPT_EAL_INIT_ALL)` fails and returns `CRYPT_EAL_ERR_DRBG_INIT_FAIL` (the assembly capability check also records `CRYPT_EAL_ALG_ASM_NOT_SUPPORT` on the error stack); subsequent calls to `CRYPT_EAL_MdNewCtx`, `CRYPT_EAL_CipherNewCtx`, etc. return NULL with `CRYPT_EAL_ALG_ASM_NOT_SUPPORT` as the last error code. The build may also fail if the toolchain assembler does not support the required instruction set. `HITLS_ASM_X8664_AVX512` additionally requires AVX-512 support from both the CPU and the OS. This version has no runtime CPU check for AVX-512: on machines without AVX-512, ChaCha20 and Poly1305 terminate the process with an illegal instruction error rather than returning an error code, so use it only on machines confirmed to support AVX-512.

`ADD` and `DEL` accept only space-separated options. After loading defaults, full overrides and the compile configuration file, CMake appends options first, then removes exact matches.

#### 3.1.1 Common Configuration Commands

```bash
# Default build (all features enabled, builds static and shared libraries)
cmake ..

# Full build using preset
cmake .. -DHITLS_BUILD_PROFILE=full

# Manual feature selection without loading a built-in preset
cmake .. -DHITLS_BUILD_PROFILE=none -DHITLS_CRYPTO_SHA256=ON

# Enable a specific algorithm feature while using the default full profile
cmake .. -DHITLS_CRYPTO_SHA256=ON

# Disable a specific algorithm feature
cmake .. -DHITLS_CRYPTO_SHA256=OFF

# Generate static libraries only
cmake .. -DHITLS_BUILD_SHARED=OFF

# Generate shared libraries only
cmake .. -DHITLS_BUILD_STATIC=OFF

# Bundle into a single library
cmake .. -DHITLS_BUNDLE_LIB=ON

# Build the command line tool
cmake .. -DHITLS_BUILD_EXE=ON

# Enable assembly optimizations (auto-detect platform)
cmake .. -DHITLS_ASM=ON

# Enable x86_64 assembly optimizations (full build)
cmake .. -DHITLS_BUILD_PROFILE=full -DHITLS_ASM_X8664=ON

# Override compile options
cmake .. -DHITLS_COMPILE_OPTIONS="-O0;-g"

# Override shared library link flags
cmake .. -DHITLS_SHARED_LINKER_FLAGS="-shared;-Wl,-z,now"

# Override executable link flags
cmake .. -DHITLS_EXE_LINKER_FLAGS="-pie;-Wl,-z,now"

# Add or remove compile options based on the default or configured value of HITLS_COMPILE_OPTIONS
cmake .. -DHITLS_COMPILE_OPTIONS_ADD="-O1 -g" -DHITLS_COMPILE_OPTIONS_DEL="-O2"

# Use SHELL: to group each repeated option with its argument so CMake keeps both.
# Remove the entire group with DEL (Unix).
cmake .. -DHITLS_COMPILE_OPTIONS_ADD='"SHELL:-include a.h" "SHELL:-include b.h"' \
         -DHITLS_COMPILE_OPTIONS_DEL='"SHELL:-include a.h"'

# Add and remove link flags for both shared libraries and executables (Linux with GNU ld)
cmake .. -DHITLS_BUILD_EXE=ON \
         -DHITLS_LINKER_FLAGS_ADD="-Wl,--gc-sections -Wl,--as-needed" \
         -DHITLS_LINKER_FLAGS_DEL="-Wl,--build-id=none"

# Modify the build type (CMAKE will automatically add corresponding compile options, e.g., -g for Debug mode, -O3 for Release mode, etc.)
cmake .. -DCMAKE_BUILD_TYPE=Debug/Release/RelWithDebInfo/MinSizeRel

# Load a custom feature configuration file via CMake's -C parameter
# You can set any supported CMake variables in the custom file, for example:
#     set(HITLS_CRYPTO_SHA256    ON CACHE BOOL "" FORCE)
#     set(HITLS_BUILD_EXE        ON CACHE BOOL "" FORCE)
#     set(HITLS_COMPILE_OPTIONS  "-O0;-g" CACHE STRING "" FORCE)
#     set(HITLS_PRESET_LOADED    ON CACHE BOOL "" FORCE) # must be included to mark preset as loaded
cmake .. -C ../path/to/your_feature_config.cmake

# Load separate feature and compile settings from the source root
# feature_config.cmake
#   set(HITLS_CRYPTO_SHA256 ON CACHE BOOL "" FORCE)
# compile_config.cmake
#   set(HITLS_COMPILE_OPTIONS -O2 -Wall -fstack-protector-strong)
#   set(HITLS_SHARED_LINKER_FLAGS -Wl,-z,relro -Wl,-z,now)
cmake .. -DHITLS_FEATURE_CONFIG_FILE=feature_config.cmake \
         -DHITLS_COMPILE_CONFIG_FILE=compile_config.cmake
```

**Default CA directory**

With `HITLS_PKI_X509_VFY_LOCATION` enabled, `HITLS_CFG_LoadDefaultCAPath` registers a directory. During verification, openHiTLS looks up PEM files by issuer name hash and sequence number (for example, `01234567.0`). Restrict write access to trusted administrators.

Set `HITLS_DEFAULT_CA_DIR` to an absolute directory on the target system. Use `-DHITLS_DEFAULT_CA_DIR=C:/Company/Trust/certs` on Windows or `-DHITLS_DEFAULT_CA_DIR=/opt/company/trust/certs` on Linux and macOS. The path is used as supplied, without appending `ssl/certs`. The default is `<CMAKE_INSTALL_PREFIX>/ssl/certs` on Linux and macOS. See the Windows section for its default.

#### 3.1.2 Cross Compilation

1. Using a toolchain file (recommended)

To cross compile openHiTLS, use the **-DCMAKE_TOOLCHAIN_FILE** parameter of CMake to specify a toolchain file. Pre-built toolchain files for common platforms are available under `cmake/toolchain/`:

```bash
cd openHiTLS
mkdir -p ./build
cd ./build
# Use the aarch64 (ARMv8 64-bit) toolchain file (requires prior installation of aarch64-linux-gnu-gcc)
cmake .. -DCMAKE_TOOLCHAIN_FILE=../cmake/toolchain/aarch64-linux-gnu-gcc.cmake
make -j
```

For a custom toolchain, use the files in `cmake/toolchain/` as templates and pass the path via `-DCMAKE_TOOLCHAIN_FILE`.

2. Specifying the cross-compiler directly

In addition to using a toolchain configuration file, you can also specify the cross-compiler directly in the CMake configuration phase, for example:

```bash
cd openHiTLS
mkdir -p ./build
cd ./build
cmake .. \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
    -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
    -DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc
make -j
```

#### 3.1.3 Building for Windows

openHiTLS can be built for Windows (x86_64) with the **MinGW-w64 GCC** toolchain, either natively (for example in an MSYS2 MINGW64 shell) or by cross compiling from Linux. MSVC is not supported. The build produces static libraries (`libhitls_*.a`) and DLLs (`libhitls_*.dll` with their `libhitls_*.dll.a` import libraries) for BSL, Crypto, PKI, TLS and Auth.

When upgrading from an earlier Windows build, use a fresh build directory. A cached `HITLS_SHARED_LINKER_FLAGS` can retain `-fstack-protector-strong` and pull in `libssp-0.dll` even when the current runtime provides stack protection.

For native MSYS2 UCRT64 builds, install `mingw-w64-ucrt-x86_64-{gcc,cmake,ninja}`. The Ninja commands below also work in UCRT64.

Native build in an MSYS2 MINGW64 shell (packages `mingw-w64-x86_64-gcc`, `mingw-w64-x86_64-cmake` and `mingw-w64-x86_64-ninja`). Always select the generator explicitly so that CMake does not pick a Visual Studio one, and configure in an empty build directory:

```bash
cd openHiTLS
mkdir -p ./build
cd ./build
cmake .. -G Ninja
ninja
```

Cross compilation from Linux (requires the `x86_64-w64-mingw32-gcc` cross compiler, for example the `gcc-mingw-w64-x86-64` package on Debian/Ubuntu):

```bash
cd openHiTLS
mkdir -p ./build
cd ./build
cmake .. -DCMAKE_TOOLCHAIN_FILE=../cmake/toolchain/x86_64-windows-mingw-gcc.cmake
make -j
```

What is different on Windows:

- The system abstraction layer uses the Win32 backend in `bsl/sal/src/windows` (`HITLS_BSL_SAL_WINDOWS`). The bsl async framework uses Win32 fibers (`HITLS_BSL_ASYNC_FIBER`) instead of ucontext.
- Windows defaults to `BCryptGenRandom`. If you set `-DHITLS_CRYPTO_ENTROPY_BCRYPT=OFF` while entropy is enabled, select another source such as `-DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER=ON`. The POSIX sources `HITLS_CRYPTO_ENTROPY_DEVRANDOM` and `HITLS_CRYPTO_ENTROPY_GETENTROPY` are unavailable.
- Windows headers default to DLL imports for SAL callbacks. Recompile existing DLL clients. Assign SAL callback addresses at run time, since static initializers can capture an import thunk. Pass `NULL` to restore defaults.
- The static CMake targets propagate `HITLS_STATIC` and the required system libraries. For manual static builds, compile with `-DHITLS_STATIC -fstack-protector-strong`. Link with `-lws2_32` for networking and `-lbcrypt` for BCrypt entropy. If `__stack_chk_*` symbols are unresolved, also pass `-fstack-protector-strong` at link time. Some MinGW toolchains, including some Ubuntu GCC 13 builds, can introduce a dependency on `libssp-0.dll`. Check the imports of the final executable and DLLs with `objdump -p` and deploy the matching toolchain runtime if required.
- `make install` / `ninja install` puts the DLLs into `bin` and the static and import libraries into `lib`.
- Applications using native Winsock sockets maintain their own reference with `WSAStartup` and `WSACleanup`. Each socket created through `BSL_SAL_Socket` owns a separate reference. Close it with `BSL_SAL_SockClose` before unloading the DLL.
- `BSL_SAL_CondTimedwaitMs` expects the `BSL_SAL_Mutex` argument to point to an initialized `CRITICAL_SECTION` (the counterpart of `pthread_mutex_t` on POSIX platforms). The timeout is in milliseconds. Timer resolution and scheduling can make short waits last longer than requested.
- Windows SRW locks are non-recursive, even in shared mode. On Windows, thread-local values are shared by fibers of the same thread; SAL threads clean up before returning, native threads use an FLS exit notification when the owning thread exits, and deleting a child fiber does not invoke cleanup. Keep destructors short. FLS skips cleanup during process shutdown to avoid waiting on locks owned by terminated threads. Stop workers and clean up the current thread explicitly before process exit. Applications managing their own fibers or native thread entries must finish tasks, call `BSL_ASYNC_CleanupThread` on the host, and read and clear any other keys they own on the original thread before it exits (do not rely on `BSL_SAL_ThreadLocalKeyDelete` to invoke cleanup). If an external scheduler keeps a fiber parked beyond its thread exit, deletes an inactive fiber from another thread, or the host notification cannot be armed, the external owner must finish that cleanup on the original thread; a complete custom ThreadLocal backend must implement its own thread-exit cleanup contract. Stop worker threads and call `CRYPT_EAL_Cleanup` explicitly before unloading an initialized library. Windows skips automatic EAL teardown even with `HITLS_EAL_INIT_OPTS`.
- Resume paused tasks on the owning thread's host stack, as in `AsyncRunOneTask` in `testcode/demo/example_platform_smoke.c`. After each `BSL_ASYNC_PAUSE`, wait until the task is ready and call `BSL_ASYNC_StartTask(&task, &ret, NULL)` with the same handle. Once every task has returned `BSL_ASYNC_FINISH` and its handle is `NULL`, call `BSL_ASYNC_CleanupThread()` before exiting the thread. Earlier cleanup or thread exit abandons paused tasks and leaves their stacks and argument copies allocated.
- `HITLS_CFG_LoadVerifyDir` separates the directories of a list with `;` instead of `:`, because `:` is part of a Windows path (`C:\certs`).
- The Windows default CA directory is `openHiTLS/ssl/certs` under the target machine's Common Files folder, independent of the SDK installation path. This file lookup does not import certificates from the Windows system `ROOT` store. The legacy Windows option `HITLS_WINDOWS_CA_DIR` remains supported. If both options are set, their paths must match.
- File, DLL and provider paths must be representable in the process ANSI code page without substitution. Pass UTF-8 only when the process uses UTF-8.
- `BSL_SAL_FileOpen` uses narrow `fopen`. Long path support depends on the runtime, application and system settings. Prefer short paths. Text reads translate CRLF to LF and treat Ctrl+Z as end of file. Use binary mode (e.g. `rb`) to preserve the original bytes. File positions exchanged through the `long` typed file UIO controls (`BSL_UIO_FILE_TELL`, `BSL_UIO_FILE_SEEK`, `BSL_UIO_PENDING`) are limited to 2 GiB. Larger positions fail.
- When loading by path, `BSL_SAL_LoadLib` checks that the file exists. Include the full filename with its `.dll` extension. The resolved absolute path and terminating null must fit in a `MAX_PATH`-byte buffer. With `CRYPT_EAL_ProviderSetLoadPath`, this limit applies to the combined directory, separator and formatted provider filename.
- Socket errors use C runtime `errno` values (`EWOULDBLOCK`, `EINPROGRESS`, `EMSGSIZE`, ...). Use the `SAL_NET_*` constants where defined. For an oversized UDP datagram, `BSL_SAL_SockRecv` with `flags=0` returns the number of bytes copied. Check the socket error only on failure. Native IP/IPv6 numbers may collide with SAL options; use Winsock directly for Windows-only options. `SAL_NET_SO_REUSEADDR` allows port sharing on Windows; servers should use `SO_EXCLUSIVEADDRUSE` instead.
- Windows IPv6 sockets default to IPv6 only. For dual stack, set `SAL_NET_IPV6_V6ONLY` to 0 at level `SAL_NET_IPPROTO_IPV6` before binding. After a TCP peer reset, a send may report `ECONNRESET` on Windows or `EPIPE` on Linux. Winsock `WSAENOTSOCK` maps to `ENOTSOCK`. Discard closed handles immediately. Reusing them can raise an exception under strict handle checking.
- For `BSL_SAL_SetSockopt` and `BSL_SAL_GetSockopt`, use `SAL_NET_SOL_SOCKET` and native `SO_RCVTIMEO` / `SO_SNDTIMEO` with a `DWORD` in milliseconds on Windows or `struct timeval` on POSIX.
- Direct calls to `BSL_SAL_SockRecv` and `BSL_SAL_SockSend` return a negative value if they time out before transferring any data. Call `BSL_SAL_SockGetLastSocketError()` immediately to read the error code. Windows reports `ETIMEDOUT`. Linux typically reports `EAGAIN` or `EWOULDBLOCK`. A TCP timeout leaves the connection state undefined on Windows, so TLS ends the connection with an I/O error.
- UDP UIO marks send and receive timeouts as retryable. On a receive timeout, `BSL_UIO_Read` returns `BSL_SUCCESS` with zero bytes and sets `BSL_UIO_FLAGS_READ` and `BSL_UIO_FLAGS_SHOULD_RETRY`. An empty datagram also returns zero bytes, with the retry flag clear.
- On Windows `BSL_SAL_TicksPerSec()` returns 1000 and `BSL_SAL_Tick()` wraps after about 24.8 days. POSIX uses `sysconf(_SC_CLK_TCK)` for the tick rate. Use `BSL_SAL_TIME_GetNSec()` for elapsed times.
- Passwords read from the console (`BSL_UI_ReadPwdUtil`) arrive in the console input code page, not in UTF-8.
- `BSL_SAL_Socket` tries to disable ICMP reset reports on UDP sockets. Even a connected socket may therefore wait for a receive timeout when the peer port is unreachable. If Winsock does report `WSAECONNRESET` or `WSAENETRESET`, UDP UIO returns an I/O error on connected sockets and requests a retry on unconnected ones.
- When loading a provider by name, the Windows backend searches the application directory and System32. Set an explicit provider path to load from another directory. For a DLL loaded by path, its own directory is also searched for dependencies. The restricted search requires Windows 8 or later, or Windows 7 with KB2533623. Loading fails if the required search flags are unavailable.

Not supported on Windows: assembly optimizations (`HITLS_ASM*`), the `hitls` command line tool (`HITLS_BUILD_EXE`), benchmarks (`HITLS_BUILD_BENCHMARK`) and the CMVP profiles (`iso19790`, SM). These combinations are rejected when CMake configures the build. Windows uses generic C implementations. DTLS over SCTP is unavailable.

`testcode/demo/example_platform_smoke.c` checks the platform layer, a few crypto operations and a TLS handshake through the public APIs. To validate a Windows build (run it under Wine when cross compiling):

```bash
x86_64-w64-mingw32-gcc -O2 -DHITLS_STATIC -fstack-protector-strong -c testcode/demo/example_platform_smoke.c \
    -Iinclude/bsl -Iinclude/crypto -Iinclude/tls -Iinclude/pki -o build/example_platform_smoke.o
x86_64-w64-mingw32-gcc -o build/example_platform_smoke.exe build/example_platform_smoke.o \
    build/libhitls_tls.a build/libhitls_pki.a build/libhitls_crypto.a build/libhitls_bsl.a -lws2_32 -lbcrypt
# Wine 9.0 aborts at startup when TMPDIR is set; the Ubuntu wine64 package installs only /usr/lib/wine/wine64
env -u TMPDIR $(command -v wine || echo /usr/lib/wine/wine64) build/example_platform_smoke.exe
```

To run the native Windows SDV suite, use a dedicated checkout with Python 3, UCRT64 GCC/G++, CMake 3.24+ (`--fresh`) and Ninja. From its root in PowerShell:

```powershell
.\testcode\script\run_sdv_ucrt64.ps1 -UcrtBin C:\msys64\ucrt64\bin -Jobs 8
```

The script builds test-only DLLs with fault injection, system/hardware entropy, CPU jitter and strict SP800 checks. It keeps full CRL support. `verify_sdv_ucrt64.py` checks vector counts, DLL hashes and per-suite skip limits. Results are in `testcode/build-ucrt64/logs-*/verified/run-*/` (`summary.json`, `results.csv`, `*.out`). Use `-Suite test_suite_sdv_entropy` for one suite or `-BuildOnly` to build without executing tests. Test DLLs are not installation artifacts.

Native Windows and Wine run six XMSS smoke vectors by default. They check key generation, signing, acceptance and rejection of signatures, XMSSMT signing and verification, and key exhaustion. To run all XMSS vectors, set `$env:HITLS_SDV_FULL_XMSS = '1'` before invoking the PowerShell script or run `HITLS_SDV_FULL_XMSS=1 bash testcode/script/execute_sdv.sh wine` from the repository root.

The async SAL and ThreadLocal suites run each vector in its own process. Pass `-Isolate` to apply the same isolation to all selected suites.
Use `-FrameOnly` to omit the HLT process framework. The runner lists excluded suites and rejects an explicit `-Suite` requiring HLT before building. Omit `-FrameOnly` for full SDV.

### 3.2 Installing the Build Result

To install the build result of openHiTLS, you only need to enter the following command:

```bash
make install
```

By default, header files are installed in **/usr/local/include**, and library files are installed in **/usr/local/lib**. If you need to customize the installation path, run the following command in the CMake configuration phase:

```bash
cmake -DCMAKE_INSTALL_PREFIX=<customized path> ..
```
