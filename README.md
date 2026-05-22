# MIRACL AuditSE Research Prototype

This repository contains a C/C++ research prototype for searchable encryption
experiments built on top of the MIRACL cryptographic library.  The main
implementation is in `project/se`, which models an auditable searchable
encryption workflow over an elliptic-curve group.

The code is intended for academic experiments and performance evaluation.  It
is not a production-ready cryptographic library.

## Features

- AuditSE-style searchable encryption simulation
- End-to-end upload, audit, search, verify, and decryption flow
- Elliptic-curve operations using MIRACL
- AES-based symmetric encryption helpers
- SHA-256 based hash and tag functions
- Benchmark programs for Setup, PreProcess, Enc, Audit, Trapdoor, Transform,
  Test, and AES
- A separate `project/recon_se` demo for pairing-based Recon PEKS experiments

## Project Layout

```text
.
+-- CMakeLists.txt              # Top-level CMake configuration
+-- cmake/
|   +-- miracl.cmake            # Builds MIRACL core library
|   +-- se.cmake                # Builds AuditSE targets
|   +-- recon_se.cmake          # Builds Recon PEKS demo
+-- miracl/                     # MIRACL source and headers
+-- project/
    +-- se/                     # Main AuditSE implementation
    |   +-- auditse.cpp/.h      # High-level AuditSE algorithms
    |   +-- auditse_benchmark.cpp
    |   +-- curve.cpp/.h        # ECC and hash-to-group helpers
    |   +-- curve_para.cpp/.h   # Curve parameters
    |   +-- aes.cpp/.h          # AES-CBC wrappers
    |   +-- util.cpp/.h         # Hash and byte utilities
    |   +-- main.cpp            # End-to-end demo
    +-- recon_se/               # Pairing-based Recon PEKS demo
```

## Cryptographic Parameters

The default `project/se` implementation uses:

| Item | Setting |
|---|---|
| Security parameter | `lambda = 128` |
| Elliptic curve | `secp256k1` |
| Prime field size | `256 bits` |
| Curve equation | `y^2 = x^3 + 7 mod p` |
| Scalar/order size | `256 bits` |
| Hash function | SHA-256 |
| Hash output length | `32 bytes` |
| Serialized EC point | `64 bytes`, encoded as `x || y` |
| Symmetric encryption | AES-128-CBC |
| AES block size | `16 bytes` |

The secp256k1 prime is:

```text
p = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
  = 2^256 - 2^32 - 977
```

`project/se` does not use bilinear pairings.  Group exponentiation from the
paper is implemented as elliptic-curve scalar multiplication in additive
notation.  The separate `project/recon_se` target uses MIRACL Type-1 pairing
code for PEKS comparison experiments.

## Requirements

- CMake 3.1 or newer
- A C/C++ compiler supported by the CMake configuration:
  - Windows + MinGW-w64
  - Windows + MSVC
  - GNU/Linux x64

The project includes MIRACL source code locally, so no external MIRACL install
is required.

## Build

### Windows + MinGW

From the repository root:

```powershell
cmake -S . -B build-mingw -G "MinGW Makefiles"
cmake --build build-mingw --target se -j 4
cmake --build build-mingw --target auditse_bench -j 4
cmake --build build-mingw --target recon_se -j 4
```

### Linux

```bash
cmake -S . -B build
cmake --build build --target se -j 4
cmake --build build --target auditse_bench -j 4
cmake --build build --target recon_se -j 4
```

During CMake configuration, the project selects a platform-specific MIRACL
configuration:

- MSVC x64: `mirdef.w64` and `mrmuldv.w64`
- MinGW x64: `mirdef.mgw` and `mrmuldv.g64`
- GNU/Linux x64: `mirdef.h64` and `mrmuldv.g64`

## Run Demos

Run the primitive operation benchmark:

```powershell
.\build-mingw\bin\se.exe
```

Run the AuditSE end-to-end demo:

```powershell
.\build-mingw\bin\se.exe --auditse-demo
```

The demo performs:

1. Setup
2. KeyGen for DP, DS, AS, and SS
3. PreProcess
4. Legal and illegal document upload
5. Audit
6. Trapdoor generation
7. Transform and Test
8. File decryption for matching search results

Run the Recon PEKS demo:

```powershell
.\build-mingw\bin\recon_se.exe
```

## Benchmarks

The main benchmark executable is `auditse_bench`.

```powershell
.\build-mingw\bin\auditse_bench.exe --quick
```

Available modes:

```text
--quick                  Fast smoke-test benchmark
--full                   Larger benchmark workload
--all-once               Run each AuditSE algorithm once
--preprocess-sweep       Test PreProcess for |D| = 2500 ... 5000
--enc-grid               Test Enc by keyword length and keyword count
--audit-grid             Test Audit by keyword length and audit count
--trapdoor-grid          Test Trapdoor by keyword length and query count
--transform-test-sweep   Test Transform/Test for 10000 ... 35000 ciphertexts
--aes-bench              Test AES_E/AES_D symmetric encryption cost
```

Recon PEKS benchmark modes:

```powershell
.\build-mingw\bin\recon_se.exe --peks-count-sweep 20
.\build-mingw\bin\recon_se.exe --trapdoor-count-sweep 20
.\build-mingw\bin\recon_se.exe --test-count-sweep 1
```

## Experimental Data Sizes

The current benchmark settings include:

| Experiment | Values |
|---|---|
| Authorized keyword set `|D|` | default `5000` |
| PreProcess `|D|` sweep | `2500, 3000, 3500, 4000, 4500, 5000` |
| Keyword length | `10B, 20B, ..., 100B` |
| Enc keyword count | `5, 10, 20, 40, 60, 80, 100` |
| Trapdoor keyword count | `5, 10, 20, 40, 60, 80, 100` |
| Transform/Test ciphertext count | `10000, 15000, 20000, 25000, 30000, 35000` |

## Notes

- This is an experimental prototype for research and paper reproduction.
- AES-CBC is used with project-specific wrappers and SHA-256 tags for
  simulation.  It should not be treated as a production AEAD construction.
- Randomness is seeded deterministically in benchmark code to make experiments
  reproducible.
- MIRACL may produce compiler warnings on modern MinGW builds because the
  bundled library is old C code.  These warnings do not necessarily indicate
  that the demo failed to build.
- The bundled MIRACL code has its own license terms.  Please review MIRACL's
  license before redistributing or using this repository commercially.
