#pragma once

#ifndef PARAMS_H
#define PARAMS_H

#include <cstddef>
#include <cstdint>

namespace params
{
    /*
     * =====================================================
     * Global security and system parameters
     * Corresponding to the paper's notation
     * =====================================================
     */

    /* ---------- Security Parameters ---------- */

    // λ: security parameter (bit-length)
    constexpr size_t SECURITY_PARAM_LAMBDA = 128;

    // ε: correctness parameter for cuckoo hashing
    constexpr double CORRECTNESS_EPSILON = 0.01;

    // Symmetric encryption security level (AES-GCM)
    constexpr size_t SYMMETRIC_KEY_BITS = 128;

    // Hash output length (SHA-256)
    constexpr size_t HASH_OUTPUT_BITS = 256;

    /* ---------- Group Parameters ---------- */

    constexpr uint64_t P = 0xFFFFFFFFFFFFFFC5ULL; // prime modulus (mock)
    constexpr uint64_t G_GENERATOR = 2ULL;        // generator g

    // Generator g is implicitly defined by the crypto library

    /* ---------- Cuckoo Hash Parameters ---------- */

    // Maximum relocation attempts before rehash
    constexpr size_t CUCKOO_MAX_LOOP = 500;

    /* ---------- Misc ---------- */

    // Byte length helpers
    constexpr size_t HASH_OUTPUT_BYTES = HASH_OUTPUT_BITS / 8;
    constexpr size_t SYMMETRIC_KEY_BYTES = SYMMETRIC_KEY_BITS / 8;

    // 大素数模数
    extern const uint64_t P;

    // 群生成元
    extern const uint64_t G_GENERATOR;
}
#endif // PARAMS_H