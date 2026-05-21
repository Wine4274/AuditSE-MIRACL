#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <functional>

/*
 * =====================================================
 * TEMPORARY HASH STUB (NON-CRYPTOGRAPHIC)
 * -----------------------------------------------------
 * This file is ONLY for development and debugging.
 * It provides the same interface as hash.h / hash.cpp,
 * but DOES NOT provide cryptographic security.
 *
 * Replace this file with the OpenSSL-based implementation
 * before running experiments or final evaluation.
 * =====================================================
 */

namespace crypto
{

    /*
     * Internal helper:
     * expand std::hash output into a byte vector
     */
    inline std::vector<uint8_t> expand_hash(uint64_t h, size_t out_len = 32)
    {
        std::vector<uint8_t> out(out_len);
        for (size_t i = 0; i < out_len; i++)
        {
            out[i] = static_cast<uint8_t>((h >> ((i % 8) * 8)) & 0xff);
        }
        return out;
    }

    /*
     * Stub SHA-256 replacement
     * Interface-compatible, NOT cryptographically secure
     */
    inline std::vector<uint8_t> sha256(const std::vector<uint8_t> &data)
    {
        std::hash<std::string> hasher;
        std::string s(data.begin(), data.end());
        uint64_t h = hasher(s);
        return expand_hash(h, 32); // 256-bit output
    }

    /*
     * Domain-separated hash: domain || 0x00 || input
     */
    inline std::vector<uint8_t> hash_with_domain(
        const std::string &domain,
        const std::string &input)
    {
        std::string combined = domain;
        combined.push_back('\0');
        combined += input;

        std::hash<std::string> hasher;
        uint64_t h = hasher(combined);
        return expand_hash(h, 32);
    }

    /*
     * H1: keyword -> Z_p (serialized)
     * (stub version)
     */
    inline std::vector<uint8_t> H1(const std::string &keyword)
    {
        return hash_with_domain("H1", keyword);
    }

    /*
     * H2: keyword -> group element (serialized)
     * (stub version)
     */
    inline std::vector<uint8_t> H2(const std::string &keyword)
    {
        return hash_with_domain("H2", keyword);
    }

} // namespace crypto
