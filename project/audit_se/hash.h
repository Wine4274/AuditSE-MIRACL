#pragma once

#include <vector>
#include <string>
#include <cstdint>

/*
 * =====================================================
 * Cryptographic Hash Functions
 * Used for H1, H2 in the AuditSE scheme
 * =====================================================
 *
 * H1 : {0,1}* -> Z_p
 * H2 : {0,1}* -> G
 *
 * Domain separation is enforced by hash identifiers.
 */

namespace crypto
{

    /**
     * Hash arbitrary data to a byte string (SHA-256).
     */
    std::vector<uint8_t> sha256(const std::vector<uint8_t> &data);

    /**
     * Hash a string with domain separation.
     * domain || input
     */
    std::vector<uint8_t> hash_with_domain(
        const std::string &domain,
        const std::string &input);

    /**
     * H1: keyword -> Z_p (serialized BigInt)
     */
    std::vector<uint8_t> H1(const std::string &keyword);

    /**
     * H2: keyword -> group element (serialized)
     */
    std::vector<uint8_t> H2(const std::string &keyword);

} // namespace crypto
