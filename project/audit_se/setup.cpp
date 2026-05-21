#include "params.h"
#include "types.h"
#include "cuckoo_hash.h"
#include "crypto/hash.h"
#include "crypto/group.h"
#include "setup.h"

#include <vector>
#include <string>
#include <iostream>
#include <functional> // 添加这个头文件

namespace
{

    /*
     * Compress byte vector to uint64_t
     * Only for indexing / cuckoo hashing
     */
    uint64_t bytes_to_u64(const std::vector<uint8_t> &bytes)
    {
        uint64_t v = 0;
        size_t len = std::min(bytes.size(), sizeof(uint64_t));
        for (size_t i = 0; i < len; i++)
        {
            v = (v << 8) | bytes[i];
        }
        return v;
    }

    /*
     * 简单的字符串哈希函数，确保不会返回 0
     * 因为 0 在 Cuckoo 哈希中表示空槽
     */
    uint64_t safe_string_hash(const std::string &keyword)
    {
        if (keyword.empty())
        {
            // 对于空字符串，返回一个特殊值，表示没有关键词
            return 0; // 0 表示空槽，所以这里应该返回 0
        }

        // 使用简单的字符串哈希，避免与 crypto::H1 冲突
        std::hash<std::string> hasher;
        size_t hash_value = hasher(keyword);

        // 转换为 uint64_t
        uint64_t result = static_cast<uint64_t>(hash_value);

        // 确保不为 0（除了空字符串）
        if (result == 0)
        {
            result = 1; // 改为 1，避免与空槽冲突
        }

        return result;
    }
} // anonymous namespace

/*
 * Setup(1^λ, n, ε)
 */
PublicParams setup(uint32_t lambda, const std::vector<Keyword> &D, double epsilon)
{
    PublicParams pp;

    /* 1. Initialize group parameters */
    pp.p = Q;
    pp.g = params::G_GENERATOR;

    /* 2. Register hash functions (logical binding) */
    pp.H1_name = "H1 : G -> Zp";
    pp.H2_name = "H2 : {0,1}* -> G";

    /* 3. Run Cuckoo Hash Setup */
    uint32_t n = static_cast<uint32_t>(D.size());
    CuckooHash ch = CuckooHash::CH_Setup(lambda, n, epsilon);
    pp.n_prime = ch.tableSize();

    /* 4. Encode keywords into group / Zp domain if needed */
    std::vector<uint64_t> encoded_D;
    for (const auto &kw : D)
    {
        auto h_bytes = crypto::H1(kw);      // {0,1}* → {0,1}^256
        uint64_t h = bytes_to_u64(h_bytes); // → uint64_t
        encoded_D.push_back(h);
    }

    /* 5. Build cuckoo hash table */
    pp.T = ch.Hash(encoded_D);

    return pp;
}
