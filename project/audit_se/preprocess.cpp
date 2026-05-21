// preprocess.cpp
#include "preprocess.h"
#include "crypto/group.h"
#include "params.h"
#include <random>
#include <cstdint>
#include <iostream>
#include <algorithm>

// 辅助函数：生成随机 Z_p 元素
BigInt generate_random_zp_element()
{
    static std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<uint64_t> dist(1, P - 1);

    uint64_t random_value = dist(rng);

    // 将 uint64_t 转换为 BigInt (std::vector<uint8_t>)
    BigInt result(8);
    for (int i = 0; i < 8; ++i)
    {
        result[i] = static_cast<uint8_t>((random_value >> (i * 8)) & 0xFF);
    }
    return result;
}

// 辅助函数：计算群元素的指数运算
GroupElement group_element_exp(const GroupElement &base, const BigInt &exponent_bytes)
{
    // 将 BigInt (字节向量) 转换为 uint64_t 指数
    uint64_t exponent = 0;
    for (size_t i = 0; i < exponent_bytes.size() && i < 8; ++i)
    {
        exponent |= static_cast<uint64_t>(exponent_bytes[i]) << (i * 8);
    }

    // 计算 base^exponent mod P
    return crypto::group_exp(base, exponent);
}

/**
 * 预处理函数实现 - 处理 uint64_t 类型的 Cuckoo 哈希表
 */
PreProcessResult PreProcess(
    const PublicParams &pp,
    const std::vector<uint64_t> &T,
    const PublicKey &pk_ss,
    const SecretKey &sk_as)
{
    PreProcessResult result;

    /* ---------------------------------------------
     * 1. 计算辅助参数 A = pk_ss^{sk_as}
     * --------------------------------------------- */

    // 将私钥转换为 BigInt 格式
    BigInt sk_as_bytes(8);
    for (int i = 0; i < 8; ++i)
    {
        sk_as_bytes[i] = static_cast<uint8_t>((sk_as.sk >> (i * 8)) & 0xFF);
    }

    // 计算 A = pk_ss^{sk_as}
    result.A = group_element_exp(pk_ss.pk, sk_as_bytes);

    /* ---------------------------------------------
     * 2. 计算可审计关键词表 T̃
     * --------------------------------------------- */

    result.auditable_table.entries.resize(T.size());

    for (size_t i = 0; i < T.size(); ++i)
    {
        uint64_t keyword_hash = T[i];

        if (keyword_hash == 0)
        {
            /* ---------------------------------------------
             * 情况 1: T_i = 0 (空槽)
             * T̃_i = g^{r_i}, 其中 r_i ← Z_p
             * --------------------------------------------- */

            // 生成随机数 r_i ∈ Z_p
            BigInt r_i = generate_random_zp_element();

            // 将随机数转换为 uint64_t
            uint64_t r_value = 0;
            for (size_t j = 0; j < r_i.size() && j < 8; ++j)
            {
                r_value |= static_cast<uint64_t>(r_i[j]) << (j * 8);
            }

            // 计算 g^{r_i} mod p
            GroupElement g_pow_r_i = crypto::group_exp(pp.g, r_value);

            // 存储随机数 r_i
            result.auditable_table.entries[i].r = r_i;

            // 将群元素转换为 BigInt 存储
            BigInt hashed_kw_bytes(8);
            uint64_t value = g_pow_r_i.value;
            for (int j = 0; j < 8; ++j)
            {
                hashed_kw_bytes[j] = static_cast<uint8_t>((value >> (j * 8)) & 0xFF);
            }
            result.auditable_table.entries[i].hashed_kw = hashed_kw_bytes;
        }
        else
        {
            /* ---------------------------------------------
             * 情况 2: T_i ≠ 0 (有关键词的哈希值)
             * T̃_i = H2(T_i)^{sk_as}
             * 注意：这里 T_i 是 uint64_t 哈希值，我们需要将其转换为群元素
             * --------------------------------------------- */
            ;

            // 将哈希值转换为群元素
            // 对于 uint64_t 哈希值，我们可以使用它作为指数
            // 或者将其映射到群元素，这里简单处理：H2(T_i) = g^{keyword_hash}
            GroupElement h2_ti = crypto::group_exp(pp.g, keyword_hash);

            // 对于非空槽，不需要随机数 r_i，我们存储全0作为标记
            BigInt r_i(8, 0);
            result.auditable_table.entries[i].r = r_i;

            // 计算 T̃_i = H2(T_i)^{sk_as}
            GroupElement h2_pow_sk_as = crypto::group_exp(h2_ti, sk_as.sk);

            // 将结果转换为 BigInt 存储
            BigInt hashed_kw_bytes(8);
            uint64_t value = h2_pow_sk_as.value;
            for (int j = 0; j < 8; ++j)
            {
                hashed_kw_bytes[j] = static_cast<uint8_t>((value >> (j * 8)) & 0xFF);
            }
            result.auditable_table.entries[i].hashed_kw = hashed_kw_bytes;
        }
    }

    return result;
}