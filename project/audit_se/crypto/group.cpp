// group.cpp
#include "group.h"
#include "params.h"
namespace crypto
{

    GroupElement group_generator()
    {
        return GroupElement{params::G_GENERATOR};
    }

    GroupElement group_exp(const GroupElement &g, uint64_t x)
    {
        // // mock: g^x mod p
        // GroupElement r;
        // r.value = 1;
        // for (uint64_t i = 0; i < x; i++)
        // {
        //     r.value = (r.value * g.value) % params::Q;
        // }
        // return r;

        // mock: g^x mod p
        GroupElement result;
        result.value = 1;

        uint64_t base = g.value % params::P;
        uint64_t exp = x;

        while (exp > 0)
        {
            if (exp & 1)
            { // 如果当前位为1
                result.value = (result.value * base) % params::Q;
            }
            base = (base * base) % params::P; // 平方
            exp >>= 1;                        // 右移一位
        }
        return result;
    }

    // 字符串哈希到群元素的专用函数
    GroupElement hash_string_to_group(const std::string &str)
    {
        std::vector<uint8_t> bytes(str.begin(), str.end());
        return hash_to_group(bytes);
    }

    GroupElement hash_to_group(const std::vector<uint8_t> &hash_bytes)
    {
        // 将 hash 映射到 Zp 再映射到 g^x
        uint64_t acc = 0;
        for (auto b : hash_bytes)
        {
            acc = (acc * 256 + b) % params::P;
        }
        // 确保 acc 不为 0
        if (acc == 0)
        {
            acc = 1;
        }

        // 计算 g^acc
        GroupElement g = group_generator();
        return group_exp(g, acc);
    }

    uint64_t hash_group_to_zp(const GroupElement &g)
    {
        // mock: 直接取群元素值 mod p
        return g.value % params::P;
    }

} // namespace crypto