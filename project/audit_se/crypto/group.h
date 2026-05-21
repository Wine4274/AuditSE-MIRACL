// group.h
#ifndef GROUP_H
#define GROUP_H

#include <vector>
#include <string>
#include <cstdint>
#include "params.h"

struct GroupElement
{
    uint64_t value; // mock 表示

    // 构造函数
    GroupElement() : value(0) {}
    GroupElement(uint64_t v) : value(v) {}

    // 赋值运算符
    GroupElement &operator=(uint64_t v)
    {
        value = v;
        return *this;
    }

    // 转换运算符
    operator uint64_t() const
    {
        return value;
    }
};

namespace crypto
{

    /**
     * 简化的群元素表示（占位）
     * 实际项目中可替换为 MIRACL 的 Big / G1 等类型
     */

    /**
     * 返回群生成元 g
     */
    GroupElement group_generator();

    /**
     * 群指数运算：g^x
     */
    GroupElement group_exp(const GroupElement &g, uint64_t x);

    // 字符串哈希到群元素
    GroupElement hash_string_to_group(const std::string &str);

    /**
     * H2: {0,1}* -> G
     * 将哈希字节映射到群元素
     */
    GroupElement hash_to_group(const std::vector<uint8_t> &hash_bytes);

    /**
     * H1: G -> Z_p
     * 将群元素映射到 Z_p
     */
    uint64_t hash_group_to_zp(const GroupElement &g);

} // namespace crypto

#endif // GROUP_H