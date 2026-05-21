#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "crypto/group.h"
// struct GroupElement;
// Abstract big integer and group element types
using BigInt = std::vector<uint8_t>; // serialized Z_p element
// using GroupElement = std::vector<uint8_t>; // serialized group element
using Keyword = std::string;
using ZpElement = uint64_t;

// 秘钥结构（pk/sk)
struct PublicKey
{
    GroupElement pk; // g^sk
};

struct SecretKey
{
    uint64_t sk; // secret exponent
};

// 各实体密钥（DP / AS / SS）
struct KeyPair
{
    PublicKey pk;
    SecretKey sk;
};

// Cuckoo Hash 表 𝑇 结构
using Keyword = std::string;

struct CuckooTable
{
    std::vector<uint64_t> table; // empty slot represented by ""
};

// 可审计关键词表参数
struct AuditableKeywordEntry
{
    BigInt r;         // random value r_i ∈ Z_p
    BigInt hashed_kw; // H2(T_i)^sk_as
};

// 可审计关键词表 𝑇'
struct AuditableKeywordTable
{
    std::vector<AuditableKeywordEntry> entries;
};

// 可搜索密文 CT_kw
struct SearchableCiphertext
{
    GroupElement Q0;
    GroupElement Q1;

    std::vector<uint8_t> c0; // AES-GCM ciphertext
    std::vector<uint8_t> c1; // AES-GCM ciphertext
};

// 测试密文
struct TestCiphertext
{
    GroupElement B0;
    GroupElement Q0;
};

// 陷门
struct Trapdoor
{
    GroupElement T1; // g^t
    GroupElement T2; // pk_ss^t * H2(kw')^{-γ}
};

// 测试状态
struct IntermediateCiphertext
{
    GroupElement C1;
    GroupElement C2;
};
