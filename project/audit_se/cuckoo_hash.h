#ifndef CUCKOO_HASH_H
#define CUCKOO_HASH_H

#include <vector>
#include <cstdint>

/*
 * Cuckoo Hashing (CH)
 * Algorithms:
 *   - CH.Setup(λ, n, ε) → params
 *   - CH.Hash(params, D) → T
 *
 * This class encapsulates (n', h0, h1) and provides Hash functionality.
 */
class CuckooHash
{
public:
    /* type of elements stored in cuckoo table */
    using Element = uint64_t;

    static constexpr Element EMPTY = 0;

    /* ========== CH.Setup(λ, n, ε) → (n', h0, h1) ========== */
    static CuckooHash CH_Setup(uint32_t lambda, uint32_t n, double epsilon);

    /* ========== CH.Hash(h0, h1, D) → T ========== */
    std::vector<Element> Hash(const std::vector<Element> &D) const;

    /* 获取表大小 n' */
    uint32_t tableSize() const;

private:
    /* Private constructor: only Setup can create instance */
    explicit CuckooHash(uint32_t tableSize);

    /* 哈希函数 h0, h1 : U → [n') */
    uint32_t h0(Element key) const;
    uint32_t h1(Element key) const;

    /* 内部方法 */
    bool insert(Element key);
    void rehash();

private:
    uint32_t n_prime;            // n'
    uint32_t size;               // 当前元素数量
    std::vector<Element> table0; // T0
    std::vector<Element> table1; // T1

    static constexpr uint32_t MAX_LOOP = 100; // 内部常量
};

#endif // CUCKOO_HASH_H
