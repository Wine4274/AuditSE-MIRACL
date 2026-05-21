#include "cuckoo_hash.h"
#include <functional>
#include <algorithm>

/* ================= CH.Setup ================= */

CuckooHash CuckooHash::CH_Setup(uint32_t /*lambda*/, uint32_t n, double epsilon)
{
    // As required: n' ≥ (1 + ε) · n
    uint32_t n_prime = static_cast<uint32_t>((1.0 + epsilon) * n) * 2 + 1;
    return CuckooHash(n_prime);
}

CuckooHash::CuckooHash(uint32_t tableSize)
    : n_prime(tableSize),
      size(0),
      table0(tableSize, EMPTY),
      table1(tableSize, EMPTY)
{
}

/* ================= CH.Hash ================= */

std::vector<CuckooHash::Element>
CuckooHash::Hash(const std::vector<Element> &D) const
{
    // Create a fresh working copy to avoid mutating parameters
    CuckooHash working(*this);

    for (const Element &d : D)
    {
        working.insert(d);
    }

    /* Output T = (T[0], ..., T[n'-1]) */
    std::vector<Element> T(working.n_prime, EMPTY);

    for (uint32_t i = 0; i < working.n_prime; i++)
    {
        if (working.table0[i] != EMPTY)
            T[i] = working.table0[i];
        else if (working.table1[i] != EMPTY)
            T[i] = working.table1[i];
    }

    return T;
}

uint32_t CuckooHash::tableSize() const
{
    return n_prime;
}

/* ================= Internal Functions ================= */

uint32_t CuckooHash::h0(Element key) const
{
    return std::hash<Element>{}(key) % n_prime;
}

uint32_t CuckooHash::h1(Element key) const
{
    // Simple domain separation
    return std::hash<Element>{}(key ^ 0x9e3779b97f4a7c15ULL) % n_prime;
}

bool CuckooHash::insert(Element key)
{
    Element cur = key;

    for (uint32_t i = 0; i < MAX_LOOP; i++)
    {
        uint32_t p0 = h0(cur);
        if (table0[p0] == EMPTY)
        {
            table0[p0] = cur;
            size++;
            return true;
        }
        std::swap(cur, table0[p0]);

        uint32_t p1 = h1(cur);
        if (table1[p1] == EMPTY)
        {
            table1[p1] = cur;
            size++;
            return true;
        }
        std::swap(cur, table1[p1]);
    }

    rehash();
    return insert(key);
}

void CuckooHash::rehash()
{
    std::vector<Element> elements;

    for (uint32_t i = 0; i < n_prime; i++)
    {
        if (table0[i] != EMPTY)
            elements.push_back(table0[i]);
        if (table1[i] != EMPTY)
            elements.push_back(table1[i]);
    }

    n_prime *= 2;
    table0.assign(n_prime, EMPTY);
    table1.assign(n_prime, EMPTY);
    size = 0;

    for (const Element &e : elements)
        insert(e);
}
