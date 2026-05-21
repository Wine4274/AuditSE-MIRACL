#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include "crypto/group.h"
#include "types.h"
// 系统公共参数pp
struct PublicParams
{
    // group parameters
    uint64_t p;
    GroupElement g;

    // cuckoo hash parameters
    uint32_t n_prime;        // n'
    std::vector<uint64_t> T; // cuckoo table
    // CuckooTable T; // cuckoo table

    // hash identifiers (logical, not function pointers)
    std::string H1_name;
    std::string H2_name;
};

PublicParams setup(uint32_t lambda, const std::vector<std::string> &D, double epsilon);
