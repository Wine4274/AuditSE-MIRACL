#include "keygen.h"
#include "crypto/group.h"
#include "setup.h"
#include <random>

/*
 * =====================================================
 * KeyGen Algorithm
 * =====================================================
 * sk ← Z_p
 * pk = g^sk
 */

KeyPair KeyGen(const PublicParams &pp)
{
    KeyPair kp;

    /* ------------------------------
     * 1. Sample secret key sk ∈ Z_p
     * ------------------------------ */
    static std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<uint64_t> dist(1, P - 1);

    kp.sk.sk = dist(rng);

    /* ------------------------------
     * 2. Compute public key pk = g^sk
     * ------------------------------ */
    // kp.pk.pk = crypto::group_exp(pp.g, kp.sk.sk);
    kp.pk.pk = crypto::group_exp(pp.g, kp.sk.sk);

    return kp;
}
