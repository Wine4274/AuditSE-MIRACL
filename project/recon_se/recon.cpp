#include "recon.h"

#include <vector>

namespace recon_se
{

/*
 * Sample a non-zero scalar in the exponent field.
 *
 * The pairing group has prime order pfc.order().  Values used as secret keys
 * or randomizers must be in Z_p^*, because the scheme later computes modular
 * inverses such as 1/sk_r.
 */
Big ReconRandomNonZeroScalar(PFC &pfc)
{
    Big order = pfc.order();
    Big scalar;

    do
    {
        pfc.random(scalar);
        scalar %= order;
    } while (scalar == 0);

    return scalar;
}

/*
 * Return x^{-1} modulo the pairing group order.
 *
 * MIRACL's inverse(Big, Big) computes the modular inverse.  The normalization
 * keeps the result in the usual [0, order) range before it is used as an
 * exponent for group scalar multiplication.
 */
Big ReconScalarInverse(PFC &pfc, const Big &x)
{
    Big order = pfc.order();
    Big inv = inverse(x, order);
    inv %= order;
    if (inv < 0)
    {
        inv += order;
    }
    return inv;
}

/*
 * Map a keyword string to a point in G.
 *
 * In the paper this is H1:{0,1}* -> G.  MIRACL's built-in Type-1 helper
 * implements that role for text input by hashing and mapping onto the
 * supersingular pairing curve.
 */
G1 ReconHashKeywordToGroup(PFC &pfc, const std::string &keyword)
{
    G1 mapped_keyword;
    std::vector<char> buffer(keyword.begin(), keyword.end());
    buffer.push_back('\0');
    pfc.hash_and_map(mapped_keyword, &buffer[0]);
    return mapped_keyword;
}

/*
 * Compress a target-group value into the searchable token space.
 *
 * Recon's H2 maps GT into lambda-bit strings.  MIRACL's hash_to_aes_key()
 * hashes GT and truncates it to the configured AES security size, which is a
 * direct fit for the B component comparison used by PEKS/Test.
 */
Big ReconHashTargetToToken(PFC &pfc, const GT &target_value)
{
    return pfc.hash_to_aes_key(target_value);
}

/*
 * Generate public pairing parameters for the PEKS flow.
 *
 * The PFC instance owns the curve, group order and pairing operation.  This
 * function samples the explicit group elements named by the paper.
 */
ReconPublicParams ReconSetup(PFC &pfc)
{
    ReconPublicParams params;
    pfc.random(params.g);
    pfc.random(params.h);
    pfc.random(params.u);
    pfc.random(params.u_hat);
    return params;
}

/*
 * Generate sender, receiver and cloud/server keys.
 *
 * The receiver and cloud keys include the h^(1/sk) components required by the
 * full Recon construction.  The PEKS-only algorithms use pk1 and sk directly,
 * but retaining pk2/pk3 makes this implementation line up with the paper.
 */
ReconKeySet ReconKeyGen(PFC &pfc, const ReconPublicParams &params)
{
    ReconKeySet keys;

    keys.sender.sk = ReconRandomNonZeroScalar(pfc);
    keys.sender.pk = pfc.mult(params.g, keys.sender.sk);

    keys.receiver.sk = ReconRandomNonZeroScalar(pfc);
    keys.receiver.pk1 = pfc.mult(params.g, keys.receiver.sk);
    keys.receiver.pk2 = pfc.mult(params.h, ReconScalarInverse(pfc, keys.receiver.sk));
    keys.receiver.pk3 = pfc.mult(params.u, keys.receiver.sk);

    keys.cloud.sk = ReconRandomNonZeroScalar(pfc);
    keys.cloud.pk1 = pfc.mult(params.g, keys.cloud.sk);
    keys.cloud.pk2 = pfc.mult(params.h, ReconScalarInverse(pfc, keys.cloud.sk));
    keys.cloud.pk3 = pfc.mult(params.u_hat, keys.cloud.sk);

    return keys;
}

/*
 * Encrypt one searchable keyword with Recon's dPEKS formula.
 *
 * The returned pair [A,B] can be stored next to an uploaded encrypted message.
 * It reveals only a PEKS token; a matching receiver trapdoor is needed for the
 * cloud/server to test the keyword.
 */
ReconCiphertext ReconPEKS(PFC &pfc,
                          const ReconReceiverKeyPair &receiver_public_key,
                          const ReconCloudKeyPair &cloud_public_key,
                          const std::string &keyword)
{
    ReconCiphertext ciphertext;
    Big r = ReconRandomNonZeroScalar(pfc);
    G1 hashed_keyword = ReconHashKeywordToGroup(pfc, keyword);
    G1 randomized_keyword = pfc.mult(hashed_keyword, r);
    GT pairing_value = pfc.pairing(cloud_public_key.pk1, randomized_keyword);

    ciphertext.A = pfc.mult(receiver_public_key.pk1, r);
    ciphertext.B = ReconHashTargetToToken(pfc, pairing_value);
    return ciphertext;
}

/*
 * Produce a receiver-side trapdoor for one keyword.
 *
 * The inverse of sk_r cancels the receiver exponent embedded in A during
 * testing, while the cloud exponent sk_c restores the pairing value created by
 * PEKS.
 */
ReconTrapdoor ReconTrapdoorGen(PFC &pfc,
                               const ReconReceiverKeyPair &receiver_key,
                               const std::string &keyword)
{
    ReconTrapdoor trapdoor;
    G1 hashed_keyword = ReconHashKeywordToGroup(pfc, keyword);
    trapdoor.value = pfc.mult(hashed_keyword, ReconScalarInverse(pfc, receiver_key.sk));
    return trapdoor;
}

/*
 * Run the server-side equality test for a PEKS ciphertext and trapdoor.
 *
 * For the correct keyword:
 *   e(A, T_w^sk_c)
 * = e(g^(r sk_r), H1(w)^(sk_c/sk_r))
 * = e(g, H1(w))^(r sk_c)
 * which is the same GT value hashed inside PEKS.
 */
bool ReconTest(PFC &pfc,
               const ReconCloudKeyPair &cloud_key,
               const ReconCiphertext &ciphertext,
               const ReconTrapdoor &trapdoor)
{
    G1 cloud_weighted_trapdoor = pfc.mult(trapdoor.value, cloud_key.sk);
    GT pairing_value = pfc.pairing(ciphertext.A, cloud_weighted_trapdoor);
    Big test_token = ReconHashTargetToToken(pfc, pairing_value);
    return test_token == ciphertext.B;
}

} // namespace recon_se
