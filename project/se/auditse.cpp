#include "auditse.h"

#include "aes.h"
#include "util.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <set>

extern big Curve_N;
extern big g_ZERO;
extern big g_ONE;

namespace
{
const int AUDITSE_POINT_BYTES = HASH_LEN * 2;
const int AUDITSE_AES_BLOCK = 16;
const char AUDITSE_EMPTY_SLOT[] = "";

/*
 * Hash an arbitrary byte string with SHA-256 and return the 32-byte digest as
 * a binary std::string.  The legacy gh() function accepts a mutable char*, so
 * the cast is kept inside this small adapter instead of leaking through the
 * protocol code.
 */
std::string HashBytes(const std::string &message)
{
    char digest[HASH_LEN];
    gh(digest, (char *)message.data(), (int)message.size());
    return std::string(digest, HASH_LEN);
}

/*
 * Domain-separate a hash invocation with a readable label.  This keeps the
 * Cuckoo hashes, file keys, robust-encryption tags, and scalar derivations from
 * accidentally sharing the same input namespace.
 */
std::string HashWithLabel(const char *label, const std::string &message)
{
    std::string material(label);
    material.push_back('\0');
    material.append(message);
    return HashBytes(material);
}

/*
 * Convert the first four digest bytes to a deterministic table index.  This is
 * sufficient for the small experimental Cuckoo table used in main.cpp; the
 * digest is already produced by SHA-256.
 */
int DigestToIndex(const std::string &digest, int table_size)
{
    unsigned int value = 0;
    value |= ((unsigned int)(unsigned char)digest[0]) << 24;
    value |= ((unsigned int)(unsigned char)digest[1]) << 16;
    value |= ((unsigned int)(unsigned char)digest[2]) << 8;
    value |= ((unsigned int)(unsigned char)digest[3]);
    return (int)(value % (unsigned int)table_size);
}

/*
 * Compute h_b(keyword) for the Cuckoo table.  The branch number b is encoded in
 * the hash domain so h0 and h1 behave as two independent functions.
 */
int CuckooIndex(const AuditSEPublicParameters &pp, const std::string &keyword, int branch)
{
    std::string material;
    material.push_back((char)branch);
    material.append(keyword);
    return DigestToIndex(HashWithLabel("AuditSE:cuckoo-index", material), pp.table_size);
}

/*
 * Try to place all authorized keywords into the current Cuckoo table size.
 * The implementation is intentionally deterministic, which makes the demo
 * repeatable on Windows and Linux.  If insertion cycles, Setup increases the
 * table size and retries.
 */
bool TryBuildCuckooTable(AuditSEPublicParameters *pp)
{
    pp->cuckoo_table.assign((size_t)pp->table_size, AUDITSE_EMPTY_SLOT);

    for (size_t i = 0; i < pp->authorized_keywords.size(); ++i)
    {
        std::string current = pp->authorized_keywords[i];
        int branch = 0;
        const int max_displacements = pp->table_size * 4 + 16;

        for (int step = 0; step < max_displacements; ++step)
        {
            const int pos = CuckooIndex(*pp, current, branch);
            if (pp->cuckoo_table[(size_t)pos].empty())
            {
                pp->cuckoo_table[(size_t)pos] = current;
                current.clear();
                break;
            }

            std::swap(current, pp->cuckoo_table[(size_t)pos]);

            /*
             * The evicted keyword may not have occupied the same branch number
             * as the incoming keyword.  Choose the alternate location according
             * to the slot it was actually removed from.
             */
            branch = (pos == CuckooIndex(*pp, current, 0)) ? 1 : 0;
        }

        if (!current.empty())
        {
            return false;
        }
    }

    return true;
}

/*
 * Sample a non-zero scalar from the elliptic-curve scalar field.  MIRACL's
 * bigrand() uses MIRACL's internal RNG, which is seeded once in main.cpp for a
 * reproducible research demo.
 */
void RandomScalar(big out)
{
    if (out == NULL)
    {
        return;
    }

    bigrand(Curve_N, out);
    if (mr_compare(out, g_ZERO) == 0)
    {
        copy(g_ONE, out);
    }
}

/*
 * Serialize a MIRACL scalar to a fixed 32-byte binary string.
 */
std::string ScalarToBytes(big scalar)
{
    std::string out(HASH_LEN, '\0');
    BigToBytes32(scalar, &out[0]);
    return out;
}

/*
 * Parse a fixed 32-byte binary string into a MIRACL scalar.  Short inputs are
 * left-padded with zero bytes so defensive callers do not read past the end.
 */
void BytesToScalar(const std::string &bytes, big scalar)
{
    char buf[HASH_LEN];
    std::memset(buf, 0, sizeof(buf));
    if (!bytes.empty())
    {
        const int copy_len = std::min((int)bytes.size(), HASH_LEN);
        std::memcpy(buf + HASH_LEN - copy_len, bytes.data() + bytes.size() - copy_len, (size_t)copy_len);
    }
    Bytes32ToBig(buf, scalar);
}

/*
 * Serialize an elliptic-curve point as x || y.  All protocol records use this
 * fixed representation, which avoids ownership problems with raw MIRACL
 * epoint pointers inside STL containers.
 */
std::string PointToBytes(epoint *point)
{
    big x = mirvar(0);
    big y = mirvar(0);
    std::string out(AUDITSE_POINT_BYTES, '\0');

    epoint_get(point, x, y);
    big_to_bytes(HASH_LEN, x, &out[0], TRUE);
    big_to_bytes(HASH_LEN, y, &out[HASH_LEN], TRUE);

    mirkill(x);
    mirkill(y);
    return out;
}

/*
 * Parse x || y into a MIRACL point and return whether it is valid on the
 * active curve.  The caller owns the already allocated output point.
 */
bool BytesToPoint(const std::string &bytes, epoint *point)
{
    if (point == NULL || bytes.size() != AUDITSE_POINT_BYTES)
    {
        return false;
    }

    big x = mirvar(0);
    big y = mirvar(0);
    bytes_to_big(HASH_LEN, (char *)bytes.data(), x);
    bytes_to_big(HASH_LEN, (char *)(bytes.data() + HASH_LEN), y);

    const bool ok = epoint_set(x, y, 0, point) != 0;

    mirkill(x);
    mirkill(y);
    return ok;
}

/*
 * Compute R = left + right in the elliptic-curve group and return R as bytes.
 */
std::string GroupAdd(const std::string &left, const std::string &right)
{
    epoint *l = epoint_init();
    epoint *r = epoint_init();

    BytesToPoint(left, l);
    BytesToPoint(right, r);
    PointAdd(l, r);

    std::string out = PointToBytes(r);
    epoint_free(l);
    epoint_free(r);
    return out;
}

/*
 * Compute R = scalar * point in the elliptic-curve group.
 */
std::string GroupMul(const std::string &point, big scalar)
{
    epoint *p = epoint_init();
    epoint *out = epoint_init();

    BytesToPoint(point, p);
    EC_PointMul(out, p, scalar);

    std::string bytes = PointToBytes(out);
    epoint_free(p);
    epoint_free(out);
    return bytes;
}

/*
 * Compute R = scalar * G, where G is the active curve's generator.
 */
std::string GroupBaseMul(big scalar)
{
    epoint *out = epoint_init();
    EC_BaseMul(out, scalar);
    std::string bytes = PointToBytes(out);
    epoint_free(out);
    return bytes;
}

/*
 * Compute R = (Curve_N - scalar) * point, which represents point^{-scalar} in
 * the paper's multiplicative notation.
 */
std::string GroupMulNegative(const std::string &point, big scalar)
{
    big neg = mirvar(0);
    subtract(Curve_N, scalar, neg);

    if (mr_compare(neg, Curve_N) == 0)
    {
        copy(g_ZERO, neg);
    }

    std::string out = GroupMul(point, neg);
    mirkill(neg);
    return out;
}

/*
 * Compare two serialized points by decoding them and comparing coordinates.
 * This avoids treating non-canonical byte strings as equal.
 */
bool PointEquals(const std::string &left, const std::string &right)
{
    epoint *l = epoint_init();
    epoint *r = epoint_init();
    big lx = mirvar(0);
    big ly = mirvar(0);
    big rx = mirvar(0);
    big ry = mirvar(0);

    const bool ok_left = BytesToPoint(left, l);
    const bool ok_right = BytesToPoint(right, r);
    bool equal = false;

    if (ok_left && ok_right)
    {
        epoint_get(l, lx, ly);
        epoint_get(r, rx, ry);
        equal = (mr_compare(lx, rx) == 0) && (mr_compare(ly, ry) == 0);
    }

    mirkill(lx);
    mirkill(ly);
    mirkill(rx);
    mirkill(ry);
    epoint_free(l);
    epoint_free(r);
    return equal;
}

/*
 * H2: {0,1}* -> G.  This calls the helper added earlier in project/se/curve.cpp
 * and serializes the resulting curve point.
 */
std::string HashKeywordToPoint(const std::string &keyword)
{
    epoint *out = epoint_init();
    Hash_Bytes_To_Point(out, keyword.data(), (int)keyword.size());
    std::string bytes = PointToBytes(out);
    epoint_free(out);
    return bytes;
}

/*
 * H1: G -> Z_p.  The function decodes a point, hashes it to a scalar with the
 * existing MIRACL/SHA-256 helper, and returns the scalar in the caller's big.
 */
void HashPointBytesToScalar(big out, const std::string &point)
{
    epoint *p = epoint_init();
    if (BytesToPoint(point, p))
    {
        Hash_Point_To_Scalar(out, p);
    }
    else
    {
        copy(g_ONE, out);
    }
    epoint_free(p);
}

/*
 * Derive the shared authentication factor gamma:
 *
 *   DP side: gamma = H1(pk_s ^ sk_p)
 *   DS side: gamma = H1(pk_p ^ sk_s)
 *
 * Both sides obtain the same scalar by elliptic-curve Diffie-Hellman.
 */
void SharedAuthenticationScalar(big gamma, const AuditSEKeyPair &public_owner, const AuditSEKeyPair &secret_owner)
{
    epoint *shared = epoint_init();
    EC_PointMul(shared, public_owner.pk, secret_owner.sk);
    Hash_Point_To_Scalar(gamma, shared);
    epoint_free(shared);
}

/*
 * Derive a 32-byte AES/MAC key from a group element.  The key material is the
 * SHA-256 digest of the serialized point and is used by the robust wrappers
 * below.  The legacy AES implementation uses the first 16 bytes as AES-128.
 */
std::string DeriveSymmetricKeyFromPoint(const std::string &point)
{
    return HashWithLabel("AuditSE:group-key", point);
}

/*
 * Compute the authentication tag used by the robust encryption wrapper.  This
 * is not a replacement for AES-GCM in production; it is a compact deterministic
 * Encrypt-then-MAC style adapter around the AES primitive already present in
 * the project so the paper's RobEnc/RobDec behavior can be tested.
 */
std::string RobustTag(const char *label, const std::string &key, const std::string &cipher, int plain_len)
{
    char len_bytes[4];
    int2char(len_bytes, plain_len);

    std::string material(label);
    material.push_back('\0');
    material.append(key);
    material.append(cipher);
    material.append(len_bytes, 4);
    return HashBytes(material);
}

/*
 * Encrypt an exact multiple-of-16 byte string with the legacy AES-CBC helper.
 * The caller is responsible for padding.  The wrapper exists to keep the cast
 * between std::string bytes and unsigned char* in one place.
 */
std::string AESEncryptBlocks(const std::string &plain, const std::string &key)
{
    std::string cipher(plain.size(), '\0');
    AES_E((U8 *)&cipher[0], (U8 *)plain.data(), (U8 *)key.data(), (S32)plain.size());
    return cipher;
}

/*
 * Decrypt an exact multiple-of-16 byte string with the legacy AES-CBC helper.
 */
std::string AESDecryptBlocks(const std::string &cipher, const std::string &key)
{
    std::string plain(cipher.size(), '\0');
    AES_D((U8 *)&plain[0], (U8 *)cipher.data(), (U8 *)key.data(), (S32)cipher.size());
    return plain;
}

/*
 * RobEnc(K, B) for a group element B.  B is serialized to 64 bytes, AES-CBC
 * encrypted under a key derived from K, and protected by a SHA-256 tag.
 */
AuditSERobustCiphertext RobustEncryptPoint(const std::string &group_key, const std::string &point_plain)
{
    AuditSERobustCiphertext out;
    const std::string key = DeriveSymmetricKeyFromPoint(group_key);

    out.plain_len = (int)point_plain.size();
    out.cipher = AESEncryptBlocks(point_plain, key);
    out.tag = RobustTag("AuditSE:rob-point", key, out.cipher, out.plain_len);

    return out;
}

/*
 * RobDec(K, ct) for a group element.  The tag is checked before decryption, so
 * an incorrect group key causes rejection instead of returning random bytes.
 */
bool RobustDecryptPoint(std::string *point_plain,
                        const std::string &group_key,
                        const AuditSERobustCiphertext &ciphertext)
{
    const std::string key = DeriveSymmetricKeyFromPoint(group_key);
    const std::string expected_tag = RobustTag("AuditSE:rob-point", key, ciphertext.cipher, ciphertext.plain_len);

    if (ciphertext.plain_len != AUDITSE_POINT_BYTES || expected_tag != ciphertext.tag)
    {
        return false;
    }

    std::string plain = AESDecryptBlocks(ciphertext.cipher, key);
    epoint *decoded = epoint_init();
    const bool valid_point = BytesToPoint(plain, decoded);
    epoint_free(decoded);

    if (!valid_point)
    {
        return false;
    }

    *point_plain = plain;
    return true;
}

/*
 * Derive the file-encryption key shared by the DP and DS.  This is outside the
 * paper's keyword-layer focus, but it lets main.cpp simulate a complete upload
 * and search flow with encrypted files.
 */
std::string DeriveFileKey(const std::string &document_id, big gamma)
{
    std::string material("AuditSE:file-key:");
    material.append(document_id);
    material.push_back('\0');
    material.append(ScalarToBytes(gamma));
    return HashBytes(material);
}

/*
 * Encrypt an arbitrary file payload with AES-CBC plus a SHA-256 tag.  PKCS#7
 * padding is added because the legacy AES helper only processes full blocks.
 */
AuditSERobustCiphertext EncryptFilePayload(const std::string &plain, const std::string &key)
{
    AuditSERobustCiphertext out;
    int padding = AUDITSE_AES_BLOCK - ((int)plain.size() % AUDITSE_AES_BLOCK);
    if (padding == 0)
    {
        padding = AUDITSE_AES_BLOCK;
    }

    std::string padded = plain;
    padded.append((size_t)padding, (char)padding);

    out.plain_len = (int)plain.size();
    out.cipher = AESEncryptBlocks(padded, key);
    out.tag = RobustTag("AuditSE:file", key, out.cipher, out.plain_len);
    return out;
}

/*
 * Decrypt and unpad a file payload.  The tag binds the original plaintext
 * length, so truncation and key mismatch are rejected before the caller sees
 * any plaintext.
 */
bool DecryptFilePayload(std::string *plain,
                        const AuditSERobustCiphertext &ciphertext,
                        const std::string &key)
{
    const std::string expected_tag = RobustTag("AuditSE:file", key, ciphertext.cipher, ciphertext.plain_len);
    if (expected_tag != ciphertext.tag || ciphertext.cipher.empty() || (ciphertext.cipher.size() % AUDITSE_AES_BLOCK) != 0)
    {
        return false;
    }

    std::string padded = AESDecryptBlocks(ciphertext.cipher, key);
    if (ciphertext.plain_len < 0 || ciphertext.plain_len > (int)padded.size())
    {
        return false;
    }

    const int padding = (int)padded.size() - ciphertext.plain_len;
    if (padding <= 0 || padding > AUDITSE_AES_BLOCK)
    {
        return false;
    }

    for (int i = ciphertext.plain_len; i < (int)padded.size(); ++i)
    {
        if ((unsigned char)padded[(size_t)i] != (unsigned char)padding)
        {
            return false;
        }
    }

    *plain = padded.substr(0, (size_t)ciphertext.plain_len);
    return true;
}

/*
 * Locate an encrypted file record on the simulated search server.
 */
const AuditSESSRecord *FindSearchServerRecord(const AuditSEContext *ctx, const std::string &document_id)
{
    for (size_t i = 0; i < ctx->search_server_files.size(); ++i)
    {
        if (ctx->search_server_files[i].document_id == document_id)
        {
            return &ctx->search_server_files[i];
        }
    }
    return NULL;
}
}

bool AuditSE_Setup(AuditSEPublicParameters *pp,
                  const std::vector<std::string> &authorized_keywords,
                  int security_bits)
{
    if (pp == NULL || authorized_keywords.empty())
    {
        return false;
    }

    pp->security_bits = security_bits;
    pp->authorized_keywords = authorized_keywords;

    const int n = (int)authorized_keywords.size();
    const int step = std::max(3, n / 4);
    int size = n * 2 + 1;
    if (size < 3)
    {
        size = 3;
    }

    /*
     * CH.Setup in the paper selects n0 from the security/correctness
     * parameters.  This implementation uses a deterministic two-hash Cuckoo
     * insertion, so it may need to enlarge n0 when an insertion cycle appears.
     */
    for (int attempt = 0; attempt < 64; ++attempt)
    {
        pp->table_size = size + attempt * step;
        if (TryBuildCuckooTable(pp))
        {
            return true;
        }
    }

    return false;
}

void AuditSE_FreePublicParameters(AuditSEPublicParameters *pp)
{
    if (pp == NULL)
    {
        return;
    }

    pp->security_bits = 0;
    pp->table_size = 0;
    pp->authorized_keywords.clear();
    pp->cuckoo_table.clear();
}

void AuditSE_KeyGen(AuditSEKeyPair *keypair)
{
    if (keypair == NULL)
    {
        return;
    }

    keypair->sk = mirvar(0);
    keypair->pk = epoint_init();
    RandomScalar(keypair->sk);
    EC_BaseMul(keypair->pk, keypair->sk);
}

void AuditSE_FreeKeyPair(AuditSEKeyPair *keypair)
{
    if (keypair == NULL)
    {
        return;
    }

    if (keypair->sk != NULL)
    {
        mirkill(keypair->sk);
        keypair->sk = NULL;
    }
    if (keypair->pk != NULL)
    {
        epoint_free(keypair->pk);
        keypair->pk = NULL;
    }
}

void AuditSE_PreProcess(AuditSEPreprocessedTable *out,
                        const AuditSEPublicParameters &pp,
                        const AuditSEKeyPair &search_server,
                        const AuditSEKeyPair &audit_server)
{
    if (out == NULL)
    {
        return;
    }

    out->slots.clear();
    out->slots.reserve(pp.cuckoo_table.size());

    out->A = GroupMul(PointToBytes(search_server.pk), audit_server.sk);

    for (size_t i = 0; i < pp.cuckoo_table.size(); ++i)
    {
        if (!pp.cuckoo_table[i].empty())
        {
            const std::string h2_keyword = HashKeywordToPoint(pp.cuckoo_table[i]);
            out->slots.push_back(GroupMul(h2_keyword, audit_server.sk));
        }
        else
        {
            big r = mirvar(0);
            RandomScalar(r);
            out->slots.push_back(GroupBaseMul(r));
            mirkill(r);
        }
    }
}

void AuditSE_FreePreprocessedTable(AuditSEPreprocessedTable *table)
{
    if (table == NULL)
    {
        return;
    }

    table->A.clear();
    table->slots.clear();
}

AuditSEKeywordCiphertext AuditSE_Enc(const AuditSEPublicParameters &pp,
                                     const AuditSEPreprocessedTable &preprocessed,
                                     const AuditSEKeyPair &audit_server,
                                     const AuditSEKeyPair &search_server,
                                     const AuditSEKeyPair &publisher,
                                     const AuditSEKeyPair &subscriber,
                                     const std::string &keyword)
{
    (void)audit_server;

    AuditSEKeywordCiphertext out;
    big gamma = mirvar(0);
    std::string h2_keyword = HashKeywordToPoint(keyword);

    SharedAuthenticationScalar(gamma, subscriber, publisher);

    for (int branch = 0; branch < 2; ++branch)
    {
        big alpha = mirvar(0);
        RandomScalar(alpha);

        const std::string B = GroupBaseMul(alpha);
        const std::string pk_term = GroupMul(PointToBytes(search_server.pk), alpha);
        const std::string keyword_term = GroupMul(h2_keyword, gamma);
        const int slot = CuckooIndex(pp, keyword, branch);

        const std::string A_term = GroupMul(preprocessed.A, alpha);
        const std::string table_term = GroupMul(preprocessed.slots[(size_t)slot], gamma);
        const std::string K = GroupAdd(A_term, table_term);

        out.Q[branch] = GroupAdd(pk_term, keyword_term);
        out.ct[branch] = RobustEncryptPoint(K, B);

        mirkill(alpha);
    }

    mirkill(gamma);
    return out;
}

bool AuditSE_Audit(AuditSETestCiphertext *out,
                  const AuditSEKeyPair &audit_server,
                  const AuditSEKeywordCiphertext &ciphertext)
{
    if (out == NULL)
    {
        return false;
    }

    for (int branch = 0; branch < 2; ++branch)
    {
        std::string B;
        const std::string K = GroupMul(ciphertext.Q[branch], audit_server.sk);

        if (RobustDecryptPoint(&B, K, ciphertext.ct[branch]))
        {
            out->B = B;
            out->Q = ciphertext.Q[branch];
            return true;
        }
    }

    return false;
}

AuditSETrapdoor AuditSE_Trapdoor(const AuditSEKeyPair &publisher,
                                 const AuditSEKeyPair &subscriber,
                                 const AuditSEKeyPair &search_server,
                                 const std::string &keyword)
{
    AuditSETrapdoor out;
    big gamma = mirvar(0);
    big t = mirvar(0);

    SharedAuthenticationScalar(gamma, publisher, subscriber);
    RandomScalar(t);

    const std::string h2_keyword = HashKeywordToPoint(keyword);
    const std::string pk_term = GroupMul(PointToBytes(search_server.pk), t);
    const std::string neg_keyword_term = GroupMulNegative(h2_keyword, gamma);

    out.T1 = GroupBaseMul(t);
    out.T2 = GroupAdd(pk_term, neg_keyword_term);

    mirkill(gamma);
    mirkill(t);
    return out;
}

AuditSEIntermediateCiphertext AuditSE_Transform(const AuditSETestCiphertext &test_ct,
                                                const AuditSETrapdoor &trapdoor)
{
    AuditSEIntermediateCiphertext out;
    big u = mirvar(0);
    RandomScalar(u);

    const std::string c1_base = GroupAdd(test_ct.B, trapdoor.T1);
    const std::string c2_base = GroupAdd(test_ct.Q, trapdoor.T2);

    out.C1 = GroupMul(c1_base, u);
    out.C2 = GroupMul(c2_base, u);

    mirkill(u);
    return out;
}

bool AuditSE_Test(const AuditSEKeyPair &search_server,
                 const AuditSEIntermediateCiphertext &intermediate)
{
    const std::string left = GroupMul(intermediate.C1, search_server.sk);
    return PointEquals(left, intermediate.C2);
}

bool AuditSE_InitContext(AuditSEContext *ctx,
                        const std::vector<std::string> &authorized_keywords,
                        int security_bits)
{
    if (ctx == NULL)
    {
        return false;
    }

    ctx->dp.sk = NULL;
    ctx->dp.pk = NULL;
    ctx->ds.sk = NULL;
    ctx->ds.pk = NULL;
    ctx->as.sk = NULL;
    ctx->as.pk = NULL;
    ctx->ss.sk = NULL;
    ctx->ss.pk = NULL;

    if (!AuditSE_Setup(&ctx->pp, authorized_keywords, security_bits))
    {
        return false;
    }

    AuditSE_KeyGen(&ctx->dp);
    AuditSE_KeyGen(&ctx->ds);
    AuditSE_KeyGen(&ctx->as);
    AuditSE_KeyGen(&ctx->ss);
    AuditSE_PreProcess(&ctx->preprocessed, ctx->pp, ctx->ss, ctx->as);

    ctx->audit_server_index.clear();
    ctx->search_server_files.clear();
    return true;
}

void AuditSE_FreeContext(AuditSEContext *ctx)
{
    if (ctx == NULL)
    {
        return;
    }

    AuditSE_FreeKeyPair(&ctx->dp);
    AuditSE_FreeKeyPair(&ctx->ds);
    AuditSE_FreeKeyPair(&ctx->as);
    AuditSE_FreeKeyPair(&ctx->ss);
    AuditSE_FreePreprocessedTable(&ctx->preprocessed);
    AuditSE_FreePublicParameters(&ctx->pp);
    ctx->audit_server_index.clear();
    ctx->search_server_files.clear();
}

AuditSEUploadResult AuditSE_UploadDocument(AuditSEContext *ctx,
                                           const std::string &document_id,
                                           const std::string &plaintext,
                                           const std::vector<std::string> &keywords)
{
    AuditSEUploadResult result;
    result.accepted = false;
    result.reason = "context error";
    result.keyword_count = (int)keywords.size();
    result.accepted_keyword_count = 0;

    if (ctx == NULL || keywords.empty())
    {
        result.reason = "empty context or empty keyword set";
        return result;
    }

    std::vector<AuditSEASRecord> staged_index;
    staged_index.reserve(keywords.size());

    for (size_t i = 0; i < keywords.size(); ++i)
    {
        AuditSEKeywordCiphertext keyword_ct = AuditSE_Enc(ctx->pp,
                                                          ctx->preprocessed,
                                                          ctx->as,
                                                          ctx->ss,
                                                          ctx->dp,
                                                          ctx->ds,
                                                          keywords[i]);
        AuditSETestCiphertext test_ct;
        if (!AuditSE_Audit(&test_ct, ctx->as, keyword_ct))
        {
            result.reason = "audit rejected keyword: " + keywords[i];
            return result;
        }

        AuditSEASRecord record;
        record.document_id = document_id;
        record.test_ct = test_ct;
        staged_index.push_back(record);
        result.accepted_keyword_count++;
    }

    big gamma = mirvar(0);
    SharedAuthenticationScalar(gamma, ctx->ds, ctx->dp);
    const std::string file_key = DeriveFileKey(document_id, gamma);
    mirkill(gamma);

    AuditSESSRecord file_record;
    file_record.document_id = document_id;
    file_record.encrypted_file = EncryptFilePayload(plaintext, file_key);

    ctx->search_server_files.push_back(file_record);
    ctx->audit_server_index.insert(ctx->audit_server_index.end(), staged_index.begin(), staged_index.end());

    result.accepted = true;
    result.reason = "accepted";
    return result;
}

std::vector<AuditSESearchHit> AuditSE_Search(AuditSEContext *ctx,
                                             const std::string &keyword)
{
    std::vector<AuditSESearchHit> hits;
    if (ctx == NULL)
    {
        return hits;
    }

    AuditSETrapdoor trapdoor = AuditSE_Trapdoor(ctx->dp, ctx->ds, ctx->ss, keyword);
    std::set<std::string> matched_documents;

    for (size_t i = 0; i < ctx->audit_server_index.size(); ++i)
    {
        const AuditSEASRecord &record = ctx->audit_server_index[i];
        AuditSEIntermediateCiphertext intermediate = AuditSE_Transform(record.test_ct, trapdoor);

        if (AuditSE_Test(ctx->ss, intermediate))
        {
            matched_documents.insert(record.document_id);
        }
    }

    big gamma = mirvar(0);
    SharedAuthenticationScalar(gamma, ctx->dp, ctx->ds);

    for (std::set<std::string>::const_iterator it = matched_documents.begin(); it != matched_documents.end(); ++it)
    {
        AuditSESearchHit hit;
        hit.document_id = *it;
        hit.decrypt_ok = false;

        const AuditSESSRecord *record = FindSearchServerRecord(ctx, *it);
        if (record != NULL)
        {
            const std::string file_key = DeriveFileKey(record->document_id, gamma);
            hit.decrypt_ok = DecryptFilePayload(&hit.plaintext, record->encrypted_file, file_key);
        }

        hits.push_back(hit);
    }

    mirkill(gamma);
    return hits;
}
