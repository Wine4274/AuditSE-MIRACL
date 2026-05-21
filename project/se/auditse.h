#ifndef _HEADER_AUDITSE_H_
#define _HEADER_AUDITSE_H_

#include "curve.h"

#include <string>
#include <vector>

/*
 * AuditSE is a direct executable model of the paper algorithm
 * "Search in My Way: Auditable Searchable Encryption for Legal Content in
 * Subscription Systems".
 *
 * The paper writes the group multiplicatively: g^x, X * Y, X^-1.  This
 * project already initializes an elliptic-curve group with MIRACL, so this
 * implementation uses the same algebra in additive notation:
 *
 *   paper g^x        -> x * G
 *   paper X * Y      -> X + Y
 *   paper X^x        -> x * X
 *   paper X^-x       -> (n - x) * X
 *
 * All public protocol objects below store elliptic-curve points as fixed
 * 64-byte strings (x || y).  std::string is used deliberately because it can
 * carry embedded zero bytes and keeps the old code's char-buffer style from
 * leaking into the high-level protocol simulation.
 */

struct AuditSEPublicParameters
{
    int security_bits;
    int table_size;
    std::vector<std::string> authorized_keywords;
    std::vector<std::string> cuckoo_table;
};

struct AuditSEKeyPair
{
    big sk;
    epoint *pk;
};

struct AuditSEPreprocessedTable
{
    std::string A;
    std::vector<std::string> slots;
};

struct AuditSERobustCiphertext
{
    std::string cipher;
    std::string tag;
    int plain_len;
};

struct AuditSEKeywordCiphertext
{
    std::string Q[2];
    AuditSERobustCiphertext ct[2];
};

struct AuditSETestCiphertext
{
    std::string B;
    std::string Q;
};

struct AuditSETrapdoor
{
    std::string T1;
    std::string T2;
};

struct AuditSEIntermediateCiphertext
{
    std::string C1;
    std::string C2;
};

struct AuditSEASRecord
{
    std::string document_id;
    AuditSETestCiphertext test_ct;
};

struct AuditSESSRecord
{
    std::string document_id;
    AuditSERobustCiphertext encrypted_file;
};

struct AuditSEUploadResult
{
    bool accepted;
    std::string reason;
    int keyword_count;
    int accepted_keyword_count;
};

struct AuditSESearchHit
{
    std::string document_id;
    std::string plaintext;
    bool decrypt_ok;
};

struct AuditSEContext
{
    AuditSEPublicParameters pp;
    AuditSEPreprocessedTable preprocessed;

    AuditSEKeyPair dp;
    AuditSEKeyPair ds;
    AuditSEKeyPair as;
    AuditSEKeyPair ss;

    std::vector<AuditSEASRecord> audit_server_index;
    std::vector<AuditSESSRecord> search_server_files;
};

/*
 * Build public parameters and the Cuckoo-hash table for the authorized
 * keyword set D.  The function chooses a deterministic pair of hash functions
 * h0/h1 through domain-separated SHA-256 and increases the table size if the
 * small Cuckoo insertion process needs more room.
 */
bool AuditSE_Setup(AuditSEPublicParameters *pp,
                  const std::vector<std::string> &authorized_keywords,
                  int security_bits);

/*
 * Release dynamically allocated memory inside a public parameter object.
 * The current fields are STL containers, so this mainly gives callers a
 * symmetric cleanup hook and makes later experiments easier to extend.
 */
void AuditSE_FreePublicParameters(AuditSEPublicParameters *pp);

/*
 * Generate one entity key pair.  The secret key is sampled from Z_p and the
 * public key is pk = sk * G on the active MIRACL curve.
 */
void AuditSE_KeyGen(AuditSEKeyPair *keypair);

/*
 * Destroy a key pair created by AuditSE_KeyGen().  This is required because
 * MIRACL big integers and points are heap-backed C objects.
 */
void AuditSE_FreeKeyPair(AuditSEKeyPair *keypair);

/*
 * Execute the paper's PreProcess algorithm:
 *
 *   A = pk_ss ^ sk_as
 *   eT[i] = H2(T[i]) ^ sk_as, if the Cuckoo slot contains a keyword
 *   eT[i] = g ^ r_i,          if the slot is empty
 *
 * In additive ECC notation this becomes scalar multiplication of points.
 */
void AuditSE_PreProcess(AuditSEPreprocessedTable *out,
                        const AuditSEPublicParameters &pp,
                        const AuditSEKeyPair &search_server,
                        const AuditSEKeyPair &audit_server);

/*
 * Release preprocessed table storage.  It currently clears STL containers,
 * but exists as a named protocol cleanup step for consistency with Setup.
 */
void AuditSE_FreePreprocessedTable(AuditSEPreprocessedTable *table);

/*
 * Execute the paper's Enc algorithm for one keyword.  The data publisher uses
 * the preprocessed table from the audit server, the public keys of AS/SS/DS,
 * and its own secret key to create a two-branch auditable keyword ciphertext.
 */
AuditSEKeywordCiphertext AuditSE_Enc(const AuditSEPublicParameters &pp,
                                     const AuditSEPreprocessedTable &preprocessed,
                                     const AuditSEKeyPair &audit_server,
                                     const AuditSEKeyPair &search_server,
                                     const AuditSEKeyPair &publisher,
                                     const AuditSEKeyPair &subscriber,
                                     const std::string &keyword);

/*
 * Execute the paper's Audit algorithm for one keyword ciphertext.  The audit
 * server tries both branches with K_b = Q_b ^ sk_as.  A successful robust
 * decryption proves that the hidden keyword was placed in the authorized
 * Cuckoo table, and the returned test ciphertext is safe to index.
 */
bool AuditSE_Audit(AuditSETestCiphertext *out,
                  const AuditSEKeyPair &audit_server,
                  const AuditSEKeywordCiphertext &ciphertext);

/*
 * Execute the paper's Trapdoor algorithm for one query keyword.  The data
 * subscriber derives the same authentication scalar as the publisher via
 * Diffie-Hellman and hides the query with fresh randomness.
 */
AuditSETrapdoor AuditSE_Trapdoor(const AuditSEKeyPair &publisher,
                                 const AuditSEKeyPair &subscriber,
                                 const AuditSEKeyPair &search_server,
                                 const std::string &keyword);

/*
 * Execute the paper's Transform algorithm.  The audit server blinds one stored
 * test ciphertext and one query trapdoor into an intermediate ciphertext that
 * can be tested by the search server without revealing the keyword.
 */
AuditSEIntermediateCiphertext AuditSE_Transform(const AuditSETestCiphertext &test_ct,
                                                const AuditSETrapdoor &trapdoor);

/*
 * Execute the paper's Test algorithm.  The search server checks whether
 *
 *   C1 ^ sk_ss == C2
 *
 * which holds exactly when the stored keyword and trapdoor keyword match,
 * except for hash collisions.
 */
bool AuditSE_Test(const AuditSEKeyPair &search_server,
                 const AuditSEIntermediateCiphertext &intermediate);

/*
 * Initialize a full four-party AuditSE context: public parameters, DP/DS/AS/SS
 * key pairs, and the AS preprocessed table.  This is the easiest entry point
 * for an end-to-end experiment.
 */
bool AuditSE_InitContext(AuditSEContext *ctx,
                        const std::vector<std::string> &authorized_keywords,
                        int security_bits);

/*
 * Free every MIRACL-backed object inside a context and clear all simulated
 * server-side storage.
 */
void AuditSE_FreeContext(AuditSEContext *ctx);

/*
 * Simulate the upload phase for one encrypted file.  The publisher encrypts
 * every searchable keyword with Enc, the AS audits every keyword ciphertext,
 * and only if all audits pass are the test ciphertexts and encrypted file
 * committed to the AS/SS storage.
 */
AuditSEUploadResult AuditSE_UploadDocument(AuditSEContext *ctx,
                                           const std::string &document_id,
                                           const std::string &plaintext,
                                           const std::vector<std::string> &keywords);

/*
 * Simulate the online search phase.  The DS creates a trapdoor, the AS
 * transforms all retained test ciphertexts, the SS tests them and returns
 * matching encrypted files, and the DS decrypts the final payloads.
 */
std::vector<AuditSESearchHit> AuditSE_Search(AuditSEContext *ctx,
                                             const std::string &keyword);

#endif
