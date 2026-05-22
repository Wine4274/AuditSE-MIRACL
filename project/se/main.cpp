#include "auditse.h"
#include "curve.h"

#ifndef MR_PAIRING_SSP
#define MR_PAIRING_SSP
#endif
#include "pairing_1.h"

#include <chrono>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>

extern big Curve_N;
extern big g_ZERO;
extern big g_ONE;

static const int PAIRING_SECURITY_BITS = 128;
static volatile int g_benchmark_sink = 0;

/*
 * Return the average wall-clock time in milliseconds for one operation.
 */
template <typename Func>
static double MeasureAverageMilliseconds(int iterations, Func func)
{
    const std::chrono::high_resolution_clock::time_point begin =
        std::chrono::high_resolution_clock::now();

    for (int i = 0; i < iterations; ++i)
    {
        func();
    }

    const std::chrono::high_resolution_clock::time_point end =
        std::chrono::high_resolution_clock::now();
    const std::chrono::duration<double, std::milli> elapsed = end - begin;
    return elapsed.count() / (double)iterations;
}

/*
 * Print one primitive benchmark row.
 */
static void PrintOperationRow(const char *name, int iterations, double avg_ms)
{
    std::printf("%-28s iterations=%7d avg_ms=%10.6f avg_us=%10.3f\n",
                name,
                iterations,
                avg_ms,
                avg_ms * 1000.0);
}

/*
 * Sample a non-zero scalar modulo Curve_N.
 */
static void RandomCurveScalar(big out)
{
    bigrand(Curve_N, out);
    if (mr_compare(out, g_ZERO) == 0)
    {
        copy(g_ONE, out);
    }
}

/*
 * Compute an 8-term multi-scalar multiplication:
 *
 *   out = sum_i scalars[i] * points[i]
 *
 * This models the kind of vector/group multiplication commonly used as a
 * compound primitive in protocol-level cost estimates.
 */
static void EC_VectorMul8(epoint *out,
                          const std::vector<epoint *> &points,
                          const std::vector<big> &scalars)
{
    epoint *tmp = epoint_init();

    for (size_t i = 0; i < points.size(); ++i)
    {
        EC_PointMul(tmp, points[i], scalars[i]);
        if (i == 0)
        {
            epoint_copy(tmp, out);
        }
        else
        {
            PointAdd(tmp, out);
        }
    }

    epoint_free(tmp);
}

/*
 * Benchmark secp256k1/MIRACL elliptic-curve and hash-to-group primitives used
 * by project/se.
 */
static bool RunECCOperationBenchmarks()
{
    const int curve_status = Curve_Init();
    if (curve_status != 0)
    {
        std::printf("Curve_Init failed: 0x%X\n", curve_status);
        return false;
    }

    irand(20260514);

    big k = mirvar(0);
    big s = mirvar(0);
    big scalar_out = mirvar(0);
    epoint *P = epoint_init();
    epoint *Q = epoint_init();
    epoint *R = epoint_init();
    epoint *Tmp = epoint_init();

    RandomCurveScalar(k);
    RandomCurveScalar(s);
    EC_BaseMul(P, k);
    EC_BaseMul(Q, s);

    std::vector<big> vector_scalars;
    std::vector<epoint *> vector_points;
    for (int i = 0; i < 8; ++i)
    {
        big vi = mirvar(0);
        epoint *pi = epoint_init();
        RandomCurveScalar(vi);
        EC_BaseMul(pi, vi);
        vector_scalars.push_back(vi);
        vector_points.push_back(pi);
    }

    const std::string hash_message = "benchmark-keyword-10B";

    std::printf("========================================\n");
    std::printf("secp256k1 operation benchmark\n");
    std::printf("========================================\n");

    double avg_ms = MeasureAverageMilliseconds(50000, [&]() {
        epoint_copy(P, Tmp);
        PointAdd(Q, Tmp);
    });
    PrintOperationRow("EC point addition", 50000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(5000, [&]() {
        EC_PointMul(R, P, k);
    });
    PrintOperationRow("EC point scalar mul", 5000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(5000, [&]() {
        EC_BaseMul(R, k);
    });
    PrintOperationRow("EC base scalar mul", 5000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(500, [&]() {
        EC_VectorMul8(R, vector_points, vector_scalars);
    });
    PrintOperationRow("EC vector mul len=8", 500, avg_ms);

    avg_ms = MeasureAverageMilliseconds(100000, [&]() {
        EC_ScalarMulMod(scalar_out, k, s);
    });
    PrintOperationRow("Scalar mul mod n", 100000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(5000, [&]() {
        Hash_Bytes_To_Point(R, hash_message.data(), (int)hash_message.size());
    });
    PrintOperationRow("SE H2 hash to point", 5000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(5000, [&]() {
        Hash_Point_To_Scalar(scalar_out, P);
    });
    PrintOperationRow("SE H1 point to scalar", 5000, avg_ms);

    big x = mirvar(0);
    big y = mirvar(0);
    epoint_get(R, x, y);
    g_benchmark_sink ^= (int)(x->len + y->len);

    mirkill(x);
    mirkill(y);
    mirkill(k);
    mirkill(s);
    mirkill(scalar_out);
    epoint_free(P);
    epoint_free(Q);
    epoint_free(R);
    epoint_free(Tmp);

    for (size_t i = 0; i < vector_scalars.size(); ++i)
    {
        mirkill(vector_scalars[i]);
        epoint_free(vector_points[i]);
    }

    return true;
}

/*
 * Benchmark MIRACL Type-1 pairing primitives.  This is separate from the main
 * AuditSE scheme, which does not use pairings, but is useful for comparison
 * with pairing-based searchable encryption schemes.
 */
static bool RunPairingOperationBenchmarks()
{
    PFC pfc(PAIRING_SECURITY_BITS);
    irand(20260514);

    G1 P;
    G1 Q;
    G1 R;
    GT gt;
    Big scalar;
    Big token;
    char keyword[] = "pairing-keyword";

    pfc.random(P);
    pfc.random(Q);
    pfc.random(scalar);
    gt = pfc.pairing(P, Q);

    std::printf("========================================\n");
    std::printf("MIRACL Type-1 pairing operation benchmark\n");
    std::printf("========================================\n");

    double avg_ms = MeasureAverageMilliseconds(1000, [&]() {
        R = pfc.mult(P, scalar);
    });
    PrintOperationRow("Pairing G1 scalar mul", 1000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(300, [&]() {
        gt = pfc.pairing(P, Q);
    });
    PrintOperationRow("Bilinear pairing e(P,Q)", 300, avg_ms);

    avg_ms = MeasureAverageMilliseconds(3000, [&]() {
        pfc.hash_and_map(R, keyword);
    });
    PrintOperationRow("Pairing H1 hash to G1", 3000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(20000, [&]() {
        token = pfc.hash_to_aes_key(gt);
    });
    PrintOperationRow("Pairing H2 hash GT", 20000, avg_ms);

    g_benchmark_sink ^= (int)(token % 997);
    return true;
}

/*
 * Print one test assertion in a compact form.
 *
 * The executable is intended to be used as a research harness, so every major
 * protocol step reports PASS/FAIL instead of relying only on process exit
 * status.
 */
static bool Expect(const char *name, bool condition)
{
    std::printf("[%s] %s\n", condition ? "PASS" : "FAIL", name);
    return condition;
}

/*
 * Print the result of one upload attempt.
 *
 * A successful upload means every keyword ciphertext created by Enc passed
 * Audit, after which the simulated AS stores test ciphertexts and the simulated
 * SS stores the encrypted file payload.
 */
static void PrintUploadResult(const char *label, const AuditSEUploadResult &result)
{
    std::printf("%s: accepted=%s, keywords=%d, audited=%d, reason=%s\n",
                label,
                result.accepted ? "true" : "false",
                result.keyword_count,
                result.accepted_keyword_count,
                result.reason.c_str());
}

/*
 * Return true when the decrypted search hits contain the expected document and
 * plaintext.  The search server returns encrypted payloads; a hit only counts
 * here if the subscriber-side AES decryption and tag check also succeeded.
 */
static bool HasDecryptedHit(const std::vector<AuditSESearchHit> &hits,
                            const std::string &document_id,
                            const std::string &plaintext)
{
    for (size_t i = 0; i < hits.size(); ++i)
    {
        if (hits[i].document_id == document_id &&
            hits[i].decrypt_ok &&
            hits[i].plaintext == plaintext)
        {
            return true;
        }
    }
    return false;
}

/*
 * Print all hits returned by one search query.
 *
 * The plaintext is shown only because this is a local test harness.  In the
 * protocol flow, the SS only releases encrypted files and the DS decrypts them.
 */
static void PrintSearchHits(const char *query, const std::vector<AuditSESearchHit> &hits)
{
    std::printf("Search(%s): %u hit(s)\n", query, (unsigned int)hits.size());
    for (size_t i = 0; i < hits.size(); ++i)
    {
        std::printf("  - doc=%s, decrypt=%s, plaintext=\"%s\"\n",
                    hits[i].document_id.c_str(),
                    hits[i].decrypt_ok ? "true" : "false",
                    hits[i].plaintext.c_str());
    }
}

/*
 * Build the authorized keyword dictionary D used by Setup.
 *
 * In the paper, D is published by the CA and defines the legal searchable
 * keyword space.  Uploads containing a keyword outside D should be rejected
 * during the Audit phase before the encrypted file is stored.
 */
static std::vector<std::string> BuildAuthorizedDictionary()
{
    std::vector<std::string> words;
    words.push_back("music");
    words.push_back("movie");
    words.push_back("book");
    words.push_back("news");
    words.push_back("sports");
    words.push_back("science");
    return words;
}

/*
 * Run a complete AuditSE simulation:
 *
 *   1. Setup creates public parameters and the Cuckoo table for D.
 *   2. KeyGen creates DP/DS/AS/SS key pairs.
 *   3. PreProcess creates eT and A for upload-time auditing.
 *   4. Upload encrypts file payloads and keyword ciphertexts.
 *   5. Audit accepts legal uploads and rejects an illegal keyword.
 *   6. Trapdoor, Transform, and Test search accepted encrypted files.
 */
static bool RunAuditSEEndToEndTest()
{
    bool all_ok = true;
    AuditSEContext ctx;
    const std::vector<std::string> legal_words = BuildAuthorizedDictionary();

    all_ok &= Expect("Setup + KeyGen + PreProcess",
                     AuditSE_InitContext(&ctx, legal_words, 128));

    if (!all_ok)
    {
        return false;
    }

    std::printf("Authorized keyword count: %u\n", (unsigned int)ctx.pp.authorized_keywords.size());
    std::printf("Cuckoo table size:        %d\n", ctx.pp.table_size);

    const std::string doc1_id = "doc-legal-001";
    const std::string doc1_plain = "legal music news payload";
    std::vector<std::string> doc1_keywords;
    doc1_keywords.push_back("music");
    doc1_keywords.push_back("news");

    const std::string doc2_id = "doc-rejected-002";
    const std::string doc2_plain = "payload with unauthorized searchable label";
    std::vector<std::string> doc2_keywords;
    doc2_keywords.push_back("music");
    doc2_keywords.push_back("malware");

    const std::string doc3_id = "doc-legal-003";
    const std::string doc3_plain = "legal sports and book payload";
    std::vector<std::string> doc3_keywords;
    doc3_keywords.push_back("sports");
    doc3_keywords.push_back("book");

    const AuditSEUploadResult upload1 = AuditSE_UploadDocument(&ctx, doc1_id, doc1_plain, doc1_keywords);
    const AuditSEUploadResult upload2 = AuditSE_UploadDocument(&ctx, doc2_id, doc2_plain, doc2_keywords);
    const AuditSEUploadResult upload3 = AuditSE_UploadDocument(&ctx, doc3_id, doc3_plain, doc3_keywords);

    PrintUploadResult("Upload legal doc #1", upload1);
    PrintUploadResult("Upload illegal doc", upload2);
    PrintUploadResult("Upload legal doc #3", upload3);

    all_ok &= Expect("legal upload #1 is accepted", upload1.accepted);
    all_ok &= Expect("illegal upload is rejected before storage", !upload2.accepted);
    all_ok &= Expect("legal upload #3 is accepted", upload3.accepted);

    std::printf("AS retained keyword ciphertexts: %u\n", (unsigned int)ctx.audit_server_index.size());
    std::printf("SS retained encrypted files:     %u\n", (unsigned int)ctx.search_server_files.size());

    all_ok &= Expect("rejected document was not stored",
                     ctx.search_server_files.size() == 2 && ctx.audit_server_index.size() == 4);

    const std::vector<AuditSESearchHit> music_hits = AuditSE_Search(&ctx, "music");
    const std::vector<AuditSESearchHit> malware_hits = AuditSE_Search(&ctx, "malware");
    const std::vector<AuditSESearchHit> sports_hits = AuditSE_Search(&ctx, "sports");

    PrintSearchHits("music", music_hits);
    PrintSearchHits("malware", malware_hits);
    PrintSearchHits("sports", sports_hits);

    all_ok &= Expect("search music returns doc #1",
                     music_hits.size() == 1 && HasDecryptedHit(music_hits, doc1_id, doc1_plain));
    all_ok &= Expect("search malware returns no result",
                     malware_hits.empty());
    all_ok &= Expect("search sports returns doc #3",
                     sports_hits.size() == 1 && HasDecryptedHit(sports_hits, doc3_id, doc3_plain));

    AuditSE_FreeContext(&ctx);
    return all_ok;
}

/*
 * Program entry point.
 *
 * The old searchable-encryption interfaces in curve.cpp remain untouched.
 * By default this executable measures primitive operation costs.  Pass
 * --auditse-demo to run the full upload-audit-search simulation.
 */
int main(int argc, char **argv)
{
    if (argc > 1 && std::strcmp(argv[1], "--auditse-demo") == 0)
    {
        std::printf("========================================\n");
        std::printf("AuditSE end-to-end simulation\n");
        std::printf("========================================\n");

        const int curve_status = Curve_Init();
        if (curve_status != 0)
        {
            std::printf("Curve_Init failed: 0x%X\n", curve_status);
            return 1;
        }

        irand(20260514);

        const bool ok = RunAuditSEEndToEndTest();

        std::printf("========================================\n");
        std::printf("AuditSE simulation result: %s\n", ok ? "PASS" : "FAIL");
        std::printf("========================================\n");

        return ok ? 0 : 1;
    }

    std::printf("========================================\n");
    std::printf("Primitive operation benchmark\n");
    std::printf("========================================\n");

    bool ok = true;
    ok = RunPairingOperationBenchmarks() && ok;
    ok = RunECCOperationBenchmarks() && ok;

    std::printf("========================================\n");
    std::printf("Primitive benchmark result: %s\n", ok ? "PASS" : "FAIL");
    std::printf("Benchmark sink: %d\n", (int)g_benchmark_sink);
    std::printf("========================================\n");

    return ok ? 0 : 1;
}
