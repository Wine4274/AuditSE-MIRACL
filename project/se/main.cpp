#include "auditse.h"
#include "curve.h"

#include <cstdio>
#include <string>
#include <vector>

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
 * This main file exercises the new AuditSE implementation added in project/se:
 * it initializes MIRACL, seeds MIRACL's RNG deterministically for repeatable
 * tests, and runs the full upload-audit-search simulation.
 */
int main()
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
