#include "auditse.h"
#include "aes.h"
#include "curve.h"

#ifndef MR_PAIRING_SSP
#define MR_PAIRING_SSP
#endif
#include "pairing_1.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

/*
 * Benchmark driver for the AuditSE implementation in project/se.
 *
 * The data sizes follow the paper's experimental setting:
 *   - authorized keyword set |D| = 5000
 *   - Enc/Audit keyword counts = 20, 40, 60, 80, 100
 *   - Trapdoor query keyword counts = 2, 4, 6, 8, 10
 *   - Transform/Test dataset sizes = 1e4, 2e4, ..., 6e4
 *
 * Running the full Transform/Test benchmark is intentionally expensive because
 * it performs real MIRACL elliptic-curve operations for every retained keyword
 * ciphertext.  Use --quick for a fast build verification run.
 */

struct BenchResult
{
    double total_ms;
    double avg_us;
    double throughput;
};

struct BenchConfig
{
    int dictionary_size;
    bool quick;
    bool preprocess_sweep;
    bool enc_grid;
    bool audit_grid;
    bool trapdoor_grid;
    bool transform_test_sweep;
    bool transform_test_small_sweep;
    bool all_once;
    bool aes_bench;
    bool storage_size;
    std::vector<int> keyword_counts;
    std::vector<int> query_counts;
    std::vector<int> dataset_sizes;
    std::vector<int> preprocess_sizes;
    std::vector<int> enc_lengths;
    std::vector<int> enc_counts;
    std::vector<int> transform_test_sizes;
};

/*
 * Convert a chrono duration into common timing metrics.
 */
static BenchResult MakeBenchResult(std::chrono::high_resolution_clock::duration duration, int operations)
{
    const double total_us = (double)std::chrono::duration_cast<std::chrono::microseconds>(duration).count();
    BenchResult result;
    result.total_ms = total_us / 1000.0;
    result.avg_us = operations > 0 ? total_us / (double)operations : 0.0;
    result.throughput = total_us > 0.0 ? (double)operations * 1000000.0 / total_us : 0.0;
    return result;
}

/*
 * Print a stable CSV-like row.  Plain text is easier to paste into a paper
 * appendix or spreadsheet than a formatted table with variable spacing.
 */
static void PrintBenchRow(const char *algorithm,
                          int scale,
                          int operations,
                          const BenchResult &result,
                          const char *note)
{
    std::printf("%s,scale=%d,ops=%d,total_ms=%.3f,avg_us=%.3f,throughput_ops_s=%.2f,%s\n",
                algorithm,
                scale,
                operations,
                result.total_ms,
                result.avg_us,
                result.throughput,
                note);
    std::fflush(stdout);
}

/*
 * Create deterministic pseudo-random keywords.  They are unique and have a
 * little variation in length so the benchmark does not depend on a tiny fixed
 * string pattern.
 */
static std::vector<std::string> GenerateKeywordDictionary(int count)
{
    std::vector<std::string> keywords;
    keywords.reserve((size_t)count);

    for (int i = 0; i < count; ++i)
    {
        std::ostringstream oss;
        oss << "kw_" << std::setw(5) << std::setfill('0') << i << "_";

        unsigned int x = (unsigned int)(0x9E3779B9u * (unsigned int)(i + 1));
        const int tail_len = 6 + (i % 11);
        for (int j = 0; j < tail_len; ++j)
        {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            oss << (char)('a' + (x % 26));
        }

        keywords.push_back(oss.str());
    }

    return keywords;
}

/*
 * Create one deterministic keyword with an exact byte length.  All characters
 * are ASCII, so std::string::size() equals the byte length used in the paper's
 * Enc(length, count) experiments.
 */
static std::string MakeExactLengthKeyword(int length, int index)
{
    std::ostringstream oss;
    oss << "k" << length << "_" << index;

    std::string keyword = oss.str();
    if ((int)keyword.size() > length)
    {
        keyword = keyword.substr(0, (size_t)length);
    }

    while ((int)keyword.size() < length)
    {
        const int pos = (int)keyword.size();
        keyword.push_back((char)('a' + ((index + pos * 17) % 26)));
    }

    return keyword;
}

/*
 * Build the authorized keyword set for the Enc heatmap experiment.  The first
 * part of D contains at least max_count legal keywords for every requested
 * byte length; the remaining entries keep |D| fixed at the paper-scale 5000.
 */
static std::vector<std::string> GenerateEncGridDictionary(int dictionary_size,
                                                          const std::vector<int> &lengths,
                                                          int max_count)
{
    std::vector<std::string> dictionary;
    dictionary.reserve((size_t)dictionary_size);

    for (size_t i = 0; i < lengths.size(); ++i)
    {
        const int length = lengths[i];
        for (int j = 0; j < max_count; ++j)
        {
            dictionary.push_back(MakeExactLengthKeyword(length, length * 1000 + j));
        }
    }

    for (int filler = 0; (int)dictionary.size() < dictionary_size; ++filler)
    {
        dictionary.push_back(MakeExactLengthKeyword(24, 900000 + filler));
    }

    return dictionary;
}

/*
 * Select the first count legal keywords of a specific byte length.  These
 * values are guaranteed to be present in GenerateEncGridDictionary().
 */
static std::vector<std::string> SelectExactLengthKeywords(int length, int count)
{
    std::vector<std::string> selected;
    selected.reserve((size_t)count);

    for (int i = 0; i < count; ++i)
    {
        selected.push_back(MakeExactLengthKeyword(length, length * 1000 + i));
    }

    return selected;
}

/*
 * Select a deterministic batch of legal keywords from D.  The stride avoids
 * repeatedly benchmarking adjacent Cuckoo-table slots only.
 */
static std::vector<std::string> SelectKeywords(const std::vector<std::string> &dictionary,
                                               int count,
                                               int offset)
{
    std::vector<std::string> selected;
    selected.reserve((size_t)count);

    for (int i = 0; i < count; ++i)
    {
        const size_t index = (size_t)((offset + i * 97) % (int)dictionary.size());
        selected.push_back(dictionary[index]);
    }

    return selected;
}

/*
 * Parse command-line options.  --full uses the paper-scale dataset sizes;
 * --quick keeps |D| = 5000 but uses smaller per-algorithm workloads so a
 * developer can verify the benchmark target quickly.
 */
static BenchConfig ParseConfig(int argc, char **argv)
{
    BenchConfig config;
    config.dictionary_size = 5000;
    config.quick = false;
    config.preprocess_sweep = false;
    config.enc_grid = false;
    config.audit_grid = false;
    config.trapdoor_grid = false;
    config.transform_test_sweep = false;
    config.transform_test_small_sweep = false;
    config.all_once = false;
    config.aes_bench = false;
    config.storage_size = false;

    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--quick")
        {
            config.quick = true;
        }
        else if (arg == "--full")
        {
            config.quick = false;
        }
        else if (arg == "--preprocess-sweep")
        {
            config.preprocess_sweep = true;
        }
        else if (arg == "--enc-grid")
        {
            config.enc_grid = true;
        }
        else if (arg == "--audit-grid")
        {
            config.audit_grid = true;
        }
        else if (arg == "--trapdoor-grid")
        {
            config.trapdoor_grid = true;
        }
        else if (arg == "--transform-test-sweep")
        {
            config.transform_test_sweep = true;
        }
        else if (arg == "--transform-test-small-sweep")
        {
            config.transform_test_sweep = true;
            config.transform_test_small_sweep = true;
        }
        else if (arg == "--all-once")
        {
            config.all_once = true;
        }
        else if (arg == "--aes-bench")
        {
            config.aes_bench = true;
        }
        else if (arg == "--storage-size")
        {
            config.storage_size = true;
        }
    }

    const int preprocess_sizes[] = {2500, 3000, 3500, 4000, 4500, 5000};
    const int enc_counts[] = {5, 10, 20, 40, 60, 80, 100};
    const int transform_test_sizes[] = {10000, 15000, 20000, 25000, 30000, 35000};
    const int transform_test_small_sizes[] = {1000, 1500, 2000, 2500, 3000, 3500};
    config.preprocess_sizes.assign(preprocess_sizes, preprocess_sizes + sizeof(preprocess_sizes) / sizeof(preprocess_sizes[0]));
    config.enc_counts.assign(enc_counts, enc_counts + sizeof(enc_counts) / sizeof(enc_counts[0]));
    if (config.transform_test_small_sweep)
    {
        config.transform_test_sizes.assign(transform_test_small_sizes,
                                           transform_test_small_sizes + sizeof(transform_test_small_sizes) / sizeof(transform_test_small_sizes[0]));
    }
    else
    {
        config.transform_test_sizes.assign(transform_test_sizes,
                                           transform_test_sizes + sizeof(transform_test_sizes) / sizeof(transform_test_sizes[0]));
    }

    for (int length = 10; length <= 100; length += 10)
    {
        config.enc_lengths.push_back(length);
    }

    if (config.quick)
    {
        config.keyword_counts.push_back(20);
        config.keyword_counts.push_back(40);
        config.query_counts.push_back(2);
        config.query_counts.push_back(4);
        config.dataset_sizes.push_back(1000);
        config.dataset_sizes.push_back(2000);
    }
    else
    {
        const int keyword_counts[] = {20, 40, 60, 80, 100};
        const int query_counts[] = {2, 4, 6, 8, 10};
        const int dataset_sizes[] = {10000, 20000, 30000, 40000, 50000, 60000};

        config.keyword_counts.assign(keyword_counts, keyword_counts + sizeof(keyword_counts) / sizeof(keyword_counts[0]));
        config.query_counts.assign(query_counts, query_counts + sizeof(query_counts) / sizeof(query_counts[0]));
        config.dataset_sizes.assign(dataset_sizes, dataset_sizes + sizeof(dataset_sizes) / sizeof(dataset_sizes[0]));
    }

    return config;
}

/*
 * Print the group/scalar sizes used in the storage formulas for AuditSE and
 * the CleanSE/Recon-SE comparison implementation.
 *
 * The reported sizes are serialized mathematical object sizes, not C++ object
 * heap footprints.  AuditSE stores secp256k1 points as x||y.  Recon-SE uses
 * MIRACL PFC(128), whose G1 and GT elements are represented over the pairing
 * base field and Fp2, respectively.
 */
static bool BenchmarkStorageSizes()
{
    const int auditse_group_bytes = HASH_LEN * 2;
    const int auditse_logp_bytes = HASH_LEN;

    PFC pfc(128);
    Big cleanse_order = pfc.order();
    const int cleanse_base_field_bits = bits(*pfc.mod);
    const int cleanse_order_bits = bits(cleanse_order);
    const int cleanse_base_field_bytes = (cleanse_base_field_bits + 7) / 8;
    const int cleanse_logp_bytes = (cleanse_order_bits + 7) / 8;
    const int cleanse_group_bytes = 2 * cleanse_base_field_bytes;
    const int cleanse_gt_bytes = 2 * cleanse_base_field_bytes;

    /*
     * The PEKS-only recon_se implementation represents H2(GT) as a lambda-bit
     * token via pfc.hash_to_aes_key().  In the paper table this corresponds to
     * the configurable |delta| term if delta is instantiated as a lambda-bit
     * tag/token.  If a different full CleanSE delta object is used, add its
     * byte length to the printed CS base term instead.
     */
    const int delta_assumed_bytes = 128 / 8;

    const int cleanse_dp = cleanse_group_bytes + cleanse_logp_bytes;
    const int cleanse_cs_without_delta =
        4 * cleanse_group_bytes + cleanse_gt_bytes + cleanse_logp_bytes;
    const int cleanse_cs = cleanse_cs_without_delta + delta_assumed_bytes;
    const int cleanse_ds = 4 * cleanse_group_bytes + cleanse_logp_bytes;

    const int auditse_dp = 5 * auditse_group_bytes + auditse_logp_bytes;
    const int auditse_as = 8 * auditse_group_bytes + auditse_logp_bytes;
    const int auditse_ss = 3 * auditse_group_bytes + auditse_logp_bytes;
    const int auditse_ds = 3 * auditse_group_bytes + auditse_logp_bytes;

    std::printf("Storage size unit: bytes\n");
    std::printf("StorageParam,scheme,name,value_bytes,value_bits,note\n");
    std::printf("StorageParam,AuditSE,|G|,%d,%d,secp256k1 point x||y\n",
                auditse_group_bytes, auditse_group_bytes * 8);
    std::printf("StorageParam,AuditSE,log_p,%d,%d,secp256k1 scalar/order size\n",
                auditse_logp_bytes, auditse_logp_bytes * 8);
    std::printf("StorageParam,CleanSE,base_field,%d,%d,MIRACL PFC(128) base field\n",
                cleanse_base_field_bytes, cleanse_base_field_bits);
    std::printf("StorageParam,CleanSE,log_p,%d,%d,pairing group order size\n",
                cleanse_logp_bytes, cleanse_order_bits);
    std::printf("StorageParam,CleanSE,|G|,%d,%d,G1 point as x||y over base field\n",
                cleanse_group_bytes, cleanse_group_bytes * 8);
    std::printf("StorageParam,CleanSE,|G_T|,%d,%d,GT element in Fp2\n",
                cleanse_gt_bytes, cleanse_gt_bytes * 8);
    std::printf("StorageParam,CleanSE,|delta|,%d,%d,assumed lambda-bit token/tag\n",
                delta_assumed_bytes, delta_assumed_bytes * 8);

    std::printf("StorageFormula,scheme,role,formula,total_bytes,note\n");
    std::printf("StorageFormula,CleanSE,DP,|G|+log_p,%d,\n", cleanse_dp);
    std::printf("StorageFormula,CleanSE,CS,4|G|+|G_T|+|delta|+log_p,%d,with |delta|=%d B\n",
                cleanse_cs, delta_assumed_bytes);
    std::printf("StorageFormula,CleanSE,CS_base,4|G|+|G_T|+log_p,%d,add your actual |delta| if different\n",
                cleanse_cs_without_delta);
    std::printf("StorageFormula,CleanSE,DS,4|G|+log_p,%d,\n", cleanse_ds);
    std::printf("StorageFormula,AuditSE,DP,5|G|+log_p,%d,\n", auditse_dp);
    std::printf("StorageFormula,AuditSE,AS,8|G|+log_p,%d,\n", auditse_as);
    std::printf("StorageFormula,AuditSE,SS,3|G|+log_p,%d,\n", auditse_ss);
    std::printf("StorageFormula,AuditSE,DS,3|G|+log_p,%d,\n", auditse_ds);
    std::fflush(stdout);

    return true;
}

/*
 * Time the low-level symmetric encryption/decryption primitives used by the
 * project.  The AES wrapper processes whole 16-byte CBC blocks, so every tested
 * message length is a multiple of 16 bytes.
 */
static bool BenchmarkAES()
{
    const int sizes[] = {16, 32, 64, 128, 256, 512, 1024, 4096};
    const int iterations[] = {200000, 150000, 100000, 60000, 30000, 15000, 8000, 2000};
    volatile unsigned int checksum = 0;
    bool ok = true;

    std::printf("AES benchmark unit: ms/us\n");
    std::printf("AESBench,size_B,iterations,encrypt_ms,decrypt_ms,encrypt_avg_us,decrypt_avg_us,verify\n");
    std::fflush(stdout);

    for (size_t row = 0; row < sizeof(sizes) / sizeof(sizes[0]); ++row)
    {
        const int size = sizes[row];
        const int reps = iterations[row];
        const int key_len = 32;
        std::vector<U8> plain((size_t)size);
        std::vector<U8> cipher((size_t)size);
        std::vector<U8> recovered((size_t)size);
        U8 key[32];

        for (int i = 0; i < key_len; ++i)
        {
            key[i] = (U8)(0xA0 + i);
        }
        for (int i = 0; i < size; ++i)
        {
            plain[(size_t)i] = (U8)((i * 131 + size) & 0xFF);
        }

        const auto enc_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < reps; ++i)
        {
            AES_E(&cipher[0], &plain[0], key, size);
            checksum ^= cipher[(size_t)((i + size) % size)];
        }
        const auto enc_end = std::chrono::high_resolution_clock::now();

        const auto dec_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < reps; ++i)
        {
            AES_D(&recovered[0], &cipher[0], key, size);
            checksum ^= recovered[(size_t)((i + 7) % size)];
        }
        const auto dec_end = std::chrono::high_resolution_clock::now();

        const bool verify = recovered == plain;
        ok = ok && verify;

        const BenchResult enc_result = MakeBenchResult(enc_end - enc_begin, reps);
        const BenchResult dec_result = MakeBenchResult(dec_end - dec_begin, reps);
        std::printf("AESBench,%d,%d,%.3f,%.3f,%.3f,%.3f,%s\n",
                    size,
                    reps,
                    enc_result.total_ms,
                    dec_result.total_ms,
                    enc_result.avg_us,
                    dec_result.avg_us,
                    verify ? "PASS" : "FAIL");
        std::fflush(stdout);
    }

    std::printf("AESBenchChecksum,%u\n", (unsigned int)checksum);
    return ok;
}

/*
 * Initialize MIRACL-backed pointer fields before a context is passed to any
 * cleanup routine.  This lets small benchmarks construct only the entities they
 * need without risking a free on an uninitialized pointer.
 */
static void InitContextHandles(AuditSEContext *ctx)
{
    ctx->dp.sk = NULL;
    ctx->dp.pk = NULL;
    ctx->ds.sk = NULL;
    ctx->ds.pk = NULL;
    ctx->as.sk = NULL;
    ctx->as.pk = NULL;
    ctx->ss.sk = NULL;
    ctx->ss.pk = NULL;
    ctx->audit_server_index.clear();
    ctx->search_server_files.clear();
}

/*
 * Time Setup(|D|=5000), KeyGen for the four entities, and PreProcess over the
 * complete Cuckoo table.  The initialized context is returned to the caller for
 * the online algorithm benchmarks.
 */
static bool BenchmarkInitialization(AuditSEContext *ctx,
                                    const std::vector<std::string> &dictionary)
{
    if (ctx == NULL)
    {
        return false;
    }

    InitContextHandles(ctx);

    const auto setup_begin = std::chrono::high_resolution_clock::now();
    const bool setup_ok = AuditSE_Setup(&ctx->pp, dictionary, 128);
    const auto setup_end = std::chrono::high_resolution_clock::now();

    if (!setup_ok)
    {
        std::printf("Setup failed for |D|=%u\n", (unsigned int)dictionary.size());
        return false;
    }

    PrintBenchRow("Setup", (int)dictionary.size(), (int)dictionary.size(),
                  MakeBenchResult(setup_end - setup_begin, (int)dictionary.size()),
                  "build Cuckoo table");

    const auto keygen_begin = std::chrono::high_resolution_clock::now();
    AuditSE_KeyGen(&ctx->dp);
    AuditSE_KeyGen(&ctx->ds);
    AuditSE_KeyGen(&ctx->as);
    AuditSE_KeyGen(&ctx->ss);
    const auto keygen_end = std::chrono::high_resolution_clock::now();

    PrintBenchRow("KeyGen", 4, 4,
                  MakeBenchResult(keygen_end - keygen_begin, 4),
                  "DP DS AS SS key pairs");

    const auto preprocess_begin = std::chrono::high_resolution_clock::now();
    AuditSE_PreProcess(&ctx->preprocessed, ctx->pp, ctx->ss, ctx->as);
    const auto preprocess_end = std::chrono::high_resolution_clock::now();

    PrintBenchRow("PreProcess", ctx->pp.table_size, ctx->pp.table_size,
                  MakeBenchResult(preprocess_end - preprocess_begin, ctx->pp.table_size),
                  "one eT slot per Cuckoo slot");

    ctx->audit_server_index.clear();
    ctx->search_server_files.clear();
    return true;
}

/*
 * Sweep |D| and measure only the PreProcess algorithm in milliseconds.
 *
 * Setup and KeyGen are executed as prerequisites for each dictionary size, but
 * their time is not included in preprocess_ms.  This matches experiments where
 * the x-axis is the authorized keyword-set size and the y-axis is the offline
 * PreProcess cost.
 */
static bool BenchmarkPreProcessSweep(const std::vector<int> &dictionary_sizes)
{
    bool ok = true;

    std::printf("PreProcess sweep unit: ms\n");
    std::printf("PreProcessOnly,D_size,table_size,preprocess_ms,avg_slot_ms\n");
    std::fflush(stdout);

    for (size_t i = 0; i < dictionary_sizes.size(); ++i)
    {
        AuditSEContext ctx;
        InitContextHandles(&ctx);

        const int d_size = dictionary_sizes[i];
        const std::vector<std::string> dictionary = GenerateKeywordDictionary(d_size);

        if (!AuditSE_Setup(&ctx.pp, dictionary, 128))
        {
            std::printf("PreProcessOnly,%d,0,FAILED,FAILED\n", d_size);
            std::fflush(stdout);
            ok = false;
            AuditSE_FreeContext(&ctx);
            continue;
        }

        AuditSE_KeyGen(&ctx.as);
        AuditSE_KeyGen(&ctx.ss);

        const auto begin = std::chrono::high_resolution_clock::now();
        AuditSE_PreProcess(&ctx.preprocessed, ctx.pp, ctx.ss, ctx.as);
        const auto end = std::chrono::high_resolution_clock::now();

        const BenchResult result = MakeBenchResult(end - begin, ctx.pp.table_size);
        const double avg_slot_ms = ctx.pp.table_size > 0 ? result.total_ms / (double)ctx.pp.table_size : 0.0;

        std::printf("PreProcessOnly,%d,%d,%.3f,%.6f\n",
                    d_size,
                    ctx.pp.table_size,
                    result.total_ms,
                    avg_slot_ms);
        std::fflush(stdout);

        AuditSE_FreeContext(&ctx);
    }

    return ok;
}

/*
 * Benchmark Enc and Audit separately for batches containing the paper's keyword
 * counts.  Each keyword is legal, so Audit should accept every ciphertext.
 */
static bool BenchmarkEncAudit(AuditSEContext *ctx,
                              const std::vector<std::string> &dictionary,
                              const std::vector<int> &keyword_counts)
{
    bool ok = true;

    for (size_t c = 0; c < keyword_counts.size(); ++c)
    {
        const int count = keyword_counts[c];
        const std::vector<std::string> keywords = SelectKeywords(dictionary, count, (int)c * 31);
        std::vector<AuditSEKeywordCiphertext> ciphertexts;
        ciphertexts.reserve((size_t)count);

        const auto enc_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < count; ++i)
        {
            ciphertexts.push_back(AuditSE_Enc(ctx->pp,
                                              ctx->preprocessed,
                                              ctx->as,
                                              ctx->ss,
                                              ctx->dp,
                                              ctx->ds,
                                              keywords[(size_t)i]));
        }
        const auto enc_end = std::chrono::high_resolution_clock::now();

        int accepted = 0;
        const auto audit_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < count; ++i)
        {
            AuditSETestCiphertext test_ct;
            if (AuditSE_Audit(&test_ct, ctx->as, ciphertexts[(size_t)i]))
            {
                accepted++;
            }
        }
        const auto audit_end = std::chrono::high_resolution_clock::now();

        ok = ok && (accepted == count);

        PrintBenchRow("Enc", count, count,
                      MakeBenchResult(enc_end - enc_begin, count),
                      "legal keyword ciphertexts");
        PrintBenchRow("Audit", count, count,
                      MakeBenchResult(audit_end - audit_begin, count),
                      accepted == count ? "all accepted" : "unexpected reject");
    }

    return ok;
}

/*
 * Benchmark Enc over the two dimensions needed for the paper-style heatmap:
 *
 *   x-axis: keyword byte length
 *   y-axis: number of encrypted keywords in one batch
 *   cell:   total Enc time in milliseconds
 *
 * Setup, KeyGen, and PreProcess are prerequisites and are intentionally not
 * counted in any cell.  Each cell encrypts legal keywords already present in D.
 */
static bool BenchmarkEncGrid(const BenchConfig &config)
{
    if (config.enc_lengths.empty() || config.enc_counts.empty())
    {
        return false;
    }

    int max_count = 0;
    for (size_t i = 0; i < config.enc_counts.size(); ++i)
    {
        if (config.enc_counts[i] > max_count)
        {
            max_count = config.enc_counts[i];
        }
    }

    AuditSEContext ctx;
    InitContextHandles(&ctx);

    const std::vector<std::string> dictionary =
        GenerateEncGridDictionary(config.dictionary_size, config.enc_lengths, max_count);

    if (!AuditSE_Setup(&ctx.pp, dictionary, 128))
    {
        std::printf("EncGrid setup failed for |D|=%d\n", config.dictionary_size);
        return false;
    }

    AuditSE_KeyGen(&ctx.dp);
    AuditSE_KeyGen(&ctx.ds);
    AuditSE_KeyGen(&ctx.as);
    AuditSE_KeyGen(&ctx.ss);
    AuditSE_PreProcess(&ctx.preprocessed, ctx.pp, ctx.ss, ctx.as);

    std::vector<std::vector<double> > matrix;
    matrix.assign(config.enc_counts.size(), std::vector<double>(config.enc_lengths.size(), 0.0));

    std::printf("Enc grid unit: ms\n");
    std::printf("EncGrid setup,D_size=%d,table_size=%d\n", config.dictionary_size, ctx.pp.table_size);
    std::printf("EncGrid,length_B,keyword_count,total_ms,avg_keyword_ms\n");
    std::fflush(stdout);

    for (size_t row = 0; row < config.enc_counts.size(); ++row)
    {
        const int keyword_count = config.enc_counts[row];

        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            const int length = config.enc_lengths[col];
            const std::vector<std::string> keywords = SelectExactLengthKeywords(length, keyword_count);
            std::vector<AuditSEKeywordCiphertext> ciphertexts;
            ciphertexts.reserve((size_t)keyword_count);

            const auto begin = std::chrono::high_resolution_clock::now();
            for (int i = 0; i < keyword_count; ++i)
            {
                ciphertexts.push_back(AuditSE_Enc(ctx.pp,
                                                  ctx.preprocessed,
                                                  ctx.as,
                                                  ctx.ss,
                                                  ctx.dp,
                                                  ctx.ds,
                                                  keywords[(size_t)i]));
            }
            const auto end = std::chrono::high_resolution_clock::now();

            const BenchResult result = MakeBenchResult(end - begin, keyword_count);
            matrix[row][col] = result.total_ms;

            std::printf("EncGrid,%d,%d,%.3f,%.6f\n",
                        length,
                        keyword_count,
                        result.total_ms,
                        result.total_ms / (double)keyword_count);
            std::fflush(stdout);
        }
    }

    std::printf("EncMatrixMs,keyword_count");
    for (size_t col = 0; col < config.enc_lengths.size(); ++col)
    {
        std::printf(",L%d", config.enc_lengths[col]);
    }
    std::printf("\n");

    for (size_t row = 0; row < config.enc_counts.size(); ++row)
    {
        std::printf("EncMatrixMs,%d", config.enc_counts[row]);
        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            std::printf(",%.3f", matrix[row][col]);
        }
        std::printf("\n");
    }
    std::fflush(stdout);

    AuditSE_FreeContext(&ctx);
    return true;
}

/*
 * Build a small pool of auditable ciphertexts for one exact keyword length.
 * The Audit timing loop cycles over the pool so the measured operation remains
 * Audit-only while avoiding the huge setup cost of producing thousands of
 * fresh Enc outputs for every heatmap cell.
 */
static bool BuildAuditCiphertextPool(AuditSEContext *ctx,
                                     int keyword_length,
                                     int pool_size,
                                     std::vector<AuditSEKeywordCiphertext> *pool)
{
    if (ctx == NULL || pool == NULL || pool_size <= 0)
    {
        return false;
    }

    const std::vector<std::string> keywords = SelectExactLengthKeywords(keyword_length, pool_size);
    pool->clear();
    pool->reserve((size_t)pool_size);

    for (int i = 0; i < pool_size; ++i)
    {
        pool->push_back(AuditSE_Enc(ctx->pp,
                                    ctx->preprocessed,
                                    ctx->as,
                                    ctx->ss,
                                    ctx->dp,
                                    ctx->ds,
                                    keywords[(size_t)i]));
    }

    return true;
}

/*
 * Benchmark Audit over keyword length and audit count.
 *
 * The user-facing y-axis is |D|.  In this experiment, each |D| value is used as
 * the number of keyword ciphertexts audited in the cell, because the paper's
 * audit workload grows with the number of retained/uploaded keyword
 * ciphertexts.  Setup, KeyGen, PreProcess, and the helper Enc calls that create
 * the input ciphertext pool are prerequisites and are not included in the
 * measured Audit time.
 */
static bool BenchmarkAuditGrid(const BenchConfig &config)
{
    const int pool_size = 16;
    bool ok = true;
    std::vector<std::vector<double> > matrix;
    matrix.assign(config.preprocess_sizes.size(), std::vector<double>(config.enc_lengths.size(), 0.0));

    std::printf("Audit grid unit: ms\n");
    std::printf("AuditGrid,D_size,table_size,length_B,audit_count,total_ms,avg_audit_ms\n");
    std::fflush(stdout);

    for (size_t row = 0; row < config.preprocess_sizes.size(); ++row)
    {
        const int d_size = config.preprocess_sizes[row];
        AuditSEContext ctx;
        InitContextHandles(&ctx);

        const std::vector<std::string> dictionary =
            GenerateEncGridDictionary(d_size, config.enc_lengths, pool_size);

        if (!AuditSE_Setup(&ctx.pp, dictionary, 128))
        {
            std::printf("AuditGrid,%d,0,0,%d,FAILED,FAILED\n", d_size, d_size);
            std::fflush(stdout);
            ok = false;
            AuditSE_FreeContext(&ctx);
            continue;
        }

        AuditSE_KeyGen(&ctx.dp);
        AuditSE_KeyGen(&ctx.ds);
        AuditSE_KeyGen(&ctx.as);
        AuditSE_KeyGen(&ctx.ss);
        AuditSE_PreProcess(&ctx.preprocessed, ctx.pp, ctx.ss, ctx.as);

        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            const int length = config.enc_lengths[col];
            std::vector<AuditSEKeywordCiphertext> pool;

            if (!BuildAuditCiphertextPool(&ctx, length, pool_size, &pool))
            {
                ok = false;
                continue;
            }

            int accepted = 0;
            const auto begin = std::chrono::high_resolution_clock::now();
            for (int i = 0; i < d_size; ++i)
            {
                AuditSETestCiphertext test_ct;
                if (AuditSE_Audit(&test_ct, ctx.as, pool[(size_t)(i % pool_size)]))
                {
                    accepted++;
                }
            }
            const auto end = std::chrono::high_resolution_clock::now();

            const BenchResult result = MakeBenchResult(end - begin, d_size);
            matrix[row][col] = result.total_ms;
            ok = ok && (accepted == d_size);

            std::printf("AuditGrid,%d,%d,%d,%d,%.3f,%.6f\n",
                        d_size,
                        ctx.pp.table_size,
                        length,
                        d_size,
                        result.total_ms,
                        result.total_ms / (double)d_size);
            std::fflush(stdout);
        }

        AuditSE_FreeContext(&ctx);
    }

    std::printf("AuditMatrixMs,D_size");
    for (size_t col = 0; col < config.enc_lengths.size(); ++col)
    {
        std::printf(",L%d", config.enc_lengths[col]);
    }
    std::printf("\n");

    for (size_t row = 0; row < config.preprocess_sizes.size(); ++row)
    {
        std::printf("AuditMatrixMs,%d", config.preprocess_sizes[row]);
        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            std::printf(",%.3f", matrix[row][col]);
        }
        std::printf("\n");
    }
    std::fflush(stdout);

    return ok;
}

/*
 * Benchmark the full upload path for the same keyword counts.  This includes
 * Enc, Audit, AES file encryption, and committing accepted records to the
 * simulated AS/SS storage.
 */
static bool BenchmarkUploadFlow(AuditSEContext *ctx,
                                const std::vector<std::string> &dictionary,
                                const std::vector<int> &keyword_counts)
{
    bool ok = true;

    for (size_t c = 0; c < keyword_counts.size(); ++c)
    {
        const int count = keyword_counts[c];
        const std::vector<std::string> keywords = SelectKeywords(dictionary, count, 500 + (int)c * 41);
        const std::string doc_id = "bench-upload-" + std::to_string((long long)count);
        const std::string payload = "paper-scale upload payload with " + std::to_string((long long)count) + " keywords";

        const auto begin = std::chrono::high_resolution_clock::now();
        const AuditSEUploadResult upload = AuditSE_UploadDocument(ctx, doc_id, payload, keywords);
        const auto end = std::chrono::high_resolution_clock::now();

        ok = ok && upload.accepted;
        PrintBenchRow("UploadFlow", count, count,
                      MakeBenchResult(end - begin, count),
                      upload.accepted ? "Enc+Audit+file AES+store" : upload.reason.c_str());
    }

    return ok;
}

/*
 * Benchmark Trapdoor generation for multi-keyword queries.  The current
 * protocol API returns one trapdoor per keyword; the batch totals therefore
 * measure the cost of producing q independent trapdoors.
 */
static void BenchmarkTrapdoor(AuditSEContext *ctx,
                              const std::vector<std::string> &dictionary,
                              const std::vector<int> &query_counts)
{
    for (size_t c = 0; c < query_counts.size(); ++c)
    {
        const int count = query_counts[c];
        const std::vector<std::string> keywords = SelectKeywords(dictionary, count, 900 + (int)c * 17);
        std::vector<AuditSETrapdoor> trapdoors;
        trapdoors.reserve((size_t)count);

        const auto begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < count; ++i)
        {
            trapdoors.push_back(AuditSE_Trapdoor(ctx->dp, ctx->ds, ctx->ss, keywords[(size_t)i]));
        }
        const auto end = std::chrono::high_resolution_clock::now();

        PrintBenchRow("Trapdoor", count, count,
                      MakeBenchResult(end - begin, count),
                      "one trapdoor per query keyword");
    }
}

/*
 * Benchmark Trapdoor over keyword length and trapdoor count.
 *
 * Each cell reports the total time to generate count independent trapdoors for
 * legal query keywords of the requested byte length.  Setup and KeyGen are
 * prerequisites and are not included in the measured Trapdoor time.
 */
static bool BenchmarkTrapdoorGrid(const BenchConfig &config)
{
    if (config.enc_lengths.empty() || config.enc_counts.empty())
    {
        return false;
    }

    int max_count = 0;
    for (size_t i = 0; i < config.enc_counts.size(); ++i)
    {
        if (config.enc_counts[i] > max_count)
        {
            max_count = config.enc_counts[i];
        }
    }

    AuditSEContext ctx;
    InitContextHandles(&ctx);

    const std::vector<std::string> dictionary =
        GenerateEncGridDictionary(config.dictionary_size, config.enc_lengths, max_count);

    if (!AuditSE_Setup(&ctx.pp, dictionary, 128))
    {
        std::printf("TrapdoorGrid setup failed for |D|=%d\n", config.dictionary_size);
        return false;
    }

    AuditSE_KeyGen(&ctx.dp);
    AuditSE_KeyGen(&ctx.ds);
    AuditSE_KeyGen(&ctx.ss);

    std::vector<std::vector<double> > matrix;
    matrix.assign(config.enc_counts.size(), std::vector<double>(config.enc_lengths.size(), 0.0));

    std::printf("Trapdoor grid unit: ms\n");
    std::printf("TrapdoorGrid setup,D_size=%d,table_size=%d\n", config.dictionary_size, ctx.pp.table_size);
    std::printf("TrapdoorGrid,length_B,trapdoor_count,total_ms,avg_trapdoor_ms\n");
    std::fflush(stdout);

    for (size_t row = 0; row < config.enc_counts.size(); ++row)
    {
        const int trapdoor_count = config.enc_counts[row];

        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            const int length = config.enc_lengths[col];
            const std::vector<std::string> keywords = SelectExactLengthKeywords(length, trapdoor_count);
            std::vector<AuditSETrapdoor> trapdoors;
            trapdoors.reserve((size_t)trapdoor_count);

            const auto begin = std::chrono::high_resolution_clock::now();
            for (int i = 0; i < trapdoor_count; ++i)
            {
                trapdoors.push_back(AuditSE_Trapdoor(ctx.dp, ctx.ds, ctx.ss, keywords[(size_t)i]));
            }
            const auto end = std::chrono::high_resolution_clock::now();

            const BenchResult result = MakeBenchResult(end - begin, trapdoor_count);
            matrix[row][col] = result.total_ms;

            std::printf("TrapdoorGrid,%d,%d,%.3f,%.6f\n",
                        length,
                        trapdoor_count,
                        result.total_ms,
                        result.total_ms / (double)trapdoor_count);
            std::fflush(stdout);
        }
    }

    std::printf("TrapdoorMatrixMs,trapdoor_count");
    for (size_t col = 0; col < config.enc_lengths.size(); ++col)
    {
        std::printf(",L%d", config.enc_lengths[col]);
    }
    std::printf("\n");

    for (size_t row = 0; row < config.enc_counts.size(); ++row)
    {
        std::printf("TrapdoorMatrixMs,%d", config.enc_counts[row]);
        for (size_t col = 0; col < config.enc_lengths.size(); ++col)
        {
            std::printf(",%.3f", matrix[row][col]);
        }
        std::printf("\n");
    }
    std::fflush(stdout);

    AuditSE_FreeContext(&ctx);
    return true;
}

/*
 * Generate a pool of valid searchable ciphertexts by running Enc and Audit.
 * The Transform/Test dataset benchmark cycles through this pool to reach large
 * paper-scale dataset sizes without spending minutes uploading every record.
 */
static bool BuildSearchCiphertextPool(AuditSEContext *ctx,
                                      const std::vector<std::string> &dictionary,
                                      std::vector<AuditSETestCiphertext> *pool,
                                      int pool_size)
{
    if (pool == NULL)
    {
        return false;
    }

    pool->clear();
    pool->reserve((size_t)pool_size);
    const std::vector<std::string> keywords = SelectKeywords(dictionary, pool_size, 1300);

    for (int i = 0; i < pool_size; ++i)
    {
        AuditSEKeywordCiphertext ct = AuditSE_Enc(ctx->pp,
                                                  ctx->preprocessed,
                                                  ctx->as,
                                                  ctx->ss,
                                                  ctx->dp,
                                                  ctx->ds,
                                                  keywords[(size_t)i]);
        AuditSETestCiphertext test_ct;
        if (!AuditSE_Audit(&test_ct, ctx->as, ct))
        {
            return false;
        }
        pool->push_back(test_ct);
    }

    return true;
}

/*
 * Build a searchable ciphertext pool from exact-length keywords.
 *
 * This is used by the comparison-oriented Test benchmark so the prepared
 * ciphertexts and trapdoor both originate from 10-byte keyword inputs.
 */
static bool BuildExactLengthSearchCiphertextPool(AuditSEContext *ctx,
                                                 std::vector<AuditSETestCiphertext> *pool,
                                                 int pool_size,
                                                 int keyword_length)
{
    if (pool == NULL)
    {
        return false;
    }

    pool->clear();
    pool->reserve((size_t)pool_size);
    const std::vector<std::string> keywords = SelectExactLengthKeywords(keyword_length, pool_size);

    for (int i = 0; i < pool_size; ++i)
    {
        AuditSEKeywordCiphertext ct = AuditSE_Enc(ctx->pp,
                                                  ctx->preprocessed,
                                                  ctx->as,
                                                  ctx->ss,
                                                  ctx->dp,
                                                  ctx->ds,
                                                  keywords[(size_t)i]);
        AuditSETestCiphertext test_ct;
        if (!AuditSE_Audit(&test_ct, ctx->as, ct))
        {
            return false;
        }
        pool->push_back(test_ct);
    }

    return true;
}


/*
 * Benchmark Transform and Test for the paper's dataset sizes.  Transform is
 * timed first and stores intermediate ciphertexts; Test is timed over those
 * intermediate values.  This reports the two online search sub-algorithms
 * separately.
 */
static bool BenchmarkTransformTest(AuditSEContext *ctx,
                                   const std::vector<std::string> &dictionary,
                                   const std::vector<int> &dataset_sizes)
{
    const int pool_size = 256;
    std::vector<AuditSETestCiphertext> pool;

    if (!BuildSearchCiphertextPool(ctx, dictionary, &pool, pool_size))
    {
        std::printf("Failed to build searchable ciphertext pool.\n");
        return false;
    }

    const AuditSETrapdoor trapdoor = AuditSE_Trapdoor(ctx->dp, ctx->ds, ctx->ss, dictionary[1300]);

    for (size_t s = 0; s < dataset_sizes.size(); ++s)
    {
        const int dataset_size = dataset_sizes[s];
        std::vector<AuditSEIntermediateCiphertext> intermediates;
        intermediates.reserve((size_t)dataset_size);

        const auto transform_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < dataset_size; ++i)
        {
            intermediates.push_back(AuditSE_Transform(pool[(size_t)(i % pool_size)], trapdoor));
        }
        const auto transform_end = std::chrono::high_resolution_clock::now();

        int matches = 0;
        const auto test_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < dataset_size; ++i)
        {
            if (AuditSE_Test(ctx->ss, intermediates[(size_t)i]))
            {
                matches++;
            }
        }
        const auto test_end = std::chrono::high_resolution_clock::now();

        PrintBenchRow("Transform", dataset_size, dataset_size,
                      MakeBenchResult(transform_end - transform_begin, dataset_size),
                      "AS blinds CT and trapdoor");
        PrintBenchRow("Test", dataset_size, dataset_size,
                      MakeBenchResult(test_end - test_begin, dataset_size),
                      matches > 0 ? "SS equality checks with matches" : "SS equality checks no match");
    }

    return true;
}

/*
 * Benchmark Transform and Test only, using the exact ciphertext-count points
 * requested for the comparison figure.  Setup, KeyGen, PreProcess, Enc, Audit,
 * and Trapdoor are used only to prepare valid inputs and are not included in
 * the reported Transform/Test measurements.
 */
static bool BenchmarkTransformTestSweep(const BenchConfig &config)
{
    AuditSEContext ctx;
    InitContextHandles(&ctx);

    const int keyword_length = 10;
    std::vector<int> transform_lengths;
    transform_lengths.push_back(keyword_length);
    const std::vector<std::string> dictionary =
        GenerateEncGridDictionary(config.dictionary_size, transform_lengths, 256);

    if (!AuditSE_Setup(&ctx.pp, dictionary, 128))
    {
        std::printf("TransformTestSweep setup failed for |D|=%d\n", config.dictionary_size);
        return false;
    }

    AuditSE_KeyGen(&ctx.dp);
    AuditSE_KeyGen(&ctx.ds);
    AuditSE_KeyGen(&ctx.as);
    AuditSE_KeyGen(&ctx.ss);
    AuditSE_PreProcess(&ctx.preprocessed, ctx.pp, ctx.ss, ctx.as);

    std::printf("Transform/Test sweep unit: ms\n");
    std::printf("TransformTestSweep keyword_length_B=%d\n", keyword_length);
    std::printf("TransformTestSweep setup,D_size=%d,table_size=%d\n", config.dictionary_size, ctx.pp.table_size);
    std::printf("TransformTestSweep,ciphertext_count,transform_ms,test_ms,total_ms,avg_transform_us,avg_test_us\n");
    std::fflush(stdout);

    const int pool_size = 256;
    std::vector<AuditSETestCiphertext> pool;
    bool ok = true;

    if (!BuildExactLengthSearchCiphertextPool(&ctx, &pool, pool_size, keyword_length))
    {
        std::printf("Failed to build searchable ciphertext pool.\n");
        AuditSE_FreeContext(&ctx);
        return false;
    }

    const AuditSETrapdoor trapdoor =
        AuditSE_Trapdoor(ctx.dp, ctx.ds, ctx.ss, MakeExactLengthKeyword(keyword_length, keyword_length * 1000));

    std::vector<double> transform_ms;
    std::vector<double> test_ms;
    transform_ms.reserve(config.transform_test_sizes.size());
    test_ms.reserve(config.transform_test_sizes.size());

    for (size_t s = 0; s < config.transform_test_sizes.size(); ++s)
    {
        const int ciphertext_count = config.transform_test_sizes[s];
        std::vector<AuditSEIntermediateCiphertext> intermediates;
        intermediates.reserve((size_t)ciphertext_count);

        const auto transform_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < ciphertext_count; ++i)
        {
            intermediates.push_back(AuditSE_Transform(pool[(size_t)(i % pool_size)], trapdoor));
        }
        const auto transform_end = std::chrono::high_resolution_clock::now();

        int matches = 0;
        const auto test_begin = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < ciphertext_count; ++i)
        {
            if (AuditSE_Test(ctx.ss, intermediates[(size_t)i]))
            {
                matches++;
            }
        }
        const auto test_end = std::chrono::high_resolution_clock::now();

        const BenchResult transform_result = MakeBenchResult(transform_end - transform_begin, ciphertext_count);
        const BenchResult test_result = MakeBenchResult(test_end - test_begin, ciphertext_count);

        transform_ms.push_back(transform_result.total_ms);
        test_ms.push_back(test_result.total_ms);
        ok = ok && (matches > 0);

        std::printf("TransformTestSweep,%d,%.3f,%.3f,%.3f,%.3f,%.3f\n",
                    ciphertext_count,
                    transform_result.total_ms,
                    test_result.total_ms,
                    transform_result.total_ms + test_result.total_ms,
                    transform_result.avg_us,
                    test_result.avg_us);
        std::fflush(stdout);
    }

    std::printf("TransformMs");
    for (size_t i = 0; i < config.transform_test_sizes.size(); ++i)
    {
        std::printf(",N%d", config.transform_test_sizes[i]);
    }
    std::printf("\nTransformMs");
    for (size_t i = 0; i < transform_ms.size(); ++i)
    {
        std::printf(",%.3f", transform_ms[i]);
    }
    std::printf("\nTestMs");
    for (size_t i = 0; i < test_ms.size(); ++i)
    {
        std::printf(",%.3f", test_ms[i]);
    }
    std::printf("\n");
    std::fflush(stdout);

    AuditSE_FreeContext(&ctx);
    return ok;
}

/*
 * Run every AuditSE algorithm once under one fixed setting:
 *
 *   |D| = 5000
 *   keyword length = 10 bytes
 *
 * Setup and PreProcess naturally operate over the whole dictionary/table.
 * KeyGen is reported as the total time for the four entities used by the
 * scheme.  Enc, Audit, Trapdoor, Transform, and Test each process exactly one
 * 10-byte keyword/ciphertext/trapdoor instance.
 */
static bool BenchmarkAllAlgorithmsOnce(const BenchConfig &config)
{
    const int keyword_length = 10;
    AuditSEContext ctx;
    InitContextHandles(&ctx);

    const std::vector<std::string> dictionary =
        GenerateEncGridDictionary(config.dictionary_size, config.enc_lengths, 1);
    const std::string keyword = MakeExactLengthKeyword(keyword_length, keyword_length * 1000);

    std::printf("All algorithms once unit: ms\n");
    std::printf("AllOnce,D_size=%d,keyword_length_B=%d\n", config.dictionary_size, keyword_length);
    std::printf("AllOnce,algorithm,operations,total_ms,avg_us,note\n");
    std::fflush(stdout);

    const auto setup_begin = std::chrono::high_resolution_clock::now();
    const bool setup_ok = AuditSE_Setup(&ctx.pp, dictionary, 128);
    const auto setup_end = std::chrono::high_resolution_clock::now();

    if (!setup_ok)
    {
        std::printf("AllOnce,Setup,1,FAILED,FAILED,build Cuckoo table\n");
        AuditSE_FreeContext(&ctx);
        return false;
    }

    BenchResult result = MakeBenchResult(setup_end - setup_begin, 1);
    std::printf("AllOnce,Setup,1,%.3f,%.3f,build Cuckoo table n0=%d\n",
                result.total_ms, result.avg_us, ctx.pp.table_size);

    const auto keygen_begin = std::chrono::high_resolution_clock::now();
    AuditSE_KeyGen(&ctx.dp);
    AuditSE_KeyGen(&ctx.ds);
    AuditSE_KeyGen(&ctx.as);
    AuditSE_KeyGen(&ctx.ss);
    const auto keygen_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(keygen_end - keygen_begin, 4);
    std::printf("AllOnce,KeyGen,4,%.3f,%.3f,DP DS AS SS key pairs\n",
                result.total_ms, result.avg_us);

    const auto preprocess_begin = std::chrono::high_resolution_clock::now();
    AuditSE_PreProcess(&ctx.preprocessed, ctx.pp, ctx.ss, ctx.as);
    const auto preprocess_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(preprocess_end - preprocess_begin, ctx.pp.table_size);
    std::printf("AllOnce,PreProcess,%d,%.3f,%.3f,one eT slot per Cuckoo slot\n",
                ctx.pp.table_size, result.total_ms, result.avg_us);

    AuditSEKeywordCiphertext keyword_ct;
    const auto enc_begin = std::chrono::high_resolution_clock::now();
    keyword_ct = AuditSE_Enc(ctx.pp, ctx.preprocessed, ctx.as, ctx.ss, ctx.dp, ctx.ds, keyword);
    const auto enc_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(enc_end - enc_begin, 1);
    std::printf("AllOnce,Enc,1,%.3f,%.3f,one 10B keyword ciphertext\n",
                result.total_ms, result.avg_us);

    AuditSETestCiphertext test_ct;
    const auto audit_begin = std::chrono::high_resolution_clock::now();
    const bool audit_ok = AuditSE_Audit(&test_ct, ctx.as, keyword_ct);
    const auto audit_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(audit_end - audit_begin, 1);
    std::printf("AllOnce,Audit,1,%.3f,%.3f,%s\n",
                result.total_ms, result.avg_us, audit_ok ? "accepted one keyword ciphertext" : "rejected unexpectedly");

    AuditSETrapdoor trapdoor;
    const auto trapdoor_begin = std::chrono::high_resolution_clock::now();
    trapdoor = AuditSE_Trapdoor(ctx.dp, ctx.ds, ctx.ss, keyword);
    const auto trapdoor_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(trapdoor_end - trapdoor_begin, 1);
    std::printf("AllOnce,Trapdoor,1,%.3f,%.3f,one 10B query keyword\n",
                result.total_ms, result.avg_us);

    AuditSEIntermediateCiphertext intermediate;
    const auto transform_begin = std::chrono::high_resolution_clock::now();
    intermediate = AuditSE_Transform(test_ct, trapdoor);
    const auto transform_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(transform_end - transform_begin, 1);
    std::printf("AllOnce,Transform,1,%.3f,%.3f,one test ciphertext and one trapdoor\n",
                result.total_ms, result.avg_us);

    const auto test_begin = std::chrono::high_resolution_clock::now();
    const bool test_ok = AuditSE_Test(ctx.ss, intermediate);
    const auto test_end = std::chrono::high_resolution_clock::now();
    result = MakeBenchResult(test_end - test_begin, 1);
    std::printf("AllOnce,Test,1,%.3f,%.3f,%s\n",
                result.total_ms, result.avg_us, test_ok ? "match accepted" : "match failed");
    std::fflush(stdout);

    AuditSE_FreeContext(&ctx);
    return setup_ok && audit_ok && test_ok;
}

int main(int argc, char **argv)
{
    const BenchConfig config = ParseConfig(argc, argv);
    const char *mode_name = config.storage_size ? "storage-size" : (config.aes_bench ? "aes-bench" : (config.all_once ? "all-once" : (config.transform_test_small_sweep ? "transform-test-small-sweep" : (config.transform_test_sweep ? "transform-test-sweep" : (config.trapdoor_grid ? "trapdoor-grid" : (config.audit_grid ? "audit-grid" : (config.enc_grid ? "enc-grid" : (config.preprocess_sweep ? "preprocess-sweep" : (config.quick ? "quick" : "full")))))))));

    std::printf("========================================\n");
    std::printf("AuditSE paper-scale benchmark\n");
    std::printf("========================================\n");
    std::printf("mode=%s, |D|=%d\n", mode_name, config.dictionary_size);
    std::fflush(stdout);

    if (config.storage_size)
    {
        const bool ok = BenchmarkStorageSizes();
        std::printf("========================================\n");
        std::printf("Benchmark result: %s\n", ok ? "PASS" : "FAIL");
        std::printf("========================================\n");
        std::fflush(stdout);
        return ok ? 0 : 1;
    }

    const int curve_status = Curve_Init();
    if (curve_status != 0)
    {
        std::printf("Curve_Init failed: 0x%X\n", curve_status);
        return 1;
    }

    irand(20260514);

    bool ok = true;

    if (config.aes_bench)
    {
        ok = BenchmarkAES();
    }
    else if (config.all_once)
    {
        ok = BenchmarkAllAlgorithmsOnce(config);
    }
    else if (config.transform_test_sweep)
    {
        ok = BenchmarkTransformTestSweep(config);
    }
    else if (config.trapdoor_grid)
    {
        ok = BenchmarkTrapdoorGrid(config);
    }
    else if (config.audit_grid)
    {
        ok = BenchmarkAuditGrid(config);
    }
    else if (config.enc_grid)
    {
        ok = BenchmarkEncGrid(config);
    }
    else if (config.preprocess_sweep)
    {
        ok = BenchmarkPreProcessSweep(config.preprocess_sizes);
    }
    else
    {
        const std::vector<std::string> dictionary = GenerateKeywordDictionary(config.dictionary_size);
        AuditSEContext ctx;
        ok = BenchmarkInitialization(&ctx, dictionary);

        if (ok)
        {
            ok = BenchmarkEncAudit(&ctx, dictionary, config.keyword_counts) && ok;
            ok = BenchmarkUploadFlow(&ctx, dictionary, config.keyword_counts) && ok;
            BenchmarkTrapdoor(&ctx, dictionary, config.query_counts);
            ok = BenchmarkTransformTest(&ctx, dictionary, config.dataset_sizes) && ok;
        }

        AuditSE_FreeContext(&ctx);
    }

    std::printf("========================================\n");
    std::printf("Benchmark result: %s\n", ok ? "PASS" : "FAIL");
    std::printf("========================================\n");
    std::fflush(stdout);

    return ok ? 0 : 1;
}
