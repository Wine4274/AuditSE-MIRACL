#include "recon.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>
#include <vector>

using recon_se::ReconCiphertext;
using recon_se::ReconCloudKeyPair;
using recon_se::ReconKeyGen;
using recon_se::ReconKeySet;
using recon_se::ReconPEKS;
using recon_se::ReconPublicParams;
using recon_se::ReconReceiverKeyPair;
using recon_se::ReconSetup;
using recon_se::ReconTest;
using recon_se::ReconTrapdoor;
using recon_se::ReconTrapdoorGen;
using recon_se::kReconPairingSecurityBits;

/*
 * Return elapsed milliseconds for one callable.
 *
 * The benchmark intentionally measures wall-clock time around the public API
 * functions, because the goal is to compare algorithm-level cost rather than
 * individual MIRACL primitive cost.
 */
template <typename Func>
static double MeasureAverageMilliseconds(int iterations, Func func)
{
    const std::chrono::high_resolution_clock::time_point start =
        std::chrono::high_resolution_clock::now();

    for (int i = 0; i < iterations; ++i)
    {
        func();
    }

    const std::chrono::high_resolution_clock::time_point end =
        std::chrono::high_resolution_clock::now();
    const std::chrono::duration<double, std::milli> elapsed = end - start;
    return elapsed.count() / static_cast<double>(iterations);
}

/*
 * Parse an optional benchmark iteration count from argv.
 *
 * A small default keeps the demo quick on MinGW while still averaging out most
 * timing noise from a single PEKS/Test pairing operation.
 */
static int ParseIterations(int argc, char **argv)
{
    const int default_iterations = 30;
    if (argc < 2)
    {
        return default_iterations;
    }

    const int parsed = std::atoi(argv[1]);
    if (parsed <= 0)
    {
        return default_iterations;
    }
    return parsed;
}

/*
 * Return true if the command line contains a named benchmark mode.
 */
static bool HasArgument(int argc, char **argv, const char *name)
{
    for (int i = 1; i < argc; ++i)
    {
        if (std::string(argv[i]) == name)
        {
            return true;
        }
    }
    return false;
}

/*
 * Parse the numeric value that follows a named command-line option.
 *
 * Example:
 *   recon_se.exe --peks-count-sweep 10
 *
 * If the option is absent or followed by a non-positive value, the default is
 * used.  This keeps the normal demo invocation unchanged.
 */
static int ParseOptionValue(int argc, char **argv, const char *name, int default_value)
{
    for (int i = 1; i + 1 < argc; ++i)
    {
        if (std::string(argv[i]) == name)
        {
            const int parsed = std::atoi(argv[i + 1]);
            if (parsed > 0)
            {
                return parsed;
            }
            return default_value;
        }
    }
    return default_value;
}

/*
 * Build one deterministic 10-byte keyword.
 *
 * The format is:
 *   "kw" + eight decimal digits
 *
 * For the tested sizes this gives strings such as "kw00000000", whose length
 * is exactly 10 bytes in ASCII.
 */
static std::string BuildTenByteKeyword(int index)
{
    char buffer[11];
    std::snprintf(buffer, sizeof(buffer), "kw%08d", index);
    return std::string(buffer);
}

/*
 * Print one PASS/FAIL line for the local protocol simulation.
 */
static bool Expect(const char *name, bool condition)
{
    std::printf("[%s] %s\n", condition ? "PASS" : "FAIL", name);
    return condition;
}

/*
 * Print one primitive benchmark row in a CSV-friendly format.
 */
static void PrintPrimitiveRow(const char *scheme,
                              const char *operation,
                              int iterations,
                              double avg_ms)
{
    std::printf("PrimitiveBench,%s,%s,%d,%.6f,%.3f\n",
                scheme,
                operation,
                iterations,
                avg_ms,
                avg_ms * 1000.0);
}

/*
 * Benchmark the primitive operations actually used by Recon-SE's PEKS
 * component.  These are MIRACL PFC(128) Type-1 pairing operations, not
 * secp256k1 operations.
 */
static void RunReconPrimitiveBenchmark(PFC &pfc)
{
    G1 P;
    G1 Q;
    G1 R;
    GT gt;
    Big scalar;
    Big token;
    volatile int sink = 0;
    char keyword[] = "kw00000000";

    pfc.random(P);
    pfc.random(Q);
    pfc.random(scalar);
    gt = pfc.pairing(P, Q);

    std::printf("========================================\n");
    std::printf("Recon-SE primitive benchmark\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("========================================\n");
    std::printf("PrimitiveBench,scheme,operation,iterations,avg_ms,avg_us\n");

    double avg_ms = MeasureAverageMilliseconds(1000, [&]() {
        R = pfc.mult(P, scalar);
    });
    PrintPrimitiveRow("Recon-SE", "G1 scalar multiplication", 1000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(300, [&]() {
        pfc.hash_and_map(R, keyword);
    });
    PrintPrimitiveRow("Recon-SE", "H1 hash to G1", 300, avg_ms);

    avg_ms = MeasureAverageMilliseconds(20000, [&]() {
        token = pfc.hash_to_aes_key(gt);
    });
    PrintPrimitiveRow("Recon-SE", "H2 hash GT to token", 20000, avg_ms);

    avg_ms = MeasureAverageMilliseconds(300, [&]() {
        gt = pfc.pairing(P, Q);
    });
    PrintPrimitiveRow("Recon-SE", "Bilinear pairing e(P,Q)", 300, avg_ms);

    sink ^= (int)(token % 997);
    std::printf("PrimitiveBenchSink,%d\n", (int)sink);
    std::printf("========================================\n");
}

/*
 * Benchmark PEKS when the number of encrypted keywords changes.
 *
 * Every keyword has fixed length 10B.  One measured iteration performs PEKS for
 * all keywords in the current batch, so the reported time is the average total
 * running time for encrypting that many searchable keyword ciphertexts.
 */
static void RunPeksCountSweep(PFC &pfc, const ReconKeySet &keys, int repetitions)
{
    const int keyword_counts[] = {5, 10, 20, 40, 60, 80, 100};
    std::vector<ReconCiphertext> ciphertexts;

    std::printf("========================================\n");
    std::printf("Recon PEKS keyword-count benchmark\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("Keyword length:        10 B\n");
    std::printf("Repetitions:           %d\n", repetitions);
    std::printf("========================================\n");
    std::printf("count,total_ms,per_keyword_ms\n");

    for (size_t count_index = 0;
         count_index < sizeof(keyword_counts) / sizeof(keyword_counts[0]);
         ++count_index)
    {
        const int keyword_count = keyword_counts[count_index];
        std::vector<std::string> keywords;
        keywords.reserve(static_cast<size_t>(keyword_count));
        for (int i = 0; i < keyword_count; ++i)
        {
            keywords.push_back(BuildTenByteKeyword(i));
        }

        const double total_ms = MeasureAverageMilliseconds(repetitions, [&]() {
            ciphertexts.clear();
            ciphertexts.reserve(static_cast<size_t>(keyword_count));
            for (int i = 0; i < keyword_count; ++i)
            {
                ciphertexts.push_back(ReconPEKS(pfc, keys.receiver, keys.cloud, keywords[i]));
            }
        });

        const double per_keyword_ms = total_ms / static_cast<double>(keyword_count);
        std::printf("%d,%.3f,%.3f\n", keyword_count, total_ms, per_keyword_ms);
    }

    std::printf("========================================\n");
}

/*
 * Benchmark Trapdoor when the number of queried keywords changes.
 *
 * Every keyword has fixed length 10B.  One measured iteration computes all
 * trapdoors in the current batch, so the reported time is the average total
 * running time for that many receiver-side trapdoor generations.
 */
static void RunTrapdoorCountSweep(PFC &pfc, const ReconKeySet &keys, int repetitions)
{
    const int keyword_counts[] = {5, 10, 20, 40, 60, 80, 100};
    std::vector<ReconTrapdoor> trapdoors;

    std::printf("========================================\n");
    std::printf("Recon Trapdoor keyword-count benchmark\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("Keyword length:        10 B\n");
    std::printf("Repetitions:           %d\n", repetitions);
    std::printf("========================================\n");
    std::printf("count,total_ms,per_keyword_ms\n");

    for (size_t count_index = 0;
         count_index < sizeof(keyword_counts) / sizeof(keyword_counts[0]);
         ++count_index)
    {
        const int keyword_count = keyword_counts[count_index];
        std::vector<std::string> keywords;
        keywords.reserve(static_cast<size_t>(keyword_count));
        for (int i = 0; i < keyword_count; ++i)
        {
            keywords.push_back(BuildTenByteKeyword(i));
        }

        const double total_ms = MeasureAverageMilliseconds(repetitions, [&]() {
            trapdoors.clear();
            trapdoors.reserve(static_cast<size_t>(keyword_count));
            for (int i = 0; i < keyword_count; ++i)
            {
                trapdoors.push_back(ReconTrapdoorGen(pfc, keys.receiver, keywords[i]));
            }
        });

        const double per_keyword_ms = total_ms / static_cast<double>(keyword_count);
        std::printf("%d,%.3f,%.3f\n", keyword_count, total_ms, per_keyword_ms);
    }

    std::printf("========================================\n");
}

/*
 * Benchmark Test when the number of searchable ciphertexts changes.
 *
 * This measures only the Test algorithm.  PEKS generation is deliberately kept
 * outside the timed section, because the experiment is meant to model the
 * server scanning many keyword ciphertexts with one trapdoor.
 */
static void RunTestCountSweep(PFC &pfc,
                              const ReconKeySet &keys,
                              int repetitions,
                              bool use_small_counts)
{
    const int ciphertext_counts[] = {10000, 15000, 20000, 25000, 30000, 35000};
    const int small_ciphertext_counts[] = {1000, 1500, 2000, 2500, 3000, 3500};
    const int *counts = use_small_counts ? small_ciphertext_counts : ciphertext_counts;
    const size_t count_size = use_small_counts
                                  ? sizeof(small_ciphertext_counts) / sizeof(small_ciphertext_counts[0])
                                  : sizeof(ciphertext_counts) / sizeof(ciphertext_counts[0]);
    const std::string keyword = BuildTenByteKeyword(0);
    const ReconCiphertext ciphertext = ReconPEKS(pfc, keys.receiver, keys.cloud, keyword);
    const ReconTrapdoor trapdoor = ReconTrapdoorGen(pfc, keys.receiver, keyword);
    volatile int successful_tests = 0;

    std::printf("========================================\n");
    std::printf("Recon Test ciphertext-count benchmark\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("Keyword length:        10 B\n");
    std::printf("Repetitions:           %d\n", repetitions);
    std::printf("========================================\n");
    std::printf("count,total_ms,per_test_ms\n");
    std::fflush(stdout);

    for (size_t count_index = 0; count_index < count_size; ++count_index)
    {
        const int ciphertext_count = counts[count_index];
        const double total_ms = MeasureAverageMilliseconds(repetitions, [&]() {
            for (int i = 0; i < ciphertext_count; ++i)
            {
                if (ReconTest(pfc, keys.cloud, ciphertext, trapdoor))
                {
                    ++successful_tests;
                }
            }
        });

        const double per_test_ms = total_ms / static_cast<double>(ciphertext_count);
        std::printf("%d,%.3f,%.3f\n", ciphertext_count, total_ms, per_test_ms);
        std::fflush(stdout);
    }

    std::printf("successful_tests=%d\n", static_cast<int>(successful_tests));
    std::printf("========================================\n");
    std::fflush(stdout);
}

/*
 * Benchmark Test for one requested ciphertext count.
 *
 * This mode is useful for long pairing-heavy experiments because each data
 * point can be executed and recorded independently.
 */
static void RunTestSingleCount(PFC &pfc,
                               const ReconKeySet &keys,
                               int ciphertext_count)
{
    const std::string keyword = BuildTenByteKeyword(0);
    const ReconCiphertext ciphertext = ReconPEKS(pfc, keys.receiver, keys.cloud, keyword);
    const ReconTrapdoor trapdoor = ReconTrapdoorGen(pfc, keys.receiver, keyword);
    volatile int successful_tests = 0;

    std::printf("========================================\n");
    std::printf("Recon Test single-count benchmark\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("Keyword length:        10 B\n");
    std::printf("========================================\n");
    std::printf("count,total_ms,per_test_ms\n");
    std::fflush(stdout);

    const double total_ms = MeasureAverageMilliseconds(1, [&]() {
        for (int i = 0; i < ciphertext_count; ++i)
        {
            if (ReconTest(pfc, keys.cloud, ciphertext, trapdoor))
            {
                ++successful_tests;
            }
        }
    });

    const double per_test_ms = total_ms / static_cast<double>(ciphertext_count);
    std::printf("%d,%.3f,%.3f\n", ciphertext_count, total_ms, per_test_ms);
    std::printf("successful_tests=%d\n", static_cast<int>(successful_tests));
    std::printf("========================================\n");
    std::fflush(stdout);
}

/*
 * Program entry point for the Recon PEKS reproduction.
 *
 * The flow is:
 *   1. Setup public pairing parameters.
 *   2. KeyGen creates sender, receiver and cloud keys.
 *   3. PEKS simulates uploading one encrypted keyword.
 *   4. Trapdoor simulates the receiver's search token.
 *   5. Test checks the uploaded keyword against the trapdoor.
 *   6. PEKS, Trapdoor and Test are benchmarked separately in milliseconds.
 */
int main(int argc, char **argv)
{
    const int iterations = ParseIterations(argc, argv);
    const int peks_sweep_repetitions =
        ParseOptionValue(argc, argv, "--peks-count-sweep", 10);
    const int trapdoor_sweep_repetitions =
        ParseOptionValue(argc, argv, "--trapdoor-count-sweep", 10);
    const int test_sweep_repetitions =
        ParseOptionValue(argc, argv, "--test-count-sweep", 1);
    const int small_test_sweep_repetitions =
        ParseOptionValue(argc, argv, "--test-count-small-sweep", 1);
    const int single_test_count =
        ParseOptionValue(argc, argv, "--test-count-once", 0);
    const std::string keyword = "keyword-10";
    const std::string wrong_keyword = "keyword-XX";

    PFC pfc(kReconPairingSecurityBits);
    irand(static_cast<long>(std::time(NULL)));

    ReconPublicParams params = ReconSetup(pfc);
    ReconKeySet keys = ReconKeyGen(pfc, params);

    if (HasArgument(argc, argv, "--primitive-bench"))
    {
        RunReconPrimitiveBenchmark(pfc);
        return 0;
    }

    if (HasArgument(argc, argv, "--peks-count-sweep"))
    {
        RunPeksCountSweep(pfc, keys, peks_sweep_repetitions);
        return 0;
    }

    if (HasArgument(argc, argv, "--trapdoor-count-sweep"))
    {
        RunTrapdoorCountSweep(pfc, keys, trapdoor_sweep_repetitions);
        return 0;
    }

    if (HasArgument(argc, argv, "--test-count-small-sweep"))
    {
        RunTestCountSweep(pfc, keys, small_test_sweep_repetitions, true);
        return 0;
    }

    if (HasArgument(argc, argv, "--test-count-once"))
    {
        RunTestSingleCount(pfc, keys, single_test_count);
        return 0;
    }

    if (HasArgument(argc, argv, "--test-count-sweep"))
    {
        RunTestCountSweep(pfc, keys, test_sweep_repetitions, false);
        return 0;
    }

    ReconCiphertext uploaded_keyword = ReconPEKS(pfc, keys.receiver, keys.cloud, keyword);
    ReconTrapdoor correct_trapdoor = ReconTrapdoorGen(pfc, keys.receiver, keyword);
    ReconTrapdoor wrong_trapdoor = ReconTrapdoorGen(pfc, keys.receiver, wrong_keyword);

    const bool correct_search_ok = ReconTest(pfc, keys.cloud, uploaded_keyword, correct_trapdoor);
    const bool wrong_search_rejected = !ReconTest(pfc, keys.cloud, uploaded_keyword, wrong_trapdoor);

    std::printf("========================================\n");
    std::printf("Recon PEKS searchable-encryption demo\n");
    std::printf("Pairing security bits: %d\n", kReconPairingSecurityBits);
    std::printf("Uploaded keyword:      %s\n", keyword.c_str());
    std::printf("Benchmark iterations:  %d\n", iterations);
    std::printf("========================================\n");

    bool all_ok = true;
    all_ok &= Expect("PEKS upload + Trapdoor + Test finds the uploaded keyword", correct_search_ok);
    all_ok &= Expect("Test rejects a different keyword trapdoor", wrong_search_rejected);

    ReconCiphertext latest_ciphertext = uploaded_keyword;
    ReconTrapdoor latest_trapdoor = correct_trapdoor;
    volatile int successful_tests = 0;

    const double peks_ms = MeasureAverageMilliseconds(iterations, [&]() {
        latest_ciphertext = ReconPEKS(pfc, keys.receiver, keys.cloud, keyword);
    });

    const double trapdoor_ms = MeasureAverageMilliseconds(iterations, [&]() {
        latest_trapdoor = ReconTrapdoorGen(pfc, keys.receiver, keyword);
    });

    const double test_ms = MeasureAverageMilliseconds(iterations, [&]() {
        if (ReconTest(pfc, keys.cloud, latest_ciphertext, latest_trapdoor))
        {
            ++successful_tests;
        }
    });

    std::printf("========================================\n");
    std::printf("Average running time (ms)\n");
    std::printf("PEKS:     %.3f ms\n", peks_ms);
    std::printf("Trapdoor: %.3f ms\n", trapdoor_ms);
    std::printf("Test:     %.3f ms\n", test_ms);
    std::printf("Successful benchmark tests: %d/%d\n",
                static_cast<int>(successful_tests),
                iterations);
    std::printf("========================================\n");
    std::printf("Recon PEKS result: %s\n", all_ok ? "PASS" : "FAIL");

    return all_ok ? 0 : 1;
}
