#include <iostream>
#include <vector>
#include <string>
#include <chrono>
#include <cstdio>
#include <random>
#include "params.h"
#include "types.h"
#include "crypto/group.h"
#include "crypto/hash.h"
#include "cuckoo_hash.h"
#include "setup.h"
#include "keygen.h"
#include "RobEnc.h"
#include "preprocess.h"

using namespace std;
using namespace chrono;
using namespace crypto;

// ===================== 测试配置 =====================
const int TEST_ROUNDS_KEYGEN = 1000; // 密钥生成测试次数
const int TEST_ROUNDS_SETUP = 10;    // 系统初始化测试次数
const int TEST_ROUNDS_PREPROC = 5;   // 预处理测试次数
const int KEYWORD_COUNT = 1000;      // 关键词集合 D 的大小

// ===================== 结果结构体 =====================
struct BenchResult
{
    string name;
    double total_ms;
    double avg_ms;
    int rounds;
};

// ===================== 高精度计时 =====================
template <typename Func>
BenchResult benchmark(const string &name, int rounds, Func &&func)
{
    auto start = high_resolution_clock::now();
    for (int i = 0; i < rounds; ++i)
        func();
    auto end = high_resolution_clock::now();

    auto total_ns = duration_cast<nanoseconds>(end - start).count();
    double total_ms = total_ns / 1e6;
    double avg_ms = total_ms / rounds;

    return {name, total_ms, avg_ms, rounds};
}

// ===================== 输出 CSV =====================
void print_csv(const vector<BenchResult> &results)
{
    cout << "Algorithm,TotalTime_ms,AvgTime_ms,TestRounds" << endl;
    for (const auto &r : results)
    {
        cout << r.name << ","
             << r.total_ms << ","
             << r.avg_ms << ","
             << r.rounds << endl;
    }
}

// ===================== 生成随机关键词集合 D =====================
vector<Keyword> generate_keywords(size_t n)
{
    vector<Keyword> D;
    for (size_t i = 0; i < n; ++i)
    {
        D.push_back("keyword_" + to_string(i));
    }
    return D;
}

// ===================== 主测试函数 =====================
int main()
{
    vector<BenchResult> results;

    // 生成关键词集合 D
    vector<Keyword> D = generate_keywords(KEYWORD_COUNT);
    cout << "// 关键词数量 D = " << D.size() << endl
         << endl;

    // --------------------------
    // 1. 测试 KeyGen 算法
    // --------------------------
    PublicParams pp_dummy;
    pp_dummy.p = params::P;
    pp_dummy.g = group_generator();

    results.push_back(benchmark(
        "KeyGen",
        TEST_ROUNDS_KEYGEN,
        [&]()
        { KeyGen(pp_dummy); }));

    // --------------------------
    // 2. 测试 Setup 算法
    // --------------------------
    results.push_back(benchmark(
        "Setup",
        TEST_ROUNDS_SETUP,
        [&]()
        {
            setup(params::SECURITY_PARAM_LAMBDA, D, params::CORRECTNESS_EPSILON);
        }));

    // --------------------------
    // 3. 测试 PreProcess 算法
    // --------------------------
    // 先运行一次 Setup 获取真实参数
    PublicParams pp = setup(params::SECURITY_PARAM_LAMBDA, D, params::CORRECTNESS_EPSILON);
    KeyPair kp_ss = KeyGen(pp);
    KeyPair kp_as = KeyGen(pp);

    results.push_back(benchmark(
        "PreProcess",
        TEST_ROUNDS_PREPROC,
        [&]()
        {
            PreProcess(pp, pp.T, kp_ss.pk, kp_as.sk);
        }));

    // 输出 CSV 表格
    print_csv(results);

    return 0;
}