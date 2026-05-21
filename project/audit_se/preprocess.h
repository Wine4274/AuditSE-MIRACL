// preprocess.h
#ifndef PREPROCESS_H
#define PREPROCESS_H

#include "types.h"
#include "setup.h"
#include <vector>
#include <string>

// 预处理结果结构体
struct PreProcessResult
{
    AuditableKeywordTable auditable_table; // 可审计关键词表 T̃
    GroupElement A;                        // 辅助参数 A = pk_ss^{sk_as}
};

/**
 * 预处理函数
 * 根据算法描述，计算可审计关键词表和辅助参数
 *
 * @param pp 公共参数
 * @param T Cuckoo哈希表
 * @param pk_ss SS的公钥
 * @param sk_as AS的私钥
 * @return PreProcessResult 包含可审计表T̃和辅助参数A
 */
PreProcessResult PreProcess(
    const PublicParams &pp,
    const std::vector<uint64_t> &T,
    const PublicKey &pk_ss,
    const SecretKey &sk_as);

#endif // PREPROCESS_H