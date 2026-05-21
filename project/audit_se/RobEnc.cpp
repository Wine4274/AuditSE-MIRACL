#include "RobEnc.h"

// 简单加密：XOR + 循环移位
void simple_encrypt(uint8_t data[16], const uint8_t key[16])
{
    for (int i = 0; i < 16; i++)
    {
        // 1. 与密钥异或
        data[i] ^= key[i];

        // 2. 循环右移3位
        data[i] = (data[i] >> 3) | (data[i] << 5);
    }
}

// 解密：逆操作
void simple_decrypt(uint8_t data[16], const uint8_t key[16])
{
    for (int i = 0; i < 16; i++)
    {
        // 1. 循环左移3位（还原右移）
        data[i] = (data[i] << 3) | (data[i] >> 5);

        // 2. 与密钥异或（还原异或）
        data[i] ^= key[i];
    }
}