#ifndef ENC_H
#define ENC_H

#include <cstdint>

// 简单对称加密/解密函数
// data: 16字节的消息(输入/输出)
// key: 16字节的密钥
void simple_encrypt(uint8_t data[16], const uint8_t key[16]);

// 解密函数（与加密相同）
void simple_decrypt(uint8_t data[16], const uint8_t key[16]);

#endif // ENC_H