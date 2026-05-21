#ifndef _HEADER_SM2_H_
#define _HEADER_SM2_H_

#ifdef __cplusplus
extern "C" {
#include "../miracl.h"
}
#else
#include "miracl.h"
#endif

/* The bytes of SM2 algorithem curve module */
#define SM2_CURVE_SIZE			32

/* The bytes of SM2 algorithem ec point */
#define SM2_POINT_SIZE			(2*SM2_CURVE_SIZE)

/* The bytes of SM2 algorithem public key */
#define SM2_PRIKEY_SIZE			SM2_CURVE_SIZE

/* The bytes of SM2 algorithem private key */
#define SM2_PUBKEY_SIZE			(2*SM2_CURVE_SIZE)

#define ERR_ECURVE_INIT           0xFFFFFF01
#define ERR_INFINITY_POINT        0xFFFFFF02
#define ERR_NOT_VALID_POINT       0xFFFFFF03
#define ERR_ORDER                 0xFFFFFF04
#define ERR_NOT_VALID_ELEMENT     0xFFFFFF05
#define ERR_GENERATE_R            0xFFFFFF06
#define ERR_GENERATE_S            0xFFFFFF07
#define ERR_OUTRANGE_R            0xFFFFFF08
#define ERR_OUTRANGE_S            0xFFFFFF09
#define ERR_GENERATE_T            0xFFFFFF0A
#define ERR_PUBKEY_INIT           0xFFFFFF0B
#define ERR_DATA_MEMCMP           0xFFFFFF0C
#define ERR_DATA_LENGTH           0xFFFFFF0F
#define ERR_INVALID_CIPHER        0xFFFFFF1F
#define ERR_INVALID_POINT         0xFFFFFF2F
#define ERR_INVAILD_ZKPROOF         0xFFFFFF3F

//#define BigByteLen                32
//#define EPByteLen                 64


#ifdef  __cplusplus
extern "C" {
#endif
	static big Gx, Gy, p, a, b;

	big SM2_N;

	epoint *SM2_G;

	big g_ONE, g_ZERO;

/**
 * Initiate SM2 curve.
 *
 * @return                  - error code (0: sucess).
 */
int SM2_Init();

/**
 * The KDF function of SM2 algorithm and xor with input data.
 * Compute c = m ^ KDF(ecS||m).
 *
 * @param[out] c    		- the input buffer.
 * @param[in] ecS           - the buffer of point.
 * @param[in] m 			- the output buffer.
 * @param[in] mLen          - the bytes of output buffer.
 * @return                  - error code (0: sucess).
 */
int SM2_KDF_Xor(unsigned char *c, unsigned char *ecS, unsigned char *m, unsigned mLen);

/****************************************************************
 Function:       SM2_KeyGen
    Description:    calculate a pubKey out of a given priKey
    Calls:
    Called By:
    Input:          x   // a big number lies in[1,n-2]
    Output:         pub // pubKey=[priKey]G
    Return:         0: sucess

    Others:
****************************************************************/
int SM2_KeyGen(unsigned char* pk, const unsigned char* sk);

int SM2_Enc(unsigned char* cipher, unsigned char* msg, int msgLen, unsigned char * rnd, unsigned char* pk);

/**
 * SM2 decryption.
 *
 * @param[out] msg			- the buffer of message.
 * @param[in] cipher		- the buffer of ciphertext.
 * @param[in] cLen          - the bytes of ciphertext.
 * @param[in] sk            - the buffer of private key.
 * @return                  - error code (0: sucess).
 */
int SM2_Dec(unsigned char* msg, unsigned char* cipher, int cLen, unsigned char* sk);


#ifdef  __cplusplus
}
#endif

#endif