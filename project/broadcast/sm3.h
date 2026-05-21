#ifndef __HEADER_SM3_H
#define __HEADER_SM3_H

#if (defined(__linux__) || defined(__linux))
#define SM3_API		__attribute__ ((visibility("default")))
#else
#define	SM3_API		__declspec(dllexport)
//#define	SM4_API
#endif

/* The bytes of SM3 algorithem block */
#define SM3_BLOCK_SIZE		64
/* The bytes of SM3 algorithem hash value */
#define SM3_HASH_SIZE		32
/* The bits of SM3 algorithem hash value */
#define SM3_HASH_BITS		256

typedef struct _SM3_CTX
{
    unsigned int state[8];
	unsigned int bytes[2];
    //unsigned int count[2];
    unsigned char buffer[64];
} SM3_CTX;


#ifdef __cplusplus
extern "C" {
#endif
	
	SM3_API void SM3_Alg_Init(SM3_CTX* context);
	SM3_API void SM3_Alg_Update(SM3_CTX* context, unsigned char* data, unsigned int len);
	SM3_API void SM3_Alg_Final(SM3_CTX* context, unsigned char *pbDigest);
	SM3_API void SM3_Alg_Data(unsigned char* data, unsigned int charlen, unsigned char *digest);

	SM3_API void SM3_Alg_Final_and_Xor(SM3_CTX* context, unsigned char *pbXor, unsigned char *pbMsg);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __SHA1_H_INCLUDED__ */
