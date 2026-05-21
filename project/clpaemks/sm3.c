#include "sm3.h"
#include <memory.h>

/*-----------------------------SM3 compiler switch----------------------------*/
//#define SM3_USE_CRT_ROTL


#ifdef SM3_USE_CRT_ROTL
#include <stdlib.h>
#define rol		_rotl
#else
#define rol(value, bits) (((value) << (bits)) | ((value) >> (32 - (bits))))
#endif // SM3_USE_CRT_ROTL

#define SM3_PUT_UINT32(b, i, n)			\
	(b)[(i)    ] = ((n) >> 24) & 0xFF;	\
	(b)[(i) + 1] = ((n) >> 16) & 0xFF;	\
	(b)[(i) + 2] = ((n) >>  8) & 0xFF;	\
	(b)[(i) + 3] = ((n)      ) & 0xFF;

#define SM3_GET_UINT32(n, b, i)			\
	(n) = (((b)[(i)] << 24) | ((b)[(i) + 1] << 16) | ((b)[(i) + 2] << 8) | (b)[(i) + 3])

#define P0(x)	(x^rol(x,9)^rol(x,17))
#define P1(x)	(x^rol(x,15)^rol(x,23))
#define FF1(a,b,c)	(a^b^c)	
#define FF2(a,b,c)	((a&b)|(a&c)|(b&c))
#define GG1(e,f,g)	(e^f^g)
#define GG2(e,f,g)  ((e&f)|((~e)&g))

#define ROUND_FUNC_0(a, b, c, d, e, f, g, h, j) 				\
	t1 = rol(a, 12) + e + rol(0x79cc4519, j);					\
	t1 = rol(t1, 7);											\
	SM3_GET_UINT32(W[j + 4], buffer, j * 4 + 16);				\
	d += FF1(a, b, c) + (t1 ^ rol(a, 12)) + (W[j] ^ W[j + 4]);	\
	h += GG1(e, f, g) + t1 + W[j];								\
	b = rol(b, 9);												\
	f = rol(f, 19);												\
	h = P0(h);

#define ROUND_FUNC_1(a, b, c, d, e, f, g, h, j) 				\
	t1 = rol(a, 12) + e + rol(0x79cc4519, j);					\
	t1 = rol(t1, 7);											\
	t2 = rol(W[j + 1], 15) ^ W[j - 5] ^ W[j - 12];				\
	W[j + 4] = P1(t2) ^ rol(W[j - 9], 7) ^ W[j - 2];			\
	d += FF1(a, b, c) + (t1 ^ rol(a, 12)) + (W[j] ^ W[j + 4]);	\
	h += GG1(e, f, g) + t1 + W[j];								\
	b = rol(b, 9);												\
	f = rol(f, 19);												\
	h = P0(h);

#define ROUND_FUNC_2(a, b, c, d, e, f, g, h, j) 				\
	t1 = rol(a, 12) + e + rol(0x7a879d8a, j & 0x1F);			\
	t1 = rol(t1, 7);											\
	t2 = rol(W[j + 1], 15) ^ W[j - 5] ^ W[j - 12];				\
	W[j + 4] = P1(t2) ^ rol(W[j - 9], 7) ^ W[j - 2];			\
	d += FF2(a, b, c) + (t1 ^ rol(a, 12)) + (W[j] ^ W[j + 4]);	\
	h += GG2(e, f, g) + t1 + W[j];								\
	b = rol(b, 9);												\
	f = rol(f, 19);												\
	h = P0(h);

/* Hash a single 512-bit block. This is the core of the algorithm. */
static void SM3_Alg_Transform(unsigned int state[8], unsigned char buffer[64])
{
	unsigned int a, b, c, d, e, f, g, h;
	unsigned int t1, t2;
	unsigned int W[68];

    /* Copy context->state[] to working vars */
    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
	f = state[5];
	g = state[6];
	h = state[7];

	/* get W0~W1  */
	SM3_GET_UINT32(W[0], buffer,  0);
	SM3_GET_UINT32(W[1], buffer,  4);
	SM3_GET_UINT32(W[2], buffer,  8);
	SM3_GET_UINT32(W[3], buffer, 12);

	ROUND_FUNC_0(a, b, c, d, e, f, g, h,  0);
	ROUND_FUNC_0(d, a, b, c, h, e, f, g,  1);
	ROUND_FUNC_0(c, d, a, b, g, h, e, f,  2);
	ROUND_FUNC_0(b, c, d, a, f, g, h, e,  3);
	ROUND_FUNC_0(a, b, c, d, e, f, g, h,  4);
	ROUND_FUNC_0(d, a, b, c, h, e, f, g,  5);
	ROUND_FUNC_0(c, d, a, b, g, h, e, f,  6);
	ROUND_FUNC_0(b, c, d, a, f, g, h, e,  7);
	ROUND_FUNC_0(a, b, c, d, e, f, g, h,  8);
	ROUND_FUNC_0(d, a, b, c, h, e, f, g,  9);
	ROUND_FUNC_0(c, d, a, b, g, h, e, f, 10);
	ROUND_FUNC_0(b, c, d, a, f, g, h, e, 11);

	ROUND_FUNC_1(a, b, c, d, e, f, g, h, 12);
	ROUND_FUNC_1(d, a, b, c, h, e, f, g, 13);
	ROUND_FUNC_1(c, d, a, b, g, h, e, f, 14);
	ROUND_FUNC_1(b, c, d, a, f, g, h, e, 15);

	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 16);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 17);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 18);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 19);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 20);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 21);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 22);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 23);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 24);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 25);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 26);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 27);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 28);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 29);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 30);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 31);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 32);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 33);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 34);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 35);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 36);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 37);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 38);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 39);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 40);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 41);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 42);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 43);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 44);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 45);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 46);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 47);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 48);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 49);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 50);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 51);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 52);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 53);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 54);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 55);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 56);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 57);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 58);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 59);
	ROUND_FUNC_2(a, b, c, d, e, f, g, h, 60);
	ROUND_FUNC_2(d, a, b, c, h, e, f, g, 61);
	ROUND_FUNC_2(c, d, a, b, g, h, e, f, 62);
	ROUND_FUNC_2(b, c, d, a, f, g, h, e, 63);

    /* Add the working vars back into context.state[] */
    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
	state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;
    /* Wipe variables */
 //   a = b = c = d = e = f = g = h =0;
}

/* SM3Init - Initialize new context */

SM3_API void SM3_Alg_Init(SM3_CTX* context)
{
    /* SHA1 initialization constants */
    context->state[0] = 0x7380166f;
    context->state[1] = 0x4914b2b9;
    context->state[2] = 0x172442d7;
    context->state[3] = 0xda8a0600;
    context->state[4] = 0xa96f30bc;
	context->state[5] = 0x163138aa;
    context->state[6] = 0xe38dee4d;
    context->state[7] = 0xb0fb0e4e;
	context->bytes[0] = context->bytes[1] = 0;
}


/* Run your data through this. */

SM3_API void SM3_Alg_Update(SM3_CTX* context, unsigned char* data, unsigned int len)
{
	unsigned int i, cur;

	cur = context->bytes[0] & (SM3_BLOCK_SIZE - 1);
	i = 0;
	if (cur + len >= SM3_BLOCK_SIZE) 
	{
		if (cur)
		{
			memcpy(context->buffer + cur, data, (i = SM3_BLOCK_SIZE - cur));
			SM3_Alg_Transform(context->state, context->buffer);
			cur = 0;
		}
		while (len - i >= SM3_BLOCK_SIZE)
		{
			SM3_Alg_Transform(context->state, data + i);
			i += SM3_BLOCK_SIZE;
		}
	}
	memcpy(context->buffer + cur, data + i, len - i);

	if (((context->bytes[0] += len) & 0xFFFFFFFF) < len)	context->bytes[1]++;;
}


/* Add padding and return the message digest. */
#define SM3_MULT_FINISH_XOR		1
static void _sm3_alg_mult_final(SM3_CTX* context, unsigned char *pbDigest, int type, unsigned char *indata)
{
	unsigned int i;
	unsigned char *buf;
	unsigned int  cur;
	unsigned int lenH, lenL;

	buf = context->buffer;
	cur = context->bytes[0] & (SM3_BLOCK_SIZE - 1);

	//padding
	buf[cur++] = 0x80;
	if (cur > SM3_BLOCK_SIZE - 8)
	{
		while (cur < SM3_BLOCK_SIZE)	buf[cur++] = 0x00;
		SM3_Alg_Transform(context->state, buf);
		cur = 0;
	}

	memset(buf + cur, 0, SM3_BLOCK_SIZE - 8 - cur);
	lenH = (context->bytes[1] << 3) | ((context->bytes[0] >> 29) & 0x7);
	lenL = (context->bytes[0] << 3) & 0xFFFFFFFF8;
	SM3_PUT_UINT32(buf, SM3_BLOCK_SIZE - 8, lenH);
	SM3_PUT_UINT32(buf, SM3_BLOCK_SIZE - 4, lenL);

	SM3_Alg_Transform(context->state, buf);

	//Output
	if (type == SM3_MULT_FINISH_XOR)
	{
		for (i = 0; i < 8; i++)
		{
			pbDigest[4 * i    ] = indata[4 * i    ] ^ ((context->state[i] >> 24) & 0xFF);
			pbDigest[4 * i + 1] = indata[4 * i + 1] ^ ((context->state[i] >> 16) & 0xFF);
			pbDigest[4 * i + 2] = indata[4 * i + 2] ^ ((context->state[i] >>  8) & 0xFF);
			pbDigest[4 * i + 3] = indata[4 * i + 3] ^ ((context->state[i]      ) & 0xFF);
		}
	}
	else
	{
		for (i = 0; i < 8; i++)
		{
			SM3_PUT_UINT32(pbDigest, 4 * i, context->state[i]);
		}
	}

}

SM3_API void SM3_Alg_Final(SM3_CTX* context, unsigned char *pbDigest)
{
	_sm3_alg_mult_final(context, pbDigest, 0, 0);
}

SM3_API void SM3_Alg_Final_and_Xor(SM3_CTX* context, unsigned char *pbXor, unsigned char *pbMsg)
{
	_sm3_alg_mult_final(context, pbXor, SM3_MULT_FINISH_XOR, pbMsg);
}

SM3_API void  SM3_Alg_Data(unsigned char* data, unsigned int charlen, unsigned char *digest)
{
	/*~~~~~~~~~~~~~~~~*/
	SM3_CTX context;
	/*~~~~~~~~~~~~~~~~*/
	
	SM3_Alg_Init(&context);
	SM3_Alg_Update(&context,data,charlen);
	SM3_Alg_Final(&context,digest);
	
}

#undef ROUND_FUNC_0
#undef ROUND_FUNC_1
#undef ROUND_FUNC_2

#undef SM3_PUT_UINT32
#undef SM3_GET_UINT32