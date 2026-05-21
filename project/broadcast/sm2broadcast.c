#include <Windows.h>
#include "sm2broadcast.h"
#include "sm2.h"
#include "sm3.h"
#include "curve.h"

int SM2_Broadcast_Init()
{
	return SM2_Init();
}
int SM2_Broadcast_KeyGen(unsigned char* pk, const unsigned char* sk)
{
	return SM2_KeyGen(pk, sk);
}

int SM2_Broadcast_Enc(unsigned char* cipher, big *bCofArr, epoint *Pub, unsigned char* msg, int msgLen, unsigned char * rnd, unsigned char* pk, int pkLen)
{
	int i;
	big b_x, b_y, b_r;
	unsigned char pks[SM2_CURVE_SIZE * 2];
	unsigned char ts[SM2_CURVE_SIZE*2];
	unsigned char hash[HASH_LEN];
	big baArr[Co_Len];
	epoint *e_S, *e_Pub;
	SM3_CTX md;
	/////////////////////////////////////////////////////////
	b_x = mirvar(0);
	b_y = mirvar(0);
	b_r = mirvar(0);
	e_S = epoint_init();
	e_Pub = epoint_init();
	bigrand(SM2_N, b_r);//r
	ecurve_mult(b_r, SM2_G, Pub);//C_0 = kP

	for (i = 0; i < pkLen; i++)
	{
		baArr[i] = mirvar(0);
		/* code */
	}
	for ( i = 0; i < pkLen; i++)
	{
		copyString(pks, pk+SM2_CURVE_SIZE * 2 * i, SM2_CURVE_SIZE * 2 );
		bytes_to_big(SM2_CURVE_SIZE, pks, b_x);
		bytes_to_big(SM2_CURVE_SIZE, pks + SM2_CURVE_SIZE, b_y);
		if (!epoint_set(b_x, b_y, 0, e_Pub))
		{
			printf("err\n");
		}
		ecurve_mult(b_r, e_Pub, e_S);//kP
		epoint_get(e_S, b_x, b_y);
		big_to_bytes(SM2_CURVE_SIZE, b_x, ts, TRUE);
		big_to_bytes(SM2_CURVE_SIZE, b_y, ts + SM2_CURVE_SIZE, TRUE);
		SM3_Alg_Init(&md);
		SM3_Alg_Update(&md, ts, SM2_CURVE_SIZE*2);
		SM3_Alg_Final(&md, hash);
		bytes_to_big(HASH_LEN, hash, baArr[i]);
		divide(baArr[i], SM2_N, SM2_N);
		//bigPrint(baArr[i]);
	}
	///w_0, w_1.., w_m
	bigCof(bCofArr, baArr, pkLen, SM2_N);
	//+r
	add(bCofArr[0], b_r, bCofArr[0]);
	if (bCofArr[0] > SM2_N )
	{
		subtract(bCofArr[0], SM2_N, bCofArr[0]);
		/* code */
	}
	ecurve_mult(b_r, SM2_G, e_Pub);//rPK
	epoint_get(e_Pub, b_x, b_y);
	big_to_bytes(SM2_CURVE_SIZE, b_x, pks, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, b_y, pks + SM2_CURVE_SIZE, TRUE);
	SM2_Enc(cipher, msg, msgLen, rnd, pks);
	///////////////////////////////
	mirkill(b_x);
	mirkill(b_y);
	epoint_free(e_S); epoint_free(e_Pub);
	for (i = 0; i < pkLen; i++)
	{
		mirkill(baArr[i]);
		/* code */
	}
	return 0;
}

int SM2_Broadcast_Dec(unsigned char* msg, unsigned char* cipher, int cLen, big *bCofArr, int cofLength, epoint *Pub, unsigned char* sk)
{
	/*********************/
	big b_d, b_x, b_y, b_s;
	epoint *e_Tmp;
	unsigned char s[SM2_CURVE_SIZE * 2];
	unsigned char hash[HASH_LEN];
	SM3_CTX md;
	int err = 0;
	/*********************/
	b_d = mirvar(0);
	b_x = mirvar(0);
	b_y = mirvar(0);
	b_s = mirvar(0);
	e_Tmp = epoint_init();

	bytes_to_big(SM2_CURVE_SIZE, (const char*)sk, b_s);
	ecurve_mult(b_s, Pub, e_Tmp);//
	epoint_get(e_Tmp, b_x, b_y);
	big_to_bytes(SM2_CURVE_SIZE, b_x, s, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, b_y, s + SM2_CURVE_SIZE, TRUE);
	SM3_Alg_Init(&md);
	SM3_Alg_Update(&md, s, SM2_CURVE_SIZE*2);
	SM3_Alg_Final(&md, hash);
	bytes_to_big(HASH_LEN, hash, b_x);
	divide(b_x, SM2_N, SM2_N);
	bigFunc(b_d, b_x, bCofArr, cofLength, SM2_N);
	if(cofLength%2 == 0)
	{
		subtract(SM2_N, b_d, b_d);
	}
	big_to_bytes(SM2_CURVE_SIZE, b_d, hash, TRUE);
	SM2_Dec(msg, cipher, cLen, hash);
	mirkill(b_x);
	mirkill(b_d);
    epoint_free(e_Tmp);
	return 0;

}


int SM2_test()
{
	LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 10000;
	time_t seed;

	int i;
	unsigned char rnd[SM2_CURVE_SIZE];
	big b_k;
	epoint *Pub;
	char s_rnd[] = "34914C20251A59A2C311102944C600430A02285A0433144228142A1848004C14";
	SM2_Broadcast_Init();
	Pub = epoint_init();
	b_k = mirvar(0);
	time(&seed);
	irand((long)seed);
	srand( (unsigned)time(NULL));

	QueryPerformanceFrequency(&freq); 


	cinstr(b_k, s_rnd);
	big_to_bytes(SM2_CURVE_SIZE, b_k, rnd, TRUE);

	exe_time = 0;
	for (i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		ecurve_mult(b_k, SM2_G, Pub);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
		/* code */
	}
    printf("The performance of SM = %lf ms \n" ,exe_time/counter);

}

int Ttest(int pklen)
{
	LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 10000;
	time_t seed;
	/////////////////////////
	int err = 1;
	int i, clen, cofLength;
	unsigned char* c, * m, *pk, *sk;
	unsigned char rnd[SM2_CURVE_SIZE];
	big b_d[PKLEN], b_k, bCofArr[Co_Len];
	epoint *Pub;

	const char* message = "encryption standard";//the message to be signed
	int len = strlen(message);//the length of message
	char s_rnd[] = "34914C20251A59A2C311102944C600430A02285A0433144228142A1848004C14";
	SM2_Broadcast_Init();
	time(&seed);
	irand((long)seed);
	srand( (unsigned)time(NULL));

	QueryPerformanceFrequency(&freq); 

	cofLength = pklen+1;
	clen = len + SM2_CURVE_SIZE * 2 + SM3_HASH_SIZE + 1;
	sk = (unsigned char*)malloc(sizeof(unsigned char) * (SM2_CURVE_SIZE *pklen));
	pk = (unsigned char*)malloc(sizeof(unsigned char) * (SM2_CURVE_SIZE * 2*pklen));
	c = (unsigned char*)malloc(sizeof(unsigned char) * (clen));
	m = (unsigned char*)malloc(sizeof(unsigned char) * len);

	for (i = 0; i < cofLength; i++)
	{
		bCofArr[i] = mirvar(0);
		/* code */
	}
	for ( i = 0; i < pklen; i++)
	{
		b_d[i] = mirvar(0);
		/* code */
	}
	Pub = epoint_init();
	b_k = mirvar(0);

	cinstr(b_k, s_rnd);
	big_to_bytes(SM2_CURVE_SIZE, b_k, rnd, TRUE);
	
	exe_time = 0;
	for ( i = 0; i < pklen; i++)
	{
		bigrand(SM2_N, b_d[i]);
		big_to_bytes(SM2_CURVE_SIZE, b_d[i], sk+i*SM2_CURVE_SIZE, TRUE);
		QueryPerformanceCounter(&start_t); 
		SM2_Broadcast_KeyGen(pk+i*SM2_CURVE_SIZE * 2, sk+i*SM2_CURVE_SIZE);
		QueryPerformanceCounter(&stop_t); 
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
		/* code */
	}
	printf("The performance of Keygen = %lf ms \n" ,exe_time);

	exe_time = 0;
	for (i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		SM2_Broadcast_Enc(c, bCofArr, Pub, message, len, rnd, pk, pklen);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
		/* code */
	}
	printf("The performance of Enc = %lf ms \n" ,exe_time/counter);

	printf("Ciphertext:\n");
	print(c, clen);

	exe_time = 0;
	for (i = 0; i < counter*10; i++)
	{
		QueryPerformanceCounter(&start_t); 
		SM2_Broadcast_Dec(m, c, clen, bCofArr, cofLength, Pub, sk);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
		/* code */
	}
	printf("The performance of Dec = %lf ms \n" ,exe_time/(counter*10));
	printf("Plaintext:\n");
	for (int i = 0; i < len; i++) {
		printf("%c", m[i]);
	}
	printf("\n");

END:
	for (i = 0; i < cofLength; i++)
	{
		mirkill(bCofArr[i]);
		/* code */
	}
	for ( i = 0; i < pklen; i++)
	{
		mirkill(b_d[i]);
		/* code */
	}

	epoint_free(Pub);
	mirkill(b_k);
	return err;
}