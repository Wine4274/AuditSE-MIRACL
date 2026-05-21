#include "sm2.h"
#include "curve_para.h"
#include "sm3.h"

static unsigned int g_SM2_InitStatus = 0;
static unsigned int g_SM2_InitError = 0;

/****************************************************************
  Function:      SM2_Init
  Description:   Initiate SM2 curve
  Calls:         MIRACL functions
  Called By:     SM2_KeyGeneration,SM2_Sign,SM2_Verify,SM2_SelfCheck
  Input:         null    //system param in sm2_blind_curve.h
  Output:        null
  Return:        0: sucess;
				 1: parameter initialization error;
				 4: the given point G is not a point of order n
  Others:
****************************************************************/
int SM2_Init() 
{
	/*********************/
	miracl *mip;
    epoint *nG;
	/*********************/

	if (g_SM2_InitStatus)
		return 0;

    /* Init configurations of Miracl library */
	mip = mirsys(10000, 16);
	mip->IOBASE = 16;

	Gx = mirvar(0);
	Gy = mirvar(0);
	p = mirvar(0);
	a = mirvar(0);
	b = mirvar(0);
	SM2_N = mirvar(0);
	SM2_G = epoint_init();
	nG = epoint_init();
	g_ZERO = mirvar(0);
	g_ONE = mirvar(1);


    /* Init all params for SM2 algorithm */
    bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_P, p);
	bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_A, a);
	bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_B, b);
	bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_N, SM2_N);
	bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_Gx, Gx);
	bytes_to_big(SM2_CURVE_SIZE, (char *)g_SM2_256_Gy, Gy);

	//projective coordinate
	ecurve_init(a, b, p, MR_PROJECTIVE);

    /* Check the G initialise point is valid */
	if (!epoint_set(Gx, Gy, 0, SM2_G))
		return ERR_ECURVE_INIT;

	ecurve_mult(SM2_N, SM2_G, nG);
	if (!point_at_infinity(nG)) //test if the order of the point is n
		return ERR_ECURVE_INIT;

	epoint_free(nG);

	g_SM2_InitStatus = 0xA5A5;

	return 0;
}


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
int SM2_KeyGen(unsigned char* pk, const unsigned char* sk)
{
	/*********************/
	big bPx, bPy, bd;
	epoint* ecPub;
	/*********************/

    bPx = mirvar(0);
	bPy = mirvar(0);
	bd = mirvar(0);
	ecPub = epoint_init();

    //pk = sk * G
	bytes_to_big(SM2_CURVE_SIZE, (const char*)sk, bd);
	ecurve_mult(bd, SM2_G, ecPub);

	epoint_get(ecPub, bPx, bPy);

    big_to_bytes(SM2_CURVE_SIZE, bPx, (char*)pk, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, bPy, (char*)(pk + 32), TRUE);

    mirkill(bPx); mirkill(bPy); mirkill(bd);
	epoint_free(ecPub);

	return 0;
}

int SM2_Enc(unsigned char* cipher, unsigned char* msg, int msgLen, unsigned char * rnd, unsigned char* pk)
{
	/*********************/
	unsigned char *C1, *C2, *C3;
	big b_k, b_x, b_y;
	epoint *e_S, *e_Pub;
	unsigned char s[SM2_CURVE_SIZE * 2];
	SM3_CTX md;
	int err;
	/*********************/

	b_k = mirvar(0);
	b_x = mirvar(0);
	b_y = mirvar(0);
	e_S = epoint_init();
	e_Pub = epoint_init();

	cipher[0] = 0x04;
	C1 = cipher + 1;
	C3 = C1 + 2 * SM2_CURVE_SIZE;
	C2 = C3 + SM3_HASH_SIZE;


	/* Input k and check pubkey point P */
	bytes_to_big(SM2_CURVE_SIZE, rnd, b_k);
	bytes_to_big(SM2_CURVE_SIZE, pk, b_x);
	bytes_to_big(SM2_CURVE_SIZE, pk + SM2_CURVE_SIZE, b_y);
	if (!epoint_set(b_x, b_y, 0, e_Pub))
    {
        err = ERR_PUBKEY_INIT;
        goto END;
    }

	/* Compute C1 = [k] * G and output to cipher */
	ecurve_mult(b_k, SM2_G, e_S);
	epoint_get(e_S, b_x, b_y);
	C1[0] = 0x04;
	big_to_bytes(SM2_CURVE_SIZE, b_x, C1, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, b_y, C1 + SM2_CURVE_SIZE, TRUE);

	/* Compute S = [k] * Pub */
	ecurve_mult(b_k, e_Pub, e_S);
	epoint_get(e_S, b_x, b_y);
	big_to_bytes(SM2_CURVE_SIZE, b_x, s, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, b_y, s + SM2_CURVE_SIZE, TRUE);

	/* Compute C3 = Hash(x2||m||y2) and output to cipher */
	SM3_Alg_Init(&md);
	SM3_Alg_Update(&md, s, SM2_CURVE_SIZE);
	SM3_Alg_Update(&md, msg, msgLen);
	SM3_Alg_Update(&md, s + SM2_CURVE_SIZE, SM2_CURVE_SIZE);
	SM3_Alg_Final(&md, C3);

	/* Compute C2 = KDF(x2||y2||m) ^ m and output ot cipher */
	SM2_KDF_Xor(C2, s, msg, msgLen);

END:
	mirkill(b_k); mirkill(b_x); mirkill(b_y);
	epoint_free(e_S); epoint_free(e_Pub);

	return 0;
}

int SM2_Dec(unsigned char* msg, unsigned char* cipher, int cLen, unsigned char* sk)
{
	/*********************/
	unsigned char *C1, *C2, *C3;
	big b_d, b_x, b_y;
	epoint *e_S, *e_Tmp;
	unsigned char s[SM2_CURVE_SIZE * 2];
	unsigned char t[SM3_HASH_SIZE];
	SM3_CTX md;
	int i, mlen;
	int err = 0;
	/*********************/

	b_d = mirvar(0);
	b_x = mirvar(0);
	b_y = mirvar(0);
	e_Tmp = epoint_init();
	e_S = epoint_init();

	/* Check cipher's length */
	if (cLen < 2 * SM2_CURVE_SIZE + SM3_HASH_SIZE)
	{
		err = ERR_DATA_LENGTH;
		goto END;
	}

	C1 = cipher + 1;
	C3 = C1 + 2 * SM2_CURVE_SIZE;
	C2 = C3 + SM3_HASH_SIZE;
	mlen = cLen - 2 * SM2_CURVE_SIZE - SM3_HASH_SIZE - 1;

	/* Input point C1 and check its validity */
	bytes_to_big(SM2_CURVE_SIZE, C1, b_x);
	bytes_to_big(SM2_CURVE_SIZE, C1 + SM2_CURVE_SIZE, b_y);
	if (!epoint_set(b_x, b_y, 0, e_Tmp))
	{
		err = ERR_NOT_VALID_POINT;
		goto END;
	}

	/* Computer S = [d] * C1 */
	bytes_to_big(SM2_CURVE_SIZE, (const char*)sk, b_d);
	ecurve_mult(b_d, e_Tmp, e_S);	//S = xi * C1
	epoint_get(e_S, b_x, b_y);
	big_to_bytes(SM2_CURVE_SIZE, b_x, s, TRUE);
	big_to_bytes(SM2_CURVE_SIZE, b_y, s + SM2_CURVE_SIZE, TRUE);

	/* Compute C2 = KDF(x2||y2||m) ^ m and output ot cipher */
	SM2_KDF_Xor(msg, s, C2, cLen - 2 * SM2_CURVE_SIZE - SM3_HASH_SIZE);

	/* Check if C3 = Hash(x2||m||y2) */
	SM3_Alg_Init(&md);
	SM3_Alg_Update(&md, s, SM2_CURVE_SIZE);
	SM3_Alg_Update(&md, msg, mlen);
	SM3_Alg_Update(&md, s + SM2_CURVE_SIZE, SM2_CURVE_SIZE);
	SM3_Alg_Final(&md, t);

	for (i = 0; i < SM3_HASH_SIZE; i++)
	{
		if (C3[i] != t[i])
		{
			err = ERR_INVALID_CIPHER;
			goto END;
		}
	}

END:
	mirkill(b_d); mirkill(b_x); mirkill(b_y);
	epoint_free(e_S); epoint_free(e_Tmp);
	return err;
}

int SM2_KDF_Xor(unsigned char *c, unsigned char *ecS, unsigned char *m, unsigned mLen)
{
    /*********************/
    unsigned char ct[4];
    unsigned char K[SM3_HASH_SIZE];
    SM3_CTX md;
    int i, j, blocks, rem;
    /*********************/

    blocks = (mLen + SM3_HASH_SIZE - 1) / SM3_HASH_SIZE;
    for (i = 1; i <= blocks; i++)
    {
        ct[0] = (i >> 24) & 0xFF;
        ct[1] = (i >> 16) & 0xFF;
        ct[2] = (i >> 8) & 0xFF;
        ct[3] = (i >> 0) & 0xFF;

        SM3_Alg_Init(&md);
        SM3_Alg_Update(&md, ecS, 2 * SM2_CURVE_SIZE);
        SM3_Alg_Update(&md, ct, 4);
        SM3_Alg_Final(&md, K);

        rem = (i == blocks) ? (mLen % SM3_HASH_SIZE) : SM3_HASH_SIZE;
        for (j = 0; j < rem; j++)
        {
            *c++ = *m++ ^ K[j];
        }
    }

	return 0;
}