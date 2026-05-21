#define CURVE80
#include <stdio.h>
#include "curve.h"
#include "curve_para.h"

static big Gx, Gy, p, a, b;

big Curve_N;
epoint *Curve_G;
big g_ONE, g_ZERO;

void bigPrint(big msk)
{
	int i;
	unsigned char s[CURVE_SIZE];
	big_to_bytes(CURVE_SIZE, msk, (char *)s, TRUE);
	for (i = 0; i < CURVE_SIZE; i++)
	{
		printf("%02X", (unsigned char)s[i]);
	}
	printf("\n");
}

void pointPrint(epoint *P)
{
	big bPx, bPy;
	bPx = mirvar(0);
	bPy = mirvar(0);
	epoint_get(P, bPx, bPy);
	bigPrint(bPx);
	bigPrint(bPy);

	mirkill(bPx);
	mirkill(bPy);
}

static void add_char_to_hash(sha256 *SH, const char *string, int mLen)
{
	int i;
	for (i = 0; i < mLen; i++)
	{
		shs256_process(SH, string[i]);
	}
}

static void add_big_to_hash(sha256 *SH, big x)
{
	unsigned char s[CURVE_SIZE];
	big_to_bytes(CURVE_SIZE, x, (char *)s, TRUE);
	add_char_to_hash(SH, (const char *)s, CURVE_SIZE);
}

static void add_point_to_hash(sha256 *SH, epoint *Point)
{
	big bPx, bPy;
	bPx = mirvar(0);
	bPy = mirvar(0);
	epoint_get(Point, bPx, bPy);
	add_big_to_hash(SH, bPx);
	add_big_to_hash(SH, bPy);
	mirkill(bPx);
	mirkill(bPy);
}

static void Xor(const unsigned char *sourceA, const unsigned char *sourceB, unsigned char *sourceR, int length)
{
	int i;
	for (i = 0; i < length; i++)
	{
		sourceR[i] = sourceA[i] ^ sourceB[i];
	}
}

static void print_bytes(const unsigned char *source, int length)
{
	int i;
	for (i = 0; i < length; i++)
	{
		printf("%02X", source[i]);
	}
	printf("\n");
}

int Curve_Init(void)
{
	miracl *mip;
	epoint *nG;

	mip = mirsys(100, 0);
	mip->IOBASE = 16;

	Gx = mirvar(0);
	Gy = mirvar(0);
	p = mirvar(0);
	a = mirvar(0);
	b = mirvar(0);
	Curve_N = mirvar(0);
	Curve_G = epoint_init();
	nG = epoint_init();
	g_ZERO = mirvar(0);
	g_ONE = mirvar(1);

	if (CURVE_SIZE == 32)
	{
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_P, p);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_A, a);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_B, b);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_N, Curve_N);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_Gx, Gx);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_256_Gy, Gy);
	}
	else
	{
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_160_P, p);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_160_A, a);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_160_B, b);
		bytes_to_big(CURVE_SIZE + 1, (char *)g_Curve_160_N, Curve_N);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_160_Gx, Gx);
		bytes_to_big(CURVE_SIZE, (char *)g_Curve_160_Gy, Gy);
	}

	ecurve_init(a, b, p, MR_PROJECTIVE);

	if (!epoint_set(Gx, Gy, 0, Curve_G))
	{
		epoint_free(nG);
		return ERR_ECURVE_INIT;
	}

	ecurve_mult(Curve_N, Curve_G, nG);
	if (!point_at_infinity(nG))
	{
		epoint_free(nG);
		return ERR_ECURVE_INIT;
	}

	epoint_free(nG);
	return 0;
}

int Curve_Setup(epoint *P0, big msk)
{
	ecurve_mult(msk, Curve_G, P0);
	return 0;
}

int Curve_KeyGen(UserKey *key, big msk, char *ID, int idLen)
{
	big r, tmp;
	sha256 SH;
	char s[HASH_LEN];

	r = mirvar(0);
	tmp = mirvar(0);

	bigrand(Curve_N, r);
	ecurve_mult(r, Curve_G, key->R);

	shs256_init(&SH);
	add_char_to_hash(&SH, ID, idLen);
	add_point_to_hash(&SH, key->R);
	shs256_hash(&SH, s);

	bytes_to_big(CURVE_SIZE, (const char *)s, tmp);
	multiply(tmp, msk, tmp);
	add(tmp, r, key->d);
	divide(key->d, Curve_N, Curve_N);

	bigrand(Curve_N, key->x);
	ecurve_mult(key->x, Curve_G, key->PK);

	mirkill(r);
	mirkill(tmp);
	return 0;
}

int Curve_Enc(CT *ct, epoint *P0, UserKey *Ekey, epoint *rPK, epoint *rR, char *sID, char *rID, int idLen, char *message, int mLen)
{
	big u, tmp, tmp1;
	epoint *Ptmp;
	epoint *KS, *KR;
	sha256 SH;
	char s[HASH_LEN];
	unsigned char lc[HASH_LEN], rc[HASH_LEN];

	u = mirvar(0);
	tmp = mirvar(0);
	tmp1 = mirvar(0);
	Ptmp = epoint_init();
	KR = epoint_init();
	KS = epoint_init();

	bigrand(Curve_N, u);
	ecurve_mult(u, Curve_G, ct->R);

	shs256_init(&SH);
	add_char_to_hash(&SH, rID, idLen);
	add_point_to_hash(&SH, rR);
	shs256_hash(&SH, s);

	bytes_to_big(CURVE_SIZE, (const char *)s, tmp);
	divide(tmp, Curve_N, Curve_N);
	ecurve_mult(tmp, P0, Ptmp);
	ecurve_add(rR, Ptmp);
	ecurve_mult(u, Ptmp, KR);

	shs256_init(&SH);
	add_char_to_hash(&SH, sID, idLen);
	add_point_to_hash(&SH, P0);
	add_point_to_hash(&SH, Ekey->PK);
	add_point_to_hash(&SH, Ekey->R);
	shs256_hash(&SH, s);

	bytes_to_big(CURVE_SIZE, (const char *)s, tmp);
	multiply(tmp, Ekey->x, tmp1);
	add(tmp1, Ekey->d, tmp);
	divide(tmp, Curve_N, Curve_N);
	ecurve_mult(tmp, rPK, KS);

	shs256_init(&SH);
	add_point_to_hash(&SH, KR);
	shs256_hash(&SH, (char *)lc);

	shs256_init(&SH);
	add_point_to_hash(&SH, KS);
	shs256_hash(&SH, (char *)rc);

	Xor((const unsigned char *)message, lc, ct->v, mLen);
	Xor(ct->v, rc, ct->v, mLen);

	ct->len = mLen;

	mirkill(u);
	mirkill(tmp);
	mirkill(tmp1);
	epoint_free(KS);
	epoint_free(KR);
	epoint_free(Ptmp);
	return 0;
}

int Dec(CT *ct, epoint *P0, UserKey *UKey, epoint *sPK, epoint *sR, char *rID, char *sID, int idLen, char *plaintext)
{
	big tmp;
	epoint *KR, *KS, *Ptmp1, *Ptmp2;
	sha256 SH;
	char s[HASH_LEN];
	unsigned char lc[HASH_LEN], rc[HASH_LEN];

	(void)rID;

	tmp = mirvar(0);
	KR = epoint_init();
	KS = epoint_init();
	Ptmp1 = epoint_init();
	Ptmp2 = epoint_init();

	ecurve_mult(UKey->d, ct->R, KR);

	shs256_init(&SH);
	add_char_to_hash(&SH, sID, idLen);
	add_point_to_hash(&SH, sR);
	shs256_hash(&SH, s);

	bytes_to_big(CURVE_SIZE, (const char *)s, tmp);
	divide(tmp, Curve_N, Curve_N);
	ecurve_mult(tmp, P0, Ptmp1);

	shs256_init(&SH);
	add_char_to_hash(&SH, sID, idLen);
	add_point_to_hash(&SH, P0);
	add_point_to_hash(&SH, sPK);
	add_point_to_hash(&SH, sR);
	shs256_hash(&SH, s);

	bytes_to_big(CURVE_SIZE, (const char *)s, tmp);
	divide(tmp, Curve_N, Curve_N);
	ecurve_mult(tmp, sPK, Ptmp2);

	ecurve_add(sR, Ptmp1);
	ecurve_add(Ptmp2, Ptmp1);
	ecurve_mult(UKey->x, Ptmp1, KS);

	shs256_init(&SH);
	add_point_to_hash(&SH, KR);
	shs256_hash(&SH, (char *)lc);

	shs256_init(&SH);
	add_point_to_hash(&SH, KS);
	shs256_hash(&SH, (char *)rc);

	Xor(ct->v, lc, lc, ct->len);
	Xor(lc, rc, (unsigned char *)plaintext, ct->len);

	mirkill(tmp);
	epoint_free(KS);
	epoint_free(KR);
	epoint_free(Ptmp1);
	epoint_free(Ptmp2);
	return 0;
}