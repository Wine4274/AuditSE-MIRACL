#include "curve.h"
#include "curve_para.h"
#include "util.h"
#include <string>
#include "aes.h"

big Gx, Gy, p, a, b;

big Curve_N;

epoint *Curve_G;

big g_ONE, g_ZERO;

// 已修复：每个字节强制(char)强转，解决 narrowing 报错
char strEOF[32] = {
	(char)0xff, (char)0xff, (char)0xff, (char)0xfe, (char)0xff, (char)0xff, (char)0xff, (char)0xff,
	(char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff,
	(char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0x00, (char)0x00, (char)0x00, (char)0x00,
	(char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff, (char)0xff};

std::map<int, std::string> T1;
std::map<std::string, std::string> T2;
std::map<int, std::string> T3;
std::map<std::string, std::string> T4;
std::map<std::string, std::string> T5;

int Curve_Init()
{
	static int initialized = 0;
	if (initialized)
		return 0;
	initialized = 1;

	printf("Curve_Init: enter\n");
	fflush(stdout);

	miracl *mip;
	epoint *nG;

	printf("Curve_Init: before mirsys\n");
	fflush(stdout);

	mip = mirsys(1000, 0);

	printf("Curve_Init: after mirsys\n");
	fflush(stdout);

	mip->IOBASE = 16;

	printf("Curve_Init: after IOBASE\n");
	fflush(stdout);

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

	printf("Curve_Init: after mirvar/epoint_init\n");
	fflush(stdout);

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

	printf("Curve_Init: after bytes_to_big\n");
	fflush(stdout);

	ecurve_init(a, b, p, MR_AFFINE);

	printf("Curve_Init: after ecurve_init\n");
	fflush(stdout);

	if (!epoint_set(Gx, Gy, 0, Curve_G))
	{
		printf("Curve_Init: epoint_set failed\n");
		fflush(stdout);
		return ERR_ECURVE_INIT;
	}

	printf("Curve_Init: after epoint_set\n");
	fflush(stdout);

	ecurve_mult(Curve_N, Curve_G, nG);

	printf("Curve_Init: after ecurve_mult\n");
	fflush(stdout);

	if (!point_at_infinity(nG))
	{
		printf("Curve_Init: point_at_infinity check failed\n");
		fflush(stdout);
		return ERR_ECURVE_INIT;
	}

	printf("Curve_Init: success\n");
	fflush(stdout);

	epoint_free(nG);
	return 0;
}

// generate public/private key
void KeyGen(epoint *kP, big k)
{
	ecurve_mult(k, Curve_G, kP);
}

void PointAdd(epoint *kP1, epoint *kP2)
{
	ecurve_add(kP1, kP2);
}

int UPdate(char *stl, epoint *uPK, big osk, int l, char *W, int *DB, int wL, char *sIndex)
{

	char sDB[HASH_LEN + 4];
	char ckey[HASH_LEN];

	char v1[HASH_LEN];
	char v2[HASH_LEN];

	char st1[HASH_LEN];
	char st2[HASH_LEN];

	char Pa1[HASH_LEN];
	char Pv1[HASH_LEN];
	char Pa2[HASH_LEN];
	char Pv2[HASH_LEN];

	char Sv1[HASH_LEN + 4];
	char Sa1[HASH_LEN];

	char sk[HASH_LEN];
	char EI[HASH_LEN];
	char IH[HASH_LEN] = {0};

	char Ia[HASH_LEN];
	char Iv[HASH_LEN];

	char hd[HASH_LEN];

	int i, j;
	int index;
	std::string str;
	std::string strK;
	std::string strV;
	//
	GetKey(ckey, uPK, osk);
	l = l + 1; // setup: i = 0

	if (T1.count(l - 1) > 0)
	{
		str = T1[l - 1];
		str2char(v1, str);
		/* code */
	}
	else
	{
		// 修复：强转(char*)
		strCopy(v1, (char *)strEOF, HASH_LEN);
	}
	randomStr(v2, HASH_LEN);
	index = 0;
	for (i = 0; i < wL; i++)
	{
		// 修复：强转(char*)
		if (!strequal(v1, (char *)strEOF, HASH_LEN))
		{
			F1(st1, W + i * WORD_LEN, WORD_LEN, v1, ckey, 1);
			/* code */
		}
		else
		{
			// 修复：强转(char*)
			strCopy(st1, (char *)strEOF, HASH_LEN);
			h(Pa1, st1, HASH_LEN, 0);
			strK = char2str(Pa1, HASH_LEN);
			// 修复：强转(char*)
			strV = char2str((char *)strEOF, HASH_LEN);
			T2.insert(std::make_pair(strK, strV)); /// st0--U
		}
		h(Pa1, st1, HASH_LEN, 0);
		str = char2str(Pa1, HASH_LEN);
		if (T2.count(str) > 0)
		{
			str2char(Pv1, T2[str]);
		}
		F1(st2, W + i * WORD_LEN, WORD_LEN, v2, ckey, 1);
		h(Sa1, st2, HASH_LEN, 1);
		h2(Sv1, st2, HASH_LEN);
		int2char(sDB, DB[i]);
		strCopy(sDB + 4, st1, HASH_LEN);
		strXor(Sv1, Sv1, sDB, HASH_LEN + 4);
		F1(sk, W + i * WORD_LEN, WORD_LEN, v2, ckey, 2);
		Reset(IH, HASH_LEN);
		for (j = 0; j < DB[i]; j++)
		{
			// sIndex[0] = j;
			// AES_E((unsigned char *)EI, (unsigned char *)sIndex , (unsigned char *)sk, HASH_LEN); //for text, each index is the same
			AES_E((unsigned char *)EI, (unsigned char *)sIndex + index, (unsigned char *)sk, HASH_LEN);
			addHash(IH, IH, EI, HASH_LEN);
			h34(Ia, st2, HASH_LEN, j, 3);
			h34(Iv, st2, HASH_LEN, j, 4);
			strXor(Iv, Iv, EI, HASH_LEN);
			index = index + HASH_LEN;
			// insert(Ia, Iv)
			strK = char2str(Ia, HASH_LEN);
			strV = char2str(Iv, HASH_LEN);
			T5.insert(std::make_pair(strK, strV));
		}
		strCopy(hd, IH, HASH_LEN);
		h(Pa2, st2, HASH_LEN, 0);
		hkey(Pv2, hd, Pv1, HASH_LEN, st2, HASH_LEN);
		/// insert (Pa, Pv)
		strK = char2str(Pa2, HASH_LEN);
		strV = char2str(Pv2, HASH_LEN);
		T2.insert(std::make_pair(strK, strV));
		/// insert (Sa, Sv)
		strK = char2str(Sa1, HASH_LEN);
		strV = char2str(Sv1, HASH_LEN + 4);
		T5.insert(std::make_pair(strK, strV));
	}
	str = char2str(v2, HASH_LEN);
	// insert(l, version)
	T1.insert(std::make_pair(l, str));
	strCopy(stl, v2, HASH_LEN);

	return l;
}

void Trapdoor(char *trapdoor, epoint *oPK, big usk, int l, char *keyword, int wordLen)
{
	std::string str;
	char v1[HASH_LEN];
	char ckey[HASH_LEN];
	//
	GetKey(ckey, oPK, usk);
	if (T1.count(l) > 0)
	{
		str2char(v1, T1[l]);
	}
	else
	{
		printf("version error!\n");
		return;
	}
	F1(trapdoor, keyword, wordLen, v1, ckey, 1);
	str = char2str(trapdoor, HASH_LEN);
	T3.insert(std::make_pair(l, str));
}

int Search(char *result, int &resultLen, int *aRlen, char *ast, int &astLen, char *Trapdoor)
{
	char IH[HASH_LEN] = {0};
	char st2[HASH_LEN];
	char u[HASH_LEN];
	char Pv2[HASH_LEN];
	char Pv2T[HASH_LEN];
	char Pv1[HASH_LEN];

	char Sa[HASH_LEN];
	char Sv[HASH_LEN + 4];
	char tmp1[HASH_LEN + 4];

	char sDB[4];
	int iDB;
	char st1[HASH_LEN];

	char Ia[HASH_LEN];
	char Iv[HASH_LEN + 4];

	char EI[HASH_LEN];
	char hd[HASH_LEN];

	int i;
	int index = -1;
	int version = -1;
	std::string strK;

	strCopy(st2, Trapdoor, HASH_LEN);
	h(u, st2, HASH_LEN, 0);
	strK = char2str(u, HASH_LEN);
	if (T2.count(strK) > 0)
	{
		str2char(Pv2, T2[strK]);
		index = 0;
		version = 0;
		astLen = 0;
		// 修复：强转(char*)
		while (!strequal(st2, (char *)strEOF, HASH_LEN))
		{
			h(Sa, st2, HASH_LEN, 1);
			strK = char2str(Sa, HASH_LEN);
			// get method
			str2char(Sv, T5[strK]);
			h2(tmp1, st2, HASH_LEN);
			strXor(tmp1, Sv, tmp1, HASH_LEN + 4);
			strCopy(sDB, tmp1, 4);
			strCopy(st1, tmp1 + 4, HASH_LEN);
			iDB = char2int(sDB, 4);
			Reset(IH, HASH_LEN);
			for (i = 0; i < iDB; i++)
			{
				h34(Ia, st2, HASH_LEN, i, 3);
				strK = char2str(Ia, HASH_LEN);
				// get method
				str2char(EI, T5[strK]);
				h34(Iv, st2, HASH_LEN, i, 4);
				strXor(EI, Iv, EI, HASH_LEN);
				addHash(IH, IH, EI, HASH_LEN);
				// record the returned result
				strCopy(result + index, EI, HASH_LEN);
				index = index + HASH_LEN;
			}
			strCopy(hd, IH, HASH_LEN);
			h(u, st1, HASH_LEN, 0);
			strK = char2str(u, HASH_LEN);
			str2char(Pv1, T2[strK]);
			hkey(Pv2T, hd, Pv1, HASH_LEN, st2, HASH_LEN);
			if (!strequal(Pv2, Pv2T, HASH_LEN))
			{
				printf("Recover error!\n");
				return -1;
			}
			aRlen[version] = iDB;
			strCopy(ast + astLen * HASH_LEN, st2, HASH_LEN); // st_l||st_{l-1}||......||st_{1}
			strCopy(st2, st1, HASH_LEN);
			strCopy(Pv2, Pv1, HASH_LEN);
			version++;
			astLen++;
		}
	}
	resultLen = index;
	return version;
}

bool Verify(char *result, int resultLen, int *aRlen, char *ast, int astLen)
{
	int i;
	int index;

	char IH[HASH_LEN] = {0};
	char hd[HASH_LEN];
	char tmp[HASH_LEN];
	char st[HASH_LEN];
	char Pv1[HASH_LEN];
	char Pv2[HASH_LEN];
	char Pv2T[HASH_LEN];

	index = resultLen;
	std::string str;

	// 修复：强转(char*)
	strCopy(Pv1, (char *)strEOF, HASH_LEN);
	strCopy(st, ast + (astLen - 1) * HASH_LEN, HASH_LEN); // st_1
	LMHash(IH, result + index - aRlen[astLen - 1] * HASH_LEN, aRlen[astLen - 1] * HASH_LEN);
	strCopy(hd, IH, HASH_LEN);
	hkey(Pv2, hd, Pv1, HASH_LEN, st, HASH_LEN);
	index = resultLen - aRlen[astLen - 1] * HASH_LEN;

	for (i = astLen - 2; i >= 0; i--)
	{
		strCopy(Pv1, Pv2, HASH_LEN);
		strCopy(st, ast + (i)*HASH_LEN, HASH_LEN); // st_2,3,4,....,
		LMHash(IH, result + index - aRlen[i] * HASH_LEN, aRlen[i] * HASH_LEN);
		strCopy(hd, IH, HASH_LEN);
		hkey(Pv2, hd, Pv1, HASH_LEN, st, HASH_LEN);
		index = index - aRlen[i] * HASH_LEN;
	}

	strCopy(st, ast, HASH_LEN); // st_l
	h(tmp, st, HASH_LEN, 0);
	str = char2str(tmp, HASH_LEN);
	if (T2.count(str) > 0)
	{
		str2char(Pv2T, T2[str]);
		/* code */
	}
	else
	{
		return false;
	}
	if (strequal(Pv2, Pv2T, HASH_LEN))
	{
		return true;
	}
	return false;
}

void Decryption(char *Message, int &outputlen, epoint *oPK, big usk, char *result, int resultLen, int *aRlen, char *aVer, int averLen, char *keyword, int wordLen)
{
	char tmp[HASH_LEN];
	char ckey[HASH_LEN];
	char sk[HASH_LEN];
	char strV[HASH_LEN];

	int i, j;
	int index;
	//
	GetKey(ckey, oPK, usk);
	index = 0;
	for (i = 0; i < averLen; i++) // v_l, v_{l-1}, ...
	{
		strCopy(strV, aVer + (averLen - i - 1) * HASH_LEN, HASH_LEN);
		F1(sk, keyword, wordLen, strV, ckey, 2);
		for (j = 0; j < aRlen[i]; j++)
		{
			strCopy(tmp, result + index + j * HASH_LEN, HASH_LEN); // R_{v_1}||R_{v_2}
			AES_D((unsigned char *)(Message + index + j * HASH_LEN), (unsigned char *)tmp, (unsigned char *)sk, HASH_LEN);
			/* code */
		}
		index = index + aRlen[i] * HASH_LEN;
	}
	outputlen = index;
}

void GetKey(char *ckey, epoint *PK, big sk)
{
	epoint *keyPoint;
	big x, y;
	char tmp2[HASH_LEN * 2];

	keyPoint = epoint_init();
	x = mirvar(0);
	y = mirvar(0);
	ecurve_mult(sk, PK, keyPoint);
	epoint_get(keyPoint, x, y);
	big_to_bytes(HASH_LEN, x, tmp2, TRUE);
	big_to_bytes(HASH_LEN, y, tmp2 + HASH_LEN, TRUE);
	gh(ckey, tmp2, HASH_LEN * 2);
	mirkill(x);
	mirkill(y);
	epoint_free(keyPoint);
}

void T1insert()
{
	std::string strK;
	int i;
	char key1[32] = {
		0x10, 0x00, 0x10, 0x20, 0x30, 0x10, 0x20, 0x30, 0x40, 0x00, 0x00, 0x00, 0x00, 0x40, 0x50, 0x60,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x20, 0x10};
	for (i = 0; i < 32; i++)
	{
		key1[0] = i;
		strK = char2str(key1, HASH_LEN);
		T1.insert(std::make_pair(i, strK));
		/* code */
	}
}

void T1get()
{
	int i;
	std::string str;
	char v1[HASH_LEN];
	for (i = 0; i < 32; i++)
	{
		if (T1.count(i) > 0)
		{
			str = T1[i];
			str2char(v1, str);
			strPrint(v1, HASH_LEN);
		}
	}
}

/*
 * Serialize a MIRACL big integer to exactly 32 bytes.
 *
 * This helper is deliberately tiny and keeps the old interface style used by
 * the rest of the project. The TRUE flag asks MIRACL to left-pad with zeros so
 * every scalar or coordinate has a fixed HASH_LEN-byte representation.
 */
void BigToBytes32(big x, char out[HASH_LEN])
{
	big_to_bytes(HASH_LEN, x, out, TRUE);
}

/*
 * Parse exactly 32 bytes into a MIRACL big integer.
 *
 * MIRACL interprets the byte string as big-endian. The input is const from the
 * caller's point of view; the cast is required only because the legacy MIRACL
 * API accepts a non-const char pointer in this codebase.
 */
void Bytes32ToBig(const char in[HASH_LEN], big x)
{
	bytes_to_big(HASH_LEN, (char *)in, x);
}

/*
 * ECC scalar multiplication on an arbitrary group element.
 *
 * Computes Q = k * P using MIRACL's ecurve_mult(). A temporary point is used so
 * callers may safely pass Q and P that alias in future experiments without
 * depending on MIRACL's in-place behavior.
 */
void EC_PointMul(epoint *Q, epoint *P, big k)
{
	if (Q == NULL || P == NULL || k == NULL)
	{
		return;
	}

	epoint *tmp = epoint_init();
	epoint_copy(P, tmp);
	ecurve_mult(k, tmp, Q);
	epoint_free(tmp);
}

/*
 * ECC base-point scalar multiplication.
 *
 * Computes Q = k * G, where G is the global base point loaded by Curve_Init().
 * This is the standard operation used for public-key generation.
 */
void EC_BaseMul(epoint *Q, big k)
{
	if (Q == NULL || k == NULL || Curve_G == NULL)
	{
		return;
	}

	ecurve_mult(k, Curve_G, Q);
}

/*
 * Scalar-field multiplication.
 *
 * Computes r = a1 * a2 mod Curve_N. The result is a scalar, not a curve point.
 * MIRACL's divide() leaves the remainder in its first argument, so tmp becomes
 * the modular product after divide(tmp, Curve_N, q).
 */
void EC_ScalarMulMod(big r, big a1, big a2)
{
	if (r == NULL || a1 == NULL || a2 == NULL || Curve_N == NULL)
	{
		return;
	}

	big tmp = mirvar(0);
	big q = mirvar(0);

	multiply(a1, a2, tmp);
	divide(tmp, Curve_N, q);
	copy(tmp, r);

	mirkill(tmp);
	mirkill(q);
}

/*
 * Hash a curve point into the scalar field.
 *
 * The point is converted to affine coordinates, encoded as x || y, hashed with
 * SHA-256, and reduced modulo the curve order. A zero output is mapped to one
 * so callers can safely use the result as a scalar multiplier.
 */
void Hash_Point_To_Scalar(big out, epoint *P)
{
	if (out == NULL)
	{
		return;
	}
	if (P == NULL || point_at_infinity(P))
	{
		zero(out);
		return;
	}

	big x = mirvar(0);
	big y = mirvar(0);
	big q = mirvar(0);
	char buf[HASH_LEN * 2];
	char digest[HASH_LEN];

	epoint_get(P, x, y);
	big_to_bytes(HASH_LEN, x, buf, TRUE);
	big_to_bytes(HASH_LEN, y, buf + HASH_LEN, TRUE);

	gh(digest, buf, HASH_LEN * 2);
	bytes_to_big(HASH_LEN, digest, out);
	divide(out, Curve_N, q);

	if (mr_compare(out, g_ZERO) == 0)
	{
		copy(g_ONE, out);
	}

	mirkill(x);
	mirkill(y);
	mirkill(q);
}

/*
 * Hash a scalar into the scalar field.
 *
 * The input scalar is serialized to exactly 32 bytes, hashed with SHA-256, and
 * reduced modulo Curve_N. A zero result is mapped to one for use as a valid
 * scalar multiplier.
 */
void Hash_Scalar_To_Scalar(big out, big in)
{
	if (out == NULL)
	{
		return;
	}
	if (in == NULL)
	{
		zero(out);
		return;
	}

	big q = mirvar(0);
	char buf[HASH_LEN];
	char digest[HASH_LEN];

	big_to_bytes(HASH_LEN, in, buf, TRUE);
	gh(digest, buf, HASH_LEN);
	bytes_to_big(HASH_LEN, digest, out);
	divide(out, Curve_N, q);

	if (mr_compare(out, g_ZERO) == 0)
	{
		copy(g_ONE, out);
	}

	mirkill(q);
}

/*
 * Deterministically map a scalar to a curve point.
 *
 * The construction is h = Hash_Scalar_To_Scalar(in), out = h * G. This is a
 * practical hash-to-group style helper for experiments; it is deterministic
 * and keeps all output points in the subgroup generated by Curve_G.
 */
void Hash_Scalar_To_Point(epoint *out, big in)
{
	if (out == NULL || in == NULL)
	{
		return;
	}

	big h = mirvar(0);
	Hash_Scalar_To_Scalar(h, in);
	ecurve_mult(h, Curve_G, out);
	mirkill(h);
}

/*
 * Deterministically map an arbitrary byte string to a curve point.
 *
 * The message is hashed with SHA-256, the digest is reduced modulo Curve_N, a
 * zero scalar is mapped to one, and the final point is h * G. This keeps the
 * API simple and is enough for protocol experiments that need a stable
 * byte-string-to-group mapping.
 */
void Hash_Bytes_To_Point(epoint *out, const char *msg, int len)
{
	if (out == NULL || msg == NULL || len < 0)
	{
		return;
	}

	big h = mirvar(0);
	big q = mirvar(0);
	char digest[HASH_LEN];

	gh(digest, (char *)msg, len);
	bytes_to_big(HASH_LEN, digest, h);
	divide(h, Curve_N, q);

	if (mr_compare(h, g_ZERO) == 0)
	{
		copy(g_ONE, h);
	}

	ecurve_mult(h, Curve_G, out);

	mirkill(h);
	mirkill(q);
}
