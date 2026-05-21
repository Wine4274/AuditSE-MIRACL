#ifndef _HEADER_SM2_H_
#define _HEADER_SM2_H_

#ifdef __cplusplus
extern "C"
{
#include "../miracl.h"
}
#else
#include "miracl.h"
#endif

#ifdef CURVE80
#define CURVE_SIZE 20
#else
#define CURVE_SIZE 32
#endif

#define HASH_LEN 32
#define ERR_ECURVE_INIT 0xFFFFFF01

#ifdef __cplusplus
extern "C"
{
#endif

	extern big Curve_N;
	extern epoint *Curve_G;
	extern big g_ONE, g_ZERO;

	typedef struct
	{
		big d;
		big x;
		epoint *R;
		epoint *PK;
	} UserKey;

	typedef struct
	{
		epoint *R;
		unsigned char *v;
		int len;
	} CT;

	void bigPrint(big msk);
	void pointPrint(epoint *P);

	int Curve_Init(void);
	int Curve_Setup(epoint *P0, big msk);
	int Curve_KeyGen(UserKey *key, big msk, char *ID, int idLen);
	int Curve_Enc(CT *ct, epoint *P0, UserKey *Ekey, epoint *rPK, epoint *rR, char *sID, char *rID, int idLen, char *message, int mLen);
	int Dec(CT *ct, epoint *P0, UserKey *UKey, epoint *sPK, epoint *sR, char *rID, char *sID, int idLen, char *plaintext);

#ifdef __cplusplus
}
#endif

#endif