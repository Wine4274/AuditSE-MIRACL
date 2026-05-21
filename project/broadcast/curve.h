#ifndef _HEADER_H_
#define _HEADER_H_

#ifdef __cplusplus
extern "C" {
#include "../miracl.h"
}
#else
#include "miracl.h"
#endif

#define CURVE_SIZE 32

#ifdef SM2
#define CURVE_TYPE 1
#else
#define CURVE_TYPE 2
#endif

#define HASH_LEN  32
#define PKLEN 32
#define Co_Len PKLEN+1

#define ERR_ECURVE_INIT           0xFFFFFF01

#ifdef  __cplusplus
extern "C" {
#endif


// static big Gx, Gy, p, a, b;

// big Curve_N;

// epoint *Curve_G;

// big g_ONE, g_ZERO;



int Curve_Init();

///int type
void copyChar(char *sourceA, char *sourceR, int length);
void copyString(unsigned char *sourceR, unsigned char *sourceA, int length);
//void printStr(unsigned char *sourceR, int length);
void print(char *source, int length);

/// big type f(x)
void bigFunc(big result, big x, big *cof, int length, big mod);
void bigaMulArr(big *output, big *inputA, big a, int length, big mod);
void bigAAddA(big *output, big *inputA, big *inputB, int length, big mod);
void bigCof(big *cof, big *a, int length, big mod);

void test();
void bigPrint(big a);
void bigArrPrint(big *a, int length);
void testaMulArr();
void testArrAddArr();

#ifdef  __cplusplus
}
#endif

#endif