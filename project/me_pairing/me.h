#ifndef __HEADER_ME_H__
#define __HEADER_ME_H__

#define MR_PAIRING_SSP 
#define Security 128

#include <ctime>
#include "pairing_1.h"

#ifdef MR_CPP
#include "miracl.h"
#else
extern "C"                    
{
    #include "miracl.h"
}
#endif

#define HASHLEN 32


#ifdef __cplusplus //|| defined(c_plusplus)
extern "C"{
#endif

typedef struct {
Big r;
Big s;
} MSK;

typedef struct {
G1 P;
G1 P0;
} MPK;

typedef struct {
G1 ek1;
Big ek2;
G1 PK;
} EK;

typedef struct {
G1 dk1;
G1 dk2;
Big dk3;
G1 PK;
} RK;

typedef struct {
G1 T;
G1 U;
char* v;
} CT;
/*
Setup:
*/
 void Setup(PFC *pfc, MPK *mpk, MSK *msk);
 void SKGen(PFC *pfc, G1 P, Big s, char *sID, EK *ek);
 void RKGen(PFC *pfc, MSK msk, G1 P, char *rID, RK *rk);
 void Enc(PFC *pfc, MPK mpk, EK ek, G1 Pr, char *rID, char *message, CT *ct);
 void DEC(PFC *pfc, MPK mpk, RK rk, CT ct, G1 Ps, char *sID, char *rID, char *plaintext);


#ifdef __cplusplus 
}
#endif

#endif
