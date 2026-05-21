#ifndef _HEADER_SM2_BROAD_H_
#define _HEADER_SM2_BROAD_H_

#ifdef __cplusplus
extern "C" {
#include "../miracl.h"
}
#else
#include "miracl.h"
#endif

#ifdef  __cplusplus
extern "C" {
#endif



int SM2_Broadcast_KeyGen(unsigned char* pk, const unsigned char* sk);
int SM2_Broadcast_Enc(unsigned char* cipher, big *bCofArr, epoint *Pub, unsigned char* msg, int msgLen, unsigned char * rnd, unsigned char* pk, int pkLen);
int SM2_Broadcast_Dec(unsigned char* msg, unsigned char* cipher, int cLen, big *bCofArr, int cofLength, epoint *Pub, unsigned char* sk);


int Setup();
int ExtParPriKey();
int SetPriKey();
int SetPubKey();
int CLPAEMKS();
int Trapdoor();
int Test();

int operation_test();
int SM2_test();


int Ttest(int counter);


#ifdef  __cplusplus
}
#endif

#endif