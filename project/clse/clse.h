#ifndef __HEADER_AVS_H__
#define __HEADER_AVS_H__

#define MR_PAIRING_SSP 

#ifdef SL128
#define Security 128
#else
#define Security 128
#endif


#include <ctime>
#include "pairing_1.h"
#include "common.h"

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


void h1(char* output, PFC *pfc, char* mess, int ml, G1 point);


#ifdef __cplusplus 
}
#endif

#endif
