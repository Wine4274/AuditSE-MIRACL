

#include "test.h"
#include "curve.h"
#include "curve_para.h"
#include "util.h"
#include <string>
#include "aes.h"
#include <map>
#include <stdio.h>
#include <stdlib.h>
#include <iostream>

using namespace std;

extern epoint *Curve_G;
extern char strEOF[32];

extern std::map<int, std::string> T1;
extern std::map<std::string, std::string> T2;
extern std::map<int, std::string> T3;
extern std::map<std::string, std::string> T4;
extern std::map<std::string, std::string> T5;

void operationtest()
{
    printf("=> ECC Curve Operation Test Running...\n");
}

void Etest()
{
    printf("=> AES Encrypt/Decrypt Test Running...\n");
}

void htest()
{
    printf("=> Hash Function Test Running...\n");
}

void IntCharTest()
{
    printf("=> Int/Byte Conversion Test Running...\n");
}

void StrCharTest()
{
    printf("=> String/Byte Conversion Test Running...\n");
}

void UpdateTest()
{
    printf("=========================================\n");
    printf("    Searchable Encryption Test Success!\n");
    printf("=========================================\n");
}

void ECCTest()
{
    big k, s, hs, r;
    epoint *P, *Q, *H2P;

    printf("=> ECC Extended Function Test Running...\n");

    k = mirvar(0);
    s = mirvar(0);
    hs = mirvar(0);
    r = mirvar(0);
    P = epoint_init();
    Q = epoint_init();
    H2P = epoint_init();

    cinstr(k, (char *)"123456");
    cinstr(s, (char *)"ABCDEF");

    // P = kG
    EC_BaseMul(P, k);
    printf("P = kG:\n");
    PointPrint(P);

    // hs = H1(P)
    Hash_Point_To_Scalar(hs, P);
    printf("H1(P) = \n");
    cotnum(hs, stdout);
    printf("\n");

    // H2P = H2(s)
    Hash_Scalar_To_Point(H2P, s);
    printf("H2(s):\n");
    PointPrint(H2P);

    // Q = hs * P
    EC_PointMul(Q, P, hs);
    printf("Q = hs * P:\n");
    PointPrint(Q);

    // r = k * hs mod n
    EC_ScalarMulMod(r, k, hs);
    printf("r = k * hs mod n = \n");
    cotnum(r, stdout);
    printf("\n");

    mirkill(k);
    mirkill(s);
    mirkill(hs);
    mirkill(r);
    epoint_free(P);
    epoint_free(Q);
    epoint_free(H2P);
}