#ifndef _HEADER_UTIL_H_
#define _HEADER_UTIL_H_

#ifdef __cplusplus
extern "C"
{
#include "miracl.h"
}
#else
#include "miracl.h"
#endif

#include <map>
#include <string>
using std::string;

#define KEY_LEN 32
#define HASH_LEN 32
#define WORD_LEN 8

#ifdef __cplusplus
extern "C"
{
#endif

    void gh(char *hash, char *message, int mlen);
    void h(char *hash, char *message, int mlen, int flag);
    void h2(char *hash, char *message, int mlen);
    void h34(char *hash, char *message, int mlen, int index, int flag);
    void F1(char *hash, char *keyword, int keywordlen, char *version, char *key, int flag);
    void hkey(char *hash, char *hd, char *pv, int len, char *st, int stlen);
    void addHash(char *newhash, char *oldhash, char *message, int mlen);
    void LMHash(char *hash, char *message, int mlen);
    void Reset(char *source, int mlen);

    void strPrint(char *source, int slen);
    void randomStr(char *output, int len);
    void strCopy(char *output, char *source, int len);
    bool strequal(char *sourceA, char *sourceB, int len);
    void strXor(char *output, char *sourceA, char *sourceB, int len);
    void int2char(char *output, int input);
    int char2int(char *source, int mlen);
    string char2str(char *source, int clen);
    int str2char(char *output, string str);

    void PointPrint(epoint *PK);
    void StrPrint(string str);

#ifdef __cplusplus
}
#endif

#endif // !_HEADER_Curve_CURVE_H_
