#include "util.h"

void gh(char *hash, char *message, int mlen)
{
    int i;
    sha256 sh;
    shs256_init(&sh);
    for (i = 0; i < mlen; i++)
    {
        shs256_process(&sh, message[i]);
    }
    shs256_hash(&sh, hash);
}

void h(char *hash, char *message, int mlen, int flag)
{
    int i;
    sha256 sh;

    shs256_init(&sh);
    shs256_process(&sh, flag);
    for (i = 0; i < mlen; i++)
    {
        shs256_process(&sh, message[i]);
    }
    shs256_hash(&sh, hash);
}
// output len = 32+4
void h2(char *hash, char *message, int mlen)
{
    int i, j;
    sha256 sh;
    char K[HASH_LEN];
    shs256_init(&sh);
    shs256_process(&sh, 1);
    for (j = 0; j < mlen; j++)
    {
        shs256_process(&sh, message[j]);
    }
    shs256_hash(&sh, K);
    strCopy(hash, K, HASH_LEN);

    shs256_init(&sh);
    shs256_process(&sh, 2);
    for (j = 0; j < mlen; j++)
    {
        shs256_process(&sh, message[j]);
    }
    shs256_hash(&sh, K);
    strCopy(hash + HASH_LEN, K, 4);
}

void h34(char *hash, char *message, int mlen, int index, int flag)
{
    int i;
    sha256 sh;

    shs256_init(&sh);
    shs256_process(&sh, flag);
    shs256_process(&sh, index);
    for (i = 0; i < mlen; i++)
    {
        shs256_process(&sh, message[i]);
    }
    shs256_hash(&sh, hash);
}
void addHash(char *newhash, char *oldhash, char *message, int mlen)
{
    int i;
    sha256 sh;

    shs256_init(&sh);
    for (i = 0; i < HASH_LEN; i++)
    {
        shs256_process(&sh, oldhash[i]);
    }
    for (i = 0; i < mlen; i++)
    {
        shs256_process(&sh, message[i]);
    }
    shs256_hash(&sh, newhash);
}
/// long messsage hash, H(R)
void LMHash(char *hash, char *message, int mlen)
{
    int i;
    int block = mlen / HASH_LEN;
    char IH[HASH_LEN] = {0};
    for (i = 0; i < block; i++)
    {
        addHash(IH, IH, message + i * HASH_LEN, HASH_LEN);
    }
    strCopy(hash, IH, HASH_LEN);
}

void Reset(char *source, int mlen)
{
    int i;
    for (i = 0; i < mlen; i++)
    {
        source[i] = 0;
        /* code */
    }
}

void F1(char *hash, char *keyword, int keywordlen, char *version, char *key, int flag)
{
    int i;
    sha256 sh;

    shs256_init(&sh);
    shs256_process(&sh, flag);
    for (i = 0; i < keywordlen; i++)
    {
        shs256_process(&sh, keyword[i]);
    }
    for (i = 0; i < KEY_LEN; i++)
    {
        shs256_process(&sh, version[i]);
        shs256_process(&sh, key[i]);
    }
    shs256_hash(&sh, hash);
}

void hkey(char *hash, char *hd, char *pv, int len, char *st, int stlen)
{
    int i;
    sha256 sh;

    shs256_init(&sh);
    for (i = 0; i < len; i++)
    {
        shs256_process(&sh, hd[i]);
        shs256_process(&sh, pv[i]);
    }
    for (i = 0; i < stlen; i++)
    {
        shs256_process(&sh, st[i]);
    }
    shs256_hash(&sh, hash);
}

//////////////////////////////////////////////////////////
void strPrint(char *source, int slen)
{
    int i;

    for (i = 0; i < slen; i++)
    {
        printf("%02X", (unsigned char)source[i]);
    }

    printf("\n");
}
void randomStr(char *output, int len)
{
    int i;
    for (i = 0; i < len; i++)
    {
        output[i] = (char)rand();
        /* code */
    }
}
void strCopy(char *output, char *source, int len)
{
    int i;
    for (i = 0; i < len; i++)
    {
        output[i] = source[i];
        /* code */
    }
}
bool strequal(char *sourceA, char *sourceB, int len)
{
    int i;
    for (i = 0; i < len; i++)
    {
        if (sourceA[i] != sourceB[i])
        {
            return false;
            /* code */
        }
        /* code */
    }
    return true;
}
void strXor(char *output, char *sourceA, char *sourceB, int len)
{
    int i;
    for (i = 0; i < len; i++)
    {
        output[i] = sourceA[i] ^ sourceB[i];
        /* code */
    }
}
void int2char(char *output, int input)
{
    output[0] = (char)((unsigned int)input >> 24);
    output[1] = (char)((unsigned int)input >> 16);
    output[2] = (char)((unsigned int)input >> 8);
    output[3] = (char)((unsigned int)input);
}

int char2int(char *source, int mlen)
{
    unsigned int result;
    result = ((unsigned int)source[0] << 24) | ((unsigned int)source[1] << 16) | ((unsigned int)source[2] << 8) | ((unsigned int)source[3]);
    return result;
}
string char2str(char *source, int clen)
{
    string str("");
    for (int i = 0; i < clen; i++)
    {
        str = str + source[i];
        /* code */
    }
    return str;
}
int str2char(char *output, string str)
{
    int len;
    len = str.length();
    str.copy(output, len, 0);
    return len;
}

//
void PointPrint(epoint *PK)
{
    big x, y;
    char tmp[HASH_LEN];
    x = mirvar(0);
    y = mirvar(0);
    epoint_get(PK, x, y);
    big_to_bytes(HASH_LEN, x, tmp, TRUE);
    strPrint(tmp, HASH_LEN);
    big_to_bytes(HASH_LEN, y, tmp, TRUE);
    strPrint(tmp, HASH_LEN);
    mirkill(x);
    mirkill(y);
}
void StrPrint(string str)
{
    char tmp[HASH_LEN * 2];
    str2char(tmp, str);
    strPrint(tmp, str.length());
}