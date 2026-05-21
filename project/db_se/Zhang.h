#ifndef _HEADER_ZHANG_H_
#define _HEADER_ZHANG_H_

#ifdef  __cplusplus
extern "C" {
#endif

void ZKeyGen(char *ks, char *kr);

void ZUpdate(char *ks, char *kr, char *keyword, int keywordlen, char *index, int indexlen);

void ZTrapdoor(char *trapdoor, char *ks, char *keyword, int keywordlen);

void ZSearch(char *result, char *proof, int &len,  char *trapdoor);
void ZSearchE(int &len, char *proof,  char *trapdoor);



void ZVerify(char *result, int len, char *proof, char *ks, char *kr, char *keyword, int keywordlen);
void ZVerifyE(int len, char *proof, char *ks, char *kr, char *keyword, int keywordlen);

#ifdef  __cplusplus
}
#endif

#endif