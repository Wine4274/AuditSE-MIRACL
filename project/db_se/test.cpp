#include "test.h"
#include "util.h"
#include "aes.h"
#include "curve.h"
#include "Zhang.h"
#include "song.h"
#include "he.h"
#include "chen.h"
#include <iostream>
#include <windows.h>



extern big Curve_N;
extern struct Sus{
    int cu;
    int cs;
};

extern std::map< int,  string> TR;
extern std::map< int,  int> RN;
extern std::map< int,  string> SR;

extern std::map< int,  string> T1;
extern std::map< string,  string> T2;
extern std::map< int,  string> T3;
extern std::map< string,  string> T4;
extern std::map< string,  string> T5;

extern std::map< string,  string> Sigma;
extern std::map< string,  string> BT;

extern std::map< string,  string> Ssigma;
extern std::map< string,  string> ST;
extern std::map< int,  string> Sr;

extern std::map< string,  string> HT;
extern std::map< string,  string> HKW;
extern std::map< string,  string> HDic;
extern std::map< int,  string> Hr;


extern std::map< string,  Sus> CC;
extern std::map< string,  string> CD;
extern std::map< string,  string> CG;

void htest()
{
    int i;
    char hash[HASH_LEN];
    char message[3] = {0x01, 0x02, 0x03};

    for ( i = 0; i < 6; i++)
    {
        h(hash, message, 3, i);
        strPrint(hash, HASH_LEN);
    }

}

void Etest()
{
    int clen;
    char Cipher[32];
    char Message[32];
    char message[32] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char key[32] = {
    0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
    0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    };

   clen = AES_E((unsigned char* )Cipher, (unsigned char* )message, (unsigned char* )key,  32);
   strPrint((char*)Cipher, 32);
   AES_D((unsigned char* )Message,(unsigned char* ) Cipher, (unsigned char* )key, 32);
   strPrint((char*)Message, 32);
}

void hktest()
{
    T1insert();
}

void IntCharTest()
{
    unsigned int result;
    int i;
    unsigned int test;
    char output[4];
    for ( i = 0; i < 100000; i++)
    {    
        result = i;
        int2char(output, result);
        strPrint(output, 4);
        test = char2int(output, 4);
        printf("%d\n", test);
    }


}
void StrCharTest()
{
    char sIndex[HASH_LEN]={
    0x28, 0x00, 0xfa, 0x9e, 0x9d, 0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48,0xa0,0x3b,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x41
    };
    char test[HASH_LEN];
    int len;
    string str;
    str = char2str(sIndex, HASH_LEN);
    printf("%s\n", str);
    len = str2char(test, str);
    strPrint(test, len);
    printf("%d\n", len);
}

void SchemeTest()
{
    Curve_Init();
    epoint *oPK, *uPK, *keyPoint;
    big osk, usk;
    char ckey[HASH_LEN];

    char tmp[HASH_LEN];
    char version[HASH_LEN];//正序v1, v2,....
    int DB[KEYWORDLEN] = {2, 1};
    char W[WORD_LEN*KEYWORDLEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,
    0x02,0xff,0xff,0xff,0x11,0xff,0xff,0xff
    };//keyword1; keyword2;
    int wl = 2;
    //W1-1, W_2-2
    char sIndex[10*HASH_LEN]={
    0x01,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7, 0x28,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7,
    0x02,0x97,0x89,0xf5,0x15,0xab,0x8f,0x92, 0xdd,0xbc,0xbd,0x41,0x4d,0x94,0x0e,0x93, 0xf3,0x97,0x89,0xf5,0x15,0xab,0x8f,0x92, 0xdd,0xbc,0xbd,0x41,0x4d,0x94,0x0e,0x93,
    0x03,0xc4,0xae,0x2c,0x1f,0x19,0x81,0x19,0x5f,0x99,0x04,0x46,0x6a,0x39,0xc9,0x94,0x32,0xc4,0xae,0x2c,0x1f,0x19,0x81,0x19,0x5f,0x99,0x04,0x46,0x6a,0x39,0xc9,0x94,
    0x04,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7, 0x28,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7,
    0x05,0x97,0x89,0xf5,0x15,0xab,0x8f,0x92, 0xdd,0xbc,0xbd,0x41,0x4d,0x94,0x0e,0x93, 0xf3,0x97,0x89,0xf5,0x15,0xab,0x8f,0x92, 0xdd,0xbc,0xbd,0x41,0x4d,0x94,0x0e,0x93,
    0x06,0xc4,0xae,0x2c,0x1f,0x19,0x81,0x19,0x5f,0x99,0x04,0x46,0x6a,0x39,0xc9,0x94,0x32,0xc4,0xae,0x2c,0x1f,0x19,0x81,0x19,0x5f,0x99,0x04,0x46,0x6a,0x39,0xc9,0x94
    };
    char trapdoor[HASH_LEN];
    int i;

    char result[10*HASH_LEN];
    int resultLen = 0;
    char ast[HASH_LEN*10];
    int astLen = 0;
    int aRlen[10];

    char Message[10*HASH_LEN];
    int outputlen;
    char aVer[10*HASH_LEN];
    int averLen = 0;

    osk = mirvar(0);
    usk = mirvar(0);
    oPK = epoint_init();
    uPK = epoint_init(); 
    keyPoint = epoint_init(); 
    bigrand(Curve_N, osk);
    bigrand(Curve_N, usk);
    KeyGen(oPK, osk);
    KeyGen(uPK, usk);

    GetKey(ckey, uPK, osk);
    for ( i = 0; i < 2; i++)
    {
        printf("%d-th update\n", i);
        UPdate(version, ckey, i, W, DB, wl, sIndex + i*3*HASH_LEN);
        //store the version
        strCopy(aVer + i*HASH_LEN, version, HASH_LEN);
        averLen++;

        /* code */
    }
    ////search the keyword w1
    GetKey(ckey, oPK, usk);
    Trapdoor(trapdoor, ckey, 2, W, WORD_LEN);
    Search(result, resultLen, aRlen, ast, astLen, trapdoor);

    if(Verify(result, resultLen, aRlen, ast, astLen))
    {
        printf("success-Verify\n");
    }else{
        printf("error\n");
    }
    GetKey(ckey, oPK, usk);
    Decryption(Message, outputlen, ckey, result, resultLen, aRlen, aVer, averLen, W, WORD_LEN);
    printf("plaintext-1:\n");
    strPrint(Message, outputlen);


    ////search the keyword w2
    GetKey(ckey, oPK, usk);
    Trapdoor(trapdoor, ckey, 2, W + WORD_LEN, WORD_LEN);

    TSearch(resultLen, astLen, trapdoor);

    if(TVerify( resultLen, astLen))
    {
        printf("success-Verify\n");
    }else{
        printf("error\n");
    }

    GetKey(ckey, oPK, usk);
    Decryption(Message, outputlen, ckey, result, resultLen, aRlen, aVer, averLen, W + WORD_LEN, WORD_LEN);
    printf("plaintext-2:\n");
    strPrint(Message, outputlen);

}

void TimeTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1;
    Curve_Init();
    epoint *oPK, *uPK, *keyPoint;
    big osk, usk;
    char ckey[HASH_LEN];

    char version[HASH_LEN];//正序v1, v2,....
    int DB[KEYWORDLEN] = {0};
    char W[WORD_LEN*KEYWORDLEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,
    0x02,0xff,0xff,0xff,0x11,0xff,0xff,0xff
    };//keyword1; keyword2;
    int wl = 2;
    //W1-1, W_2-2
    char sIndex[HASH_LEN]={
    0x01,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7, 0x28,0xe9,0xfa,0x9e,0x9d,0x9f,0x5e,0x34,0x4d,0x5a,0x9e,0x4b,0xcf,0x65,0x09,0xa7
    };
    char trapdoor[HASH_LEN];
    int i;

    char result[10*HASH_LEN];
    int resultLen = 0;
    char ast[HASH_LEN*10];
    int astLen = 0;
    int aRlen[10];

    char Message[10*HASH_LEN];
    int outputlen;
    char aVer[HASH_LEN];
    int averLen = 0;

    int um = 0;
    int fm = 0;

    QueryPerformanceFrequency(&freq); 
	exe_time = 0;

    osk = mirvar(0);
    usk = mirvar(0);
    oPK = epoint_init();
    uPK = epoint_init(); 
    keyPoint = epoint_init(); 
    bigrand(Curve_N, osk);
    bigrand(Curve_N, usk);
    ////time cost of keyGen
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
	    KeyGen(oPK, osk);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of KeyGen= %f ms\n", exe_time/counter);
    KeyGen(oPK, osk);
    KeyGen(uPK, usk);
    ///time cost of Diffie-Hellman key
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
	    GetKey(ckey, uPK, osk);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of DH key= %f ms\n", exe_time/counter);
    ///the update time
    printf("the update times = ");
    scanf("%d", &um);
    printf("\nthe number of indexes of each keyword = ");
    scanf("%d", &fm);
    printf("\nthe number of keywords = ");
    scanf("%d", &wl);
    exe_time = 0;
    DB[0] = fm;
    for ( i = 0; i < um; i++)
    {
        QueryPerformanceCounter(&start_t); 
        TUPdate(version, ckey, i, W, DB, wl, sIndex);
        QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
        //store the version
        strCopy(aVer, version, HASH_LEN);
        averLen++;

        /* code */
    }
    printf("\nThe performance of update= %f ms\n", exe_time);
  
    ////search the keyword w1
    GetKey(ckey, oPK, usk);
    Trapdoor(trapdoor, ckey, um, W, WORD_LEN);
    Search(result, resultLen, aRlen, ast, astLen, trapdoor);

    if(Verify(result, resultLen, aRlen, ast, astLen))
    {
        printf("success-Verify\n");
    }else{
        printf("error\n");
    }
    GetKey(ckey, oPK, usk);
    Decryption(Message, outputlen, ckey, result, resultLen, aRlen, aVer, averLen, W, WORD_LEN);
    printf("plaintext-1:\n");
    strPrint(Message, outputlen);


 
  
}

void T1insert()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1000000;
	string strK;
	int i;
    char key1[32] = {    
    0x10,0x00,0x10,0x20,0x30,0x10,0x20,0x30,0x40,0x00,0x00,0x00,0x00,0x40,0x50,0x60,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x20,0x10};
    string str;
    char v1[HASH_LEN];

    QueryPerformanceFrequency(&freq); 
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
        key1[0] = i;
		strK = char2str(key1, HASH_LEN);
		QueryPerformanceCounter(&start_t); 
		T1.insert(std::make_pair(i, strK));
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{insert} = %f ms\n", exe_time/counter);
    
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
        key1[0] = i;
		strK = char2str(key1, HASH_LEN);
		QueryPerformanceCounter(&start_t); 
        if (T1.count(i)>0)
		{
			str = T1[i];
		    str2char(v1, str);
		}
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{get}= %f ms\n", exe_time/counter);
    //释放内存
    for ( i = 0; i < counter; i++)
    {
        T1.erase(i);
    }
}
/*
* encrypt a block: 32bytes
*/
void TAes()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1000000;

    int clen;
    char Cipher[32];
    char Message[32];
    char message[32] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char key[32] = {
    0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
    0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    };
    int i;
    char IV[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    };
    char message1[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    }; 
    char message2[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07}; 
    char hash1[HASH_LEN];
    char hash2[HASH_LEN];
    char hash12[HASH_LEN];



    QueryPerformanceFrequency(&freq); 
    exe_time = 0;

	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		 clen = AES_E((unsigned char* )Cipher, (unsigned char* )message, (unsigned char* )key,  32);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{e} = %f ms\n", exe_time/counter);
    strPrint((char*)Cipher, 32);

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		AES_D((unsigned char* )Message,(unsigned char* ) Cipher, (unsigned char* )key, 32);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{d} = %f ms\n", exe_time/counter);
    strPrint((char*)Message, 32);

    Hash(hash1, IV, message1, HASH_LEN);
    Hash(hash2, IV, message2, HASH_LEN);

    MulHash(hash12, IV, message1, message2);
    HomHash(hash12, IV, hash12, hash2);

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		Hash(hash1, IV, message1, HASH_LEN);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{h} = %f ms\n", exe_time/counter);
    
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		MulHash(hash12, IV, message1, message2);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of t_{H} = %f ms\n", exe_time/counter);
    

}

void EDcodeTest()
{
    char message[32] = {    
    0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char cE[65]  = {0};
    char cD[32] = {0};
    int i, count;
    count = 1;
    for ( i = 0; i < count; i++)
    {
        //randomStr(message, HASH_LEN);
        Encode(cE, message);
        std::cout<<char2str(cE, 2*HASH_LEN)<<std::endl;
        Decode(cD, cE);
        if (!strequal(message, cD, HASH_LEN))
        {
            strPrint(message, HASH_LEN);
            return;
        }
        printf("--%d--\n", i);
    }
    
}



void HashTest()
{
    char IV[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    };
    char message1[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    }; 
    char message2[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07}; 
    char hash1[HASH_LEN];
    char hash2[HASH_LEN];
    char hash12[HASH_LEN];
    char t[HASH_LEN];

    Hash(hash1, IV, message1, HASH_LEN);
    Hash(hash2, IV, message2, HASH_LEN);

    MulHash(hash12, IV, message1, message2);
     HomHash(hash12, IV, hash12, hash2);
    strPrint(hash12, HASH_LEN);

    HomHash(t, IV, hash1, hash2);
    HomHash(t, IV, t, hash2);
    strPrint(t, HASH_LEN);



}

void ZHTest()
{
    char IV[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    };
    char message1[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07
    }; 
    char message2[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07}; 
    char hash1[HASH_LEN];
    char hash2[HASH_LEN];
    char hash12[2*HASH_LEN];


    ZF1(hash1, IV, message2, HASH_LEN);
    strPrint(hash1, HASH_LEN);
    ZF2(hash2, IV, message2, HASH_LEN);
    strPrint(hash2, HASH_LEN);

    ZH1(hash1, IV, message2, HASH_LEN);
    strPrint(hash1, HASH_LEN);
    ZH2(hash12, IV, message2, HASH_LEN);
    strPrint(hash12, 2*HASH_LEN);
}

void ZSchemeTest()
{
    char ks[HASH_LEN];
    char kr[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[2*HASH_LEN] = {0};
    char result[10*HASH_LEN];
    char proof[HASH_LEN];
    int len;
    int um  = 0;
    int i;
    ZKeyGen(ks, kr);
    
    for ( i = 0; i < 2; i++)
    {
        index[0] = i;
        ZUpdate(ks, kr, keyword, WORD_LEN, index, HASH_LEN);
    }
    ZTrapdoor(trapdoor, ks, keyword, WORD_LEN);

    ZSearch(result, proof, len,  trapdoor);
    printf("result:\n");
    strPrint(result, len*HASH_LEN);
    ZVerify(result, len, proof, ks, kr, keyword, WORD_LEN);
}

void ZSchemeETest()
{
    char ks[HASH_LEN];
    char kr[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[2*HASH_LEN] = {0};
    char proof[HASH_LEN];
    int len;
    int um  = 0;
    int i;
    ZKeyGen(ks, kr);
    
    for ( i = 0; i < 10000; i++)
    {
        index[0] = i;
        ZUpdate(ks, kr, keyword, WORD_LEN, index, HASH_LEN);
    }
    ZTrapdoor(trapdoor, ks, keyword, WORD_LEN);

    ZSearchE(len, proof, trapdoor);
    printf("the number of :%d \n", len);
    ZVerifyE(len, proof, ks, kr, keyword, WORD_LEN);
}


void ZTimeTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1;

    char ks[HASH_LEN];
    char kr[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[2*HASH_LEN] = {0};
    char proof[HASH_LEN];
    int len;
    int um  = 0;// the number of indexes of each keyword
    int wm = 0;//the number of keyword
    int i, j;
    QueryPerformanceFrequency(&freq); 

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        ZKeyGen(ks, kr);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of keyGen of Zhang = %f ms\n", exe_time/counter);

    printf("\nthe number of indexes of each keyword = ");
    scanf("%d", &um);
    printf("\nthe number of keywords = ");
    scanf("%d", &wm);
    exe_time = 0;
    QueryPerformanceCounter(&start_t); 
	for(i = 0; i < wm; i++)
	{
        keyword[0] = i;

        for ( j = 0; j < um; j++)
        {
            index[0] = j;
            ZUpdate(ks, kr, keyword, WORD_LEN, index, HASH_LEN);
        }
	}
    QueryPerformanceCounter(&stop_t);  
	exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
    printf("The performance of Encryption of Zhang = %f ms\n", exe_time);

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        ZTrapdoor(trapdoor, ks, keyword, WORD_LEN);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of Trapdoor of Zhang = %f ms\n", exe_time/counter);

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        ZSearchE(len, proof,  trapdoor);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of Search of Zhang = %f ms\n", exe_time/counter);
 

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        ZVerifyE(len, proof, ks, kr, keyword, WORD_LEN);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of Verify of Zhang = %f ms\n", exe_time/counter);
 
}
void XorTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1000; 
    int i, j;
    char index1[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char index2[HASH_LEN] = {    
    0xEE,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0xEE,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char output[HASH_LEN] = {    
    0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    QueryPerformanceFrequency(&freq); 
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        Xor(output, index1, index2, HASH_LEN);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    //strPrint(output, HASH_LEN);
    printf("The performance of Xor= %f ms\n", exe_time/counter);
}

void SscheemTest()
{
    char ks[HASH_LEN];
  
    char keyword[WORD_LEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[2*HASH_LEN] = {0};
    int count = 0;
    int len;
    int um  = 0;
    int i;
    SKeyGen(ks);
    
    for ( i = 0; i < 3; i++)
    {
        index[0] = i;
        SUpdate(ks, keyword, WORD_LEN, index, HASH_LEN);
    }
    STrapdoor(trapdoor, count, ks, keyword, WORD_LEN);
    printf("result= %d:\n", count);
    SSearch(len, trapdoor, count);

}
void STimeTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 100;
    int k = 0;

    char ks[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x01,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[2*HASH_LEN] = {0};
    char result[10*HASH_LEN];
    char proof[HASH_LEN];
    int count = 0;
    int len;
    int um  = 0;// the number of indexes of each keyword
    int wm = 0;//the number of keyword
    int i, j;
    QueryPerformanceFrequency(&freq); 

    SKeyGen(ks);

    printf("\nthe number of indexes of each keyword = ");
    scanf("%d", &um);
    printf("\nthe number of keywords = ");
    scanf("%d", &wm);
    exe_time = 0; 

    for (k = 0; k < counter; k++)
    {
        Ssigma.clear();
        ST.clear();
        QueryPerformanceCounter(&start_t); 
        for(i = 0; i < wm; i++)
        {
            keyword[0] = i;

            for ( j = 0; j < um; j++)
            {
                index[0] = j;
                SUpdate(ks, keyword, WORD_LEN, index, HASH_LEN);
            }
        }
        QueryPerformanceCounter(&stop_t);  
        exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
    }
    printf("The performance of Encryption of Zhang = %f ms\n", exe_time/counter);

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        STrapdoor(trapdoor, count, ks, keyword, WORD_LEN);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    printf("The performance of Trapdoor of Song = %f ms\n", exe_time/counter);

    printf("result= %d:\n", count);
    SSearch(len, trapdoor, count);
}

void HschemeTest()
{
    char ks[HASH_LEN];
    int DB[32] = {0};
    char keyword[WORD_LEN] = {
    0x00,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[HASH_LEN] = {0};
    char st[HASH_LEN] = {0};
    int wm = 10;//the number of keyword
    int um  = 100;// the number of indexes of each keyword
    int crt;
    int len = 0;
    HKeyGen(ks);
    crt = CLEN;
    HUpdate(ks, crt, keyword, WORD_LEN, wm, um,  index);

    HTrapdoor(trapdoor, crt, ks, keyword, WORD_LEN);
    HSearch(len, trapdoor, CLEN, crt);
    printf("result= %d:\n", len);
}

void HTimeTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1;

    char ks[HASH_LEN];
    int DB[32] = {0};
    char keyword[WORD_LEN] = {
    0x00,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char trapdoor[HASH_LEN] = {0};
    char st[HASH_LEN] = {0};
    int wm = 10;//the number of keyword
    int um  = 100;// the number of indexes of each keyword
    int crt;
    int len = 0;

    int i;

    QueryPerformanceFrequency(&freq); 
    HKeyGen(ks);
    printf("\nthe number of indexes of each keyword = ");
    scanf("%d", &um);
    printf("\nthe number of keywords = ");
    scanf("%d", &wm);

    crt = CLEN;
    exe_time = 0; 
    for ( i = 0; i < counter; i++)
    {
        crt = CLEN;
        HT.clear();
        HKW.clear();
        HDic.clear();
        QueryPerformanceCounter(&start_t); 
        HUpdate(ks, crt, keyword, WORD_LEN, wm, um,  index);
        QueryPerformanceCounter(&stop_t);  
	    exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;
   
    }
    printf("The performance of Encryption of He = %f ms\n", exe_time/counter);

    HTrapdoor(trapdoor, crt, ks, keyword, WORD_LEN);
    HSearch(len, trapdoor, CLEN, crt);
    printf("result= %d:\n", len);

}


void CschemeTest()
{
    char ks[HASH_LEN];
    char kk[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x00,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char kw[HASH_LEN] = {0};
    char ig[HASH_LEN] = {0};


    int wm = 1;//the number of keyword
    int um  = 100;// the number of indexes of each keyword
    int cu = 0;
    int len = 0;
    int i,j;
    CKeyGen(ks, kk);
    for(i = 0; i < wm; i++)
    {
        keyword[0] = i;
        for ( j = 0; j < um; j++)
        {
            index[0] = j;
            CUpdate(ks, kk, keyword, WORD_LEN, index);
        }
    }

    CTrapdoor(cu, kw, ig, ks, keyword, WORD_LEN);
    CSearch(len, cu, kw, ig);
    printf("result = %d\n", len);
    CDecrypt(len, kk);
}

void CTimeTest()
{
    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1;

        char ks[HASH_LEN];
    char kk[HASH_LEN];
    char keyword[WORD_LEN] = {
    0x00,0xff,0xff,0xfe,0xff,0xff,0xff,0xff
    };//keyword1; keyword2;
    char index[HASH_LEN] = {    
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,0x07};
    char kw[HASH_LEN] = {0};
    char ig[HASH_LEN] = {0};


    int wm = 1;//the number of keyword
    int um  = 100;// the number of indexes of each keyword
    int cu = 0;
    int len = 0;
    int i,j, k;

    QueryPerformanceFrequency(&freq); 

    CKeyGen(ks, kk);
    printf("\nthe number of indexes of each keyword = ");
    scanf("%d", &um);
    printf("\nthe number of keywords = ");
    scanf("%d", &wm);
    exe_time = 0; 

    for ( k = 0; k < counter; k++)
    {
        CC.clear();
        CD.clear();
        QueryPerformanceCounter(&start_t); 
        for(i = 0; i < wm; i++)
        {
            keyword[0] = i;
            for ( j = 0; j < um; j++)
            {
                index[0] = j;
                CUpdate(ks, kk, keyword, WORD_LEN, index);
            }
            
        }
        QueryPerformanceCounter(&stop_t); 
        exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart; 
          
    }
    printf("The performance of Encryption of He = %f ms\n", exe_time/counter);


    CTrapdoor(cu, kw, ig, ks, keyword, WORD_LEN);
    CSearch(len, cu, kw, ig);
    printf("result = %d\n", len);
    CDecrypt(len, kk);

}