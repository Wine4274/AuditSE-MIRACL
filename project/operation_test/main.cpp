#include <windows.h>
#define MR_PAIRING_SSP 
#define Security 128

#include "pairing_1.h"
#include "aes.h"

PFC pfc(Security);

char* generalHash(char *string)
{ // Hash a zero-terminated string to a number < modulus
    Big h,p;
    char s[32];
    int i,j; 
    sha256 sh;

    shs256_init(&sh);
    for (i=0; i<64;i++)
    {
        shs256_process(&sh,string[i]);
    }
    shs256_hash(&sh,s);
    return s;
}

Big NIZK_PAILL_GenPrime(int iPrimeLen)
{
	/*********************/
	Big Bp;
	Big Bone = pow((Big)2, iPrimeLen-1); 
	big tmp = mirvar(0);
	/*********************/
	srand( (unsigned)time(NULL));
	bigbits(iPrimeLen - 1, tmp);
	Bp = tmp;
	Bp = Bone + Bp;
	Bp = nextprime(Bp);
	mirkill(tmp);
	return Bp;
}

void main()
{
	LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	//int counter = 1;//1000
	//int counter1 = 1;//100
    int counter = 10000;
	int counter1 = 1000;
	QueryPerformanceFrequency(&freq); 
	exe_time = 0;
	int i = 0;
	int primelen = 512;
	Big e,l;
	G1 a,b,s,g,r,p,t1;
	GT c,d,m,c2,c3;
	char* h;
	unsigned char *cipher = 0;
	char *key="B95AC127221FAC93641A8BA170DB2210";
    char *me = "B95AC127221FAC93641A8BA170DB2210";
	char *Message = 0;
	int m_len =32;
    Big tmpa, tmpb;
	Big mod;
	Big N, sp, sq;

	cipher = (U8*)malloc(sizeof(U8)*32);
	Message = (S8*)malloc(sizeof(S8)*32);
	pfc.random(tmpa);
	pfc.random(tmpb);
	pfc.random(a);
	pfc.random(b);
	pfc.random(s);
	pfc.random(e);
	pfc.random(g);
	pfc.random(l);
	cout<<tmpa<<endl;
	cout<<"================"<<endl;
	cout<<pfc.Getmod()<<endl;
	cout<<pfc.order()<<endl;
	Big PP = pfc.order();
	mod = pfc.Getmod();
	
	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		modmult(tmpa, tmpb, PP);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of modmult= " << exe_time/counter<< " ms" << endl;

	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		inverse(tmpa, PP);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of inverse= " << exe_time/counter<< " ms" << endl;
	
	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		pow(tmpa, tmpb, PP);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of x^m mod p = " << exe_time/counter<< " ms" << endl;


	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		pow(tmpa, tmpb, mod);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of x^m mod N = " << exe_time/counter<< " ms" << endl;


	prepare_monty(mod.getbig());
	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		generalHash("8000000000000000000000000000000000020001800000000000000000000000");
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of generaHash= " << exe_time/counter<< " ms" << endl;

	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		t1 = g+s;
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of G1+G1= " << exe_time/counter<< " ms" << endl;

a.G1_Print();
	exe_time = 0;
	for(i = 0; i < counter1; i++)
	{
		QueryPerformanceCounter(&start_t); 
		c = pfc.pairing(a,b);//e
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of e= " << exe_time/counter1<< " ms" << endl;

	c2 = pfc.pairing(s,g);//e
	
	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		c3 = c*c2;
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of Gt*GT= " << exe_time/counter<< " ms" << endl;


	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		r = pfc.mult(g, l);//stand
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of stand_mult= " << exe_time/counter<< " ms" << endl;

	exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		d = pfc.power(c, l);//Exp
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of Exp= " << exe_time/counter<< " ms" << endl;

	exe_time = 0;
	G1 p4;
	for(i = 0; i < counter1; i++)
	{
		QueryPerformanceCounter(&start_t); 
		pfc.hash_and_map(p4,"sadfasdfasadfasd");
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of HTP= " << exe_time/counter1<< " ms" << endl;


	// exe_time = 0;
	// sp = NIZK_PAILL_GenPrime(primelen);
	// cout<<sp<<endl;
	// sq = NIZK_PAILL_GenPrime(primelen);
	// cout<<sq<<endl;
	// N= sp*sq;
	// for(i = 0; i < counter1; i++)
	// {
	// 	QueryPerformanceCounter(&start_t); 
	// 	pow(tmpa, tmpb, N);
	// 	QueryPerformanceCounter(&stop_t);  
	// 	exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	// }
	// cout << "The performance of x^n mod N(1024)= " << exe_time/counter1<< " ms" << endl;
	


	system("pause");
}