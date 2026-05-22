#include <windows.h>


#define MR_PAIRING_SSP 
#define Security 128

#include "me.h"


PFC pfc(Security);


void main()
{
	LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1000;
	QueryPerformanceFrequency(&freq); 
	exe_time = 0;
	char *Message;
	char *sID="B95AC127221FAC93641A8BA170DB2210";
    char *rID = "125A4127221FAC93641A8BA170DB2210";
	char *plaintext = "B95AC127221FAC93641A8BA170DB2210";
	int m_len =32;

	MPK mpk;
	MSK msk;
	EK ek;
	RK rk;
	CT ct;
	time_t seed;
	time(&seed);
	irand((long)seed);
	srand( (unsigned)time(NULL));

	ct.v = (char*)malloc(sizeof(char)*32);
	Message = (char*)malloc(sizeof(char)*32);
	cout<<pfc.Getmod()<<endl;
	exe_time = 0;
	for(int i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		Setup(&pfc, &mpk, &msk);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of Setup= " << exe_time/counter<< " ms" << endl;
	
	
	exe_time = 0;
	for(int i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		SKGen(&pfc, mpk.P, msk.s, sID, &ek);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of SKGen= " << exe_time/counter<< " ms" << endl;


	exe_time = 0;
	for(int i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		RKGen(&pfc, msk, mpk.P, rID, &rk);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of RKGen= " << exe_time/counter<< " ms" << endl;


	exe_time = 0;
	for(int i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		Enc(&pfc, mpk, ek, rk.PK, rID, plaintext, &ct);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of Enc= " << exe_time/counter<< " ms" << endl;
	 

	exe_time = 0;
	for(int i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
		DEC(&pfc, mpk, rk, ct, ek.PK, sID, rID, Message);
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
	cout << "The performance of Dec= " << exe_time/counter<< " ms" << endl;
	 

	printf("%s", Message);
	system("pause");
}
