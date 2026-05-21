/*
 *   Example program demonstrates 1024 bit Diffie-Hellman, El Gamal and RSA
 *   and 168 bit Elliptic Curve Diffie-Hellman 
 *
 *   Requires: big.cpp ecn.cpp
 */

#include <iostream>
#include "ecn.h"
#include "big.h"
#include <ctime>
#include <windows.h>

//using namespace std;

/* large 1024 bit prime p for which (p-1)/2 is also prime */
char *primetext=(char *)
"155315526351482395991155996351231807220169644828378937433223838972232518351958838087073321845624756550146945246003790108045940383194773439496051917019892370102341378990113959561895891019716873290512815434724157588460613638202017020672756091067223336194394910765309830876066246480156617492164140095427773547319";

/* NIST p192 bit elliptic curve prime 2#192-2#64-1 */

char *ecp=(char *)"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF";

/* elliptic curve parameter B */

char *ecb=(char *)"64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1";

/* elliptic curve - point of prime order (x,y) */

char *ecx=(char *)"188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012";
char *ecy=(char *)"07192B95FFC8DA78631011ED6B24CDD573F977A11E794811";

char *text=(char *)"MIRACL - Best multi-precision library in the World!\n";

#ifndef MR_NOFULLWIDTH
Miracl precision(50,0);
#else 
Miracl precision(50,MAXBASE);
#endif

// If MR_STATIC is defined in mirdef.h, it is assumed to be 100

//Miracl precision(120,(1<<26));

int main()
{
    int ia,ib;
    time_t seed;

    LARGE_INTEGER freq;  
	LARGE_INTEGER start_t, stop_t;  
	double exe_time=0;  
	int counter = 1000;
    int i;

    Big a,b,p,q,n,phi,pa,pb,key,e,d,m,c,x,y,k,inv,t;
    Big primes[2],pm[2];
    ECn g,ea,eb;
    miracl *mip=&precision;

    time(&seed);
    irand((long)seed);   /* change parameter for different values */
    QueryPerformanceFrequency(&freq); 
/* RSA. Generate primes p & q. Use e=65537, and find d=1/e mod (p-1)(q-1) */

    cout << "\nNow generating 512-bit random primes p and q" << endl;
    for(;;) 
    {
        p=rand(1024,2);        // random 512 bit number
        if (p%2==0) p+=1;
        while (!prime(p)) p+=2;

        q=rand(1024,2);
        if (q%2==0) q+=1;
        while (!prime(q)) q+=2;

        n=p*q;

        e=65537;
        phi=(p-1)*(q-1);
        if (gcd(e,phi)!=1) continue;
        d=inverse(e,phi);
        break;
    }
    cout << p << endl;
    cout << q << endl;
    cout << "n = p.q = \n";
    cout << n << endl;

/* set up for chinese remainder thereom */

//    primes[0]=p;
//   primes[1]=q;

//    Crt chinese(2,primes);

    inv=inverse(p,q);   // precalculate this

    mip->IOBASE=256;
  
    cout << "Encrypting test string" << endl;

    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
	    c=pow((Big)text,e,n);   
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
    c=pow((Big)text,e,n);         // c=m^e mod n
    mip->IOBASE=10;
    cout << "Ciphertext= \n";
    cout << c << endl;
    cout<< "The performance of t_T= \n" << exe_time/counter <<endl;

    cout << "Decrypting test string" << endl;
    exe_time = 0;
	for(i = 0; i < counter; i++)
	{
		QueryPerformanceCounter(&start_t); 
        pm[0]=pow(c%p,d%(p-1),p);    /* get result mod p */
        pm[1]=pow(c%q,d%(q-1),q);    /* get result mod q */

        t=modmult(inv,pm[1]-pm[0],q);  // use CRT in simple way, as only 2 primes
        m=t*p+pm[0]; 
		QueryPerformanceCounter(&stop_t);  
		exe_time += 1e3*(stop_t.QuadPart-start_t.QuadPart)/freq.QuadPart;  
	}
   
    mip->IOBASE=256;
    cout << "Plaintext= \n";
    cout << m << endl;
    cout<< "The performance of t_D= \n" << exe_time/counter <<endl;
    return 0;
}
 

