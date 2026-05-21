#include <windows.h>
#define MR_PAIRING_SSP 
#define Security 128
#define SL128

#include "test.h"

PFC pfc(Security);
void main()
{
	
	time_t seed;
	time(&seed);
	irand((long)seed);
	srand((unsigned)time(NULL));
	

    Hashtest(&pfc);

	//system("pause");
}