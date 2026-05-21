#include <windows.h>
#include "test.h"
#include "clse.h"
#include "common.h"

void Hashtest(PFC *pfc)
{

    char hash[HASHLEN];
    char mess[HASHLEN];
    int ml = 0;
    int i = 0;
    int count = 10;

    G1 point;

    ml = 5;

    pfc->random(point);
    point.G1_Print();
    for (i = 0; i < ml; i++)
    {
        mess[i] = i;
    }


    for(i = 0; i < count; i++)
    {
        h1(hash, pfc, mess, ml, point);
        SPrint(hash, HASHLEN);
    }
    


    

}