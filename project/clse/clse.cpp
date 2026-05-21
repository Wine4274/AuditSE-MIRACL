#include "clse.h"
#include "common.h"


void h1(char* output, PFC *pfc, char *mess, int ml, G1 point)
{
    char hash[HASHLEN];
    pfc->start_hash();
    pfc->add_to_hash(mess, ml);
    pfc->add_to_hash(point);
    copyChar(pfc->finish_hash_to_char(), output, HASHLEN);
}