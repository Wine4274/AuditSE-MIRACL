#include "me.h"

void Xor(char *sourceA, char *sourceB, char *sourceR, int length)
{
	for (int i = 0; i < length; i++)
	{
		sourceR[i] = sourceA[i]^sourceB[i];
		/* code */
	}
	
}
void copyChar(char *sourceA, char *sourceR, int length)
{
	for (int i = 0; i < length; i++)
	{
		sourceR[i] = sourceA[i];
		/* code */
	}
	
}

 void Setup(PFC *pfc, MPK *mpk, MSK *msk)
 {
	 pfc->random(msk->r);
	 pfc->random(msk->s);
	 pfc->random(mpk->P);
	 mpk->P0 = pfc->mult(mpk->P, msk->r);

 }
 void SKGen(PFC *pfc,  G1 P, Big s, char *sID, EK *ek)
 {
	 G1 temp;
	 pfc->hash_and_map(temp, sID);
	 ek->ek1 = pfc->mult(temp, s);
	 pfc->random(ek->ek2);
	 ek->PK = pfc->mult(P, ek->ek2);

 }
 void RKGen(PFC *pfc, MSK msk, G1 P, char *rID, RK *rk)
 {
	 G1 temp;
	 pfc->hash_and_map(temp, rID);
	 rk->dk1 = pfc->mult(temp, msk.r);
	 rk->dk2 = pfc->mult(temp, msk.s);
	 pfc->random(rk->dk3);
	 rk->PK = pfc->mult(P, rk->dk3);
 }
 void Enc(PFC *pfc, MPK mpk, EK ek, G1 Pr, char *rID, char *message, CT *ct)
 {
	 Big u, t;
	 GT KR, KS;
	 G1 eL, eR, temp;
	 char l[HASHLEN], r[HASHLEN];
	 char *point;
/////////////////////////////
	 pfc->random(u);
	 pfc->random(t);
	 ct->T = pfc->mult(mpk.P, t);
	 ct->U = pfc->mult(mpk.P, u);

	 pfc->hash_and_map(temp, rID);
	 eL = temp + Pr;
	 eR = pfc->mult(mpk.P0, u);
	 KR = pfc->pairing(eL, eR);

	 eL = temp;
	 temp = pfc->mult(mpk.P0, ek.ek2);
	 eR = ct->T + temp;
	 eR = eR + ek.ek1;
	 KS = pfc->pairing(eL, eR);


	 pfc->start_hash();
	 pfc->add_to_hash(KR);
	 point = pfc->finish_hash_to_char();
	 copyChar(point, l, 32);

	 pfc->start_hash();
	 pfc->add_to_hash(KS);
	 point = pfc->finish_hash_to_char();
	 copyChar(point, r, 32);

	 Xor(message, l, ct->v, HASHLEN);
	 Xor(ct->v, r, ct->v, HASHLEN);
	 
 }
 void DEC(PFC *pfc, MPK mpk, RK rk, CT ct, G1 Ps, char *sID, char *rID, char *plaintext)
 {
	 G1 eL, eR;
	 G1 tmp;
	 GT KR, KS, gt;
	 char l[HASHLEN], r[HASHLEN];
	 char *point;
/////////////////////////////

	 eL = pfc->mult(mpk.P0, rk.dk3);
	 eL = rk.dk1 + eL;
	 KR = pfc->pairing(eL, ct.U);

	 pfc->hash_and_map(eL, rID);
	 KS = pfc->pairing(eL, ct.T);

	 pfc->hash_and_map(eR, sID);
	 gt = pfc->pairing(rk.dk2, eR);
	 KS = KS * gt;

	 gt = pfc->pairing(rk.dk1, Ps);
	 KS = KS * gt;

	 
	 pfc->start_hash();
	 pfc->add_to_hash(KR);
	 point = pfc->finish_hash_to_char();
	 copyChar(point, l, 32);

	 pfc->start_hash();
	 pfc->add_to_hash(KS);
	 point = pfc->finish_hash_to_char();
	 copyChar(point, r, 32);

	 Xor(ct.v, l, plaintext, HASHLEN);
	 Xor(plaintext, r, plaintext, HASHLEN);
 }






