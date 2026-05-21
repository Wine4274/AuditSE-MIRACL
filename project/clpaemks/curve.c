#include "curve.h"
#include "curve_para.h"

#define SM2
void add_char_to_hash(sha256 *SH, char *string, int mLen)
{
   int i; 
    for (i=0; i < mLen;i++)
    {
        shs256_process(SH,string[i]);
    }
}

void add_big_to_hash(sha256 *SH, big x)
{
	unsigned char s[CURVE_SIZE];
	big_to_bytes(CURVE_SIZE, x, s, TRUE);
	add_char_to_hash(SH, s, CURVE_SIZE);
}
void add_point_to_hash(sha256 *SH, epoint *Point)
{
   big bPx, bPy;
   bPx = mirvar(0);
   bPy = mirvar(0);
   epoint_get(Point, bPx, bPy);
   add_big_to_hash(SH, bPx);
   add_big_to_hash(SH, bPy);
   mirkill(bPx);
   mirkill(bPy);
}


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
void copyString(unsigned char *sourceR, unsigned char *sourceA, int length)
{
	for (int i = 0; i < length; i++)
	{
		sourceR[i] = sourceA[i];
		/* code */
	}
	
}

void print(char *source, int length)
{
	for (int i = 0; i < length; i++)
	{
		printf("%02X", (unsigned char)source[i]);
		/* code */
	}
	printf("\n");
	
}



void bigFunc(big result, big x, big *cof, int length, big mod)
{
	big tmp, tmp1;
	int flag = -1;
	int i;
	/****************************/
	tmp = mirvar(0);
	tmp1 = mirvar(0);
	copy(cof[length-1], result);
	for (i = length-2; i >= 0; i--)
	{
		if (flag == -1)
		{
			subtract(mod, cof[i], tmp);
			/* code */
		}
		else{
			copy(cof[i], tmp);
		}
		//(a_i*x+a_{i+1})
		multiply(result, x, tmp1);
	    add(tmp1, tmp, result);
	    divide(result, mod, mod);
		flag = -flag;
	}
	mirkill(tmp1); mirkill(tmp); 
}

//big type
void bigaMulArr(big *output, big *inputA, big a, int length, big mod)
{
	int i;
	for ( i = 0; i < length; i++)
	{
		multiply(inputA[i], a, output[i]);
		divide(output[i], mod, mod);
	}
	
}

//output's length must be length +1  
void bigAAddA(big *output, big *inputA, big *inputB, int length, big mod)
{
	int i;
	copy(inputA[length-1], output[length]);
	for (i = length-1; i > 0; i--)
	{
		add(inputA[i-1], inputB[i], output[i]);
		divide(output[i], mod, mod);
	}
	copy(inputB[0], output[0]);
}


void bigCof(big *cof, big *a, int length, big mod)
{
	big tmpA[Co_Len];
	int i;
	//init
	for ( i = 0; i < length+1; i++)
	{
		tmpA[i] = mirvar(0);
	}
	//[a0,1]
	convert(1, cof[1]);
	copy(a[0], cof[0]);
	for ( i = 1; i < length; i++)
	{
		bigaMulArr(tmpA, cof, a[i], i+1, mod);
		bigAAddA(cof, cof, tmpA, i+1, mod);
	}
	for ( i = 0; i < length+1; i++)
	{
		mirkill(tmpA[i]);
	}
}
void testaMulArr()
{
	int length = 3;
	big a;
	big inputA[Co_Len];
	big output[Co_Len];
	a = mirvar(0);
	for (int i = 0; i < length; i++)
	{
		inputA[i] = mirvar(0);
		output[i] = mirvar(0);
		bigrand(Curve_N, inputA[i]);
		/* code */
	}

	bigrand(Curve_N, a);
	bigaMulArr(output, inputA, a, length, Curve_N);
	printf("output:\n");
	bigArrPrint(output, length);
	for (int i = 0; i < length; i++)
	{
		mirkill(inputA[i]);
		mirkill(output[i] );
	}
}
void testArrAddArr()
{
	int length = 3;
	big tmp;
	big inputA[Co_Len];
	big output[Co_Len];
	tmp = mirvar(1);
	for (int i = 0; i < Co_Len; i++)
	{
		inputA[i] = mirvar(0);
		output[i] = mirvar(0);
		if (i < length)
		{
			bigrand(Curve_N, inputA[i]);
		    bigrand(Curve_N, output[i]);
		}
	}
	output[length-1] = tmp;
	printf("N:\n");
	bigPrint(Curve_N);
	bigPrint(output[length-1]);
	printf("InputA:\n");
	bigArrPrint(inputA, length);
	printf("output1:\n");
	bigArrPrint(output, length);
	bigAAddA(output, output, inputA, length, Curve_N);
	printf("result:\n");
	bigArrPrint(output, length+1);
	mirkill(tmp);
}

void test()
{
	big a[Co_Len];
	big cof[Co_Len];
	big result;
	big b_r;
	int i;
	int length;
	length  = 4;
	//init
	result = mirvar(5);
	b_r = mirvar(2);
	bigrand(Curve_N, b_r);
	printf("b_r:\n");
	bigPrint(b_r);
	printf("N:\n");
	bigPrint(Curve_N);
	for ( i = 0; i < length+1; i++)
	{
		a[i] = mirvar(0);
		cof[i] = mirvar(0);
	}
	printf("a\n");
	for ( i = 0; i < length; i++)
	{
		bigrand(Curve_N, a[i]);
		bigPrint(a[i]);
	}
	//get the cofficient of f
    bigCof(cof, a, length, Curve_N);
	printf("cof:\n");
	bigArrPrint(cof, length+1);
	add(cof[0], b_r, cof[0]);
	divide(cof[0], Curve_N, Curve_N);
	bigPrint(cof[0]);
	bigFunc(result, a[1], cof, length+1, Curve_N);
	printf("result:\n");
	bigPrint(result);
}
void bigPrint(big a)
{
	unsigned char s[HASH_LEN];
	big_to_bytes(HASH_LEN, a, s, TRUE);
	print(s, HASH_LEN);
}
void bigArrPrint(big *a, int length)
{
	int i;
	for ( i = 0; i < length; i++)
	{
		bigPrint(a[i]);
	}
	
}
