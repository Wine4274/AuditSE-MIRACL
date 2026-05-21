#include <Windows.h>
#include "string.h"
#include "curve.h"
#include "sm2.h"
#include "sm2broadcast.h"

void main()
{

	int pklen;
	//SM2_Init();
	//test();
	//SM2_test();
	for (int i = 5; i < 6; i++)
	{
		pklen = (i+1)*5;
		printf("%d:\n", pklen);
		Ttest(pklen);
		printf("\n");
		/* code */
	}
	

	//test();
	//testaMulArr();
	//testArrAddArr();
	system("pause");

}