// #include <Windows.h>
// #include <string.h>
// #include "curve.h"
// #include <time.h>
// #include <stdio.h>
// #include <stdlib.h>

// int main()
// {
// 	LARGE_INTEGER freq;
// 	LARGE_INTEGER start_t, stop_t;
// 	double exe_time = 0;
// 	int counter = 1;
// 	int i = 0;

// 	unsigned char *m;
// 	big msk;
// 	epoint *P0;
// 	UserKey EKey, RKey;
// 	CT ct;
// 	time_t seed;

// 	char *sID = "B95AC127221FAC93641A8BA170DB2210";
// 	char *rID = "125A4127221FAC93641A8BA170DB2210";
// 	char *message = "encryption standard"; // the message to be signed
// 	int len = strlen(message);			   // the length of message
// 	ct.v = (unsigned char *)malloc(sizeof(unsigned char) * (len));
// 	m = (unsigned char *)malloc(sizeof(unsigned char) * len);

// 	if (Curve_Init() != 0)
// 	{
// 		printf("init err\n");
// 		return;
// 	}
// 	QueryPerformanceFrequency(&freq);
// 	time(&seed);
// 	irand((long)seed);
// 	srand((unsigned)time(NULL));
// 	msk = mirvar(0);
// 	P0 = epoint_init();
// 	EKey.PK = epoint_init();
// 	EKey.R = epoint_init();
// 	EKey.d = mirvar(0);
// 	EKey.x = mirvar(0);
// 	RKey.PK = epoint_init();
// 	RKey.R = epoint_init();
// 	RKey.d = mirvar(0);
// 	RKey.x = mirvar(0);
// 	ct.R = epoint_init();
// 	ct.len = 0;

// 	bigrand(Curve_N, msk);

// 	printf("ѡ����˽Կ:\n");
// 	bigPrint(msk);

// 	printf("ѡ������Կ:\n");
// 	Curve_Setup(P0, msk);

// 	pointPrint(P0);

// 	exe_time = 0;
// 	for (i = 0; i < counter; i++)
// 	{
// 		QueryPerformanceCounter(&start_t);
// 		Curve_KeyGen(&EKey, msk, sID, 32);
// 		QueryPerformanceCounter(&stop_t);
// 		exe_time += 1e3 * (stop_t.QuadPart - start_t.QuadPart) / freq.QuadPart;
// 	}
// 	printf("�û���Կ������ʱ�俪�� = %lf ms \n", exe_time / counter);

// 	printf("�����ߵĹ�Կ:\n");
// 	pointPrint(EKey.PK);
// 	pointPrint(EKey.R);

// 	printf("�����ߵ�˽Կ:\n");
// 	bigPrint(EKey.d);
// 	bigPrint(EKey.x);

// 	Curve_KeyGen(&RKey, msk, rID, 32);

// 	printf("�����ߵĹ�Կ:\n");
// 	pointPrint(RKey.PK);
// 	pointPrint(RKey.R);

// 	printf("�����ߵ�˽Կ:\n");
// 	bigPrint(RKey.d);
// 	bigPrint(RKey.x);

// 	exe_time = 0;
// 	for (i = 0; i < counter; i++)
// 	{
// 		QueryPerformanceCounter(&start_t);
// 		Curve_Enc(&ct, P0, &EKey, RKey.PK, RKey.R, sID, rID, 32, message, len);
// 		QueryPerformanceCounter(&stop_t);
// 		exe_time += 1e3 * (stop_t.QuadPart - start_t.QuadPart) / freq.QuadPart;
// 	}
// 	printf("�����㷨��ʱ�俪�� = %lf ms \n", exe_time / counter);

// 	printf("ct:\n");
// 	pointPrint(ct.R);
// 	for (i = 0; i < ct.len; i++)
// 	{
// 		printf("%02X", (unsigned char)ct.v[i]);
// 		/* code */
// 	}
// 	printf("\n");

// 	exe_time = 0;
// 	for (i = 0; i < counter; i++)
// 	{
// 		QueryPerformanceCounter(&start_t);
// 		Dec(&ct, P0, &RKey, EKey.PK, EKey.R, rID, sID, 32, m);
// 		QueryPerformanceCounter(&stop_t);
// 		exe_time += 1e3 * (stop_t.QuadPart - start_t.QuadPart) / freq.QuadPart;
// 	}
// 	printf("�����㷨��ʱ�俪�� = %lf ms \n", exe_time / counter);

// 	printf("\n");
// 	printf("%s\n", message);
// 	printf("Plaintext:\n");
// 	for (int i = 0; i < len; i++)
// 	{
// 		printf("%02X", m[i]);
// 	}

// 	exe_time = 0;
// 	for (i = 0; i < counter; i++)
// 	{
// 		QueryPerformanceCounter(&start_t);
// 		Dec(&ct, P0, &RKey, EKey.PK, RKey.PK, rID, sID, 32, m);
// 		QueryPerformanceCounter(&stop_t);
// 		exe_time += 1e3 * (stop_t.QuadPart - start_t.QuadPart) / freq.QuadPart;
// 	}
// 	printf("�����㷨��ʱ�俪�� = %lf ms \n", exe_time / counter);

// 	printf("\n");
// 	printf("%s\n", message);
// 	printf("Plaintext:\n");
// 	for (int i = 0; i < len; i++)
// 	{
// 		printf("%02X", m[i]);
// 	}

// 	printf("\n");
// 	printf("%s\n", m);

// 	printf("\n");

// 	free(m);
// 	free(ct.v);
// 	mirkill(msk);
// 	epoint_free(P0);
// 	mirkill(EKey.x);
// 	mirkill(EKey.d);
// 	epoint_free(EKey.PK);
// 	epoint_free(EKey.R);
// 	mirkill(RKey.x);
// 	mirkill(RKey.d);
// 	epoint_free(RKey.PK);
// 	epoint_free(RKey.R);

// 	system("pause");
// 	return 0;
// }
