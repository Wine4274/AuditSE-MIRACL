#include <stdio.h>
#include "miracl.h"
#include "ecc_curve.h"
#include "ecc_test.h"

int main()
{
    printf("STEP 1: start\n");

    miracl *mip = mirsys(100, 0);
    if (mip == NULL)
    {
        printf("STEP 2: mirsys failed\n");
        return 1;
    }

    printf("STEP 2: mirsys ok\n");

    mip->IOBASE = 10;

    printf("STEP 3: init curve\n");
    ecc_init(mip);

    printf("STEP 4: run tests\n");
    run_all_tests();

    printf("STEP 5: done\n");

    mirexit();
    return 0;
}