#include <stdio.h>
#include "ecc_curve.h"
#include "ecc_test.h"

void run_all_tests()
{
    big k2 = mirvar(2);
    big k3 = mirvar(3);
    big k5 = mirvar(5);

    epoint *G = ecc_create_base_point();
    epoint *P2 = epoint_init();
    epoint *P3 = epoint_init();
    epoint *P5 = epoint_init();
    epoint *SUM = epoint_init();
    epoint *TMP = epoint_init();

    printf("===== ECC TEST START =====\n");

    ecc_print_point("G", G);

    /* 2G */
    ecurve_mult(k2, G, P2);
    ecc_print_point("2G", P2);

    /* 3G */
    ecurve_mult(k3, G, P3);
    ecc_print_point("3G", P3);

    /* 5G */
    ecurve_mult(k5, G, P5);
    ecc_print_point("5G", P5);

    /* 2G + 3G */
    epoint_copy(P2, SUM);
    epoint_copy(P3, TMP);
    epoint_norm(TMP);
    ecurve_add(TMP, SUM);

    ecc_print_point("2G + 3G", SUM);

    /* 验证 */
    if (epoint_comp(SUM, P5))
        printf("[OK] 2G + 3G == 5G\n");
    else
        printf("[FAIL] 2G + 3G != 5G\n");

    if (ecc_is_infinity(P5))
        printf("[OK] 5G is infinity\n");
    else
        printf("[FAIL] 5G is not infinity\n");

    printf("===== ECC TEST END =====\n");

    /* 释放 */
    epoint_free(G);
    epoint_free(P2);
    epoint_free(P3);
    epoint_free(P5);
    epoint_free(SUM);
    epoint_free(TMP);

    mirkill(k2);
    mirkill(k3);
    mirkill(k5);
}