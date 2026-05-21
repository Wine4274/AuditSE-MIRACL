#include <stdio.h>
#include "ecc_curve.h"

/* 曲线参数：y^2 = x^3 + 2x + 3 mod 97 */
static big p, a, b;
static big gx, gy;

void ecc_init(miracl *mip)
{
    printf("ecc_init: enter\n");
    fflush(stdout);

    mip->IOBASE = 10;
    printf("ecc_init: IOBASE set\n");
    fflush(stdout);

    p = mirvar(97);
    printf("ecc_init: p ok\n");
    fflush(stdout);

    a = mirvar(2);
    printf("ecc_init: a ok\n");
    fflush(stdout);

    b = mirvar(3);
    printf("ecc_init: b ok\n");
    fflush(stdout);

    gx = mirvar(3);
    printf("ecc_init: gx ok\n");
    fflush(stdout);

    gy = mirvar(6);
    printf("ecc_init: gy ok\n");
    fflush(stdout);

    ecurve_init(a, b, p, MR_PROJECTIVE);
    printf("ecc_init: curve init ok\n");
    fflush(stdout);
}

epoint *ecc_create_base_point()
{
    epoint *G = epoint_init();

    if (!epoint_set(gx, gy, 0, G))
    {
        printf("Error: Base point is not on curve\n");
        return NULL;
    }

    return G;
}

void ecc_print_point(const char *name, epoint *P)
{
    big x = mirvar(0);
    big y = mirvar(0);

    if (point_at_infinity(P))
    {
        printf("%s = O\n", name);
    }
    else
    {
        epoint_get(P, x, y);
        printf("%s = (", name);
        cotnum(x, stdout);
        printf(", ");
        cotnum(y, stdout);
        printf(")\n");
    }

    mirkill(x);
    mirkill(y);
}

int ecc_is_infinity(epoint *P)
{
    return point_at_infinity(P);
}