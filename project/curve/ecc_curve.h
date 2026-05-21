#ifndef ECC_CURVE_H
#define ECC_CURVE_H

#include "miracl.h"

/* 初始化曲线 */
void ecc_init(miracl *mip);

/* 创建基点 G */
epoint *ecc_create_base_point();

/* 打印点 */
void ecc_print_point(const char *name, epoint *P);

/* 判断是否无穷远点 */
int ecc_is_infinity(epoint *P);

#endif