#pragma once

#include "types.h"
#include "crypto/group.h"
#include "setup.h"
/*
 * =====================================================
 * KeyGen
 * -----------------------------------------------------
 * Input : Public group parameters (G, g, p)
 * Output: (pk, sk)
 * =====================================================
 */

KeyPair KeyGen(const PublicParams &pp);
