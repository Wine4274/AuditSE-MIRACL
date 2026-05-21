#ifndef _HEADER_SM2_H_
#define _HEADER_SM2_H_

#include <map>
#include <string.h>

#ifdef __cplusplus
extern "C"
{
#endif

#include "miracl.h"

#ifdef __cplusplus
}
#endif

#ifdef CURVE80
#define CURVE_SIZE 20
#else
#define CURVE_SIZE 32
#endif

#define MAX_INDEX_LEN 32
#define HASH_LEN 32
#define ERR_ECURVE_INIT 0xFFFFFF01
#define KEYWORDLEN 2

#ifdef __cplusplus
extern "C"
{
#endif

    void PointAdd(epoint *kP1, epoint *kP2);
    int Curve_Init();
    void KeyGen(epoint *kP, big k);
    int UPdate(char *stl, epoint *uPK, big osk, int l, char *W, int *DB, int wL, char *sIndex);
    void Trapdoor(char *trapdoor, epoint *oPK, big usk, int l, char *keyword, int wordLen);
    int Search(char *result, int &resultLen, int *aRlen, char *ast, int &astLen, char *Trapdoor);
    bool Verify(char *result, int resultLen, int *aRlen, char *ast, int astLen);
    void Decryption(char *Message, int &outputlen, epoint *oPK, big usk, char *result, int resultLen, int *aRlen, char *aVer, int averLen, char *keyword, int wordLen);
    void GetKey(char *ckey, epoint *PK, big sk);
    void T1insert();
    void T1get();

    /*
     * Generic ECC helper functions.
     *
     * These helpers are intentionally independent from the searchable
     * encryption algorithms above. They reuse the active MIRACL curve created
     * by Curve_Init(), but they do not change T1/T2/T5 or any searchable
     * encryption state.
     */

    /*
     * Compute an elliptic-curve scalar multiplication on an arbitrary point.
     *
     * Input:
     *   P - source group element on the active curve.
     *   k - scalar in MIRACL big format.
     * Output:
     *   Q - result group element Q = k * P.
     */
    void EC_PointMul(epoint *Q, epoint *P, big k);

    /*
     * Compute scalar multiplication by the global base point.
     *
     * Input:
     *   k - scalar in MIRACL big format.
     * Output:
     *   Q - result group element Q = k * G.
     */
    void EC_BaseMul(epoint *Q, big k);

    /*
     * Compute modular multiplication in the scalar field.
     *
     * Input:
     *   a1, a2 - scalar values.
     * Output:
     *   r = a1 * a2 mod Curve_N.
     */
    void EC_ScalarMulMod(big r, big a1, big a2);

    /*
     * Hash a group element to a non-zero scalar.
     *
     * The function serializes the affine point as x || y, hashes it with
     * SHA-256, reduces the digest modulo Curve_N, and maps zero to one.
     */
    void Hash_Point_To_Scalar(big out, epoint *P);

    /*
     * Hash a scalar to a non-zero scalar.
     *
     * The scalar is serialized to 32 bytes, hashed with SHA-256, reduced
     * modulo Curve_N, and zero is mapped to one.
     */
    void Hash_Scalar_To_Scalar(big out, big in);

    /*
     * Map a scalar to a group element.
     *
     * The function first derives h = Hash_Scalar_To_Scalar(in), then returns
     * out = h * G. This is a deterministic hash-to-group style mapping.
     */
    void Hash_Scalar_To_Point(epoint *out, big in);

    /*
     * Map an arbitrary byte string to a group element.
     *
     * The function hashes msg[0..len), reduces the digest modulo Curve_N,
     * maps zero to one, and returns out = h * G.
     */
    void Hash_Bytes_To_Point(epoint *out, const char *msg, int len);

    /*
     * Fixed-size conversion helpers used by tests and protocol code.
     */
    void BigToBytes32(big x, char out[HASH_LEN]);
    void Bytes32ToBig(const char in[HASH_LEN], big x);

#ifdef __cplusplus
}
#endif

#endif
