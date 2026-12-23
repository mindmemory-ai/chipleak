#include "code.h"
#include "gf2x.h"
#include "hqc.h"
#include "parameters.h"
#include "parsing.h"
#include "randombytes.h"
#include "shake_prng.h"
#include "vector.h"
#include <stdint.h>
#include <string.h>
/**
 * @file hqc.c
 * @brief Implementation of hqc.h
 */

/* ChipLeak: HQC-128's per-operation vector temporaries live in .bss (not the
 * stack) so the firmware fits the F303's 64 KiB SRAM. keygen/encrypt/decrypt
 * never run simultaneously, so they share one 7-vector pool. */
static uint64_t pke_pool[7][VEC_N_SIZE_64];

/* Weak trigger hooks so the CW-Lite can gate its capture on the secret-key
 * multiply (y * u) inside decapsulation, exactly like Kyber's basemul hook. */
__attribute__((weak)) void hqc_secret_mul_before(void) {}
__attribute__((weak)) void hqc_secret_mul_after(void) {}



/**
 * @brief Keygen of the HQC_PKE IND_CPA scheme
 *
 * The public key is composed of the syndrome <b>s</b> as well as the <b>seed</b> used to generate the vector <b>h</b>.
 *
 * The secret key is composed of the <b>seed</b> used to generate vectors <b>x</b> and  <b>y</b>.
 * As a technicality, the public key is appended to the secret key in order to respect NIST API.
 *
 * @param[out] pk String containing the public key
 * @param[out] sk String containing the secret key
 */
void hqc_pke_keygen(uint8_t *pk, uint8_t *sk) {
    seedexpander_state sk_seedexpander;
    seedexpander_state pk_seedexpander;
    uint8_t sk_seed[SEED_BYTES] = {0};
    uint8_t sigma[VEC_K_SIZE_BYTES] = {0};
    uint8_t pk_seed[SEED_BYTES] = {0};
    uint64_t *x = pke_pool[0];
    uint64_t *y = pke_pool[1];
    uint64_t *h = pke_pool[2];
    uint64_t *s = pke_pool[3];

    /* vect_set_random_fixed_weight OR-accumulates, so clear its outputs. */
    memset(x, 0, sizeof(uint64_t) * VEC_N_SIZE_64);
    memset(y, 0, sizeof(uint64_t) * VEC_N_SIZE_64);

    // Create seed_expanders for public key and secret key
    randombytes(sk_seed, SEED_BYTES);
    randombytes(sigma, VEC_K_SIZE_BYTES);
    seedexpander_init(&sk_seedexpander, sk_seed, SEED_BYTES);

    randombytes(pk_seed, SEED_BYTES);
    seedexpander_init(&pk_seedexpander, pk_seed, SEED_BYTES);

    // Compute secret key
    vect_set_random_fixed_weight(&sk_seedexpander, x, PARAM_OMEGA);
    vect_set_random_fixed_weight(&sk_seedexpander, y, PARAM_OMEGA);

    // Compute public key
    vect_set_random(&pk_seedexpander, h);
    vect_mul(s, y, h);
    vect_add(s, x, s, VEC_N_SIZE_64);

    // Parse keys to string
    hqc_public_key_to_string(pk, pk_seed, s);
    hqc_secret_key_to_string(sk, sk_seed, sigma, pk);

    seedexpander_release(&pk_seedexpander);
    seedexpander_release(&sk_seedexpander);
}



/**
 * @brief Encryption of the HQC_PKE IND_CPA scheme
 *
 * The cihertext is composed of vectors <b>u</b> and <b>v</b>.
 *
 * @param[out] u Vector u (first part of the ciphertext)
 * @param[out] v Vector v (second part of the ciphertext)
 * @param[in] m Vector representing the message to encrypt
 * @param[in] theta Seed used to derive randomness required for encryption
 * @param[in] pk String containing the public key
 */
void hqc_pke_encrypt(uint64_t *u, uint64_t *v, uint8_t *m, uint8_t *theta, const uint8_t *pk) {
    seedexpander_state vec_seedexpander;
    uint64_t *h = pke_pool[0];
    uint64_t *s = pke_pool[1];
    uint64_t *r1 = pke_pool[2];
    uint64_t *r2 = pke_pool[3];
    uint64_t *e = pke_pool[4];
    uint64_t *tmp1 = pke_pool[5];
    uint64_t *tmp2 = pke_pool[6];

    memset(r1, 0, sizeof(uint64_t) * VEC_N_SIZE_64);
    memset(r2, 0, sizeof(uint64_t) * VEC_N_SIZE_64);
    memset(e, 0, sizeof(uint64_t) * VEC_N_SIZE_64);

    // Create seed_expander from theta
    seedexpander_init(&vec_seedexpander, theta, SEED_BYTES);

    // Retrieve h and s from public key
    hqc_public_key_from_string(h, s, pk);

    // Generate r1, r2 and e
    vect_set_random_fixed_weight(&vec_seedexpander, r1, PARAM_OMEGA_R);
    vect_set_random_fixed_weight(&vec_seedexpander, r2, PARAM_OMEGA_R);
    vect_set_random_fixed_weight(&vec_seedexpander, e, PARAM_OMEGA_E);

    // Compute u = r1 + r2.h
    vect_mul(u, r2, h);
    vect_add(u, r1, u, VEC_N_SIZE_64);

    // Compute v = m.G by encoding the message
    code_encode(v, m);
    vect_resize(tmp1, PARAM_N, v, PARAM_N1N2);

    // Compute v = m.G + s.r2 + e
    vect_mul(tmp2, r2, s);
    vect_add(tmp2, e, tmp2, VEC_N_SIZE_64);
    vect_add(tmp2, tmp1, tmp2, VEC_N_SIZE_64);
    vect_resize(v, PARAM_N1N2, tmp2, PARAM_N);

    seedexpander_release(&vec_seedexpander);
}



/**
 * @brief Decryption of the HQC_PKE IND_CPA scheme
 *
 * @param[out] m Vector representing the decrypted message
 * @param[in] u Vector u (first part of the ciphertext)
 * @param[in] v Vector v (second part of the ciphertext)
 * @param[in] sk String containing the secret key
 * @returns 0
 */
uint8_t hqc_pke_decrypt(uint8_t *m, uint8_t *sigma, const uint64_t *u, const uint64_t *v, const uint8_t *sk) {
    uint64_t *x = pke_pool[0];
    uint64_t *y = pke_pool[1];
    uint64_t *tmp1 = pke_pool[2];
    uint64_t *tmp2 = pke_pool[3];

    memset(x, 0, sizeof(uint64_t) * VEC_N_SIZE_64);
    memset(y, 0, sizeof(uint64_t) * VEC_N_SIZE_64);

    // Retrieve x, y, pk from secret key. The recovered pk is never used here,
    // so write it over the free pool slots 4-5 instead of a dedicated buffer.
    hqc_secret_key_from_string(x, y, sigma, (uint8_t *)pke_pool[4], sk);

    // Compute v - u.y
    vect_resize(tmp1, PARAM_N, v, PARAM_N1N2);
    hqc_secret_mul_before();
    vect_mul(tmp2, y, u);
    hqc_secret_mul_after();
    vect_add(tmp2, tmp1, tmp2, VEC_N_SIZE_64);


    // Compute m by decoding v - u.y
    code_decode(m, tmp2);

    return 0;
}
