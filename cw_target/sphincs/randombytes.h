#ifndef SPHINCS_RANDOMBYTES_H
#define SPHINCS_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

/*
 * Deterministic RNG stub. SPHINCS+ keygen uses crypto_sign_seed_keypair and
 * signing is deterministic (optrand=0), so randombytes is only referenced by
 * the unused crypto_sign_keypair. Kept deterministic for reproducibility.
 */
int randombytes(uint8_t *output, size_t n);

#endif /* SPHINCS_RANDOMBYTES_H */
