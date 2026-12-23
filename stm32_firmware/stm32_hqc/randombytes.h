#ifndef HQC_RANDOMBYTES_H
#define HQC_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

/*
 * Deterministic RNG for the firmware: a SHAKE-256 stream seeded once.
 * Replaces PQClean's OS-entropy randombytes so keygen/encapsulation are
 * reproducible from a 32-byte seed, mirroring Kyber's Kyber_LoadKey.
 */
int randombytes(uint8_t *output, size_t n);

void randombytes_seed(const uint8_t *seed, size_t seedlen);

#endif /* HQC_RANDOMBYTES_H */
