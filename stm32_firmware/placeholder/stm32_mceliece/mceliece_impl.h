#ifndef __MCELIECE_IMPL_H
#define __MCELIECE_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define MCELIECE_IMPL_PUBKEY_BYTES  (1357824)
#define MCELIECE_IMPL_CIPHERTEXT_BYTES 240
#define MCELIECE_IMPL_SS_BYTES      32

void McEliece_Impl_KeyPair(uint8_t* pk, uint8_t* sk);
void McEliece_Impl_Encapsulate(const uint8_t* pk, uint8_t* ct, uint8_t* ss);
void McEliece_Impl_Decapsulate(const uint8_t* sk, const uint8_t* ct, uint8_t* ss);

#ifdef __cplusplus
}
#endif

#endif /* __MCELIECE_IMPL_H */
