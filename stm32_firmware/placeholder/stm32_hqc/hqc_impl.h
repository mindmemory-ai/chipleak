#ifndef __HQC_IMPL_H
#define __HQC_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define HQC_IMPL_PUBKEY_BYTES   (2*2560)
#define HQC_IMPL_CIPHERTEXT_BYTES 2560
#define HQC_IMPL_SS_BYTES      64

typedef struct { uint8_t placeholder[256]; } HQC_Impl_Context;

void HQC_Impl_KeyPair(uint8_t* pk, uint8_t* sk);
void HQC_Impl_Encapsulate(const uint8_t* pk, uint8_t* ct, uint8_t* ss);
void HQC_Impl_Decapsulate(const uint8_t* sk, const uint8_t* ct, uint8_t* ss);

#ifdef __cplusplus
}
#endif

#endif /* __HQC_IMPL_H */
