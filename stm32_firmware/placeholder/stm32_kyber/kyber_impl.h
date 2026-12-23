#ifndef __KYBER_IMPL_H
#define __KYBER_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* Kyber 参数占位 */
#define KYBER_IMPL_PUBKEY_BYTES  1184
#define KYBER_IMPL_CIPHERTEXT_BYTES 1088
#define KYBER_IMPL_SS_BYTES     32

/* 上下文占位 */
typedef struct {
    uint8_t placeholder[256];
} Kyber_Impl_Context;

void Kyber_Impl_KeyPair(uint8_t* pk, uint8_t* sk);
void Kyber_Impl_Encapsulate(const uint8_t* pk, uint8_t* ct, uint8_t* ss);
void Kyber_Impl_Decapsulate(const uint8_t* sk, const uint8_t* ct, uint8_t* ss);

#ifdef __cplusplus
}
#endif

#endif /* __KYBER_IMPL_H */
