#ifndef __SPHINCS_IMPL_H
#define __SPHINCS_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define SPHINCS_IMPL_PUBKEY_BYTES 32
#define SPHINCS_IMPL_SECKEY_BYTES 64
#define SPHINCS_IMPL_SIG_MAX      17088

void Sphincs_Impl_KeyPair(uint8_t* pk, uint8_t* sk);
void Sphincs_Impl_Sign(const uint8_t* sk, const uint8_t* msg, uint32_t msg_len, uint8_t* sig, uint32_t* sig_len);
int Sphincs_Impl_Verify(const uint8_t* pk, const uint8_t* msg, uint32_t msg_len, const uint8_t* sig, uint32_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* __SPHINCS_IMPL_H */
