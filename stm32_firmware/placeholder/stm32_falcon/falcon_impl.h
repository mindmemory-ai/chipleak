#ifndef __FALCON_IMPL_H
#define __FALCON_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define FALCON_IMPL_PUBKEY_BYTES  897
#define FALCON_IMPL_SECKEY_BYTES 2091
#define FALCON_IMPL_SIG_MAX      666

void Falcon_Impl_KeyPair(uint8_t* pk, uint8_t* sk);
void Falcon_Impl_Sign(const uint8_t* sk, const uint8_t* msg, uint32_t msg_len, uint8_t* sig, uint32_t* sig_len);
int Falcon_Impl_Verify(const uint8_t* pk, const uint8_t* msg, uint32_t msg_len, const uint8_t* sig, uint32_t sig_len);

#ifdef __cplusplus
}
#endif

#endif /* __FALCON_IMPL_H */
