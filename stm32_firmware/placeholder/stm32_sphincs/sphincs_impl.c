#include "sphincs_impl.h"

void Sphincs_Impl_KeyPair(uint8_t* pk, uint8_t* sk) { (void)pk; (void)sk; }
void Sphincs_Impl_Sign(const uint8_t* sk, const uint8_t* msg, uint32_t msg_len, uint8_t* sig, uint32_t* sig_len) {
    (void)sk; (void)msg; (void)msg_len; (void)sig; (void)sig_len;
}
int Sphincs_Impl_Verify(const uint8_t* pk, const uint8_t* msg, uint32_t msg_len, const uint8_t* sig, uint32_t sig_len) {
    (void)pk; (void)msg; (void)msg_len; (void)sig; (void)sig_len;
    return 0;
}
