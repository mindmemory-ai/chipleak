#ifndef __KYBER_IMPL_H
#define __KYBER_IMPL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* ML-KEM-512 (FIPS 203 / pq-crystals Kyber512), KYBER_K = 2 */
#define KYBER_N                 256
#define KYBER_Q                 3329
#define KYBER_SYMBYTES          32
#define KYBER_SSBYTES           32
#define KYBER_POLYBYTES         384
#define KYBER_ETA1              3
#define KYBER_ETA2              2

#define KYBER_POLYVECBYTES             (2 * KYBER_POLYBYTES)      /* 768 */
#define KYBER_POLYCOMPRESSEDBYTES      128
#define KYBER_POLYVECCOMPRESSEDBYTES   (2 * 320)                  /* 640 */

#define KYBER_INDCPA_MSGBYTES          KYBER_SYMBYTES
#define KYBER_INDCPA_PUBLICKEYBYTES    (KYBER_POLYVECBYTES + KYBER_SYMBYTES)  /* 800 */
#define KYBER_INDCPA_SECRETKEYBYTES    KYBER_POLYVECBYTES                    /* 768 */
#define KYBER_INDCPA_BYTES             (KYBER_POLYVECCOMPRESSEDBYTES + KYBER_POLYCOMPRESSEDBYTES) /* 768 */

#define KYBER_PUBLICKEYBYTES           KYBER_INDCPA_PUBLICKEYBYTES            /* 800 */
#define KYBER_SECRETKEYBYTES           (KYBER_INDCPA_SECRETKEYBYTES + KYBER_INDCPA_PUBLICKEYBYTES + 2*KYBER_SYMBYTES) /* 1632 */
#define KYBER_CIPHERTEXTBYTES          KYBER_INDCPA_BYTES                     /* 768 */

#define KYBER_KEY_SIZE                 32

/* 密钥上下文：sk[0..767] = indcpa s；sk[768..1567] = pk；sk[1568..1599] = H(pk)；
 * sk[1600..1631] = z。 */
typedef struct {
    uint8_t pk[KYBER_PUBLICKEYBYTES];
    uint8_t sk[KYBER_SECRETKEYBYTES];
    uint8_t key_loaded;
} Kyber_Context;

/**
 * @brief 初始化 Kyber 上下文（清零状态，不生成密钥）
 */
void Kyber_Impl_Init(Kyber_Context* ctx);

/**
 * @brief 从 32 字节种子确定性生成密钥对
 *        派生 coins64 = SHAKE256(seed, 32)，调用 keypair_derand。
 */
void Kyber_LoadKey(Kyber_Context* ctx, const uint8_t* seed);

/**
 * @brief 封装：coins 为 32 字节随机硬币，输出 ct[768] 与 ss[32]
 */
void Kyber_Encapsulate(const Kyber_Context* ctx, const uint8_t* coins,
                       uint8_t* ct, uint8_t* ss);

/**
 * @brief 解封装：用秘密钥从 ct[768] 恢复 ss[32]
 */
void Kyber_Decapsulate(const Kyber_Context* ctx, const uint8_t* ct, uint8_t* ss);

#ifdef __cplusplus
}
#endif

#endif /* __KYBER_IMPL_H */
