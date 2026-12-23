/**
 * SPHINCS+ 测试数据 - 占位
 * 算法: SPHINCS+ (SLH-DSA) 数字签名
 * 操作: sign (固定)
 */

#ifndef SPHINCS_TEST_DATA_H
#define SPHINCS_TEST_DATA_H

#include <stdint.h>

#define NUM_TRACES        100
#define TRACE_DELAY_US    100000
#define SPHINCS_MSG_MAX   256
#define SPHINCS_SIG_MAX   17088
#define SPHINCS_PUBKEY_BYTES 32
#define SPHINCS_SECKEY_BYTES 64

extern const uint8_t test_data[NUM_TRACES][SPHINCS_MSG_MAX];
extern const uint32_t test_data_len[NUM_TRACES];

#endif /* SPHINCS_TEST_DATA_H */
