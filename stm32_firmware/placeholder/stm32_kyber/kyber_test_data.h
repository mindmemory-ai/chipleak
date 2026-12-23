/**
 * Kyber (ML-KEM) 测试数据 - 占位
 * 算法: ML-KEM KEM
 * 操作: encapsulate (固定)
 */

#ifndef KYBER_TEST_DATA_H
#define KYBER_TEST_DATA_H

#include <stdint.h>

#define NUM_TRACES        100
#define TRACE_DELAY_US   100000
#define KYBER_PUBKEY_MAX 1184
#define KYBER_CIPHERTEXT_MAX 1088
#define KYBER_SS_MAX     32
#define TEST_DATA_LEN    32

/* 占位：每条 trace 输入长度固定 */
extern const uint8_t test_data[NUM_TRACES][TEST_DATA_LEN];
extern const uint32_t test_data_len[NUM_TRACES];

#endif /* KYBER_TEST_DATA_H */
