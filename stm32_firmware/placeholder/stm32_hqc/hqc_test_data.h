/**
 * HQC 测试数据 - 占位
 * 算法: HQC KEM (Hamming Quasi-Cyclic)
 * 操作: encapsulate (固定)
 */

#ifndef HQC_TEST_DATA_H
#define HQC_TEST_DATA_H

#include <stdint.h>

#define NUM_TRACES        100
#define TRACE_DELAY_US    100000
#define HQC_INPUT_LEN     32
#define HQC_CIPHERTEXT_MAX 2560
#define HQC_SS_MAX        64

extern const uint8_t test_data[NUM_TRACES][HQC_INPUT_LEN];
extern const uint32_t test_data_len[NUM_TRACES];

#endif /* HQC_TEST_DATA_H */
