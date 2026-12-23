/**
 * Kyber (ML-KEM) 批处理模式固件（占位）
 * 从头文件读取测试数据，执行 KEM 封装/解封装（固定），输出 TRACE 标记
 * 具体实现待后续完成
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "stm32f4xx_kyber.h"
#include "kyber_test_data.h"

void semihosting_exit(int code);

void delay_cycles(volatile uint32_t count) {
    while(count--);
}

void print_hex(const char* label, const uint8_t* data, uint32_t len) {
    printf("%s", label);
    for (uint32_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

int main(void) {
    printf("========================================\n");
    printf("  STM32 Kyber (ML-KEM) Batch Firmware\n");
    printf("========================================\n\n");

    printf("Initializing Kyber...\n");
    Kyber_Init();
    printf("Kyber initialized\n\n");

    printf("Configuration:\n");
    printf("  Traces: %d\n", NUM_TRACES);
    printf("  Operation: ENCAPS (fixed)\n");
    printf("  Trace Delay: %d us\n", TRACE_DELAY_US);
    printf("\n");

    uint8_t ciphertext[KYBER_CIPHERTEXT_MAX];
    uint8_t shared_secret[KYBER_SS_MAX];
    uint32_t ct_len, ss_len;

    printf("========================================\n");
    printf("  Starting Batch Processing\n");
    printf("========================================\n\n");

    for (int i = 0; i < NUM_TRACES; i++) {
        print_hex("INPUT:", test_data[i], TEST_DATA_LEN);
        fflush(stdout);

        printf("TRACE_START:%d\n", i);
        fflush(stdout);
        delay_cycles(TRACE_DELAY_US * 100);

        Kyber_ProcessCommand(KYBER_CMD_ENCAPS, test_data[i], test_data_len[i],
                             ciphertext, &ct_len, shared_secret, &ss_len);

        printf("TRACE_END:%d\n", i);
        fflush(stdout);

        print_hex("OUTPUT:", shared_secret, ss_len);
        fflush(stdout);

        if ((i + 1) % 10 == 0) {
            printf("\nProgress: %d/%d (%.1f%%)\n\n", i + 1, NUM_TRACES, 100.0 * (i + 1) / NUM_TRACES);
            fflush(stdout);
        }
    }

    printf("\n========================================\n");
    printf("  Batch Processing Complete\n");
    printf("========================================\n");
    printf("BATCH_COMPLETE\n");
    fflush(stdout);

    semihosting_exit(0);
    return 0;
}
