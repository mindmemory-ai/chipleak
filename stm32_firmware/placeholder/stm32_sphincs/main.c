/**
 * SPHINCS+ 批处理固件（占位）
 */
#include <stdio.h>
#include <stdint.h>
#include "stm32f4xx_sphincs.h"
#include "sphincs_test_data.h"

void semihosting_exit(int code);
void delay_cycles(volatile uint32_t c) { while(c--); }
void print_hex(const char* l, const uint8_t* d, uint32_t len) {
    printf("%s", l);
    for (uint32_t i = 0; i < len; i++) printf("%02x", d[i]);
    printf("\n");
}

int main(void) {
    printf("========================================\n  STM32 SPHINCS+ Batch Firmware\n========================================\n\n");
    Sphincs_Init();
    uint8_t sig[SPHINCS_SIG_MAX];
    uint32_t sig_len;
    for (int i = 0; i < NUM_TRACES; i++) {
        print_hex("INPUT:", test_data[i], test_data_len[i]);
        fflush(stdout);
        printf("TRACE_START:%d\n", i); fflush(stdout);
        delay_cycles(TRACE_DELAY_US * 100);
        Sphincs_ProcessCommand(SPHINCS_CMD_SIGN, test_data[i], test_data_len[i], sig, &sig_len);
        printf("TRACE_END:%d\n", i); fflush(stdout);
        print_hex("OUTPUT:", sig, sig_len); fflush(stdout);
    }
    printf("BATCH_COMPLETE\n"); fflush(stdout);
    semihosting_exit(0);
    return 0;
}
