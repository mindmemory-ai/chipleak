#include "hal.h"
#include "simpleserial.h"
#include "hqc_impl.h"
#include <stdint.h>
#include <string.h>

static HQC_Context hqc_ctx;
static uint8_t key_loaded;
static uint8_t hqc_ct[4448]; /* HQC_CIPHERTEXTBYTES=4433, padded to 32-byte chunks */
static uint8_t hqc_ss[HQC_SSBYTES];

/* 覆盖 hqc.c 的弱钩子：把触发窗收紧到秘密钥基乘 (y * u) */
void hqc_secret_mul_before(void) { trigger_high(); }
void hqc_secret_mul_after(void) { trigger_low(); }

/* k: 32 字节种子 -> 确定性密钥生成 */
uint8_t hqc_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    HQC_LoadKey(&hqc_ctx, data);
    key_loaded = 1;
    return 0x00;
}

/* p: 32 字节 coins -> 封装，结果存入内部 ct/ss（无触发） */
uint8_t hqc_cmd_encaps(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    HQC_Encapsulate(&hqc_ctx, data, hqc_ct, hqc_ss);
    return 0x00;
}

/* d: 1 字节 -> 解封装内部 ct（秘密钥运算，触发脚高电平），回传 64 字节 ss */
uint8_t hqc_cmd_decaps(uint8_t *data, uint8_t len)
{
    (void)data;
    if (len != 1) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    HQC_Decapsulate(&hqc_ctx, hqc_ct, hqc_ss);
    simpleserial_put('r', HQC_SSBYTES, hqc_ss);
    return 0x00;
}

/* o: 1 字节 idx (0..138) -> 读取内部 ct 的 32 字节分块 (4433 = 138*32 + 17) */
uint8_t hqc_cmd_read(uint8_t *data, uint8_t len)
{
    if (len != 1) {
        return 0x12;
    }
    if (data[0] > 138) {
        return 0x10;
    }
    simpleserial_put('r', 32, hqc_ct + (unsigned)data[0] * 32u);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 32, hqc_cmd_key);
    simpleserial_addcmd('p', 32, hqc_cmd_encaps);
    simpleserial_addcmd('d', 1, hqc_cmd_decaps);
    simpleserial_addcmd('o', 1, hqc_cmd_read);

    while (1) {
        simpleserial_get();
    }
}
