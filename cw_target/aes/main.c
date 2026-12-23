#include "hal.h"
#include "simpleserial.h"
#include "aes_impl.h"
#include <stddef.h>
#include <stdint.h>

static AES_Impl_Context aes_ctx;
static uint8_t key_loaded;

uint8_t aes_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 16) {
        return 0x12;
    }
    AES_Impl_Init(&aes_ctx, data, NULL);
    key_loaded = 1;
    return 0x00;
}

uint8_t aes_cmd_pt(uint8_t *data, uint8_t len)
{
    uint8_t ciphertext[16];

    if (len != 16) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    trigger_high();
    AES_Impl_Encrypt_Block(&aes_ctx, data, ciphertext);
    trigger_low();
    simpleserial_put('r', 16, ciphertext);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 16, aes_cmd_key);
    simpleserial_addcmd('p', 16, aes_cmd_pt);

    while (1) {
        simpleserial_get();
    }
}
