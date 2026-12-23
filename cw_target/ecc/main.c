#include "hal.h"
#include "simpleserial.h"
#include "ecc_impl.h"
#include <stddef.h>
#include <stdint.h>

static ECC_Impl_Context ecc_ctx;

uint8_t ecc_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    ECC_Impl_LoadKey(&ecc_ctx, data);
    return 0x00;
}

uint8_t ecc_cmd_sign(uint8_t *data, uint8_t len)
{
    uint8_t signature[64];

    if (len != 32) {
        return 0x12;
    }
    if (!ecc_ctx.key_loaded) {
        return 0x11;
    }
    trigger_high();
    ECC_Impl_Sign(&ecc_ctx, data, signature);
    trigger_low();
    simpleserial_put('r', 64, signature);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    ECC_Impl_Init(&ecc_ctx);

    simpleserial_init();
    simpleserial_addcmd('k', 32, ecc_cmd_key);
    simpleserial_addcmd('p', 32, ecc_cmd_sign);

    while (1) {
        simpleserial_get();
    }
}
