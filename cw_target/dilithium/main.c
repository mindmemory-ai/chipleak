#include "hal.h"
#include "simpleserial.h"
#include "dilithium_impl.h"
#include <stdint.h>
#include <string.h>

static Dilithium_Context dilithium_ctx;
static uint8_t key_loaded;
static uint8_t dilithium_signature[DILITHIUM_SIG_SIZE];

uint8_t dilithium_cmd_key(uint8_t *data, uint8_t len)
{
    if (len != 32) {
        return 0x12;
    }
    Dilithium_LoadKey(&dilithium_ctx, data);
    key_loaded = 1;
    return 0x00;
}

uint8_t dilithium_cmd_sign(uint8_t *data, uint8_t len)
{
    uint8_t message[32];

    if (len != 16) {
        return 0x12;
    }
    if (!key_loaded) {
        return 0x11;
    }
    memset(message, 0, sizeof(message));
    memcpy(message, data, 16);
    trigger_high();
    /* arm-none-eabi-gcc -fstack-usage: Dilithium_Sign.part.0 uses 28784 bytes. */
    Dilithium_Sign(&dilithium_ctx, message, dilithium_signature);
    trigger_low();
    return 0x00;
}

uint8_t dilithium_cmd_read(uint8_t *data, uint8_t len)
{
    if (len != 1) {
        return 0x12;
    }
    if (data[0] > 72) {
        return 0x10;
    }
    simpleserial_put('r', 32, dilithium_signature + (unsigned)data[0] * 32u);
    return 0x00;
}

int main(void)
{
    platform_init();
    init_uart();
    trigger_setup();

    simpleserial_init();
    simpleserial_addcmd('k', 32, dilithium_cmd_key);
    simpleserial_addcmd('p', 16, dilithium_cmd_sign);
    simpleserial_addcmd('o', 1, dilithium_cmd_read);

    while (1) {
        simpleserial_get();
    }
}
