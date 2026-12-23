# Makefile for STM32F407 Kyber (ML-KEM) Batch (Semihosting)
PREFIX = arm-none-eabi-
CC = $(PREFIX)gcc
AS = $(PREFIX)as
CP = $(PREFIX)objcopy
SZ = $(PREFIX)size

PROJECT = kyber_batch
MCU = -mcpu=cortex-m4 -mthumb -mfloat-abi=soft
FPU = -mfpu=fpv4-sp-d16
CFLAGS = $(MCU) $(FPU) -std=gnu11 -Wall -fdata-sections -ffunction-sections
ASFLAGS = $(MCU) $(FPU)
LDFLAGS = $(MCU) $(FPU) -specs=nano.specs -T$(LDSCRIPT) -Wl,-Map=$(BUILD_DIR)/$(PROJECT).map,--cref -Wl,--gc-sections
INCLUDES = -I.
C_SOURCES = main.c syscalls_semihosting.c stm32f4xx_kyber.c kyber_impl.c kyber_test_data.c system_stm32f4xx.c
ASM_SOURCES = startup_stm32f407xx.s
LDSCRIPT = STM32F407VGTx_FLASH.ld
BUILD_DIR = build
OBJECTS = $(addprefix $(BUILD_DIR)/,$(notdir $(C_SOURCES:.c=.o)))
OBJECTS += $(addprefix $(BUILD_DIR)/,$(notdir $(ASM_SOURCES:.s=.o)))

all: $(BUILD_DIR)/$(PROJECT).elf
$(BUILD_DIR):
	mkdir -p $@
$(BUILD_DIR)/%.o: %.c Makefile | $(BUILD_DIR)
	$(CC) -c $(CFLAGS) $(INCLUDES) -Wa,-a,-ad,-alms=$(BUILD_DIR)/$(notdir $(<:.c=.lst)) $< -o $@
$(BUILD_DIR)/%.o: %.s Makefile | $(BUILD_DIR)
	$(AS) $(ASFLAGS) -c $< -o $@
$(BUILD_DIR)/$(PROJECT).elf: $(OBJECTS) Makefile
	$(CC) $(OBJECTS) $(LDFLAGS) -o $@
	$(SZ) $@
clean:
	rm -rf $(BUILD_DIR)
.PHONY: all clean
