# Hey Emacs, this is a -*- makefile -*-
#----------------------------------------------------------------------------
#
# Makefile for ChipWhisperer CW-Lite Dilithium target
#
#----------------------------------------------------------------------------

TARGET = simpleserial-dilithium
CRYPTO_TARGET = NONE
SRC += main.c
SRC += dilithium_impl.c
SRC += fips202.c
SRC += packing.c
PLATFORM = CWLITEARM
SS_VER = SS_VER_1_1

export CW_TARGET_ROOT := $(shell cd .. && pwd)
CHIPWHISPERER ?= $(CW_TARGET_ROOT)/../../chipwhisperer
FIRMWAREPATH := $(CHIPWHISPERER)/firmware/mcu

include $(FIRMWAREPATH)/simpleserial/Makefile.simpleserial
include $(FIRMWAREPATH)/Makefile.inc

# ChipLeak: use internal HSI clock so the target runs without the external
# clkgen on HS2. Baud (38400) is still within tolerance at 8 MHz.
CDEFS += -DUSE_INTERNAL_CLK

EXTRAINCDIRS += $(CW_TARGET_ROOT)/platform
LDFLAGS := $(subst $(HALPATH)/stm32f3/LinkerScript.ld,$(CW_TARGET_ROOT)/platform/LinkerScript.ld,$(LDFLAGS))
