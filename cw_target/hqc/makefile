# Hey Emacs, this is a -*- makefile -*-
#----------------------------------------------------------------------------
#
# Makefile for ChipWhisperer CW-Lite HQC-128 target
#
#----------------------------------------------------------------------------

TARGET = simpleserial-hqc
CRYPTO_TARGET = NONE
SRC += main.c
SRC += hqc_impl.c
SRC += hqc_rng.c
SRC += code.c
SRC += fft.c
SRC += gf.c
SRC += gf2x.c
SRC += hqc.c
SRC += kem.c
SRC += parsing.c
SRC += reed_muller.c
SRC += reed_solomon.c
SRC += shake_ds.c
SRC += shake_prng.c
SRC += vector.c
SRC += fips202.c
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
