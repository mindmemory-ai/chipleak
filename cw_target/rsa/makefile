# Hey Emacs, this is a -*- makefile -*-
#----------------------------------------------------------------------------
#
# Makefile for ChipWhisperer CW-Lite RSA-1024 target
#
#----------------------------------------------------------------------------

TARGET = simpleserial-rsa
CRYPTO_TARGET = NONE
SRC += main.c
SRC += rsa_impl.c
SRC += chunk.c
VPATH += :../common
PLATFORM = CWLITEARM
SS_VER = SS_VER_1_1

export CW_TARGET_ROOT := $(shell cd .. && pwd)
CHIPWHISPERER ?= $(CW_TARGET_ROOT)/../../chipwhisperer
FIRMWAREPATH := $(CHIPWHISPERER)/firmware/mcu

include $(FIRMWAREPATH)/simpleserial/Makefile.simpleserial
include $(FIRMWAREPATH)/Makefile.inc

EXTRAINCDIRS += $(CW_TARGET_ROOT)/platform
EXTRAINCDIRS += $(CW_TARGET_ROOT)/common
LDFLAGS := $(subst $(HALPATH)/stm32f3/LinkerScript.ld,$(CW_TARGET_ROOT)/platform/LinkerScript.ld,$(LDFLAGS))
