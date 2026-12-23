#ifndef CODE_H
#define CODE_H


/**
 * @file code.h
 * @brief Header file of code.c
 */

#include <stdint.h>

void code_encode(uint64_t *em, const uint8_t *message);

void code_decode(uint8_t *m, const uint64_t *em);


#endif
