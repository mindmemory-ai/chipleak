#ifndef VECTOR_H
#define VECTOR_H


/**
 * @file vector.h
 * @brief Header file for vector.c
 */
#include "shake_prng.h"
#include <stddef.h>
#include <stdint.h>

void vect_set_random_fixed_weight(seedexpander_state *ctx, uint64_t *v, uint16_t weight);

void vect_set_random(seedexpander_state *ctx, uint64_t *v);


void vect_add(uint64_t *o, const uint64_t *v1, const uint64_t *v2, size_t size);

uint8_t vect_compare(const uint8_t *v1, const uint8_t *v2, size_t size);

void vect_resize(uint64_t *o, uint32_t size_o, const uint64_t *v, uint32_t size_v);


#endif
