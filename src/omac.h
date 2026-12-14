#ifndef OMAC_H
#define OMAC_H

#include <stdint.h>

void omac_subkey(uint8_t* key, uint8_t* K1, uint8_t* K2);

#endif