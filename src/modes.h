#ifndef MODES_H
#define MODES_H

#include "kuznyechik.h"

#define BLCK_COUNT 3

void ECB_Encrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size);
void ECB_Decrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size);
void Simple_Encrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size, uint8_t* internal);
void OMAC_Encrypt(uint8_t* in_buf, uint8_t* Omac, uint8_t* key, uint64_t num_blocks);
void Simple_Decrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size, uint8_t* internal);
void Simple_Encrypt_deinit(uint8_t* in_buf, uint8_t* out_buf, uint64_t size, uint8_t* internal);
void Simple_Decrypt_deinit(uint8_t* in_buf, uint8_t* out_buf, uint64_t size, uint8_t* internal);

#endif // MODES_H