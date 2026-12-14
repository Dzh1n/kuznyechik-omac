#ifndef KUZNYECHIK_H
#define KUZNYECHIK_H

#include <stdint.h>
#include <string.h>

// Для Кузнечика размер блока строго 16 байт
#define BLCK_SIZE 16 

void GOST_Kuz_Expand_Key(const uint8_t* key_1, const uint8_t* key_2);
void GOST_Kuz_Encrypt(const uint8_t* in_blk, uint8_t* out_blk);
void GOST_Kuz_Decrypt(const uint8_t* in_blk, uint8_t* out_blk);
void GOST_Kuz_Expand_Key_Single(const uint8_t* key);
void init_L_table();
void benchmark_key_rotation(int rotation_freq);

#endif