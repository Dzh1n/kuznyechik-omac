#include "omac.h"
#include "kuznyechik.h"

// Правильный логический сдвиг 128-битного блока влево
static void shift_left_128(uint8_t *block) {
    for (int i = 0; i < 15; i++) {
        block[i] = (block[i] << 1) | (block[i+1] >> 7);
    }
    block[15] <<= 1;
}

void omac_subkey(uint8_t* key, uint8_t* K1, uint8_t* K2) {
    uint8_t R[16] = { 0 };

    // Шаг 1: Шифруем нулевой блок ключом (R = E_k(0^128))
    GOST_Kuz_Expand_Key_Single(key);
    GOST_Kuz_Encrypt(R, R);

    // Шаг 2: Выработка K1
    memcpy(K1, R, 16);
    int msb_R = K1[0] & 0x80;
    shift_left_128(K1);
    if (msb_R) {
        K1[15] ^= 0x87; // Константа B_128 для Кузнечика
    }

    // Шаг 3: Выработка K2
    memcpy(K2, K1, 16);
    int msb_K1 = K2[0] & 0x80;
    shift_left_128(K2);
    if (msb_K1) {
        K2[15] ^= 0x87;
    }
}