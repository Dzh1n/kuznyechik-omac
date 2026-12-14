#include "modes.h"

void ECB_Encrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size) {
    uint64_t num_blocks = size / BLCK_SIZE;
    for (uint64_t i = 0; i < num_blocks; i++) {
        GOST_Kuz_Encrypt(in_buf + i * BLCK_SIZE, out_buf + i * BLCK_SIZE);
    }
}

void ECB_Decrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t size) {
    uint64_t num_blocks = size / BLCK_SIZE;
    for (uint64_t i = 0; i < num_blocks; i++) {
        GOST_Kuz_Decrypt(in_buf + i * BLCK_SIZE, out_buf + i * BLCK_SIZE);
    }
}

void Simple_Encrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t num_blocks, uint8_t* internal) {
    for (uint64_t i = 0; i < num_blocks - 1; i++) {
        GOST_Kuz_Encrypt(in_buf + i * BLCK_SIZE, out_buf + i * BLCK_SIZE);
    }
}

void Simple_Encrypt_deinit(uint8_t* in_buf, uint8_t* out_buf, uint64_t num_blocks, uint8_t* internal) {
    GOST_Kuz_Encrypt(in_buf + (num_blocks - 1) * BLCK_SIZE, out_buf + (num_blocks - 1) * BLCK_SIZE);
}

void Simple_Decrypt(uint8_t* in_buf, uint8_t* out_buf, uint8_t* key, uint64_t num_blocks, uint8_t* internal) {
    for (uint64_t i = 0; i < num_blocks - 1; i++) {
        GOST_Kuz_Decrypt(in_buf + i * BLCK_SIZE, out_buf + i * BLCK_SIZE);
    }
}

void Simple_Decrypt_deinit(uint8_t* in_buf, uint8_t* out_buf, uint64_t num_blocks, uint8_t* internal) {
    GOST_Kuz_Decrypt(in_buf + (num_blocks - 1) * BLCK_SIZE, out_buf + (num_blocks - 1) * BLCK_SIZE);
}

void OMAC_Encrypt(uint8_t* in_buf, uint8_t* Omac, uint8_t* key, uint64_t num_blocks) {
    for (uint64_t i = 0; i < num_blocks - 1; i++) {
        for (int j = 0; j < BLCK_SIZE; j++) {
            Omac[j] ^= in_buf[i * BLCK_SIZE + j];
        }
        GOST_Kuz_Encrypt(Omac, Omac);
    }
}