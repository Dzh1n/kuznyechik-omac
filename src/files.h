#ifndef FILES_H
#define FILES_H
#define _CRT_SECURE_NO_WARNINGS
#define PAD_MODE_1 0x01
#define PAD_MODE_2 0x02
#define PAD_MODE_3 0x03

#define MAX_LOGIN_SIZE 15
#define AUTH_KEY_SIZE 32
#define SALT_SIZE 15
#define HASH_SIZE 32
#define MAGMA_KEY_SIZE 32
#define TIMESTAMP_SIZE 10

#include "modes.h"
#include <stdio.h>

extern void safe_prefree(void* ptr, uint64_t size);

typedef struct {
	uint8_t login[MAX_LOGIN_SIZE+1];
	uint8_t key[AUTH_KEY_SIZE+1];
	uint8_t timestamp[TIMESTAMP_SIZE+1];
} auth_key_struct;
#define AUTH_KEY_TRUE_SIZE (MAX_LOGIN_SIZE+AUTH_KEY_SIZE+TIMESTAMP_SIZE)

typedef struct {
	uint8_t login[MAX_LOGIN_SIZE+2];
	uint8_t role;
	uint8_t salt[SALT_SIZE+1];
	uint8_t hash[HASH_SIZE+1];
} hashed_auth_key;
#define HASHED_AUTH_KEY_SIZE (MAX_LOGIN_SIZE+2+SALT_SIZE+HASH_SIZE)

typedef struct {
	uint8_t login[MAX_LOGIN_SIZE+2];
	uint8_t key[MAGMA_KEY_SIZE+1];
	uint8_t timestamp[TIMESTAMP_SIZE+1];
} key_info_struct;
#define KEY_INFO_KEY_SIZE (MAX_LOGIN_SIZE+1+MAGMA_KEY_SIZE+TIMESTAMP_SIZE)

#define BUFF_SIZE (1024*1024)

uint64_t get_file_size(FILE* f);

void
ECB_Encrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t mode);

void
ECB_Decrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t mode);

int
OMAC_Decrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t pad_mode);

void
get_all_hashed_auth_keys(FILE* auth_keys, hashed_auth_key* all_hashed_auth_keys, uint64_t size);

void OMAC_Encrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t pad_mode);

#endif // FILES_H
