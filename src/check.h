#ifndef CHECK_H
#define CHECK_H

#define BLOCK_SIZE 8
#define BLOCK_COUNT 3

#define MAX_LOGIN_SIZE 15
#define KUZ_KEY_SIZE 32
#define TIMESTAMP_SIZE 10
#define HASH_SIZE 32

#define PAD_MODE_1 0x01
#define PAD_MODE_2 0x02
#define PAD_MODE_3 0x03

#include <stdint.h>
#include <stdio.h>

extern uint64_t get_file_size(FILE* f);
extern void print_cipher_blck(uint8_t* state, uint64_t size);
extern uint8_t* streebog(uint8_t* message, uint64_t len);

#define test_OMAC_generation_file_in "Test_Omac.txt"
#define test_OMAC_generation_file_out "Test_Omac_out.txt"
#define test_key_info "Key_Omac_test.txt"
int check_OMAC();

#endif // !CHECK_H
