#ifndef ACTIONS_H
#define ACTIONS_H

#include "auth.h"

#define MAX_LOGIN_SIZE 15
#define AUTH_KEY_SIZE 32
#define MAGMA_KEY_SIZE 32
#define MAX_OPTION_SIZE 12
#define OPTIONS_BEFORE_CHECK 5

#define LACK_OF_PRIV_OPTION -2
#define UNKNOWN_OPTION -1
#define HELP_OPTION 0
#define ADD_USER_OPTION 1
#define LIST_OPTION 2
#define DEL_USER_OPTION 3
#define READ_LOGS_OPTION 4
#define EXPORT_LOG_OPTION 5
#define CIPHER_OPTION 6
#define DECIPHER_OPTION 7
#define CHECK_OPTION 8
#define EXIT_OPTION 9
#define GEN_KEY_OPTION 10


int generate_session_key(uint8_t* username, uint8_t role, uint8_t* auth_key);
int get_login(uint8_t* login);
int check_login(uint8_t* login, FILE* auth_keys, uint64_t count, uint8_t* role);
int pad_login(uint8_t* unpad_login, uint8_t* pad_login);
int unpad_login(uint8_t* pad_login, uint8_t* unpad_login);

int get_filename(uint8_t* filename, uint8_t* message);

int check_correctness_auth_key_info(uint8_t* login, FILE* auth, uint8_t role, uint8_t* auth_key_filename);
int check_auth_info_login(uint8_t* login, uint8_t* auth_login);
int check_timestamp_expired(time_t timestamp);

int get_auth_info(auth_key_struct* new_auth_key, uint8_t** full_file, FILE* auth_key_file);

int get_hashed_auth_info(FILE* auth, hashed_auth_key* hak, uint64_t count, uint8_t* login);
int check_auth_info_hash(uint8_t* full_file, uint8_t* salt, uint8_t* hash, uint64_t full_file_size);

void read_hashed_auth_key(FILE* auth_keys, hashed_auth_key* temp, uint8_t* unpadded_login);
void write_hashed_auth_key(FILE* file, hashed_auth_key* hak);

int check_correctness_key_info(uint8_t* login, FILE* key_file, uint8_t role, uint8_t* key_info_filename);
int get_key_info(key_info_struct* key_info, FILE* key_info_file);

int get_salt(uint8_t* salt);

int choose_option(uint8_t *login, uint8_t *role, uint8_t *auth_key);
int switch_str(char* input, uint8_t role);

void help(uint8_t role);
int add_user(uint8_t* username, uint8_t user_role);
int list(uint8_t* username, uint8_t role);
int del_user(uint8_t* admin);

int cipher(uint8_t* username, uint8_t role, uint8_t *auth_key);
int decipher(uint8_t* username, uint8_t role, uint8_t *auth_key);
int check();
void lack_of_priv(uint8_t* login, uint8_t role, uint8_t* option);
void unknown_option();

int read_logs();

void safe_prefree(void* ptr, uint64_t size);

int get_date(uint8_t* date);

int export_log(uint8_t* username);

void read_hashed_auth_key(FILE* auth_keys, hashed_auth_key* temp, uint8_t* unpadded_login);

void write_hashed_auth_key(FILE* file, hashed_auth_key* hak);

int safe_get_input(uint8_t* input, uint64_t input_size, uint8_t* prompt);

#endif // !ACTIONS_H
