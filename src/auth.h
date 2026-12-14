#ifndef auth_H
#define auth_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <stdint.h>
#include "files.h"
#include "actions.h"

// AUTH CONFIGS SECTION
#define MAX_AUTH_ATTEMPTS 8
#define BLOCK_TIME 10000

// FILE NAMES SECTION
//#define AUTH_KEYS_NAME "auth_keys.txt"
#define AUTH_KEYS_NAME "data/auth_keys.txt"
#define KEY_INFO_NAME "key_info.txt"
//#define HASH_NAME "program_hash.txt"
//#define LOG_NAME "program_log.txt"
#define HASH_NAME "data/program_hash.txt"
#define LOG_NAME "logs/program_log.txt"

#define GET_EVENT(EVENT_ID) EVENT_ID ## _EVENT

// PROMPTS SECTION
#define INIT_PROMPT "Cryptosystem initialized. Please authenticate using the prime administrator account.\n"
#define AUTH_PROMPT "Authenticate to use the cryptographic tool\n"

// LOGIN EVENTS SECTION
#define LOGIN_GOOD 0
#define LOGIN_GOOD_EVENT "entered correct login"
#define LOGIN_BAD_READ 1
#define LOGIN_BAD_READ_EVENT "error during reading login"
#define LOGIN_NOT_EXIST 2
#define LOGIN_NOT_EXIST_EVENT "attempt to authenticate with an unknown login"
#define LOGIN_DUPLICATE 3
#define LOGIN_DUPLICATE_EVENT "attempt to create user with duplicated login"
#define LOGIN_BLOCK 4
#define LOGIN_BLOCK_EVENT "blocked due to multiple failure authentication"

// AUTH KEY EVENTS SECTION
#define AUTH_KEY_GOOD 10
#define AUTH_KEY_GOOD_EVENT "successfull authentication"
#define AUTH_KEY_BAD_READ 11
#define AUTH_KEY_BAD_READ_EVENT "error during reading authentication key"
#define AUTH_KEY_FOREIGN 12
#define AUTH_KEY_FOREIGN_EVENT "attempt to use foreign authentication key"
#define AUTH_KEY_BAD_FORMAT 13
#define AUTH_KEY_BAD_FORMAT_EVENT "attempt to use authentication key with wrong size"
#define AUTH_KEY_BAD_LOGIN_FORMAT 14
#define AUTH_KEY_BAD_LOGIN_FORMAT_EVENT "attempt to use authentication key with wrong login padding"
#define AUTH_KEY_BAD_TIMESTAMP_FORMAT 15
#define AUTH_KEY_BAD_TIMESTAMP_FORMAT_EVENT "attempt to use authentication key with wrong timestamp format"
#define AUTH_KEY_EXPIRED 16
#define AUTH_KEY_EXPIRED_EVENT "attempt to use expired authentication key"
#define AUTH_KEY_UNKNOWN 17
#define AUTH_KEY_UNKNOWN_EVENT "attempt to use unregistered authentication key"

// KEY INFO EVENTS SECTION
#define KEY_INFO_GOOD 20
#define KEY_INFO_GOOD_EVENT "successfull usage of key information"
#define KEY_INFO_BAD_READ 21
#define KEY_INFO_BAD_READ_EVENT "error during reading key information"
#define KEY_INFO_FOREIGN 22
#define KEY_INFO_FOREIGN_EVENT "attempt to use foreign key information"
#define KEY_INFO_BAD_FORMAT 23
#define KEY_INFO_BAD_FORMAT_EVENT "attempt to use key information with wrong format"
#define KEY_INFO_BAD_LOGIN_FORMAT 24
#define KEY_INFO_BAD_LOGIN_FORMAT_EVENT "attempt to use authentication key with wrong login padding"
#define KEY_INFO_EXPIRED 25
#define KEY_INFO_EXPIRED_EVENT "key information is expired"

// PRIVILEGES EVENTS SECTION
#define PRIV_GOOD 40
#define PRIV_GOOD_EVENT "successfull privileges check"
#define PRIV_BAD 41
#define PRIV_BAD_EVENT "not enough privileges to use command"

// INTEGRITY EVENTS SECTION
#define INTEGRITY_START_GOOD 50
#define INTEGRITY_START_GOOD_EVENT "successfull integrity check on start"
#define INTEGRITY_START_BAD 51
#define INTEGRITY_START_BAD_EVENT "failed integrity check on start"
#define INTEGRITY_EXEC_GOOD 52	// will generate TOO much events
#define INTEGRITY_EXEC_GOOD_EVENT "successfull integrity check during execution"
#define INTEGRITY_EXEC_BAD 53
#define INTEGRITY_EXEC_BAD_EVENT "failed integrity check during execution"
#define INTEGRITY_MISSING_FILE 54
#define INTEGRITY_MISSING_FILE_EVENT "missing system file"

// OTHER EVENTS SECTION
#define INIT_GOOD 60
#define INIT_GOOD_EVENT "successfull initialization"
#define INPUT_BAD_READ 61
#define INPUT_BAD_READ_EVENT "error during reading input"
#define FILE_BAD_OPEN 62
#define FILE_BAD_OPEN_EVENT "error during opening a file"
#define FILE_BAD_READ 63
#define FILE_BAD_READ_EVENT "error during reading file"
#define SALT_BAD_GENERATE 64
#define SALT_BAD_GENERATE_EVENT "error during generating a salt"
#define HASH_BAD_CALCULATE 65
#define HASH_BAD_CALCULATE_EVENT "error during calculating a hash"
#define ADD_USER_GOOD 66
#define ADD_USER_GOOD_EVENT "successfull adding a user"
#define DEL_USER_GOOD 67
#define DEL_USER_GOOD_EVENT "successfull deleting a user"
#define ENCR_GOOD 68
#define ENCR_GOOD_EVENT "successfull encryption"
#define DECR_GOOD 69
#define DECR_GOOD_EVENT "successfull decryption"
#define DECR_BAD_MAC 70
#define DECR_BAD_MAC_EVENT "failed OMAC verification on decryption"
#define SESSION_KEY_GEN 71
#define SESSION_KEY_GEN_EVENT "session key generated"

#define YES_NO_SIZE 4

// ROLES SECTION
#define USER 0
#define ADMIN 1
#define GUEST 2
#define ROLE_NAME_SIZE 5
#define ROLE_NAME_USER "user"
#define ROLE_NAME_ADMIN "admin"
#define ROLE_NAME_GUEST "guest"

// LOGS SECTION
#define LOG_MODE_ALL 0
#define LOG_MODE_GOST 1
#define LOG_MODE_BALANCE 2
#define LOG_MODE_CURRENT LOG_MODE_ALL
#define DATETIME_FORMAT "%d.%m.%y %T"
#define DATETIME_SIZE 17
#define DATE_FORMAT "%d.%m.%y"
#define DATE_SIZE 8
#define TIME_FORMAT "%H:%M:%S"
#define TIME_SIZE 8
#define EVENT_ID_SIZE 2
#define EVENT_SIZE 60
#define EVENT_EXTRA_SIZE FILENAME_MAX
#define LOG_FORMAT "{\"date\":\"%8s\",\"time\":\"%8s\",\"login\":\"%15s\",\"role\":\"%5s\",\"event_id\":\"%2s\",\"event\":\"%60s\",\"event_extra\":\"%260s\"}"
#define DECOR_SIZE 85
#define LOG_ENTRY_SIZE (DATE_SIZE+TIME_SIZE+MAX_LOGIN_SIZE+ROLE_NAME_SIZE+EVENT_ID_SIZE+EVENT_SIZE+EVENT_EXTRA_SIZE+DECOR_SIZE)

// JSON POSITION SECTION
#define POS_START 0
#define POS_MID 1
#define POS_END 2

#define KEY_LIFE_TIME (3*30*24*60*60)
#define KEY_NOTIFICATION_TIME (1*30*24*60*60)

typedef struct log_entry_struct  {
	uint8_t date[DATE_SIZE + 1];
	uint8_t time[TIME_SIZE + 1];
	uint8_t login[MAX_LOGIN_SIZE + 1];
	uint8_t role_name[ROLE_NAME_SIZE + 1];
	uint8_t event_id[EVENT_ID_SIZE+1];
	uint8_t event[EVENT_SIZE + 1];
	uint8_t event_extra[EVENT_EXTRA_SIZE + 1];
} log_entry_struct;

extern uint8_t* streebog_main(uint8_t* message, uint64_t message_len, uint8_t* salt);

int entry(uint8_t* login, uint8_t* role, uint8_t *auth_key);

int init(uint8_t* username, uint8_t* role, uint8_t *auth_key);

int auth(uint8_t* username, uint8_t* role, uint8_t *auth_key);

int add_log(uint8_t* user, uint8_t role, uint8_t event_id, uint8_t *event, uint8_t *extra);
void write_log(log_entry_struct* log, FILE* output);
void JSONify(uint8_t pos, uint8_t* field_name, uint8_t* field_value, FILE* out);

int read_log(FILE* log_file, log_entry_struct* cur_log);
int unJSONify(uint8_t* json_entry, uint16_t size, log_entry_struct* log);

#endif
