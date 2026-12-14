#define _CRT_SECURE_NO_WARNINGS
#include "auth.h"
#include "portable.h"
extern FILE* open_token_smart(char* input_filename);

int entry(uint8_t* login, uint8_t* role, uint8_t *auth_key) {
	uint64_t file_size = 0;
	FILE* auth_keys_file = fopen(AUTH_KEYS_NAME, "rb");
	if (auth_keys_file != NULL) {
		file_size = get_file_size(auth_keys_file);
		fclose(auth_keys_file);
	}

	if (!file_size) {
		uint8_t res = init(login, role, auth_key);
		return res;
	}
	else {
		printf("%s", AUTH_PROMPT);
		while (1) {
			uint8_t res = 1;
			uint8_t i;
			for (i = 0; i < MAX_AUTH_ATTEMPTS; i++) {
				res = auth(login, role, auth_key);
				if (res) {
					if (feof(stdin)) {
						return 1;
					}
					printf("Please try again!\n");
					continue;
				}
				else {
					break;
				}
			}
			if (!res)
				break;
			add_log("guest", GUEST, LOGIN_BLOCK, GET_EVENT(LOGIN_BLOCK), "");
			printf("Tool was blocked for %d seconds due to multiple failed authentication attempts\n", BLOCK_TIME/1000);
			sleep_ms(BLOCK_TIME);
		}
	}
	return 0;
}

int init(uint8_t* username, uint8_t* role, uint8_t *auth_key) {
	printf("%s", INIT_PROMPT);

	strcpy(username, "guest");
	*role = GUEST;

	uint8_t login[MAX_LOGIN_SIZE + 1];
	if (get_login(login)) {
		add_log(username, *role, LOGIN_BAD_READ, GET_EVENT(LOGIN_BAD_READ), "");
		return 1;
	}

	strcpy(username, login);
	*role = ADMIN;

	FILE* stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "a+b");
	if (stored_auth_keys_file == NULL) {
		add_log(username, *role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
		printf("Can't open one of service files! Please reinstall the software\n");
		return 2;
	}

	uint8_t auth_key_filename[FILENAME_MAX];
	if (get_filename(auth_key_filename, "auth key")) {
		add_log(username, *role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication key");
		fclose(stored_auth_keys_file);
		return 3;
	}

	//FILE* auth_key_file = fopen(auth_key_filename, "rb");
	FILE* auth_key_file = open_token_smart((char*)auth_key_filename);
	if (auth_key_file == NULL) {
		add_log(username, *role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), auth_key_filename);
		printf("Wrong file name or access permission\n");
		fclose(stored_auth_keys_file);
		return 4;
	}

	if (check_correctness_auth_key_info(login, auth_key_file, *role, auth_key_filename)) {
		add_log(username, *role, AUTH_KEY_BAD_FORMAT, GET_EVENT(AUTH_KEY_BAD_FORMAT), auth_key_filename);
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 5;
	}

	auth_key_struct* auth_info = (auth_key_struct*)malloc(sizeof(auth_key_struct));
	uint8_t* full_file = NULL;
	if (get_auth_info(auth_info, &full_file, auth_key_file)) {
		add_log(username, *role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication info");
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 6;
	}
	strcpy(auth_key, auth_info->key);

	fclose(auth_key_file);

	uint8_t salt[SALT_SIZE + 1];
	if (get_salt(salt)) {
		add_log(username, *role, SALT_BAD_GENERATE, GET_EVENT(SALT_BAD_GENERATE), "");
		printf("Authentication error. Please try again\n");
		fclose(stored_auth_keys_file);
		return 7;
	}

	uint8_t* hash = streebog_main(full_file, AUTH_KEY_TRUE_SIZE, salt);
	if (hash == NULL) {
		add_log(username, *role, HASH_BAD_CALCULATE, GET_EVENT(HASH_BAD_CALCULATE), "");
		printf("Authentication error. Please try again\n");
		fclose(stored_auth_keys_file);
		return 8;
	}

	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	pad_login(login, padded_login);

	hashed_auth_key* hak = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
	if (hak == NULL) {
		fclose(stored_auth_keys_file);
		return 9;
	}

	strcpy(hak->login, padded_login);
	hak->role = *role;
	strcpy(hak->salt, salt);
	memcpy(hak->hash, hash, HASH_SIZE);
	free(hash);

	write_hashed_auth_key(stored_auth_keys_file, hak);

	safe_prefree(hak, sizeof(hashed_auth_key));
	free(hak);
	fclose(stored_auth_keys_file);
	
	add_log(username, *role, INIT_GOOD, GET_EVENT(INIT_GOOD), "");
	return 0;
}

int auth(uint8_t* username, uint8_t* role, uint8_t *auth_key) {
	*role = GUEST;
	strcpy(username, "guest");

	uint8_t login[MAX_LOGIN_SIZE + 1];
	if (get_login(login)) {
		add_log(username, *role, LOGIN_BAD_READ, GET_EVENT(LOGIN_BAD_READ), "");
		return 1;
	}

	strcpy(username, login);

	FILE* stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "rb");
		if (stored_auth_keys_file == NULL) {
		add_log(username, *role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
		printf("Can't open one of service files! Please reinstall the software\n");
		return 2;
	}

	uint64_t size = get_file_size(stored_auth_keys_file);
	uint64_t count = size / (sizeof(hashed_auth_key) - 3);
	if (check_login(login, stored_auth_keys_file, count, role)) {
		add_log(username, *role, LOGIN_NOT_EXIST, GET_EVENT(LOGIN_NOT_EXIST), login);
		printf("Unknown login\n");
		fclose(stored_auth_keys_file);
		return 3;
	}

	uint8_t auth_key_filename[FILENAME_MAX];
	if (get_filename(auth_key_filename, "auth key")) {
		add_log(username, *role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication key");
		fclose(stored_auth_keys_file);
		return 4;
	}

	//FILE* auth_key_file = fopen(auth_key_filename, "rb");
	FILE* auth_key_file = open_token_smart((char*)auth_key_filename);
	if (auth_key_file == NULL) {
		add_log(username, *role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), auth_key_filename);
		printf("Wrong file name or access permission\n");
		fclose(stored_auth_keys_file);
		return 5;
	}

	if (check_correctness_auth_key_info(login, auth_key_file, *role, auth_key_filename)) {
		add_log(username, *role, AUTH_KEY_BAD_FORMAT, GET_EVENT(AUTH_KEY_BAD_FORMAT), auth_key_filename);
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 6;
	}

	auth_key_struct* auth_info = (auth_key_struct*)malloc(sizeof(auth_key_struct));
	if (auth_info == NULL) {
		fclose(stored_auth_keys_file);
		return 7;
	}

	uint8_t* full_file = NULL;
	if (get_auth_info(auth_info, &full_file, auth_key_file)) {
		add_log(username, *role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication info");
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 8;
	}
	strcpy(auth_key, auth_info->key);

	fclose(auth_key_file);

	hashed_auth_key* hak = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
	if (hak == NULL) {
		safe_prefree(auth_info, sizeof(auth_key_struct));
		free(auth_info);
		fclose(stored_auth_keys_file);
		return 9;
	}

	if (get_hashed_auth_info(stored_auth_keys_file, hak, count, login)) {
		add_log(username, *role, LOGIN_NOT_EXIST, GET_EVENT(LOGIN_NOT_EXIST), "");
		printf("Unknown user\n");
		fclose(stored_auth_keys_file);
		safe_prefree(auth_info, sizeof(auth_key_struct));
		free(auth_info);
		safe_prefree(hak, sizeof(hashed_auth_key));
		free(hak);
		return 10;
	}

	if (check_auth_info_hash(full_file, hak->salt, hak->hash, strlen(full_file))) {
		add_log(login, *role, AUTH_KEY_UNKNOWN, GET_EVENT(AUTH_KEY_UNKNOWN), auth_key_filename);
		printf("BAD_AUTH_KEY\n");
		fclose(stored_auth_keys_file);
		safe_prefree(auth_info, sizeof(auth_key_struct));
		free(auth_info);
		safe_prefree(hak, sizeof(hashed_auth_key));
		free(hak);
		return 11;
	}
	*role = hak->role;
	fclose(stored_auth_keys_file);
	safe_prefree(auth_info, sizeof(auth_key_struct));
	free(auth_info);
	safe_prefree(hak, sizeof(hashed_auth_key));
	free(hak);
	return 0;
}

int add_log(uint8_t* user, uint8_t role, uint8_t event_id, uint8_t *event, uint8_t *extra) {
	FILE* log = fopen(LOG_NAME, "ab");

	time_t mytime = time(NULL);
	struct tm* now = localtime(&mytime);

	log_entry_struct* new_log = (log_entry_struct*)malloc(sizeof(log_entry_struct));
	if (new_log == NULL) {
		free(now);
		fclose(log);
		return 1;
	}
	strftime(new_log->date, sizeof(new_log->date), DATE_FORMAT, now);
	strftime(new_log->time, sizeof(new_log->time), TIME_FORMAT, now);
	strcpy(new_log->login, user);
	if (role == USER)
		strcpy(new_log->role_name, ROLE_NAME_USER);
	else if (role == ADMIN)
		strcpy(new_log->role_name, ROLE_NAME_ADMIN);
	else
		strcpy(new_log->role_name, ROLE_NAME_GUEST);
	snprintf((char*)new_log->event_id, EVENT_ID_SIZE + 1, "%u", (unsigned)(event_id % 100));
	strcpy(new_log->event, event);
	strcpy(new_log->event_extra, extra);
	write_log(new_log, log);
	
	fclose(log);

	return 0;
}

void write_log(log_entry_struct* log, FILE* out) {
	JSONify(POS_START, "date", log->date, out);
	JSONify(POS_MID, "time", log->time, out);
	JSONify(POS_MID, "login", log->login, out);
	JSONify(POS_MID, "role", log->role_name, out);
	JSONify(POS_MID, "event_id", log->event_id, out);
	JSONify(POS_MID, "event", log->event, out);
	JSONify(POS_END, "event_extra", log->event_extra, out);
}

void JSONify(uint8_t pos, uint8_t* field_name, uint8_t* field_value, FILE* out) {
	if (pos == POS_START)
		fputs("{", out);
	fprintf(out, "\"%s\":\"%s\"", field_name, field_value);
	if (pos == POS_START || pos == POS_MID)
		fputs(",", out);
	if (pos == POS_END)
		fputs("}\n", out);
}


int read_log(FILE* log_file, log_entry_struct* cur_log) {
	uint8_t raw_log_entry[LOG_ENTRY_SIZE];
	fgets(raw_log_entry, LOG_ENTRY_SIZE, log_file);
	uint16_t len = strlen(raw_log_entry);

	unJSONify(raw_log_entry, len, cur_log);

	return 0;
}

int unJSONify(uint8_t* json_entry, uint16_t size, log_entry_struct* log) {
	uint8_t temp[FILENAME_MAX];
	uint16_t temp_len = 0;
	uint8_t field = 0;

	uint8_t read_next = 0;
	uint8_t read_flag = 0;
	uint16_t i;
	for (i = 1; i < size - 2; i++) {
		if (json_entry[i - 1] == ':' && json_entry[i] == '"')
			read_next = 1;
		if (json_entry[i + 1] == '"' && (json_entry[i + 2] == ',' || json_entry[i + 2] == '}'))
			read_next = 0;
		if (read_flag) {
			temp[temp_len] = json_entry[i];
			temp_len++;
		}
		if (read_next) {
			read_flag = 1;
		}
		else if (read_flag == 1) {
			read_flag = 0;
			temp[temp_len] = '\0';
			switch (field) {
			case 0:
				strcpy(log->date, temp);
				break;
			case 1:
				strcpy(log->time, temp);
				break;
			case 2:
				strcpy(log->login, temp);
				break;
			case 3:
				strcpy(log->role_name, temp);
				break;
			case 4:
				strcpy(log->event_id, temp);
				break;
			case 5:
				strcpy(log->event, temp);
				break;
			case 6:
				strcpy(log->event_extra, temp);
				break;
			}
			memset(temp, 0, FILENAME_MAX);
			temp_len = 0;
			field++;
		}
	}
	return 0;
}
