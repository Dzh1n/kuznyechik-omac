#define _CRT_SECURE_NO_WARNINGS
#include "actions.h"
#include "check.h"
#include "random.h"
#include "portable.h"

extern uint8_t* streebog_main(uint8_t* message, uint64_t message_len, uint8_t* salt);

int get_hashed_auth_info(FILE* auth, hashed_auth_key* hak, uint64_t count, uint8_t* login) {
	fseek(auth, 0, SEEK_SET);

	hashed_auth_key* temp = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
	if (temp == NULL) {
		return 1;
	}

	uint64_t i;
	for (i = 0; i < count; i++) {
		fread(temp->login, MAX_LOGIN_SIZE + 1, 1, auth);
		temp->login[MAX_LOGIN_SIZE + 1] = '\0';
		fread(&temp->role, 1, 1, auth);
		fread(temp->salt, SALT_SIZE, 1, auth);
		temp->salt[SALT_SIZE] = '\0';
		fread(temp->hash, HASH_SIZE, 1, auth);
		temp->hash[HASH_SIZE] = '\0';
		uint8_t unpaded_login[MAX_LOGIN_SIZE];
		unpad_login(temp->login, unpaded_login);
		if (!strcmp((char*)login, (char*)unpaded_login)) {
         	strcpy((char*)hak->login, (char*)unpaded_login);
         	hak->role = temp->role;
         	strcpy((char*)hak->salt, (char*)temp->salt);
         	memcpy(hak->hash, temp->hash, HASH_SIZE);
			safe_prefree(temp, sizeof(hashed_auth_key));
			free(temp);
			return 0;
		}
	}
	safe_prefree(temp, sizeof(hashed_auth_key));
	free(temp);
	return 2;
}

int get_login(uint8_t* login) {
	printf("Enter login: ");
	if (fgets(login, MAX_LOGIN_SIZE + 1, stdin) == NULL) {
		printf("Please enter some login\n");
		return 1;
	}
	login[strlen(login) - 1] = '\0';
	if (strlen(login) == MAX_LOGIN_SIZE - 1) {
		scanf("%*[^\n]");
		scanf("%*c");
	}
	return 0;
}
int pad_login(uint8_t* unpad_login, uint8_t* pad_login) {
	uint8_t padding = MAX_LOGIN_SIZE + 1 - strlen(unpad_login);
	if (padding) {
		strcpy(pad_login, unpad_login);
		memset(pad_login + strlen(unpad_login), padding, padding);
		pad_login[MAX_LOGIN_SIZE + 1] = '\0';
	}
	return 0;
}

int unpad_login(uint8_t* pad_login, uint8_t* unpad_login) {
	uint8_t clear_size = MAX_LOGIN_SIZE + 1 - pad_login[MAX_LOGIN_SIZE - 1];
	uint8_t pad = pad_login[MAX_LOGIN_SIZE - 1];
	if (pad_login[MAX_LOGIN_SIZE - 1]) {
		uint8_t i;
		for (i = clear_size; i < MAX_LOGIN_SIZE; i++)
			if (pad_login[i] != pad)
				return 1;
		strncpy(unpad_login, pad_login, clear_size);
		unpad_login[clear_size] = '\0';
	}
	return 0;
}

int check_login(uint8_t* login, FILE* auth_keys, uint64_t count, uint8_t* role) {
	hashed_auth_key* all_auth_keys = (hashed_auth_key*)malloc(count * sizeof(hashed_auth_key));
	if (all_auth_keys == NULL) {
		return 1;
	}

	get_all_hashed_auth_keys(auth_keys, all_auth_keys, count);

	uint64_t i;
	for (i = 0; i < count; i++) {
		uint8_t unpadded_login[MAX_LOGIN_SIZE + 1];
		unpad_login(all_auth_keys[i].login, unpadded_login);
		if (!strcmp((char*)login, (char*)unpadded_login)) {
			*role = all_auth_keys[i].role;
			return 0;	// username exists
		}
	}
	return 2;	// unique username
}

int check_auth_info_hash(uint8_t* full_file, uint8_t* salt, uint8_t* hash, uint64_t full_file_size) {
	(void)full_file_size;
	uint8_t* new_hash = streebog_main(full_file, AUTH_KEY_TRUE_SIZE, salt);
	if (new_hash == NULL) {
		return 1;
	}
	int equal = consttime_equal(hash, new_hash, HASH_SIZE);
	safe_prefree(new_hash, HASH_SIZE);
	free(new_hash);
	return equal ? 0 : 1;
}

int check_auth_info_login(uint8_t* login, uint8_t* auth_login) {
	return strcmp(login, auth_login);
}

int check_timestamp_expired(time_t timestamp) {
	time_t cur_time;
	time(&cur_time);

	if (cur_time - timestamp > KEY_LIFE_TIME) {
		return 1;
	}

	if (cur_time - timestamp > (KEY_LIFE_TIME - KEY_NOTIFICATION_TIME)) {
		return 2;
	}
	
	return 0;
}

int generate_session_key(uint8_t* username, uint8_t role, uint8_t* auth_key) {

    if (role != 0) { // 0 - это USER. Если кто-то другой (например, админ 1) - блокируем
        add_log((char*)username, role, PRIV_BAD, GET_EVENT(PRIV_BAD), "gen_key");
        printf("Security alert: Attempt to generate session key with admin privileges!\n");
        return 1;
    }

	uint8_t session_key_filename[FILENAME_MAX];
    if (get_filename(session_key_filename, "output session key")) {
        return 1;
    }

    // Подготовка данных (58 байт)
    uint8_t session_data[59];
    uint8_t padded_login[MAX_LOGIN_SIZE + 2];
    pad_login(username, padded_login);
    memcpy(session_data, padded_login, 16);

    // Генерация случайного DEK (32 байта)
    if (random_bytes(session_data + 16, 32)) {
        printf("RNG error\n");
        return 1;
    }

    // Метка времени (10 байт)
    time_t cur_time = time(NULL);
    snprintf((char*)(session_data + 48), 11, "%ld", (long)cur_time);

    // Запись во временный файл для шифрования
    FILE* temp = fopen("temp_raw.bin", "wb");
    if (!temp) return 1;
    fwrite(session_data, 1, 58, temp);
    fclose(temp);

    // Шифрование сессионного ключа вашим KEK (auth_key)
    FILE* in = fopen("temp_raw.bin", "rb");
    FILE* out = fopen((char*)session_key_filename, "wb");
    if (in == NULL || out == NULL) {
        printf("Can't open temp or output file\n");
        if (in) fclose(in);
        if (out) fclose(out);
        remove("temp_raw.bin");
        return 1;
    }

    ECB_Encrypt_File(in, out, auth_key, 58, PAD_MODE_2);

    fclose(in);
    fclose(out);
    remove("temp_raw.bin");

    safe_prefree(session_data, sizeof(session_data));
    printf("Session key successfully generated and encrypted: %s\n", session_key_filename);

    add_log((char*)username, role, SESSION_KEY_GEN, GET_EVENT(SESSION_KEY_GEN), (char*)session_key_filename);

    return 0;
}

int choose_option(uint8_t *login, uint8_t *role, uint8_t *auth_key) {
	printf(">");
	char option[MAX_OPTION_SIZE];
	if (fgets(option, MAX_OPTION_SIZE, stdin) == NULL) {
		return 1;
	}

	option[strlen(option)-1] = '\0';
	
	if (strlen(option) == MAX_OPTION_SIZE - 1) {
		scanf("%*[^\n]");
		scanf("%*c");
	}
	
	switch (switch_str(option, *role)) {
		case HELP_OPTION:
			help(*role);
			break;
		case ADD_USER_OPTION:
			add_user(login, *role);
			break;
		case GEN_KEY_OPTION:
            generate_session_key(login, *role, auth_key);
            break;		
		case LIST_OPTION:
			list(login, *role);
			break;
		case DEL_USER_OPTION:
			del_user(login);
			break;
		case READ_LOGS_OPTION:
			read_logs();
			break;
		case EXPORT_LOG_OPTION:
			export_log(login);
			break;
		case CIPHER_OPTION:
			cipher(login, *role, auth_key);
			break;
		case DECIPHER_OPTION:
			decipher(login, *role, auth_key);
			break;
		case CHECK_OPTION:
			check();
			break;
		case EXIT_OPTION:
			return 1;
			break;
		case LACK_OF_PRIV_OPTION:
			lack_of_priv(login, *role, option);
			break;
		default:
			unknown_option();
			break;
	}
	return 0;
}

void help(uint8_t role) {
	if (role) {
		printf("Your role is admin. List of available options:\n");
		printf("- add_user\n");
		printf("- list\n");
		printf("- del_user\n");
		printf("- read_logs\n");
		printf("- export_log\n");
	}
	else {
		printf("Your role is user. List of available options:\n");
		printf("- cipher\n");
		printf("- decipher\n");
		printf("- gen_key\n");
	}
	printf("- help\n");
	printf("- check\n");
	printf("- exit\n");
}

void lack_of_priv(uint8_t *login, uint8_t role, uint8_t *option) {
	add_log(login, role, PRIV_BAD, GET_EVENT(PRIV_BAD), option);
	printf("Not enough privilegies to use that option!\n");
}

void unknown_option() {
	printf("Entered unknown option. Use option \"help\" to see all available options\n");
}

int switch_str(char* input, uint8_t role) {
	if (!strcmp(input, "help")) return HELP_OPTION;
	if (!strcmp(input, "add_user")) {
		if (role)
			return ADD_USER_OPTION;
		else
			return LACK_OF_PRIV_OPTION;
	}
	if (!strcmp(input, "list")) {
		if (role)
			return LIST_OPTION;
		else
			return LACK_OF_PRIV_OPTION;
	}
	if (!strcmp(input, "del_user")) {
		if (role)
			return DEL_USER_OPTION;
		else
			return LACK_OF_PRIV_OPTION;
	}
	if (!strcmp(input, "read_logs")) {
		if (role)
			return READ_LOGS_OPTION;
		else
			return LACK_OF_PRIV_OPTION;
	}
	if (!strcmp(input, "export_log")) {
		if (role)
			return EXPORT_LOG_OPTION;
		else
			return LACK_OF_PRIV_OPTION;
	}
	if (!strcmp(input, "cipher")) {
		if (!role) 
            return CIPHER_OPTION;
        else
            return LACK_OF_PRIV_OPTION; 
	}
	if (!strcmp(input, "decipher")) {
		if (!role) 
            return DECIPHER_OPTION;
        else
            return LACK_OF_PRIV_OPTION; 
	}
	if (!strcmp(input, "gen_key")) {
        if (!role) 
            return GEN_KEY_OPTION;
        else
            return LACK_OF_PRIV_OPTION; 
	}
	if (!strcmp(input, "check")) return CHECK_OPTION;
	if (!strcmp(input, "exit")) return EXIT_OPTION;
	return UNKNOWN_OPTION;
}

FILE* open_token_smart(char* input_filename) {
    // 1. Пробуем открыть как есть (вдруг вы ввели полный путь вручную)
    FILE* f = fopen(input_filename, "rb");
    if (f) return f;

    // 2. Если не вышло, подставляем папку data
    char smart_path[FILENAME_MAX + 8];
    snprintf(smart_path, sizeof(smart_path), "data/%s", input_filename);
    return fopen(smart_path, "rb");
}

int add_user(uint8_t *username, uint8_t user_role) {
	uint8_t role = USER;
	uint8_t login[MAX_LOGIN_SIZE + 1];

	printf("\n--- SYSTEM HINT ---\n");
    printf("To register a new user, you must first generate an access token for them.\n");
    printf("If you haven't done this yet, press Ctrl+C to exit, or open a new console and run:\n");
    printf("  auth_key_gen.exe <new_username>\n");
    printf("If the token is already generated in the 'data' folder, please proceed.\n");
    printf("-------------------\n\n");
	
	if (get_login(login)) {
		add_log(username, user_role, LOGIN_BAD_READ, GET_EVENT(LOGIN_BAD_READ), "");
		return 1;
	}

	FILE* stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "a+b");
	if (stored_auth_keys_file == NULL) {
		add_log(username, user_role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
		printf("Can't open one of service files! Please reinstall the software\n");
		return 2;
	}

	uint64_t size = get_file_size(stored_auth_keys_file);
	uint64_t count = size / (sizeof(hashed_auth_key) - 3);
	uint8_t trash;
	if (!check_login(login, stored_auth_keys_file, count, &trash)) {
		add_log(username, user_role, LOGIN_DUPLICATE, GET_EVENT(LOGIN_DUPLICATE), login);
		printf("This user is already exist\n");
		fclose(stored_auth_keys_file);
		return 3;
	}

	uint8_t auth_key_filename[FILENAME_MAX];
	if (get_filename(auth_key_filename, "auth key")) {
		add_log(login, role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication key");
		fclose(stored_auth_keys_file);
		return 4;
	}
	FILE* auth_key_file = open_token_smart((char*)auth_key_filename);
	//FILE* auth_key_file = fopen(auth_key_filename, "rb");
	if (auth_key_file == NULL) {
		add_log(login, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), auth_key_filename);
		printf("Wrong file name or access permission\n");
		fclose(stored_auth_keys_file);
		return 5;
	}

	if (check_correctness_auth_key_info(login, auth_key_file, role, auth_key_filename)) {
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 6;
	}

	auth_key_struct* auth_info = (auth_key_struct*)malloc(sizeof(auth_key_struct));
	uint8_t* full_file = NULL;
	if (get_auth_info(auth_info, &full_file, auth_key_file)) {
		add_log(login, role, AUTH_KEY_BAD_READ, GET_EVENT(AUTH_KEY_BAD_READ), "authentication info");
		fclose(auth_key_file);
		fclose(stored_auth_keys_file);
		return 7;
	}

	fclose(auth_key_file);

	uint8_t salt[SALT_SIZE + 1];
	if (get_salt(salt)) {
		add_log(login, role, SALT_BAD_GENERATE, GET_EVENT(SALT_BAD_GENERATE), "");
		printf("Authentication error. Please try again\n");
		fclose(stored_auth_keys_file);
		return 8;
	}

	uint8_t* hash = streebog_main(full_file, AUTH_KEY_TRUE_SIZE, salt);
	if (hash == NULL) {
		add_log(login, role, HASH_BAD_CALCULATE, GET_EVENT(HASH_BAD_CALCULATE), "");
		printf("Authentication error. Please try again\n");
		fclose(stored_auth_keys_file);
		return 9;
	}

	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	pad_login(login, padded_login);

	hashed_auth_key* hak = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
	if (hak == NULL) {
		fclose(stored_auth_keys_file);
		return 10;
	}

	strcpy(hak->login, padded_login);
	hak->role = role;
	strcpy(hak->salt, salt);
	memcpy(hak->hash, hash, HASH_SIZE);
	free(hash);

	write_hashed_auth_key(stored_auth_keys_file, hak);

	safe_prefree(hak, sizeof(hashed_auth_key));
	free(hak);
	fclose(stored_auth_keys_file);
	add_log(username, user_role, ADD_USER_GOOD, GET_EVENT(ADD_USER_GOOD), login);
	printf("User %s is successfully created\n", login);
	return 0;
}

int list(uint8_t *username, uint8_t role) {
	FILE* stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "rb");
	if (stored_auth_keys_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
		printf("Can't open one of service files! Please reinstall the software\n");
		return 1;
	}

	uint64_t size = get_file_size(stored_auth_keys_file);
	uint64_t count = size / (sizeof(hashed_auth_key) - 3);

	uint64_t i;
	for (i = 0; i < count; i++) {
		hashed_auth_key* temp = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
		uint8_t unpadded_login[MAX_LOGIN_SIZE + 1];
		read_hashed_auth_key(stored_auth_keys_file, temp, unpadded_login);

		fprintf(stdout, "- %s\n", unpadded_login);
		safe_prefree(temp, sizeof(hashed_auth_key));
		free(temp);
	}
	fclose(stored_auth_keys_file);
	return 0;
}

int del_user(uint8_t *admin) {
	FILE* stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "rb");
	if (stored_auth_keys_file == NULL) {
		add_log(admin, ADMIN, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
		printf("Can't open one of service files! Please reinstall the software\n");
		return 1;
	}
	uint8_t login[MAX_LOGIN_SIZE + 2];
	if (get_login(login)) {
		add_log(admin, ADMIN, LOGIN_BAD_READ, GET_EVENT(LOGIN_BAD_READ), "del_user");
		fclose(stored_auth_keys_file);
		return 2;
	}

	if (!strcmp(admin, login)) {
		printf("Cannot delete current user\n");
		fclose(stored_auth_keys_file);
		return 3;
	}

	uint64_t size = get_file_size(stored_auth_keys_file);
	uint64_t count = size / (sizeof(hashed_auth_key) - 3);

	uint8_t temp_filename[FILENAME_MAX];
	strcpy(temp_filename, AUTH_KEYS_NAME);
	uint8_t temp_datetime[11];
	sprintf(temp_datetime, "%lld", (long long)time(NULL));
	strcat(temp_filename, temp_datetime);

	FILE* temp_file = fopen(temp_filename, "w+b");
	if (temp_file == NULL) {
		add_log(admin, ADMIN, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), temp_filename);
		fclose(stored_auth_keys_file);
		return 4;
	}

	fseek(stored_auth_keys_file, 0, SEEK_SET);
	uint8_t found_flag = 0;
	uint64_t i;
	for (i = 0; i < count; i++) {
		hashed_auth_key* temp = (hashed_auth_key*)malloc(sizeof(hashed_auth_key));
		uint8_t unpadded_login[MAX_LOGIN_SIZE + 1];
		read_hashed_auth_key(stored_auth_keys_file, temp, unpadded_login);
		
		if (!strcmp(unpadded_login, login)) {
			found_flag = 1;
		}
		else {
			write_hashed_auth_key(temp_file, temp);
		}

		safe_prefree(temp, sizeof(hashed_auth_key));
		free(temp);
	}

	if (found_flag) {
		fclose(stored_auth_keys_file);
		rewind(temp_file);

		stored_auth_keys_file = fopen(AUTH_KEYS_NAME, "wb");
		if (stored_auth_keys_file == NULL) {
			add_log(admin, ADMIN, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), AUTH_KEYS_NAME);
			printf("Can't open one of service files! Please reinstall the software\n");
			fclose(temp_file);
			remove(temp_filename);
			return 5;
		}

		char c;
		while (fread(&c, 1, 1, temp_file) == 1) {
			fwrite(&c, 1, 1, stored_auth_keys_file);
		}

		fclose(stored_auth_keys_file);
		fclose(temp_file);

		remove(temp_filename);
	}
	else {
		add_log(admin, ADMIN, LOGIN_NOT_EXIST, GET_EVENT(LOGIN_NOT_EXIST), login);
		printf("Unknown login\n");
		fclose(stored_auth_keys_file);
		fclose(temp_file);
		remove(temp_filename);
		return 6;
	}
	add_log(admin, ADMIN, DEL_USER_GOOD, GET_EVENT(DEL_USER_GOOD), login);
	printf("User %s is successfully deleted\n", login);
	return 0;
}

int check() {
	if(check_OMAC()){ 
		return 1;
	}
	return 0;
}

void read_hashed_auth_key(FILE *auth_keys, hashed_auth_key* temp, uint8_t *unpadded_login) {
	fread(temp->login, MAX_LOGIN_SIZE + 1, 1, auth_keys);
	temp->login[MAX_LOGIN_SIZE + 1] = '\0';
	unpad_login(temp->login, unpadded_login);
	fread(&temp->role, 1, 1, auth_keys);
	fread(temp->salt, SALT_SIZE, 1, auth_keys);
	temp->salt[SALT_SIZE] = '\0';
	fread(temp->hash, HASH_SIZE, 1, auth_keys);
	temp->hash[HASH_SIZE] = '\0';
}

void write_hashed_auth_key(FILE* file, hashed_auth_key* hak) {
	fwrite(hak->login, strlen(hak->login), 1, file);
	fwrite(&(hak->role), sizeof(uint8_t), 1, file);
	fwrite(hak->salt, SALT_SIZE, 1, file);
	fwrite(hak->hash, HASH_SIZE, 1, file);
	fflush(file);
}

int get_salt(uint8_t *salt) {
	if (random_bytes(salt, SALT_SIZE)) {
		return 1;
	}
	for (uint8_t i = 0; i < SALT_SIZE; i++) {
		while (salt[i] == 0) {
			if (random_bytes(&salt[i], 1)) {
				return 1;
			}
		}
	}
	salt[SALT_SIZE] = '\0';

	return 0;
}
int check_correctness_auth_key_info(uint8_t *login, FILE *auth, uint8_t role, uint8_t *auth_key_filename) {
	uint64_t size = get_file_size(auth);
	if (size != (MAX_LOGIN_SIZE + 1 + AUTH_KEY_SIZE + TIMESTAMP_SIZE)) {
		add_log(login, role, AUTH_KEY_BAD_FORMAT, GET_EVENT(AUTH_KEY_BAD_FORMAT), auth_key_filename);
		printf("%s", auth_key_filename);
		printf("Authentication key is broken\n");
		return 1;
	}
	
	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	fread(padded_login, MAX_LOGIN_SIZE + 1, 1, auth);
	uint8_t unpadded_login[MAX_LOGIN_SIZE + 2];
	if (unpad_login(padded_login, unpadded_login)) {
		add_log(login, role, AUTH_KEY_BAD_LOGIN_FORMAT, GET_EVENT(AUTH_KEY_BAD_LOGIN_FORMAT), auth_key_filename);
		printf("Authentication key is broken\n");
		return 2;
	}

	if (check_auth_info_login(login, unpadded_login)) {
		uint8_t foreign_login_filename[FILENAME_MAX + MAX_LOGIN_SIZE + 2];
		strcpy(foreign_login_filename, unpadded_login);
		strcat(foreign_login_filename, auth_key_filename);
		add_log(login, role, AUTH_KEY_FOREIGN, GET_EVENT(AUTH_KEY_FOREIGN), foreign_login_filename);
		printf("Attempt to use foreign authentication key\n");
		return 3;
	}

	uint8_t key[AUTH_KEY_SIZE + 1];
	fread(key, AUTH_KEY_SIZE, 1, auth);
	key[AUTH_KEY_SIZE] = '\0';

	uint8_t timestamp_str[TIMESTAMP_SIZE + 1];
	fread(timestamp_str, TIMESTAMP_SIZE, 1, auth);
	timestamp_str[TIMESTAMP_SIZE] = '\0';

	time_t timestamp = strtoll(timestamp_str, NULL, 0);
	
	if (!timestamp) {
		add_log(login, role, AUTH_KEY_BAD_FORMAT, GET_EVENT(AUTH_KEY_BAD_FORMAT), auth_key_filename);
		printf("Authentication key is broken\n");
		return 4;
	}

	uint8_t timestamp_check_res = check_timestamp_expired(timestamp);
	if (timestamp_check_res == 1) {
		add_log(login, role, AUTH_KEY_EXPIRED, GET_EVENT(AUTH_KEY_EXPIRED), auth_key_filename);
		printf("Authentication key expired. Please change it\n");
	}
	else if (timestamp_check_res == 2) {
		printf("Authentication key is about to expire! Please change it\n");
	}

	fseek(auth, 0, SEEK_SET);
	return 0;
}

int get_auth_info(auth_key_struct* new_auth_key, uint8_t** full_file, FILE* auth_key_file) {
	uint64_t size = get_file_size(auth_key_file);

	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	fread(padded_login, MAX_LOGIN_SIZE + 1, 1, auth_key_file);
	padded_login[MAX_LOGIN_SIZE + 1] = '\0';

	unpad_login(padded_login, new_auth_key->login);
	new_auth_key->login[MAX_LOGIN_SIZE] = '\0';

	fread(new_auth_key->key, AUTH_KEY_SIZE, 1, auth_key_file);
	new_auth_key->key[AUTH_KEY_SIZE] = '\0';

	fread(new_auth_key->timestamp, TIMESTAMP_SIZE, 1, auth_key_file);
	new_auth_key->timestamp[TIMESTAMP_SIZE] = '\0';

	fseek(auth_key_file, 0, SEEK_SET);

	uint8_t* full = (uint8_t*)malloc(size + 1);
	if (full == NULL) {
		return 1;
	}

	fread(full, size, 1, auth_key_file);
	full[size] = '\0';
	*full_file = full;

	return 0;
}

int check_correctness_key_info(uint8_t* login, FILE* key_file, uint8_t role, uint8_t* key_info_filename) {
	uint64_t size = get_file_size(key_file);
	if (size != (MAX_LOGIN_SIZE + 1 + MAGMA_KEY_SIZE + TIMESTAMP_SIZE)) {
		add_log(login, role, KEY_INFO_BAD_FORMAT, GET_EVENT(KEY_INFO_BAD_FORMAT), key_info_filename);
		printf("Key information is broken 1\n");
		return 1;
	}

	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	fread(padded_login, MAX_LOGIN_SIZE + 1, 1, key_file);
	uint8_t unpadded_login[MAX_LOGIN_SIZE + 2];
	if (unpad_login(padded_login, unpadded_login)) {
		add_log(login, role, KEY_INFO_BAD_LOGIN_FORMAT, GET_EVENT(KEY_INFO_BAD_LOGIN_FORMAT), key_info_filename);
		printf("Key information is broken 2\n");
		return 2;
	}

	if (check_auth_info_login(login, unpadded_login)) {
		uint8_t foreign_login_filename[FILENAME_MAX + MAX_LOGIN_SIZE + 2];
		strcpy(foreign_login_filename, unpadded_login);
		strcat(foreign_login_filename, key_info_filename);
		add_log(login, role, KEY_INFO_FOREIGN, GET_EVENT(KEY_INFO_FOREIGN), foreign_login_filename);
		printf("Attempt to use foreign key information\n");
		return 3;
	}

	uint8_t key[MAGMA_KEY_SIZE + 1];
	fread(key, MAGMA_KEY_SIZE, 1, key_file);
	key[MAGMA_KEY_SIZE] = '\0';

	uint8_t timestamp_str[TIMESTAMP_SIZE + 1];
	fread(timestamp_str, TIMESTAMP_SIZE, 1, key_file);
	timestamp_str[TIMESTAMP_SIZE] = '\0';

	time_t timestamp = strtoll(timestamp_str, NULL, 0);

	if (!timestamp) {
		printf("WRONG_TIMESTAMP_FORMAT\n");
		return 4;
	}

	uint8_t timestamp_check_res = check_timestamp_expired(timestamp);
	if (timestamp_check_res == 1) {
		add_log(login, role, KEY_INFO_EXPIRED, GET_EVENT(KEY_INFO_EXPIRED), key_info_filename);
		printf("Key information expired. Please change it\n");
	}
	else if (timestamp_check_res == 2) {
		printf("Key information is about to expire! Please change it\n");
	}

	fseek(key_file, 0, SEEK_SET);
	return 0;
}

static unsigned elapsed_ms(uint64_t start_time) {
	return (unsigned)(((double)clock() - (double)start_time) * 1000.0 / CLOCKS_PER_SEC);
}

int cipher(uint8_t *username, uint8_t role, uint8_t *auth_key) {
	uint64_t start_time = clock();
	uint8_t key_info_filename[FILENAME_MAX];
	if (get_filename(key_info_filename, "key info")) {
		add_log(username, role, KEY_INFO_BAD_READ, GET_EVENT(KEY_INFO_BAD_READ), "key info");
		return 1;
	}

	FILE* key_info_file = fopen(key_info_filename, "rb");
	if (key_info_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), key_info_filename);
		printf("Wrong file name or access permission\n");
		return 2;
	}

	FILE* key_info_temp_file = tmpfile();
	if (key_info_temp_file == NULL) {
		printf("Can't create temp file\n");
		fclose(key_info_file);
		return 3;
	}

	ECB_Decrypt_File(key_info_file, key_info_temp_file, auth_key, get_file_size(key_info_file), PAD_MODE_2);
	fclose(key_info_file);

	if (check_correctness_key_info(username, key_info_temp_file, role, key_info_filename)) {
		fclose(key_info_temp_file);
		return 4;
	}

	key_info_struct* key_info = (key_info_struct*)malloc(sizeof(key_info_struct));
	if (key_info == NULL) {
		fclose(key_info_temp_file);
		return 5;
	}

	if (get_key_info(key_info, key_info_temp_file)) {
		fclose(key_info_temp_file);
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 6;
	}
	fclose(key_info_temp_file);

	uint8_t in_filename[FILENAME_MAX];
	if (get_filename(in_filename, "encryption input")) {
		add_log(username, role, FILE_BAD_READ, GET_EVENT(FILE_BAD_READ), "encryption input");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 7;
	}
	
	FILE* in_file = fopen(in_filename, "rb");
	if (in_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), in_filename);
		printf("Wrong file name or access permission\n");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 8;
	}
	uint64_t size = get_file_size(in_file);

	uint8_t out_filename[FILENAME_MAX];
	if (get_filename(out_filename, "encryption output")) {
		add_log(username, role, FILE_BAD_READ, GET_EVENT(FILE_BAD_READ), "encryption output");
		fclose(in_file);
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 9;
	}
	
	FILE* out_file = fopen(out_filename, "wb");
	if (out_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), out_filename);
		printf("Wrong file name or access permission\n");
		fclose(in_file);
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 10;
	}

	OMAC_Encrypt_File(in_file, out_file, key_info->key, size, PAD_MODE_1);
	fclose(in_file);
	fclose(out_file);
	safe_prefree(key_info, sizeof(key_info_struct));
	free(key_info);
	add_log(username, role, ENCR_GOOD, GET_EVENT(ENCR_GOOD), out_filename);
	printf("Encryption completed! Result in %s\n", out_filename);
	printf("Time is %u ms\n", elapsed_ms(start_time));
	return 0;
}

int decipher(uint8_t* username, uint8_t role, uint8_t *auth_key) {
	uint64_t start_time = clock();
	uint8_t key_info_filename[FILENAME_MAX];
	if (get_filename(key_info_filename, "key info")) {
		add_log(username, role, KEY_INFO_BAD_READ, GET_EVENT(KEY_INFO_BAD_READ), "key info");
		return 1;
	}

	FILE* key_info_file = fopen(key_info_filename, "rb");
	if (key_info_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), key_info_filename);
		printf("Wrong file name or access permission\n");
		return 2;
	}

	FILE* key_info_temp_file = tmpfile();
	if (key_info_temp_file == NULL) {
		printf("Can't create temp file\n");
		fclose(key_info_file);
		return 3;
	}
	ECB_Decrypt_File(key_info_file, key_info_temp_file, auth_key, get_file_size(key_info_file), PAD_MODE_2);
	fclose(key_info_file);

	if (check_correctness_key_info(username, key_info_temp_file, role, key_info_filename)) {
		fclose(key_info_temp_file);
		return 4;
	}

	key_info_struct* key_info = (key_info_struct*)malloc(sizeof(key_info_struct));
	if (key_info == NULL) {
		fclose(key_info_temp_file);
		return 5;
	}

	if (get_key_info(key_info, key_info_temp_file)) {
		fclose(key_info_temp_file);
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 6;
	}
	fclose(key_info_temp_file);

	uint8_t in_filename[FILENAME_MAX];
	if (get_filename(in_filename, "decryption input")) {
		add_log(username, role, FILE_BAD_READ, GET_EVENT(FILE_BAD_READ), "decryption input");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 7;
	}

	FILE* in_file = fopen(in_filename, "rb");
	if (in_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), in_filename);
		printf("Wrong file name or access permission\n");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 8;
	}
	uint64_t size = get_file_size(in_file);
	uint8_t out_filename[FILENAME_MAX];
	if (get_filename(out_filename, "decryption output")) {
		add_log(username, role, FILE_BAD_READ, GET_EVENT(FILE_BAD_READ), "decryption output");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 9;
	}

	FILE* out_file = fopen(out_filename, "wb");
	if (out_file == NULL) {
		add_log(username, role, FILE_BAD_OPEN, GET_EVENT(FILE_BAD_OPEN), out_filename);
		printf("Wrong file name or access permission\n");
		fclose(in_file);
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 10;
	}
	int mac_result = OMAC_Decrypt_File(in_file, out_file, key_info->key, size, PAD_MODE_2);
	fclose(in_file);
	fclose(out_file);
	if (mac_result != 0) {
		remove(out_filename);
		add_log(username, role, DECR_BAD_MAC, GET_EVENT(DECR_BAD_MAC), out_filename);
		printf("Decryption refused: OMAC mismatch or damaged data.\n");
		safe_prefree(key_info, sizeof(key_info_struct));
		free(key_info);
		return 11;
	}
	safe_prefree(key_info, sizeof(key_info_struct));
	free(key_info);
	add_log(username, role, DECR_GOOD, GET_EVENT(DECR_GOOD), out_filename);
	printf("Decryption completed! Result in %s\n", out_filename);
	printf("Time is %u ms\n", elapsed_ms(start_time));
	return 0;
}

int get_key_info(key_info_struct* key_info, FILE* key_info_file) {
	uint8_t padded_login[MAX_LOGIN_SIZE + 2];
	fread(padded_login, MAX_LOGIN_SIZE + 1, 1, key_info_file);
	padded_login[MAX_LOGIN_SIZE + 1] = '\0';

	unpad_login(padded_login, key_info->login);
	key_info->login[MAX_LOGIN_SIZE] = '\0';

	fread(key_info->key, MAGMA_KEY_SIZE, 1, key_info_file);
	key_info->key[MAGMA_KEY_SIZE] = '\0';

	fread(key_info->timestamp, TIMESTAMP_SIZE, 1, key_info_file);
	key_info->timestamp[TIMESTAMP_SIZE] = '\0';

	return 0;
}

int get_filename(uint8_t* filename, uint8_t* message) {
	printf("Enter %s file name: ", message);
	if (fgets(filename, FILENAME_MAX + 1, stdin) == NULL) {
		printf("Please enter a %s file name\n", message);
		return 1;
	}
	filename[strlen(filename) - 1] = '\0';
	return 0;
}

void safe_prefree(void* ptr, uint64_t size) {
    if (ptr == NULL || size == 0) return;

    volatile uint8_t* p = (volatile uint8_t*)ptr;
    for (uint64_t i = 0; i < size; i++) {
        p[i] = 0;
    }
}

int read_logs() {
	FILE* log_file = fopen(LOG_NAME, "rb");
	if (log_file == NULL) {
		printf("Cannot open %s\n", LOG_NAME);
		return 1;
	}

	uint8_t date[DATE_SIZE + 1];
	if (get_date(date)) {
		printf("Please enter some date\n");
		fclose(log_file);
		return 2;
	}

	uint32_t day, month, year;
	if (sscanf(date, "%2u.%2u.%2u", &day, &month, &year) != 3) {
		printf("Please enter correct date\n");
		fclose(log_file);
		return 3;
	}

	if (day == 0 || day > 31 || month == 0 || month > 12) {
		printf("Please enter correct date\n");
		fclose(log_file);
		return 4;
	}

	log_entry_struct* cur_log = (log_entry_struct*)malloc(sizeof(log_entry_struct));
	if (cur_log == NULL) {
		printf("Cannot malloc cur_log\n");
		fclose(log_file);
		return 5;
	}
	uint64_t log_size = get_file_size(log_file);
	uint8_t exit_flag = 0;
	uint8_t found_flag = 0;
	while (!exit_flag) {
		memset(cur_log, 0, sizeof(*cur_log));
		read_log(log_file, cur_log);
		int res = strcmp(cur_log->date, date);
		if (res == 0) {
			printf("%s %s login:%s; role:%s; event:%s; extra information:%s\n", cur_log->date, cur_log->time, cur_log->login, cur_log->role_name, cur_log->event, cur_log->event_extra);
			found_flag = 1;
		}
		else if (log_size == ftell(log_file)) {
			exit_flag = 1;
		}
	}

	if (!found_flag) {
		printf("No log entries were found for the specified date\n");
		fclose(log_file);
		safe_prefree(cur_log, sizeof(*cur_log));
		free(cur_log);
		return 6;
	}

	fclose(log_file);
	safe_prefree(cur_log, sizeof(*cur_log));
	free(cur_log);
	return 0;
}

int get_date(uint8_t* date) {
	printf("Enter date in format DD.MM.YY: ");
	if (fgets(date, DATE_SIZE + 1, stdin) == NULL) {
		return 1;
	}
	
	if(date[strlen(date)-1] == '\n')
		date[strlen(date)-1] = '\0';

	if (strlen(date) == DATE_SIZE) {
		scanf("%*[^\n]");
		scanf("%*c");
	}
	return 0;
}

int export_log(uint8_t* username) {
	uint8_t new_log_filename[FILENAME_MAX];
	uint8_t prompt[] = "Enter new log filename";
	uint8_t prompt_bad[] = "Error during reading filename";

	while (1) {
		if (safe_get_input(new_log_filename, FILENAME_MAX, prompt)) {
			add_log(username, ADMIN, INPUT_BAD_READ, GET_EVENT(INPUT_BAD_READ), prompt);
			printf("%s\n", prompt_bad);
			return 1;
		}

		FILE* new_log_file = fopen(new_log_filename, "rb");
		if (new_log_file != NULL) {
			fclose(new_log_file);

			uint8_t result[YES_NO_SIZE];
			uint8_t rewrite_prompt[] = "The specified file exists. Are you sure you want to overwrite it? (yes/no)";

			if (safe_get_input(result, YES_NO_SIZE, rewrite_prompt)) {
				add_log(username, ADMIN, INPUT_BAD_READ, GET_EVENT(INPUT_BAD_READ), rewrite_prompt);
			}

			if (!strcmp(result, "yes")) {
				break;
			}
			else if (!strcmp(result, "no")) {
				continue;
			}
			else {
				printf("Please enter \"yes\" or \"no\"\n");
			}
		}
		else {
			break;
		}
	}

	FILE* old_log_file = fopen(LOG_NAME, "rb");
	if (old_log_file == NULL) {
		printf("Cannot open %s\n", LOG_NAME);
		return 2;
	}

	FILE* new_log_file = fopen(new_log_filename, "wb");
	if (new_log_file == NULL) {
		printf("Cannot open %s\n", new_log_filename);
		fclose(old_log_file);
		return 3;
	}

	uint64_t old_log_size = get_file_size(old_log_file);
	uint8_t raw_log_entry[LOG_ENTRY_SIZE];
	uint8_t found_flag = 0;
	while (1) {
		if (old_log_size == ftell(old_log_file)) {
			fclose(new_log_file);
			fclose(old_log_file);
			break;
		}

		memset(raw_log_entry, 0, LOG_ENTRY_SIZE);
		if (fgets(raw_log_entry, LOG_ENTRY_SIZE, old_log_file) == NULL) {
			printf("Cannot read log entry\n");
			fclose(old_log_file);
			fclose(new_log_file);
			return 4;
		}
		else {
			fputs(raw_log_entry, new_log_file);
			found_flag = 1;
		}
	}

	if (found_flag) {
		printf("All log entries have been successfully copied to a %s\n", new_log_filename);
	}
	else {
		printf("The original log file is empty!\n");
	}

	return 0;
}

int safe_get_input(uint8_t *input, uint64_t input_size, uint8_t *prompt) {
	printf("%s: ", prompt);
	if (fgets(input, input_size, stdin) == NULL) {
		return 1;
	}
	
	if (strlen(input) == 1)
		return 2;

	if (input[strlen(input) - 1] == '\n')
		input[strlen(input) - 1] = '\0';

	if (strlen(input) == input_size-1) {
		scanf("%*[^\n]");
		scanf("%*c");
	}
	return 0;
}
