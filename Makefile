# Linux и Windows (MinGW, MSYS2)

CC      ?= gcc
CFLAGS  ?= -O2 -std=gnu11 -Wall -Wno-pointer-sign -I src

LDLIBS :=
ifeq ($(OS),Windows_NT)
EXE := .exe
LDLIBS := -lbcrypt
endif

# Шифр, режимы, хеш и системный ГСЧ
LIB_SRCS := src/kuznyechik.c src/modes.c src/omac.c src/stribog.c src/random.c src/hash.c

APP_SRCS := src/auth.c src/actions.c src/files.c src/check.c

HEADERS := $(wildcard src/*.h)

PROGRAMS := bin/crypto_system$(EXE) bin/auth_key_gen$(EXE) bin/test_system$(EXE)

all: $(PROGRAMS)

bin/crypto_system$(EXE): src/main.c $(LIB_SRCS) $(APP_SRCS) $(HEADERS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

bin/auth_key_gen$(EXE): src/auth_key_generator.c $(LIB_SRCS) $(APP_SRCS) $(HEADERS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

bin/test_system$(EXE): tests/test_crypto_system.c $(LIB_SRCS) $(APP_SRCS) $(HEADERS)
	@mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

test: all
	./bin/test_system

clean:
	rm -rf bin test_*.bin

.PHONY: all test clean
