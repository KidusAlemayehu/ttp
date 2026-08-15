CC ?= gcc
CFLAGS ?= -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Werror -Wmissing-prototypes -Wstrict-prototypes -Iinclude
DEPFLAGS = -MMD -MP
LDLIBS = -lssl -lcrypto -lpthread

SRC = src/main.c src/config.c src/buffer.c src/event_epoll.c src/socket_utils.c src/logger.c src/proxy.c src/ssl_utils.c src/rate_limiter.c
OBJ = $(SRC:.c=.o)
DEP = $(OBJ:.o=.d)

SERVER_TARGET = ttp_server
CLIENT_SRC = client/client.c
CLIENT_TARGET = ssl_client
GO_CLIENT_SRC = go-client/client.go
GO_CLIENT_TARGET = ssl_client_go
UNIT_TEST_TARGET = tests/test_unit
FUZZ_CONFIG_TARGET = tests/fuzz_config

.PHONY: all server client go-client test-unit test-fuzz clean debug asan ubsan analyzer valgrind

all: $(SERVER_TARGET) $(CLIENT_TARGET) $(GO_CLIENT_TARGET)

server: $(SERVER_TARGET)

client: $(CLIENT_TARGET)

go-client: $(GO_CLIENT_TARGET)

$(SERVER_TARGET): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(DEPFLAGS) -c -o $@ $<

$(CLIENT_TARGET): $(CLIENT_SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(GO_CLIENT_TARGET): $(GO_CLIENT_SRC)
	go build -o $@ $^

$(UNIT_TEST_TARGET): tests/test_unit.c src/config.c src/buffer.c src/logger.c src/rate_limiter.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(FUZZ_CONFIG_TARGET): tests/fuzz_config.c src/config.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-unit: $(UNIT_TEST_TARGET)
	./$(UNIT_TEST_TARGET)

test-fuzz: $(FUZZ_CONFIG_TARGET)
	./$(FUZZ_CONFIG_TARGET)

debug: CFLAGS += -g -O0
debug: clean all

asan: CFLAGS += -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
asan: LDFLAGS += -fsanitize=address,undefined
asan: clean server client test-unit

ubsan: CFLAGS += -g -O1 -fsanitize=undefined -fno-omit-frame-pointer
ubsan: LDFLAGS += -fsanitize=undefined
ubsan: clean server client test-unit

analyzer: CFLAGS += -fanalyzer
analyzer: clean server client

valgrind: debug
	valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes ./$(SERVER_TARGET)

clean:
	rm -f $(OBJ) $(DEP) $(SERVER_TARGET) $(CLIENT_TARGET) $(GO_CLIENT_TARGET) $(UNIT_TEST_TARGET) $(FUZZ_CONFIG_TARGET) tests/test_phase1 tests/*.o tests/*.d

-include $(DEP)
