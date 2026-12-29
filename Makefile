CC ?= gcc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Werror -Iinclude

all: test

test:
	$(CC) $(CFLAGS) src/linear_pii.c tests/test_pii.c -o test_pii
	./test_pii

clean:
	rm -f test_pii test_pii.exe
