CFLAGS := -Wall -Wextra -fcolor-diagnostics

example: example.c chacha20.c
	clang -o $@ $(CLFAGS) $^

test: test.c chacha20.c
	clang -o $@ $(CFLAGS) $^

clean:
	rm -rf bin

.PHONY: clean
