.PHONY: clean default docker-build docker-build-amd64 docker-build-arm64 docker-test-arm64 docker-test-amd64
.DELETE_ON_ERROR:

ARCH ?= $(shell uname -m)
CFLAGS += -std=c99 -pedantic -Wall -Wextra -Werror -pipe
CFLAGS += -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE -O2 -static -s

BINARY = zipjail
DOCKER ?= docker
DOCKER_IMAGE ?= gcc:latest

ifeq ($(ARCH),x86_64)
DEPS = syscalls_32.h
else ifeq ($(ARCH),amd64)
DEPS = syscalls_32.h
else
DEPS =
endif

default: $(BINARY)

syscalls_32.h:
	printf '#include <asm/unistd_32.h>\n' | $(CC) -E -dM - \
		| sed -n 's/^#define __NR_\([a-zA-Z0-9_]*\) \([0-9]*\)$$/#define NR32_\1 \2/p' > $@

$(BINARY): zipjail.c $(DEPS)
	$(CC) zipjail.c $(CFLAGS) $(LDFLAGS) -o $(BINARY)

docker-build: docker-build-amd64

docker-build-amd64:
	$(DOCKER) run --rm --platform linux/amd64 -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) \
		make clean default

docker-build-arm64:
	$(DOCKER) run --rm --platform linux/arm64 -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) \
		make clean default

docker-test-arm64:
	$(DOCKER) run --rm --platform linux/arm64 -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) \
		sh -c 'cp -a /src /tmp/zipjail-test && cd /tmp/zipjail-test && make clean default && make -C tests clean sandbox'

docker-test-amd64:
	$(DOCKER) run --rm --platform linux/amd64 -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) \
		sh -c 'cp -a /src /tmp/zipjail-test && cd /tmp/zipjail-test && make clean default && make -C tests clean sandbox'

clean:
	rm -f *.o $(BINARY) syscalls_32.h
