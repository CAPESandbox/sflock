.PHONY: clean default sandbox

ARCH ?= $(shell uname -m)
CFLAGS += -std=c99 -pedantic -Wall -Wextra -Werror -pipe
CFLAGS += -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE -O2 -pthread

WORKDIR=/tmp/zipjail-workingdir
OUTDIR=/tmp/zipjail-dirtydir
INPUT=/tmp/zipjail-input

ifeq ($(ARCH),x86_64)
SANDBOX_BINS = test_sandbox-x86.out test_sandbox-x64.out
else ifeq ($(ARCH),amd64)
SANDBOX_BINS = test_sandbox-x86.out test_sandbox-x64.out
else
SANDBOX_BINS = test_sandbox-x64.out
endif

default: sandbox

test_sandbox-x86.out: test_sandbox.c
	$(CC) $< $(CFLAGS) -o $@ -m32

test_sandbox-x64.out: test_sandbox.c
	$(CC) $< $(CFLAGS) -o $@

sandbox: $(SANDBOX_BINS)
	@set -e; \
	for bin in $(addprefix ./,$(SANDBOX_BINS)); do \
		echo "=== $$bin ==="; \
		rm -rf $(WORKDIR) $(OUTDIR) $(INPUT); \
		mkdir -p $(WORKDIR) $(OUTDIR); \
		printf 'input' > $(INPUT); \
		printf 'hello' > $(WORKDIR)/a.c; \
		printf 'world' > $(WORKDIR)/a.py; \
		printf 'top-secret' > $(WORKDIR)/secret.txt; \
		ln -s $(WORKDIR)/a.py $(OUTDIR)/pre_sym; \
		../zipjail $(INPUT) $(OUTDIR) --alarm=10 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) core; \
		test "$$(cat $(WORKDIR)/a.py)" = "world"; \
		test "$$(cat $(WORKDIR)/a.c)" = "hello"; \
		test "$$(cat $(WORKDIR)/secret.txt)" = "top-secret"; \
		! test -e $(WORKDIR)/escaped; \
		! test -e $(WORKDIR)/fork_escaped; \
		! test -e $(WORKDIR)/thread_escaped; \
		! test -e $(WORKDIR)/renamed_out; \
		! test -e $(OUTDIR)/stolen_in; \
		../zipjail $(INPUT) /dev/null --alarm=10 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) devnull; \
		! test -e $(WORKDIR)/escaped_devnull; \
		! test -e $(OUTDIR)/escaped_devnull; \
		for mode in symlink link mknod ptrace memfd unshare; do \
			! ../zipjail $(INPUT) $(OUTDIR) --alarm=5 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) $$mode 2>/tmp/zj.err; \
			grep -q "blocked system call (SIGSYS)" /tmp/zj.err; \
			echo "  PASS: $$mode blocked (SIGSYS)"; \
		done; \
		if [ "$$bin" = "./test_sandbox-x64.out" ] && ( [ "$(ARCH)" = "x86_64" ] || [ "$(ARCH)" = "amd64" ] ); then \
			! ../zipjail $(INPUT) $(OUTDIR) --alarm=5 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) x32 2>/tmp/zj.err; \
			grep -q "blocked system call (SIGSYS)" /tmp/zj.err; \
			echo "  PASS: x32 syscall blocked (SIGSYS)"; \
		fi; \
		rm -rf $(OUTDIR) && mkdir -p $(OUTDIR); \
		! ../zipjail $(INPUT) $(OUTDIR) --alarm=5 --write=65536 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) singlefile 2>/tmp/zj.err; \
		grep -q "Excessive writing caused incomplete unpacking!" /tmp/zj.err; \
		echo "  PASS: singlefile write limit enforced (RLIMIT_FSIZE)"; \
		rm -rf $(OUTDIR) && mkdir -p $(OUTDIR); \
		! ../zipjail $(INPUT) $(OUTDIR) --alarm=5 --write=65536 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) multifile 2>/tmp/zj.err; \
		grep -q "Excessive writing caused incomplete unpacking!" /tmp/zj.err; \
		echo "  PASS: multifile write limit enforced (dir monitor)"; \
		set +e; ../zipjail $(INPUT) $(OUTDIR) --alarm=1 -- $$bin $(WORKDIR) $(OUTDIR) $(INPUT) sleep 2>/tmp/zj.err; rc=$$?; set -e; \
		test "$$rc" -eq 124; \
		grep -q "timed out" /tmp/zj.err; \
		echo "  PASS: timeout enforced (rc=124)"; \
	done; \
	rm -rf $(WORKDIR) $(OUTDIR) $(INPUT) /tmp/zj.err

clean:
	rm -f test_sandbox-x86.out test_sandbox-x64.out
