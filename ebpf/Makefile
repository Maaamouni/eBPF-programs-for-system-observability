# Compilation des programmes eBPF.
#
#   make            -> compile tous les .bpf.c en .bpf.o (clang + libbpf)
#   make vmlinux    -> génère include/vmlinux.h depuis le BTF du noyau courant
#   make ecc        -> compile avec eunomia (ecc) : génère package.json
#   make run P=disk/disk_latency   -> ecc + sudo ecli run
#   make verify     -> charge chaque .o dans le vérificateur du noyau (sudo)
#   make clean

CLANG  ?= clang
ARCH   := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INC    := include
CFLAGS := -g -O2 -Wall -Wno-missing-declarations -target bpf -D__TARGET_ARCH_$(ARCH) -I$(INC)

SRCS := $(wildcard */*.bpf.c)
OBJS := $(SRCS:.bpf.c=.bpf.o)

.PHONY: all vmlinux ecc run verify clean help

all: $(OBJS)

$(INC)/vmlinux.h:
	mkdir -p $(INC)
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

vmlinux: $(INC)/vmlinux.h

%.bpf.o: %.bpf.c $(INC)/vmlinux.h
	$(CLANG) $(CFLAGS) -c $< -o $@

ecc:
	for f in $(SRCS); do ecc $$f || exit 1; done

run:
	@test -n "$(P)" || (echo "usage: make run P=disk/disk_latency"; exit 1)
	ecc $(P).bpf.c
	sudo ecli run $(dir $(P))package.json

verify: $(OBJS)
	@for o in $(OBJS); do \
		d=/sys/fs/bpf/kestrel_verify_$$(basename $$o .bpf.o); \
		if sudo bpftool prog loadall $$o $$d autoattach >/dev/null 2>&1; then \
			echo "OK   $$o"; else echo "FAIL $$o (sudo bpftool -d prog loadall $$o $$d)"; fi; \
		sudo rm -rf $$d; \
	done

clean:
	rm -f $(OBJS) */package.json */*.skel.json

help:
	@echo "make | make verify | make vmlinux | make ecc | make run P=<dir>/<prog> | make clean"
