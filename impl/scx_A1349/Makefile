# SPDX-License-Identifier: GPL-2.0
#
# Copyright (c) 2026 Pavel Shago
#
# Top-level Makefile for s4+ (pure-auction VCG scheduler, no virtual time).
# Mirrors the s3+ / s4 build system; delegates out-of-source build to ./build/.

C_SCHEDS := scx_A1349

ifeq ("$(origin O)", "command line")
  KBUILD_OUTPUT := $(abspath $(O))
else
  KBUILD_OUTPUT := $(CURDIR)/build
endif

ifneq ($(KBUILD_OUTPUT), $(CURDIR))
ifeq ($(ROOT_SRC_DIR),)

PHONY += _all $(MAKECMDGOALS) sub-make

$(filter-out _all sub-make,$(MAKECMDGOALS)) _all: sub-make
	@:

sub-make:
	+@mkdir -p $(KBUILD_OUTPUT)
	@$(MAKE) --no-print-directory -C $(KBUILD_OUTPUT) -f $(CURDIR)/Makefile \
		ROOT_SRC_DIR=$(CURDIR) \
		KBUILD_OUTPUT=$(KBUILD_OUTPUT) \
		LIB_OBJ_DIR=$(KBUILD_OUTPUT)/lib \
		SCHED_OBJ_DIR=$(KBUILD_OUTPUT)/scheds/c \
		$(if $(VMLINUX_H),VMLINUX_H=$(abspath $(VMLINUX_H))) \
		$(if $(ARM64_VMLINUX_H),ARM64_VMLINUX_H=$(abspath $(ARM64_VMLINUX_H))) \
		$(if $(ARM64_SYSROOT),ARM64_SYSROOT=$(abspath $(ARM64_SYSROOT))) \
		$(MAKECMDGOALS)

.PHONY: $(PHONY)

skip-makefile := 1
endif
endif

ifeq ($(skip-makefile),)

export BPF_CLANG ?= clang
export BPFTOOL   ?= bpftool

HOST_ARCH := $(shell uname -m)
ifeq ($(HOST_ARCH),x86_64)
  HOST_ARCH := x86
else ifneq ($(filter aarch64 arm64,$(HOST_ARCH)),)
  HOST_ARCH := arm64
endif

TARGET_ARCH ?= $(HOST_ARCH)
ARCH        ?= $(TARGET_ARCH)
ENDIAN      ?= $(shell printf '\1\0' | od -An -t x2 | awk '{print ($$1=="0001"?"little":"big")}')

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf)

export BPF_CFLAGS := -g -O2 -Wall -Wno-compare-distinct-pointer-types \
	-D__TARGET_ARCH_$(TARGET_ARCH) -mcpu=v3 -m$(ENDIAN)-endian

export ROOT_SRC_DIR ?= $(CURDIR)

# Per-build vmlinux.h, searched before the tracked scheds/vmlinux/vmlinux.h:
# a symlink to VMLINUX_H if given, else to the running kernel's
# /lib/modules/$(uname -r)/build/vmlinux.h, else dumped from its BTF.
KVER          := $(shell uname -r)
VMLINUX_DIR   := $(KBUILD_OUTPUT)/vmlinux
VMLINUX_OUT   := $(VMLINUX_DIR)/vmlinux.h
VMLINUX_SRC   := $(abspath $(or $(VMLINUX_H),$(wildcard /lib/modules/$(KVER)/build/vmlinux.h)))
export VMLINUX_STAMP := $(VMLINUX_DIR)/vmlinux.stamp

export BPF_INCLUDES := -I$(VMLINUX_DIR) \
	-I$(ROOT_SRC_DIR)/scheds/include \
	-I$(ROOT_SRC_DIR)/scheds/include/bpf-compat \
	-I$(ROOT_SRC_DIR)/scheds/include/lib \
	-I$(ROOT_SRC_DIR)/scheds/vmlinux \
	-I$(ROOT_SRC_DIR)/scheds/vmlinux/arch/$(TARGET_ARCH) \
	$(LIBBPF_CFLAGS)

export CFLAGS := -std=gnu11 \
	-I$(VMLINUX_DIR) \
	-I$(ROOT_SRC_DIR)/scheds/include \
	-I$(ROOT_SRC_DIR)/scheds/vmlinux \
	-I$(SCHED_OBJ_DIR) \
	$(LIBBPF_CFLAGS)

export LIBBPF_DEPS := $(LIBBPF_LIBS) -lelf -lz -lzstd
export THREAD_DEPS := -lpthread

export OBJ_DIR := $(CURDIR)
ifeq ($(SCHED_OBJ_DIR),)
  export SCHED_OBJ_DIR := $(ROOT_SRC_DIR)/scheds/c
endif

ARM64_VMLINUX_H ?= $(HOME)/dev/git/scx/scheds/vmlinux/arch/arm64/vmlinux.h
ARM64_SYSROOT   ?=
ARM64_OUT       := $(KBUILD_OUTPUT)/arm64
ARM64_CC        := $(BPF_CLANG) --target=aarch64-linux-gnu \
	$(if $(ARM64_SYSROOT),--sysroot=$(ARM64_SYSROOT))
LLVM_OBJDUMP    ?= llvm-objdump
TEST_OUT        := $(KBUILD_OUTPUT)/test-topology

all: scheds-c

vmlinux-h:
	@mkdir -p $(VMLINUX_DIR)
ifneq ($(VMLINUX_SRC),)
	@test -e $(VMLINUX_SRC) || { echo "vmlinux.h: $(VMLINUX_SRC) not found" >&2; exit 1; }
	@test "$$(readlink $(VMLINUX_OUT))" = "$(VMLINUX_SRC)" || \
		ln -sfn $(VMLINUX_SRC) $(VMLINUX_OUT)
	@id="$(VMLINUX_SRC) $$(stat -L -c '%s %Y' $(VMLINUX_OUT))"; \
	test "$$id" = "$$(cat $(VMLINUX_STAMP) 2>/dev/null)" || { \
		echo "vmlinux.h: $(VMLINUX_OUT) -> $(VMLINUX_SRC)"; \
		echo "$$id" > $(VMLINUX_STAMP); }
else
	@$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX_OUT).tmp
	@if test ! -L $(VMLINUX_OUT) && cmp -s $(VMLINUX_OUT).tmp $(VMLINUX_OUT); then \
		rm -f $(VMLINUX_OUT).tmp; \
	else \
		mv -f $(VMLINUX_OUT).tmp $(VMLINUX_OUT); \
	fi
	@id="btf $$(cksum < $(VMLINUX_OUT))"; \
	test "$$id" = "$$(cat $(VMLINUX_STAMP) 2>/dev/null)" || { \
		echo "vmlinux.h: $(VMLINUX_OUT) from /sys/kernel/btf/vmlinux"; \
		echo "$$id" > $(VMLINUX_STAMP); }
endif

$(C_SCHEDS): vmlinux-h
	@mkdir -p $(SCHED_OBJ_DIR)
	@$(MAKE) -C $(ROOT_SRC_DIR)/scheds/c SRC_DIR=$(ROOT_SRC_DIR)/scheds/c $@

$(SCHED_OBJ_DIR):
	@mkdir -p $@

scheds-c: vmlinux-h
	@mkdir -p $(SCHED_OBJ_DIR)
	@$(MAKE) -C $(ROOT_SRC_DIR)/scheds/c SRC_DIR=$(ROOT_SRC_DIR)/scheds/c

test-topology:
	@$(MAKE) --no-print-directory -C $(ROOT_SRC_DIR)/tests/topology \
		OUT_DIR=$(TEST_OUT) check

arm64-check:
	@test -e $(ARM64_VMLINUX_H) || { \
		echo "arm64-check: $(ARM64_VMLINUX_H) not found, set ARM64_VMLINUX_H" >&2; \
		exit 1; }
	@$(MAKE) --no-print-directory -f $(ROOT_SRC_DIR)/Makefile \
		ROOT_SRC_DIR=$(ROOT_SRC_DIR) KBUILD_OUTPUT=$(ARM64_OUT) \
		SCHED_OBJ_DIR=$(ARM64_OUT)/scheds/c VMLINUX_H=$(ARM64_VMLINUX_H) \
		TARGET_ARCH=arm64 ARCH=arm64 ENDIAN=little arm64-bpf
	$(BPFTOOL) gen object $(ARM64_OUT)/scx_A1349.linked.bpf.o \
		$(ARM64_OUT)/scheds/c/scx_A1349.bpf.o
	@$(LLVM_OBJDUMP) -h $(ARM64_OUT)/scx_A1349.linked.bpf.o | awk \
		'/file format/ { print } $$2 ~ /^struct_ops/ { n++ } \
		END { print "arm64-check: " n " struct_ops programs"; exit !n }'
	@if echo '#include <stdio.h>' | $(ARM64_CC) -fsyntax-only -x c - 2>/dev/null; then \
		$(ARM64_CC) -std=gnu11 -Wall -Wextra -Werror -fsyntax-only \
			$(ROOT_SRC_DIR)/scheds/c/topology.c && \
		echo "arm64-check: topology.c OK for aarch64-linux-gnu"; \
	else \
		echo "arm64-check: no aarch64 libc headers, topology.c check skipped (set ARM64_SYSROOT)"; \
	fi

arm64-bpf: vmlinux-h
	@mkdir -p $(SCHED_OBJ_DIR)
	@$(MAKE) --no-print-directory -C $(ROOT_SRC_DIR)/scheds/c \
		SRC_DIR=$(ROOT_SRC_DIR)/scheds/c $(SCHED_OBJ_DIR)/scx_A1349.bpf.skel.h

clean:
	$(MAKE) -C $(ROOT_SRC_DIR)/scheds/c clean
	rm -rf $(VMLINUX_DIR) $(ARM64_OUT) $(TEST_OUT)

install: all
	$(MAKE) -C $(ROOT_SRC_DIR)/scheds/c install

BINDIR      ?= /usr/local/bin
UNITDIR     ?= /etc/systemd/system
DEFAULTDIR  ?= /etc/default
SERVICE_SRC := $(ROOT_SRC_DIR)/services

# Installs the already built binary, so `sudo make install-service` never
# builds as root.
install-service:
	@test -x $(SCHED_OBJ_DIR)/scx_A1349 || { \
		echo "install-service: $(SCHED_OBJ_DIR)/scx_A1349 not built, run make first" >&2; \
		exit 1; }
	install -Dm755 $(SCHED_OBJ_DIR)/scx_A1349 $(DESTDIR)$(BINDIR)/scx_A1349
	sed 's|@BINDIR@|$(BINDIR)|' $(SERVICE_SRC)/scx_A1349.service | \
		install -Dm644 /dev/stdin $(DESTDIR)$(UNITDIR)/scx_A1349.service
	test -e $(DESTDIR)$(DEFAULTDIR)/scx_A1349 || \
		install -Dm644 $(SERVICE_SRC)/scx_A1349.default $(DESTDIR)$(DEFAULTDIR)/scx_A1349
	$(if $(DESTDIR),,systemctl daemon-reload)

uninstall-service:
	$(if $(DESTDIR),,-systemctl disable --now scx_A1349.service)
	rm -f $(DESTDIR)$(UNITDIR)/scx_A1349.service $(DESTDIR)$(BINDIR)/scx_A1349
	$(if $(DESTDIR),,systemctl daemon-reload)

.PHONY: all vmlinux-h scheds-c test-topology arm64-check arm64-bpf clean install \
	install-service uninstall-service $(C_SCHEDS)

endif
