# SPDX-License-Identifier: GPL-2.0
#
# Copyright (c) 2026 Pavel Shago

SRC_DIR ?= $(CURDIR)
ifneq ($(SCHED_OBJ_DIR),)
  OBJ_DIR := $(SCHED_OBJ_DIR)
else
  OBJ_DIR := $(CURDIR)
endif

LIB_BPF_OBJ ?= $(LIB_OBJ_DIR)/lib.bpf.o
ifeq ($(LIB_OBJ_DIR),)
  LIB_BPF_OBJ := ../../lib/lib.bpf.o
endif

C_SCHEDS := scx_A1349

ALL_SCHEDS := $(addprefix $(OBJ_DIR)/,$(C_SCHEDS))
TOPO_OBJ   := $(OBJ_DIR)/topology.o

INSTALL_DIR ?= /usr/local/bin

all: $(ALL_SCHEDS)

$(C_SCHEDS): %: $(OBJ_DIR)/% ;

%: %.c

$(addprefix $(OBJ_DIR)/,$(C_SCHEDS)): $(OBJ_DIR)/%: $(SRC_DIR)/%.c $(OBJ_DIR)/%.bpf.skel.h $(TOPO_OBJ)
	@echo "Building scheduler: $@"
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(TOPO_OBJ) -o $@ $(LIBBPF_DEPS) $(THREAD_DEPS) -lm

$(TOPO_OBJ): $(SRC_DIR)/topology.c $(SRC_DIR)/topology.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_DIR)/%.bpf.skel.h: $(OBJ_DIR)/%.bpf.o
	@echo "Generating skeleton: $@"
	@mkdir -p $(dir $@)
	$(BPFTOOL) gen skeleton $< name $(basename $(basename $(notdir $<))) > $@

$(OBJ_DIR)/%.bpf.o: $(SRC_DIR)/%.bpf.c
	@echo "Compiling BPF: $< -> $@"
	@mkdir -p $(dir $@)
	$(BPF_CLANG) $(BPF_CFLAGS) -target bpf $(BPF_INCLUDES) -c $< -o $@

# Header shared by the BPF program and its loader.
$(OBJ_DIR)/scx_A1349.bpf.o $(OBJ_DIR)/scx_A1349: $(SRC_DIR)/scx_A1349.h
$(OBJ_DIR)/scx_A1349: $(SRC_DIR)/topology.h

# Changes whenever the per-build vmlinux.h does (see ../../Makefile).
$(OBJ_DIR)/scx_A1349.bpf.o: $(VMLINUX_STAMP)

install: $(ALL_SCHEDS)
	@echo "Installing schedulers to $(INSTALL_DIR)"
	@mkdir -p $(INSTALL_DIR)
	@for sched in $(ALL_SCHEDS); do \
		echo "Installing $$sched"; \
		cp $$sched $(INSTALL_DIR)/; \
	done

clean:
	rm -f $(OBJ_DIR)/*.bpf.o $(OBJ_DIR)/*.bpf.skel.h $(ALL_SCHEDS) $(TOPO_OBJ)

.PHONY: all install clean
