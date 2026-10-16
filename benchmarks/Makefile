# sched_latency perf tool - standalone build
#
# Usage:
#   make                    (builds in ./build/)
#   make O=/tmp/out         (out-of-source build)
#   make OBJ_DIR=/tmp/a64 TARGET_ARCH=arm64 VMLINUX=.../arch/arm64/vmlinux.h /tmp/a64/sched_latency.bpf.o
#                           (BPF object for another arch)
#   sudo ./build/sched_latency [-d 10] [-i 1] [-p PID] [-c]
#
# TARGET_ARCH (x86, arm64, ...) defaults to the build machine's. VMLINUX is
# the vmlinux.h the BPF side is compiled against, a file named vmlinux.h:
# by default the scheduler tree's link (if it resolves), else the running
# kernel's /lib/modules/$(uname -r)/build/vmlinux.h, else one dumped from
# /sys/kernel/btf/vmlinux into the build directory.

SRC_DIR  ?= $(CURDIR)
OBJ_DIR  ?= $(CURDIR)/build

BPF_CLANG  ?= clang
BPFTOOL    ?= bpftool
CC         ?= gcc
PYTHON     ?= python3

TARGET_ARCH ?= $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' -e 's/riscv64/riscv/')
ENDIAN      ?= $(shell printf '\1\0' | od -An -t x2 | awk '{print ($$1=="0001"?"little":"big")}')

LIBBPF_CFLAGS := $(shell pkg-config --cflags libbpf)
LIBBPF_LIBS   := $(shell pkg-config --libs libbpf)

SCHED_INC := $(SRC_DIR)/../impl/scx_A1349/scheds

KVER    := $(shell uname -r)
VMLINUX ?= $(firstword $(foreach f,$(SCHED_INC)/vmlinux/vmlinux.h \
	/lib/modules/$(KVER)/build/vmlinux.h,$(if $(realpath $(f)),$(f))) \
	$(OBJ_DIR)/vmlinux/vmlinux.h)
ifneq ($(notdir $(VMLINUX)),vmlinux.h)
  $(error VMLINUX must name a file called vmlinux.h, not $(VMLINUX))
endif

BPF_CFLAGS := -g -O2 -Wall -Wno-compare-distinct-pointer-types \
	-D__TARGET_ARCH_$(TARGET_ARCH) -mcpu=v3 -m$(ENDIAN)-endian

BPF_INCLUDES := -I$(SCHED_INC)/include \
	-I$(SCHED_INC)/include/bpf-compat \
	-I$(dir $(VMLINUX)) \
	$(LIBBPF_CFLAGS)

CFLAGS := -std=gnu11 -O2 -Wall \
	-I$(SCHED_INC)/include \
	-I$(SCHED_INC)/vmlinux \
	-I$(OBJ_DIR) \
	$(LIBBPF_CFLAGS)

LDFLAGS := $(LIBBPF_LIBS) -lelf -lz -lzstd

TOOLS := sched_latency

ALL := $(addprefix $(OBJ_DIR)/,$(TOOLS))

all: $(ALL) python-bytecode

$(OBJ_DIR):
	@mkdir -p $@

$(OBJ_DIR)/vmlinux/vmlinux.h:
	@mkdir -p $(@D)
	@echo "  BTF     $@"
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(OBJ_DIR)/%.bpf.o: $(SRC_DIR)/%.bpf.c $(VMLINUX) | $(OBJ_DIR)
	@echo "  BPF     $<"
	$(BPF_CLANG) $(BPF_CFLAGS) -target bpf $(BPF_INCLUDES) -c $< -o $@

$(OBJ_DIR)/%.bpf.skel.h: $(OBJ_DIR)/%.bpf.o
	@echo "  SKEL    $@"
	$(BPFTOOL) gen skeleton $< name $(basename $(basename $(notdir $<))) > $@

$(OBJ_DIR)/%: $(SRC_DIR)/%.c $(OBJ_DIR)/%.bpf.skel.h
	@echo "  CC      $@"
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

python-bytecode:
	@echo "  PY      $(SRC_DIR)"
	$(PYTHON) -m compileall -q $(SRC_DIR)

clean:
	rm -rf $(OBJ_DIR)
	find $(SRC_DIR) -type d -name __pycache__ -prune -exec rm -rf {} +

.PHONY: all clean python-bytecode
