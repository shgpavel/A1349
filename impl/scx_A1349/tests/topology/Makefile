# SPDX-License-Identifier: GPL-2.0
#
# Copyright (c) 2026 Pavel Shago
#
# Fixture tests for the loader's topology module (scheds/c/topology.c).
#   make            build and run test_topology against fixtures/
#   make check      the same, plus check fixtures/ matches gen_fixtures.py
#   make fixtures   regenerate fixtures/ from gen_fixtures.py

TEST_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
TOPO_DIR := $(abspath $(TEST_DIR)/../../scheds/c)
OUT_DIR  ?= $(TEST_DIR)/build
PYTHON   ?= python3

TEST_CFLAGS ?= -std=gnu11 -O2 -g -Wall -Wextra

ifeq ($(abspath $(OUT_DIR)),$(TEST_DIR))
  $(error OUT_DIR must not be the test source directory)
endif

TEST_BIN := $(OUT_DIR)/test_topology
GEN_DIR  := $(OUT_DIR)/fixtures.gen

all: run

$(TEST_BIN): $(TEST_DIR)/test_topology.c $(TOPO_DIR)/topology.c $(TOPO_DIR)/topology.h
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CFLAGS) -I$(TOPO_DIR) $(TEST_DIR)/test_topology.c \
		$(TOPO_DIR)/topology.c -o $@

run: $(TEST_BIN)
	$(TEST_BIN) $(TEST_DIR)/fixtures

check-fixtures:
	@rm -rf $(GEN_DIR)
	$(PYTHON) $(TEST_DIR)/gen_fixtures.py $(GEN_DIR)
	diff -r $(GEN_DIR) $(TEST_DIR)/fixtures
	@echo "fixtures/ matches gen_fixtures.py"

check: run check-fixtures

fixtures:
	$(PYTHON) $(TEST_DIR)/gen_fixtures.py $(TEST_DIR)/fixtures

clean:
	rm -rf $(OUT_DIR)

.PHONY: all run check check-fixtures fixtures clean
