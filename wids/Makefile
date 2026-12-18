PROJECT_ROOT := $(shell git -C $(dir $(abspath $(lastword $(MAKEFILE_LIST)))) rev-parse --show-toplevel)
BUILD_DIR    := $(PROJECT_ROOT)/build
BINARY       := $(BUILD_DIR)/bin/wids_alerts
NPROC        := $(shell echo $$(( $(shell nproc) / 2 )))

DATA_DIR     := $(PROJECT_ROOT)/data
DATA_DIR_RPI := $(PROJECT_ROOT)/tester_setup/raspberry_pi4/run/data
OUT          := $(BUILD_DIR)/wids_out
OUT_RPI      := $(BUILD_DIR)/wids_out_rpi

TEST_BINARY  := $(BUILD_DIR)/bin/wids_tests
TEST_DATA    := $(PROJECT_ROOT)/wids/test/test_data

.PHONY: all build test get_alerts get_alerts_rpi get_alerts_rpi_force test_page test_page_rpi

all: build

build:
	cmake --build $(BUILD_DIR) --target wids_alerts -j $(NPROC)

test:
	cmake --build $(BUILD_DIR) --target wids_tests -j $(NPROC)
	sudo $(TEST_BINARY)

get_alerts: build
	@mkdir -p $(OUT)
	sudo $(BINARY) --data_dir $(DATA_DIR) --out $(OUT)
	@echo "$(OUT)/index.html"

get_alerts_rpi: build
	@mkdir -p $(OUT_RPI)
	sudo $(BINARY) --data_dir $(DATA_DIR_RPI) --out $(OUT_RPI)
	@echo "$(OUT_RPI)/index.html"

get_alerts_rpi_force: build
	@mkdir -p $(OUT_RPI)
	sudo $(BINARY) --data_dir $(DATA_DIR_RPI) --out $(OUT_RPI) --force
	@echo "$(OUT_RPI)/index.html"

test_page: build
	@mkdir -p $(OUT)
	sudo $(BINARY) --test_data $(TEST_DATA) --out $(OUT)

test_page_rpi: build
	@mkdir -p $(OUT_RPI)
	sudo $(BINARY) --test_data $(TEST_DATA) --out $(OUT_RPI)
