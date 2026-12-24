TEST ?= unknown_test
TEST_SUITE ?= ssid_confusion_filler
GDB_PORT ?= 1234

# forward-declare targets from sibling mk files so CLion resolves them
.PHONY: bootstrap run run_debug deploy-debug deploy-cross internet gdbserver-start kill-unlock

bootstrap: ath_masker
	@test -n "$(PI)" || { echo "Error: PI is not set. Usage: make bootstrap PI=<address>"; exit 1; }
	$(SCP) image/packages.sh $(PI_USER)@$(PI):/tmp/wpa3-packages.sh
	$(SCP) image/setup.sh $(PI_USER)@$(PI):/tmp/wpa3-setup.sh
	$(SCP) bootstrap.sh $(PI_USER)@$(PI):/tmp/bootstrap.sh
	$(SSH) "chmod +x /tmp/bootstrap.sh && /tmp/bootstrap.sh"

# Resolve target_kernel from the deployed test/suite config via the tester
# (canonical $extends/schema resolution) and switch the Pi kernel profile with
# firmware tryboot when needed. Missing target_kernel defaults to current.
# TARGET_KERNEL=<profile> overrides config.
TARGET_KERNEL ?=

run: deploy-cross internet
	@target="$(TARGET_KERNEL)"; \
	if [ -z "$$target" ]; then \
		target=$$($(SSH) "sudo $(REMOTE)/build/bin/wpa3_tester --print_target_kernel --test_suite $(TEST_SUITE)" 2>/dev/null | tr -d '\r' | tail -n1); \
	fi; \
	[ -n "$$target" ] || target=current; \
	echo "==> test_suite $(TEST_SUITE) kernel profile: $$target"; \
	$(MAKE) kernel-switch KERNEL_PROFILE="$$target" PI="$(PI)" || exit 1
	$(SSH) -t "sudo $(REMOTE)/build/bin/wpa3_tester --test_suite $(TEST_SUITE)"

run_test: deploy-cross internet
	@target="$(TARGET_KERNEL)"; \
	if [ -z "$$target" ]; then \
		target=$$($(SSH) "sudo $(REMOTE)/build/bin/wpa3_tester --print_target_kernel --test $(TEST)" 2>/dev/null | tr -d '\r' | tail -n1); \
	fi; \
	[ -n "$$target" ] || target=current; \
	echo "==> test $(TEST) kernel profile: $$target"; \
	$(MAKE) kernel-switch KERNEL_PROFILE="$$target" PI="$(PI)" || exit 1
	$(SSH) -t "sudo $(REMOTE)/build/bin/wpa3_tester --test $(TEST)"

# kill a stuck tester on the raspberry and drop exclusive lock file
kill-unlock:
	@test -n "$(PI)" || { echo "Error: PI not set"; exit 1; }
	@echo "==> Stopping wpa3_tester on $(PI) and removing /tmp/wpa3_tester.lock"
	@printf '%s\n' \
		"pkill -TERM -f '[w]pa3_tester/build/bin/wpa3_tester' 2>/dev/null || true" \
		"sleep 2" \
		"pkill -KILL -f '[w]pa3_tester/build/bin/wpa3_tester' 2>/dev/null || true" \
		"rm -f /tmp/wpa3_tester.lock" \
		"if pgrep -f '[w]pa3_tester/build/bin/wpa3_tester' >/dev/null; then" \
		"    echo 'WARNING: wpa3_tester is still running'; exit 1" \
		"else" \
		"    echo 'wpa3_tester stopped, lock removed'" \
		"fi" | $(SSH) "sudo sh -s"

FORCE:

## DISCLAIMER -- Clion dont work with newest gdb,
# I setup it with: (same as raspberry)
#~ % gdb-multiarch --version
#     GNU gdb (Debian 16.3-1) 16.3
run_debug: deploy-cross internet FORCE
	$(SSH) "sudo pkill gdbserver 2>/dev/null || true"
	@echo "==> gdbserver listening on $(PI):$(GDB_PORT)"
	@echo "    Connect with:"
	@echo "      gdb-multiarch $(CROSS_BUILD)/bin/wpa3_tester"
	@echo "      (gdb) target remote $(PI):$(GDB_PORT)"
	$(SSH) -t "sudo gdbserver :$(GDB_PORT) $(REMOTE)/build/bin/wpa3_tester --test_suite $(TEST_SUITE)"
	@echo "==> gdbserver running on $(PI):$(GDB_PORT)"

run_debug_test: deploy-cross internet FORCE
	$(SSH) "sudo pkill gdbserver 2>/dev/null || true"
	$(SSH) -t "sudo gdbserver :$(GDB_PORT) $(REMOTE)/build/bin/wpa3_tester --test $(TEST)"
