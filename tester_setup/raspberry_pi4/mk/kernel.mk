.PHONY: kernel kernel-deploy kernel-install kernel-switch driver-builtin driver-modules ath_masker check_nix_shell

# kernel and module builds need the cross toolchain and build dependencies from shell.nix.
check_nix_shell:
	@test -n "$$IN_NIX_SHELL" || { echo "Error: you have to be in nix shell (run 'nix-shell' in $(CURDIR))"; exit 1; }

# -- Kernel cross-compilation with debug config
# Builds the official Pi kernel (bcm2711_defconfig) with kernel/debug.config merged in.
# Select a profile with one of these:
# KERNEL_PROFILE=current (default)
# KERNEL_PROFILE=vuln-5.10
# Prereqs (one-time): enter nix-shell (shell.nix in this directory)
kernel: check_nix_shell $(KERNEL_OUT)/arch/arm64/boot/Image

$(KERNEL_OUT)/arch/arm64/boot/Image: $(DEBUG_CONFIG) $(KERNEL_PROFILE_CONFIG) # FIXME downgrade to rpi-6.6.y ?
	@command -v $(CROSS_COMPILE)gcc >/dev/null 2>&1 \
		|| { echo "Error: cross-compiler $(CROSS_COMPILE)gcc not found in nix shell"; exit 1; }
	@[ -d $(KERNEL_SRC)/.git ] || { \
		mkdir -p $(dir $(KERNEL_SRC)); \
		git init $(KERNEL_SRC); \
		git -C $(KERNEL_SRC) remote add origin $(KERNEL_REPO) 2>/dev/null || true; \
	}
	@if [ "$$(git -C $(KERNEL_SRC) rev-parse HEAD 2>/dev/null)" = "$(KERNEL_COMMIT)" ]; then \
		echo "==> Kernel source already at $(KERNEL_COMMIT), skipping fetch/checkout"; \
	else \
		cd $(KERNEL_SRC) && \
		git fetch --depth=1 origin $(KERNEL_FETCH_REF) && \
		git checkout --detach $(KERNEL_COMMIT); \
	fi

	grep -q 'reset_resume' $(KERNEL_SRC)/drivers/net/wireless/mediatek/mt76/mt76x2/usb.c || \
		(sed -i '/\.resume\s*=\s*mt76x2u_resume/a\\t.reset_resume\t= mt76x2u_resume,' \
			$(KERNEL_SRC)/drivers/net/wireless/mediatek/mt76/mt76x2/usb.c || true)
	@if [ ! -x /usr/bin/awk ] && head -n1 $(KERNEL_SRC)/scripts/ld-version.sh | grep -qE '^#!.*awk'; then \
		sed -i '1s|^#!.*awk.*$$|#!/usr/bin/env -S awk -f|' $(KERNEL_SRC)/scripts/ld-version.sh; \
	fi
	@if [ ! -x /bin/bash ] && head -n1 $(KERNEL_SRC)/scripts/config | grep -qE '^#! */bin/bash'; then \
		sed -i '1s|^#! */bin/bash.*$$|#!/usr/bin/env bash|' $(KERNEL_SRC)/scripts/config; \
	fi
	@echo "==> Building kernel profile: $(KERNEL_PROFILE) ($(KERNEL_COMMIT))"
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) bcm2711_defconfig
	@for cfg in $(DEBUG_CONFIG) $(KERNEL_PROFILE_CONFIG); do \
		[ -f "$$cfg" ] || continue; \
		sed 's/[[:space:]]*#.*//' "$$cfg" | grep -E '^CONFIG_[A-Za-z0-9_]+=' | while IFS='=' read -r k v; do \
			case "$$v" in \
				y) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --enable  "$$k" ;; \
				m) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --module  "$$k" ;; \
				n) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --disable "$$k" ;; \
				\"*) val=$${v#\"}; val=$${val%\"}; $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --set-str "$$k" "$$val" ;; \
				*) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --set-str "$$k" "$$v" ;; \
			esac; \
		done; \
	done
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) olddefconfig
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
		-j$(shell nproc) Image modules dtbs

# -- Out-of-tree WiFi drivers, cross-built against THIS kernel's own O=$(KERNEL_OUT) tree
#  (not against apt headers)
DRIVER_SRC  := run/drivers-src
DRIVERS_CONF := $(CURDIR)/image/drivers.conf

driver-modules: check_nix_shell $(KERNEL_OUT)/arch/arm64/boot/Image
ifeq ($(KERNEL_BUILD_DRIVERS),1)
	@echo "==> Cross-building WiFi drivers against $(KERNEL_OUT) (matches this kernel exactly)..."
	@grep -v '^#' $(DRIVERS_CONF) | grep -v '^[[:space:]]*$$' | while IFS='|' read -r name url cflags tag make_vars; do \
	    src=$(DRIVER_SRC)/$$name; \
	    if [ ! -f "$$src/.driver_tag" ] || [ "$$(cat $$src/.driver_tag)" != "$$tag" ]; then \
	        rm -rf "$$src"; mkdir -p $(DRIVER_SRC); \
	        if echo "$$tag" | grep -qE '^[0-9a-f]{40}$$'; then \
	            git init "$$src" && git -C "$$src" fetch --depth=1 "$$url" "$$tag" && git -C "$$src" checkout FETCH_HEAD; \
	        elif [ -n "$$tag" ]; then \
	            git clone --depth=1 --branch "$$tag" "$$url" "$$src"; \
	        else \
	            git clone --depth=1 "$$url" "$$src"; \
	        fi; \
	        [ -n "$$cflags" ] && echo "EXTRA_CFLAGS += $$cflags" >> "$$src/Makefile"; \
	        find "$$src" -name "*.c.xz" -exec xz -dk {} \; 2>/dev/null || true; \
	        [ "$$name" = mt76 ] && sed -i '/NL80211_IFTYPE_NAN_DATA/d' "$$src/mt76_connac_mcu.c" || true; \
	        [ "$$name" = rtl8852au ] && sed -i \
	            -e 's/ret = register_netdevice(mon_ndev);/{ int _rtnl = rtnl_trylock(); ret = register_netdevice(mon_ndev); if (_rtnl) rtnl_unlock(); }/' \
	            -e 's/unregister_netdevice(ndev);/{ int _rtnl = rtnl_trylock(); unregister_netdevice(ndev); if (_rtnl) rtnl_unlock(); }/' \
	            "$$src/os_dep/linux/ioctl_cfg80211.c" || true; \
	        echo "$$tag" > "$$src/.driver_tag"; \
	    else \
	        echo "==> $$name already at $$tag, skipping clone"; \
	    fi; \
	    $(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
	        M=$$(realpath $$src) $$make_vars modules -j$$(nproc); \
	    $(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
	        M=$$(realpath $$src) $$make_vars INSTALL_MOD_PATH=$(KERNEL_MODS) INSTALL_MOD_DIR=updates \
	        modules_install; \
	done
	@echo "==> Drivers built -> $(KERNEL_MODS)/lib/modules/*/updates/"
else
	@echo "==> Kernel profile '$(KERNEL_PROFILE)' uses in-kernel drivers; skipping out-of-tree driver build"
endif

# -- Deploy a kernel profile into the Pi's profile store (does not switch/reboot)
# Layout on Pi: /opt/wpa3-kernels/<profile>/{Image,modules/,mt76.conf}
# Used by kernel-switch (firmware tryboot) and kernel-deploy (default boot image).
kernel-install: check_nix_shell $(KERNEL_OUT)/arch/arm64/boot/Image
	@test -n "$(PI)" || { echo "Error: PI not set. Usage: make kernel-install KERNEL_PROFILE=$(KERNEL_PROFILE) PI=<addr>"; exit 1; }
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
	    INSTALL_MOD_PATH=$(KERNEL_MODS) -j$(shell nproc) modules_install
ifeq ($(KERNEL_BUILD_DRIVERS),1)
	$(MAKE) driver-modules
endif
	rm -rf $(KERNEL_PACKAGE_DIR)
	mkdir -p $(KERNEL_PACKAGE_DIR)/modules/lib/modules
	cp $(KERNEL_OUT)/arch/arm64/boot/Image $(KERNEL_PACKAGE_DIR)/Image
	rsync -a $(KERNEL_MODS)/lib/modules/ $(KERNEL_PACKAGE_DIR)/modules/lib/modules/
ifeq ($(KERNEL_BUILD_DRIVERS),1)
	printf 'options mt76_usb disable_usb_sg=1\noptions mt76_usb_git disable_usb_sg=1\nblacklist mt76x2u\nblacklist mt76x2e\ninstall mt76x2u /bin/false\ninstall mt76x2e /bin/false\n' > $(KERNEL_PACKAGE_DIR)/mt76.conf
else
	# USB scatter-gather on Pi causes mt76x2u MCU timeouts (-71) and USB resets.
	printf 'options mt76_usb disable_usb_sg=1\n' > $(KERNEL_PACKAGE_DIR)/mt76.conf
endif
	$(SSH) "sudo mkdir -p /opt/wpa3-kernels/$(KERNEL_PROFILE) && sudo chown $(PI_USER): /opt/wpa3-kernels/$(KERNEL_PROFILE)"
	$(RSYNC) -az --delete --info=progress2 $(KERNEL_PACKAGE_DIR)/ $(PI_USER)@$(PI):/opt/wpa3-kernels/$(KERNEL_PROFILE)/
	$(RSYNC) -az $(CURDIR)/image/wpa3-kernel-switch $(PI_USER)@$(PI):/tmp/wpa3-kernel-switch
	$(SSH) "sudo install -m 755 /tmp/wpa3-kernel-switch /usr/local/sbin/wpa3-kernel-switch"
	@echo "==> Kernel profile '$(KERNEL_PROFILE)' installed in /opt/wpa3-kernels/$(KERNEL_PROFILE)"

# -- Switch the Pi to a kernel profile via firmware tryboot reboot 
kernel-switch:
	@test -n "$(PI)" || { echo "Error: PI not set. Usage: make kernel-switch KERNEL_PROFILE=$(KERNEL_PROFILE) PI=<addr>"; exit 1; }
	@active=$$($(SSH_RAW) "sed -n 's/.*wpa3\\.kernel_profile=\\([^ ]*\\).*/\\1/p' /proc/cmdline 2>/dev/null || true" | tr -d '\r' | tail -n1); \
	[ -n "$$active" ] || active=current; \
	if [ "$$active" = "$(KERNEL_PROFILE)" ]; then \
		$(SSH_RAW) "if [ -f /opt/wpa3-kernels/$(KERNEL_PROFILE)/mt76.conf ]; then sudo install -m 644 /opt/wpa3-kernels/$(KERNEL_PROFILE)/mt76.conf /etc/modprobe.d/mt76.conf; fi" >/dev/null 2>&1 || true; \
		echo "==> Kernel profile $(KERNEL_PROFILE) already active (no reboot needed)"; exit 0; \
	fi; \
	if ! $(SSH_RAW) "test -f /opt/wpa3-kernels/$(KERNEL_PROFILE)/Image" >/dev/null 2>&1; then \
		$(MAKE) kernel-install KERNEL_PROFILE=$(KERNEL_PROFILE) PI=$(PI) || exit 1; \
	else \
		echo "==> Kernel profile $(KERNEL_PROFILE) already installed on Pi, skipping kernel-install"; \
	fi; \
	$(RSYNC) -az $(CURDIR)/image/wpa3-kernel-switch $(PI_USER)@$(PI):/tmp/wpa3-kernel-switch; \
	$(SSH) "sudo install -m 755 /tmp/wpa3-kernel-switch /usr/local/sbin/wpa3-kernel-switch"; \
	echo "==> Switching Pi kernel profile: $$active -> $(KERNEL_PROFILE) via firmware tryboot"; \
	timeout 20s $(SSH_RAW) "sudo wpa3-kernel-switch $(KERNEL_PROFILE)" || true; \
	rm -f "$(HOME)/.ssh/wpa3-ctl-$(PI_USER)@$(PI):22" 2>/dev/null || true; \
	for i in $$(seq 1 90); do \
		sleep 2; \
		if $(SSH_RAW) "true" >/dev/null 2>&1; then \
			now=$$($(SSH_RAW) "sed -n 's/.*wpa3\\.kernel_profile=\\([^ ]*\\).*/\\1/p' /proc/cmdline 2>/dev/null || true" | tr -d '\r' | tail -n1); \
			[ -n "$$now" ] || now=current; \
			if [ "$$now" = "$(KERNEL_PROFILE)" ]; then \
				echo "==> Kernel profile $(KERNEL_PROFILE) active"; exit 0; \
			fi; \
		fi; \
	done; \
	echo "Error: Pi did not return with kernel profile $(KERNEL_PROFILE) within 180s"; exit 1

# -- Fallback deployment: set profile as default boot kernel image (normal reboot).
# Used to set the default boot profile.
kernel-deploy: kernel-install
	@test -n "$(PI)" || { echo "Error: PI not set. Usage: make kernel-deploy KERNEL_PROFILE=$(KERNEL_PROFILE) PI=<addr>"; exit 1; }
	rsync -az --delete --info=progress2 $(KERNEL_PACKAGE_DIR)/modules/lib/modules/ $(PI_USER)@$(PI):/tmp/new-modules/
	$(SSH) "sudo rsync -a /tmp/new-modules/. /lib/modules/ && sudo depmod -a"
	$(RSYNC) -az $(KERNEL_PACKAGE_DIR)/mt76.conf $(PI_USER)@$(PI):/tmp/mt76.conf
	$(SSH) "sudo cp /tmp/mt76.conf /etc/modprobe.d/mt76.conf"
	$(SCP) $(KERNEL_PACKAGE_DIR)/Image $(PI_USER)@$(PI):/tmp/kernel8.img
	$(SSH) "sudo cp /boot/firmware/kernel8.img /boot/firmware/kernel8.img.bak \
	    && sudo cp /tmp/kernel8.img /boot/firmware/kernel8.img \
	    && sudo sed -i -E 's/ ?wpa3\\.kernel_profile=[^ ]+//g; s/ ?maxcpus=[^ ]+//g; s/[[:space:]]+\$$//; s/\$$/ wpa3.kernel_profile=$(KERNEL_PROFILE)/' /boot/firmware/cmdline.txt \
	    && sudo reboot"
	@echo "==> Kernel profile '$(KERNEL_PROFILE)' installed as boot kernel. Pi rebooting - reconnect in ~30 s."
	@echo "    Rollback: $(SSH) 'sudo cp /boot/firmware/kernel8.img.bak /boot/firmware/kernel8.img && sudo reboot'"

ATH_MASKER_SRC := $(CURDIR)/run/drivers-src/ath_masker

ath_masker: check_nix_shell
	@test -d "$(KERNEL_OUT)" || { echo "Error: kernel build tree missing - run 'make kernel' first"; exit 1; }
	@[ -d $(ATH_MASKER_SRC) ] || git clone --depth=1 https://github.com/Omelug/ath_masker $(ATH_MASKER_SRC)
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
	    M=$(ATH_MASKER_SRC) modules -j$(shell nproc)
	@test -z "$(PI)" || { \
	    $(SSH) "sudo mkdir -p $(REMOTE_ABS)/tools/ath_masker && sudo chown $(PI_USER): $(REMOTE_ABS)/tools/ath_masker"; \
	    $(RSYNC) -az $(ATH_MASKER_SRC)/ath_masker.ko $(PI_USER)@$(PI):$(REMOTE_ABS)/tools/ath_masker/ath_masker.ko; \
	    $(SSH) "echo $(RASPBERRY_GIT_COMMIT) > $(REMOTE_ABS)/tools/ath_masker/.kernel_commit"; \
	    echo "==> ath_masker.ko -> $(REMOTE_ABS)/tools/ath_masker/"; }

driver-builtin:
	@test -n "$(PI)" || { echo "Error: PI not set"; exit 1; }
	$(SSH) "sudo dkms status 2>/dev/null \
	    | grep -oP '^[\w-]+/[\d.]+' | sort -u \
	    | xargs -rI{} sudo dkms remove {} --all 2>/dev/null; sudo depmod -a"
	@echo "==> DKMS removed - in-kernel drivers active after adapter reinsertion"