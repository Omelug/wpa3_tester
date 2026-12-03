.PHONY: kernel kernel-deploy driver-builtin driver-modules ath_masker

# -- Kernel cross-compilation with debug config
# Builds the official Pi kernel (bcm2711_defconfig) with kernel/debug.config merged in.
#
# Prereqs (one-time):  sudo apt install gcc-aarch64-linux-gnu flex bison libssl-dev libelf-dev bc

kernel: $(KERNEL_OUT)/arch/arm64/boot/Image

$(KERNEL_OUT)/arch/arm64/boot/Image: $(DEBUG_CONFIG) # FIXME downgrade to rpi-6.6.y ?
	@command -v $(CROSS_COMPILE)gcc >/dev/null 2>&1 \
		|| { echo "Error: cross-compiler $(CROSS_COMPILE)gcc not found"; \
			 echo "  Debian/Ubuntu: sudo apt install gcc-aarch64-linux-gnu flex bison libssl-dev libelf-dev bc"; \
			 echo "  NixOS:         nix-shell  (shell.nix in this directory)"; exit 1; }
	[ -d $(KERNEL_SRC)/.git ] || git clone --depth=1 --branch rpi-6.18.y $(KERNEL_REPO) $(KERNEL_SRC)

ifneq ($(RASPBERRY_GIT_COMMIT),)
	cd $(KERNEL_SRC) && \
		git fetch origin $(RASPBERRY_GIT_COMMIT) --depth=1 || true; \
		git checkout $(RASPBERRY_GIT_COMMIT)
endif

	grep -q 'reset_resume' $(KERNEL_SRC)/drivers/net/wireless/mediatek/mt76/mt76x2/usb.c || \
		sed -i '/\.resume\s*=\s*mt76x2u_resume/a\\t.reset_resume\t= mt76x2u_resume,' \
		$(KERNEL_SRC)/drivers/net/wireless/mediatek/mt76/mt76x2/usb.c
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) bcm2711_defconfig
	grep -E '^CONFIG_[A-Z0-9_]+=[yn]' $(DEBUG_CONFIG) | while IFS='=' read -r k v; do \
		case "$$v" in \
			y) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --enable  "$$k" ;; \
			n) $(KERNEL_SRC)/scripts/config --file $(KERNEL_OUT)/.config --disable "$$k" ;; \
		esac; done
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) olddefconfig
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
		-j$(shell nproc) Image modules dtbs

# -- Out-of-tree WiFi drivers, cross-built against THIS kernel's own O=$(KERNEL_OUT) tree
#  (not against apt headers)
DRIVER_SRC  := run/drivers-src
DRIVERS_CONF := $(CURDIR)/image/drivers.conf

driver-modules: $(KERNEL_OUT)/arch/arm64/boot/Image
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

kernel-deploy: $(KERNEL_OUT)/arch/arm64/boot/Image
	@test -n "$(PI)" || { echo "Error: PI not set. Usage: make kernel-deploy PI=<addr>"; exit 1; }
	$(MAKE) -C $(KERNEL_SRC) O=$(KERNEL_OUT) ARCH=arm64 CROSS_COMPILE=$(CROSS_COMPILE) \
	    INSTALL_MOD_PATH=$(KERNEL_MODS) -j$(shell nproc) modules_install
	$(MAKE) driver-modules
	rsync -az --delete --info=progress2 $(KERNEL_MODS)/lib/modules/ $(PI_USER)@$(PI):/tmp/new-modules/
	$(SSH) "sudo rsync -a /tmp/new-modules/. /lib/modules/ && sudo depmod -a"
	#TODO needed, ()laready in setup?
	$(SSH) "printf 'options mt76_usb disable_usb_sg=1\nblacklist mt76x2u\nblacklist mt76x2e\ninstall mt76x2u /bin/false\ninstall mt76x2e /bin/false\n' | sudo tee /etc/modprobe.d/mt76.conf > /dev/null"
	scp $(KERNEL_OUT)/arch/arm64/boot/Image $(PI_USER)@$(PI):/tmp/kernel8.img
	$(SSH) "sudo cp /boot/firmware/kernel8.img /boot/firmware/kernel8.img.bak \
	    && sudo cp /tmp/kernel8.img /boot/firmware/kernel8.img && sudo reboot"
	@echo "==> Kernel + drivers deployed. Pi rebooting - reconnect in ~30 s."
	@echo "    Rollback: $(SSH) 'sudo cp /boot/firmware/kernel8.img.bak /boot/firmware/kernel8.img && sudo reboot'"

ATH_MASKER_SRC := $(CURDIR)/run/drivers-src/ath_masker

ath_masker:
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