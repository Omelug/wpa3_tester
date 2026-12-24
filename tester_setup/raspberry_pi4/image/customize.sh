#!/usr/bin/env bash

# Customizes a Raspberry Pi OS Lite (64-bit, Bookworm) image for wpa3-tester
# args: <image.img> <user> <password> <hostname> <ssh_pubkey_path>

# Must be run as root
set -euo pipefail

IMAGE=$1
PI_USER=$2
PI_PASSWORD=$3
PI_HOSTNAME=$4
SSH_KEY=${5:-}
PI_IP=${6:-}
PI_GW=${7:-}
PI_PREFIX=${8:-24}
KERNEL_IMAGE=${9:-}
KERNEL_MODULES=${10:-}
ATH_MASKER_KO=${11:-}

SCRIPT_DIR=$(dirname "$(realpath "$0")")

echo "==> Attaching loop device to $IMAGE ..."
LOOP=$(losetup --find --show --partscan "$IMAGE")
echo "    $LOOP"

BOOT=$(mktemp -d)
ROOT=$(mktemp -d)

# ---  cleanup on error/exit (even if Ctrl+C is pressed)
cleanup() {
    umount "$BOOT" 2>/dev/null || true
    umount "$ROOT" 2>/dev/null || true
    losetup -d "$LOOP" 2>/dev/null || true
    rmdir "$BOOT" "$ROOT" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> Mounting partitions..."
mount "${LOOP}p1" "$BOOT"   # FAT32 boot/firmware partition
mount "${LOOP}p2" "$ROOT"   # ext4 root partition

# ---- Boot partition

# enable SSH on first boot
touch "$BOOT/ssh"

# create user - bookworm reads userconf.txt from boot partition on first boot
PW_HASH=$(echo "$PI_PASSWORD" | openssl passwd -6 -stdin)
echo "${PI_USER}:${PW_HASH}" > "$BOOT/userconf.txt"

# SSH public key - firstboot.sh installs it from this location on the Pi
if [ -n "$SSH_KEY" ] && [ -f "$SSH_KEY" ]; then
    cp "$SSH_KEY" "$BOOT/authorized_key.pub"
    echo "    SSH key: $SSH_KEY"
else
    echo "    SSH key: not found at '$SSH_KEY' - password login only"
fi

# --- Debug / crash logging

#TODO not tried yet, i dont have 3.3 UART<->USB cable, needed ?
# UART serial console on GPIO14 (TX) / GPIO15 (RX) - kernel messages go to
# a USB-UART adapter even during a kernel panic
echo "enable_uart=1" >> "$BOOT/config.txt"

# explicit initramfs selection so tryboot (which reuses config.txt) also loads initramfs8
grep -q '^auto_initramfs=' "$BOOT/config.txt" || echo "auto_initramfs=1" >> "$BOOT/config.txt"

# Pstore - saves the panic log into a reserved RAM region that survives a soft
# reboot; after restart the log appears in /sys/fs/pstore/ (some drivers crashed kernel)
echo "dtoverlay=pstore" >> "$BOOT/config.txt"

# --- Root partition
echo "$PI_HOSTNAME" > "$ROOT/etc/hostname"

# Update /etc/hosts (may not exist in minimal image - ignore failure)
sed -i "s/raspberrypi/$PI_HOSTNAME/g" "$ROOT/etc/hosts" 2>/dev/null || true

# ethernet static IP - create NM connection profile if PI_IP is set
if [ -n "$PI_IP" ]; then
    UUID=$(cat /proc/sys/kernel/random/uuid)
    mkdir -p "$ROOT/etc/NetworkManager/system-connections"
    {
        GW_SUFFIX=${PI_GW:+,$PI_GW}
        cat << EOF
[connection]
id=eth0-static
uuid=$UUID
type=ethernet
interface-name=eth0
autoconnect=yes
autoconnect-priority=10

[ethernet]

[ipv4]
method=manual
address1=$PI_IP/${PI_PREFIX}${GW_SUFFIX}
address2=192.168.0.2/24
address3=192.168.1.100/24
dns=8.8.8.8;1.1.1.1;

[ipv6]
method=disabled
EOF
    } > "$ROOT/etc/NetworkManager/system-connections/eth0-static.nmconnection"
    # NM ignores connection files that aren't 600
    chmod 600 "$ROOT/etc/NetworkManager/system-connections/eth0-static.nmconnection"
    echo "    static IP: $PI_IP/$PI_PREFIX${PI_GW:+  gw $PI_GW}"
else
    echo "    static IP: DHCP"
fi

# USB 3.0 (xhci) - disable to eliminate 2.4 GHz interference
echo "dtoverlay=disable-usb3" >> "$BOOT/config.txt"

# NetworkManager - leave all WiFi interfaces unmanaged
# tester can control them directly via nl80211, ethernet stays managed for SSH
mkdir -p "$ROOT/etc/NetworkManager/conf.d"
cat > "$ROOT/etc/NetworkManager/conf.d/99-unmanaged-wifi.conf" << 'EOF'
[keyfile]
unmanaged-devices=type:wifi
EOF

# Region CZ - WiFi regulatory domain + timezone
# hardcoded - but is overwritten by after usb reset regulatory_domain in global config
echo "REGDOMAIN=CZ" > "$ROOT/etc/default/crda"
ln -sf /usr/share/zoneinfo/Europe/Prague "$ROOT/etc/localtime"
echo "Europe/Prague" > "$ROOT/etc/timezone"

# ensure /usr/sbin is in PATH for all sessions
echo 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' > "$ROOT/etc/environment"

# Passwordless sudo (dev/test machine only)
echo "${PI_USER} ALL=(ALL) NOPASSWD: ALL" > "$ROOT/etc/sudoers.d/90-wpa3-dev"
chmod 440 "$ROOT/etc/sudoers.d/90-wpa3-dev"

# avahi-daemon - enables hostname.local reachability #TODO try, broken ?
mkdir -p "$ROOT/etc/systemd/system/multi-user.target.wants"
ln -sf /lib/systemd/system/avahi-daemon.service \
       "$ROOT/etc/systemd/system/multi-user.target.wants/avahi-daemon.service"

# rfkill - unblock WiFi on every boot (RPi OS soft-blocks it by default)
mkdir -p "$ROOT/etc/systemd/system/multi-user.target.wants"
cat > "$ROOT/etc/systemd/system/rfkill-unblock-wifi.service" << 'EOF'
[Unit]
Description=Unblock WiFi rfkill
After=systemd-rfkill.service

[Service]
Type=oneshot
ExecStart=/usr/sbin/rfkill unblock wifi
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
ln -sf /etc/systemd/system/rfkill-unblock-wifi.service \
       "$ROOT/etc/systemd/system/multi-user.target.wants/rfkill-unblock-wifi.service"

# persistent journal
mkdir -p "$ROOT/etc/systemd/journald.conf.d"
cat > "$ROOT/etc/systemd/journald.conf.d/10-persistent.conf" << 'EOF'
[Journal]
Storage=persistent
EOF


install -m 755 "$SCRIPT_DIR/setup.sh"          "$ROOT/usr/local/bin/wpa3-setup.sh"
install -m 755 "$SCRIPT_DIR/firstboot.sh"      "$ROOT/usr/local/bin/wpa3-firstboot.sh"
install -m 755 "$SCRIPT_DIR/wpa3-kernel-switch" "$ROOT/usr/local/sbin/wpa3-kernel-switch"
install -m 644 "$SCRIPT_DIR/firstboot.service" "$ROOT/etc/systemd/system/wpa3-firstboot.service"

# enable service (equivalent to systemctl enable, but without chroot/systemctl)
mkdir -p "$ROOT/etc/systemd/system/multi-user.target.wants"
ln -sf /etc/systemd/system/wpa3-firstboot.service \
       "$ROOT/etc/systemd/system/multi-user.target.wants/wpa3-firstboot.service"

# Debug kernel - baked in if built (make kernel); firstboot uses stock kernel otherwise
if [ -n "$KERNEL_IMAGE" ] && [ -f "$KERNEL_IMAGE" ]; then
    echo "==> Baking debug kernel: $KERNEL_IMAGE -> $BOOT/kernel8.img"
    cp "$KERNEL_IMAGE" "$BOOT/kernel8.img"
fi
if [ -n "$KERNEL_MODULES" ] && [ -d "$KERNEL_MODULES" ]; then
    echo "==> Installing debug kernel modules -> $ROOT/lib/modules/"
    cp -a "$KERNEL_MODULES"/. "$ROOT/lib/modules/"
fi

# pre-populate the 'current' kernel-profile store
# -> wpa3-kernel-switch can switch back to current on a clean image without any host-side install
if [ -n "$KERNEL_IMAGE" ] && [ -f "$KERNEL_IMAGE" ]; then
    PROFILE_DIR="$ROOT/opt/wpa3-kernels/current"
    mkdir -p "$PROFILE_DIR/modules/lib/modules"
    cp "$KERNEL_IMAGE" "$PROFILE_DIR/Image"
    if [ -n "$KERNEL_MODULES" ] && [ -d "$KERNEL_MODULES" ]; then
        cp -a "$KERNEL_MODULES"/. "$PROFILE_DIR/modules/lib/modules/"
    fi
    printf 'options mt76_usb disable_usb_sg=1\noptions mt76_usb_git disable_usb_sg=1\nblacklist mt76x2u\nblacklist mt76x2e\ninstall mt76x2u /bin/false\ninstall mt76x2e /bin/false\n' \
        > "$PROFILE_DIR/mt76.conf"
fi
if [ -n "$ATH_MASKER_KO" ] && [ -f "$ATH_MASKER_KO" ]; then
    ATH_DEST="$ROOT/home/$PI_USER/wpa3_tester/tools/ath_masker"
    mkdir -p "$ATH_DEST"
    cp "$ATH_MASKER_KO" "$ATH_DEST/ath_masker.ko"
    chown -R 1000:1000 "$ROOT/home/$PI_USER"
    echo "==> ath_masker.ko -> /home/$PI_USER/wpa3_tester/tools/ath_masker/"
fi

echo "==> Image customized:"
echo "    hostname : $PI_HOSTNAME  (reach via $PI_HOSTNAME.local after firstboot)"
echo "    user     : $PI_USER / $PI_PASSWORD"
echo "    ssh key  : ${SSH_KEY:-none}"
[ -n "$KERNEL_IMAGE" ] && echo "    kernel   : debug ($(basename $(dirname $KERNEL_IMAGE)))" || echo "    kernel   : stock Raspbian"
