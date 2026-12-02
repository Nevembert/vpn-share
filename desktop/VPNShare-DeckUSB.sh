#!/usr/bin/env bash
# VPN Share: experimental, temporary reverse tethering for SteamOS.
# No boot services, filesystem unlocking, or changes to unrelated gadgets.
set -Eeuo pipefail
export LC_ALL=C
G=/sys/kernel/config/usb_gadget/vpnshare_deck
S=/run/vpnshare-deck-usb
F="$G/functions/rndis.usb0"
die() { echo "ERROR: $*" >&2; exit 1; }
usage() { echo "Usage: sudo bash VPNShare-DeckUSB.sh {start|connect|status|stop}"; }
[[ $# == 1 ]] || { usage; exit 2; }
case "$1" in start|connect|status|stop) ;; *) usage; exit 2;; esac
if [[ $1 == status ]]; then
  echo "USB device controllers:"
  ls -1 /sys/class/udc/ 2>/dev/null || true
  if [[ -d $G ]]; then
    echo "VPN Share gadget: present"
    cat "$G/UDC"
    if [[ -f $F/ifname ]]; then
      iface=$(cat "$F/ifname")
      nmcli device show "$iface" || true
    fi
  else
    echo "VPN Share gadget: not running"
  fi
  exit 0
fi
[[ $EUID == 0 ]] || die "Run with sudo."
command -v nmcli >/dev/null || die "NetworkManager/nmcli unavailable."
command -v flock >/dev/null || die "flock unavailable."
umask 077
exec 9>/run/vpnshare-deck-usb.lock
flock -n 9 || die "Another VPN Share operation is running."
cleanup() {
  [[ -f $S/owned ]] || { echo "No VPN Share gadget to stop."; return 0; }
  if [[ -s $S/uuid ]]; then
    local uuid
    uuid=$(cat "$S/uuid")
    if nmcli -g UUID connection show | grep -Fxq "$uuid"; then
      nmcli --wait 10 connection delete uuid "$uuid" || return 1
    fi
  fi
  if [[ -d $G ]]; then
    if [[ -n $(cat "$G/UDC") ]]; then printf '\n' > "$G/UDC" || return 1; fi
    rm -f "$G/os_desc/c.1" "$G/configs/c.1/rndis.usb0"
    [[ ! -d $G/functions/rndis.usb0 ]] || rmdir "$G/functions/rndis.usb0" || return 1
    [[ ! -d $G/configs/c.1/strings/0x409 ]] || rmdir "$G/configs/c.1/strings/0x409" || return 1
    [[ ! -d $G/configs/c.1 ]] || rmdir "$G/configs/c.1" || return 1
    [[ ! -d $G/strings/0x409 ]] || rmdir "$G/strings/0x409" || return 1
    rmdir "$G" || return 1
  fi
  rm -f "$S/owned" "$S/uuid"
  rmdir "$S" 2>/dev/null || true
}
connect() {
  [[ -f $S/owned && -s $S/uuid && -f $F/ifname ]] || die "Run start first."
  local iface uuid
  iface=$(cat "$F/ifname")
  uuid=$(cat "$S/uuid")
  nmcli device set "$iface" managed yes
  nmcli --wait 0 connection up uuid "$uuid" ifname "$iface"
  echo "DHCP requested on $iface. Configure Windows ICS first, then retry connect if necessary."
}
if [[ $1 == stop ]]; then cleanup; echo "VPN Share USB stopped."; exit 0; fi
if [[ $1 == connect ]]; then connect; exit 0; fi
[[ ! -e $G && ! -e $S ]] || die "Existing state found. Run status, then stop if owned by VPN Share."
modprobe libcomposite
mountpoint -q /sys/kernel/config || die "configfs not mounted. Do not unlock SteamOS; check DRD and kernel support."
[[ -d /sys/kernel/config/usb_gadget ]] || die "USB gadget configfs unavailable."
shopt -s nullglob
set -- /sys/class/udc/*
[[ $# == 1 ]] || die "Expected one USB device controller. Enable DRD in BIOS, remove docks, and retry."
udc=$(basename "$1")
for other in /sys/kernel/config/usb_gadget/*; do
  [[ ! -f $other/UDC ]] || [[ -z $(cat "$other/UDC") ]] || die "A different USB gadget is active. Stop it yourself first."
done
if [[ -r /sys/class/udc/$udc/function && -n $(cat "/sys/class/udc/$udc/function") ]]; then
  die "USB controller already in use."
fi
systemctl is-active --quiet NetworkManager || die "NetworkManager is not active."
mkdir "$S"
if ! mkdir "$G"; then rmdir "$S"; die "Unable to create own gadget."; fi
touch "$S/owned"
trap 'rc=$?; trap - ERR; echo "USB setup failed; attempting cleanup." >&2; cleanup || echo "Cleanup incomplete; run stop again." >&2; exit "$rc"' ERR
# Standard Linux Ethernet gadget development identifiers, not a Valve identity.
echo 0x0525 > "$G/idVendor"
echo 0xa4a2 > "$G/idProduct"
echo 0x0200 > "$G/bcdUSB"
echo 0x0100 > "$G/bcdDevice"
echo 0xef > "$G/bDeviceClass"
echo 0x02 > "$G/bDeviceSubClass"
echo 0x01 > "$G/bDeviceProtocol"
mkdir "$G/strings/0x409"
hash=$(sha256sum /etc/machine-id | cut -c1-10)
mac=$(echo "$hash" | sed 's/../&:/g;s/:$//')
echo "$hash" > "$G/strings/0x409/serialnumber"
echo "VPN Share" > "$G/strings/0x409/manufacturer"
echo "VPN Share USB Ethernet" > "$G/strings/0x409/product"
mkdir "$G/configs/c.1"
mkdir "$G/configs/c.1/strings/0x409"
echo "RNDIS Ethernet" > "$G/configs/c.1/strings/0x409/configuration"
echo 0xc0 > "$G/configs/c.1/bmAttributes"
echo 2 > "$G/configs/c.1/MaxPower"
mkdir "$F"
echo "02:$mac" > "$F/dev_addr"
echo "06:$mac" > "$F/host_addr"
echo 1 > "$G/os_desc/use"
echo 0xcd > "$G/os_desc/b_vendor_code"
echo MSFT100 > "$G/os_desc/qw_sign"
echo RNDIS > "$F/os_desc/interface.rndis/compatible_id"
echo 5162001 > "$F/os_desc/interface.rndis/sub_compatible_id"
ln -s "$F" "$G/configs/c.1/rndis.usb0"
ln -s "$G/configs/c.1" "$G/os_desc/c.1"
echo "$udc" > "$G/UDC"
iface=""
for attempt in $(seq 1 50); do
  iface=$(cat "$F/ifname")
  if [[ -n $iface && -d /sys/class/net/$iface ]] && nmcli -g GENERAL.DEVICE device show "$iface" >/dev/null 2>&1; then break; fi
  sleep 0.2
done
[[ -n $iface && -d /sys/class/net/$iface ]] || false
nmcli device set "$iface" managed yes
uuid=$(cat /proc/sys/kernel/random/uuid)
echo "$uuid" > "$S/uuid"
nmcli connection add save no type ethernet ifname "$iface" con-name "VPN Share USB" connection.uuid "$uuid" connection.autoconnect yes ipv4.method auto ipv4.route-metric 20 ipv6.method disabled
trap - ERR
echo "USB Ethernet gadget enabled on $iface. Reconnect USB-C if Windows does not enumerate it."
echo "On Windows select the RNDIS adapter as ICS destination. Then run: sudo bash VPNShare-DeckUSB.sh connect"
