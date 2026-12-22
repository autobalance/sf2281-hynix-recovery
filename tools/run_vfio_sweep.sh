#!/usr/bin/env bash
# Generic PCI VFIO bind/restore wrapper for sf_vfio_sweep.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="${SF_VFIO_BIN:-$SCRIPT_DIR/../sf_vfio_sweep}"
DEV=""
GROUP=""
BLK_DEV=""
RELAY_CMD="$SCRIPT_DIR/dtrctl.sh"
SERIAL_PORT="${SATA_RELAY_PORT:-/dev/ttyUSB0}"
LOCK="/run/sf-vfio-sweep.lock"
PASSTHROUGH=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bdf) DEV="$2"; shift 2 ;;
    --group) GROUP="$2"; shift 2 ;;
    --block-dev) BLK_DEV="$2"; shift 2 ;;
    --relay-cmd) RELAY_CMD="$2"; shift 2 ;;
    --serial-port) SERIAL_PORT="$2"; shift 2 ;;
    --) shift; PASSTHROUGH+=("$@"); break ;;
    *) PASSTHROUGH+=("$1"); shift ;;
  esac
done

for arg in "${PASSTHROUGH[@]}"; do
  case "$arg" in
    --bdf|--group|--block-dev) echo "Cannot override checked devices." >&2; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Must run as root." >&2
  exit 1
fi
if [[ -z "$DEV" || -z "$GROUP" || -z "$BLK_DEV" ]]; then
  echo "Usage: $0 --bdf 0000:XX:XX.X --group /dev/vfio/N --block-dev /dev/sdX [--relay-cmd path] [--serial-port /dev/ttyUSBX] [-- sf_vfio_sweep args...]" >&2
  exit 2
fi
if [[ ! -x "$BIN" ]]; then
  echo "Missing compiled binary: $BIN (run 'make' in the repository root first)" >&2
  exit 1
fi

restore() {
  local rc=$?
  if [[ "$rc" -eq 42 ]]; then
    echo "=== SIGNATURE HIT (exit=42): leaving SSD powered ON and vfio-pci bound ==="
    "$RELAY_CMD" "$SERIAL_PORT" status || true
    exit 42
  fi
  echo "=== restoring kernel ahci driver (exit=$rc) ==="
  if [[ -e "/sys/bus/pci/drivers/vfio-pci/$DEV" ]]; then
    echo "$DEV" > /sys/bus/pci/drivers/vfio-pci/unbind || true
  fi
  if [[ -e "/sys/bus/pci/devices/$DEV/driver_override" ]]; then
    echo > "/sys/bus/pci/devices/$DEV/driver_override" || true
  fi
  if [[ ! -e "/sys/bus/pci/drivers/ahci/$DEV" ]]; then
    echo "$DEV" > /sys/bus/pci/drivers/ahci/bind || true
  fi
  sleep 1.5
  echo "ahci bound: $([[ -e "/sys/bus/pci/drivers/ahci/$DEV" ]] && echo yes || echo NO)"
  "$RELAY_CMD" "$SERIAL_PORT" status || true
  exit "$rc"
}

exec 9>"$LOCK"
flock -n 9 || { echo "Could not acquire $LOCK" >&2; exit 1; }

# Never detach a controller with another disk or an active target.
python3 -I "$SCRIPT_DIR/target_guard.py" "$DEV" "$GROUP" "$BLK_DEV"
trap restore EXIT
modprobe vfio-pci
if [[ -e "/sys/bus/pci/drivers/ahci/$DEV" ]]; then
  echo vfio-pci > "/sys/bus/pci/devices/$DEV/driver_override"
  echo "$DEV" > /sys/bus/pci/drivers/ahci/unbind
fi
if [[ ! -e "/sys/bus/pci/drivers/vfio-pci/$DEV" ]]; then
  echo vfio-pci > "/sys/bus/pci/devices/$DEV/driver_override"
  echo "$DEV" > /sys/bus/pci/drivers/vfio-pci/bind
fi

for _ in $(seq 1 20); do
  [[ -e "$GROUP" ]] && break
  sleep 0.1
done
[[ -e "$GROUP" ]] || { echo "$GROUP did not appear" >&2; exit 1; }

"$BIN" --group "$GROUP" --bdf "$DEV" --relay-cmd "$RELAY_CMD" "${PASSTHROUGH[@]}"
