#!/usr/bin/env bash
# Drive a HIGH-trigger relay from a CP2102 DTR pin.
# Pin high (about 3.3 V) = relay ON. Pin low (0 V) = relay OFF.
#
# The CP2102 DTR pin is active-low, and cp210x turns the UART off when the
# port is closed. A process that exits cannot hold the pin low, so the relay
# stays on. This script keeps one background holder and leaves the port open.
# high/on and low/off both drive DTR and RTS, in case the breakout label is
# on the other modem output.
#
# low/off cuts power if this relay is in the SSD 5 V line. Do not run it
# during a span read.
set -euo pipefail

PORT="${SATA_RELAY_PORT:-/dev/ttyUSB0}"
if [[ "${1:-}" == /dev/* ]]; then
  PORT="$1"
  shift
fi
CMD="${1:-}"
CMD="${CMD,,}"

case "$CMD" in
  high|on|low|off|status) ;;
  *)
    echo "Usage: $0 [/dev/ttyUSB0] {high|low|on|off|status}" >&2
    exit 2
    ;;
esac

DIR=/tmp/dtrctl
PIDFILE="$DIR/pid"
FIFO="$DIR/fifo"
LEVEL="$DIR/level"
PORTFILE="$DIR/port"
ERRFILE="$DIR/err"
mkdir -p "$DIR"

holder_alive() {
  [[ -f "$PIDFILE" ]] || return 1
  local pid
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  [[ -n "$pid" ]] || return 1
  kill -0 "$pid" 2>/dev/null
}

stop_holder() {
  if holder_alive; then
    kill "$(cat "$PIDFILE")" 2>/dev/null || true
    local i
    for i in $(seq 1 50); do
      holder_alive || break
      sleep 0.05
    done
  fi
  rm -f "$PIDFILE" "$ERRFILE"
}

if [[ "$CMD" == status ]]; then
  if holder_alive && [[ -f "$LEVEL" ]]; then
    level="$(cat "$LEVEL")"
    held="held"
    port_now="$(cat "$PORTFILE" 2>/dev/null || echo "$PORT")"
  else
    level="HIGH"
    held="idle"
    port_now="$PORT"
  fi
  if [[ "$level" == LOW ]]; then
    echo "PIN=LOW RELAY=OFF HOLDER=$held PORT=$port_now"
  else
    echo "PIN=HIGH RELAY=ON HOLDER=$held PORT=$port_now"
  fi
  exit 0
fi

if [[ "$CMD" == high || "$CMD" == on ]]; then
  WANT=high
else
  WANT=low
fi

if holder_alive && [[ "$(cat "$PORTFILE" 2>/dev/null || true)" == "$PORT" ]]; then
  printf '%s\n' "$WANT" > "$FIFO"
  matched=0
  for _ in $(seq 1 50); do
    if [[ "$(cat "$LEVEL" 2>/dev/null || true)" == "${WANT^^}" ]]; then
      matched=1
      break
    fi
    sleep 0.05
  done
  if [[ "$matched" != 1 ]]; then
    echo "DTR holder did not change the pin" >&2
    exit 1
  fi
else
  stop_holder
  rm -f "$FIFO"
  mkfifo "$FIFO"
  rm -f "$ERRFILE" "$LEVEL"
  python3 - "$PORT" "$FIFO" "$PIDFILE" "$LEVEL" "$PORTFILE" "$ERRFILE" "$WANT" << 'PY'
import fcntl, os, sys, termios

port, fifo, pidfile, level_path, portfile, errfile, want = sys.argv[1:8]

def fail(msg):
    with open(errfile, "w") as fh:
        fh.write(msg + "\n")
    raise SystemExit(1)

def set_level(fd, high):
    cur = bytearray(4)
    fcntl.ioctl(fd, termios.TIOCMGET, cur)
    now = int.from_bytes(cur, "little")
    mask = termios.TIOCM_DTR | termios.TIOCM_RTS
    if high:
        now &= ~mask
    else:
        now |= mask
    fcntl.ioctl(fd, termios.TIOCMSET, bytearray(now.to_bytes(4, "little")))
    with open(level_path, "w") as fh:
        fh.write("HIGH\n" if high else "LOW\n")

if os.fork():
    raise SystemExit(0)
os.setsid()
try:
    fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    attrs[2] &= ~(termios.HUPCL | termios.CRTSCTS)
    attrs[2] |= termios.CLOCAL | termios.CREAD
    attrs[4] = termios.B9600
    attrs[5] = termios.B9600
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    set_level(fd, want == "high")
except OSError as exc:
    fail(str(exc))

with open(portfile, "w") as fh:
    fh.write(port + "\n")
with open(pidfile, "w") as fh:
    fh.write(str(os.getpid()) + "\n")

devnull = os.open("/dev/null", os.O_RDWR)
os.dup2(devnull, 0)
os.dup2(devnull, 1)
os.dup2(devnull, 2)
fifo_fd = os.open(fifo, os.O_RDWR)
while True:
    chunk = os.read(fifo_fd, 64)
    if not chunk:
        continue
    for line in chunk.decode(errors="replace").split():
        if line in ("high", "on"):
            set_level(fd, True)
        elif line in ("low", "off"):
            set_level(fd, False)
        elif line == "stop":
            raise SystemExit(0)
PY
  ok=0
  for _ in $(seq 1 50); do
    if [[ -f "$ERRFILE" ]]; then
      echo "DTR holder failed: $(cat "$ERRFILE")" >&2
      exit 1
    fi
    if holder_alive && [[ -f "$LEVEL" ]]; then
      ok=1
      break
    fi
    sleep 0.05
  done
  if [[ "$ok" != 1 ]]; then
    echo "DTR holder did not start" >&2
    exit 1
  fi
fi

if [[ "$WANT" == low ]]; then
  echo "PIN=LOW RELAY=OFF HOLDER=held PORT=$PORT"
else
  echo "PIN=HIGH RELAY=ON HOLDER=held PORT=$PORT"
fi
