#!/usr/bin/env python3
"""Read-only timestamped serial logger for Dabao Session 0 / BIO tests.
Never writes any bytes to the serial port.
"""
import argparse
import datetime
import pathlib
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only timestamped serial logger")
    parser.add_argument("--port", required=True, help="Serial port (e.g. COM3 or /dev/ttyACM0)")
    parser.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    parser.add_argument("--duration", type=int, default=90, help="Capture duration in seconds (default: 90)")
    parser.add_argument(
        "--out",
        default="../dossier_out_07/board/session0/serial.log",
        help="Output log path",
    )
    args = parser.parse_args()

    try:
        import serial  # type: ignore
    except ImportError:
        print("FAIL: pyserial is required (install with: python -m pip install pyserial)", file=sys.stderr)
        return 2

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    deadline = time.monotonic() + args.duration
    with serial.Serial(args.port, args.baud, timeout=0.5) as ser, out_path.open("a", encoding="utf-8") as log:
        start_ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        header = f"# capture-serial.py started {start_ts} port={args.port} baud={args.baud} duration={args.duration}s\n"
        log.write(header)
        log.flush()
        print(header, end="")

        while time.monotonic() < deadline:
            raw = ser.readline()
            if not raw:
                continue
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            line = f"[{ts}] {text}\n"
            log.write(line)
            log.flush()
            print(line, end="")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
