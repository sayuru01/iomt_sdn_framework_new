"""Send a controlled UDP pilot from inside the chosen Mininet host.

This is a traffic generator only; it does not label trials or prove delivery.
"""
import argparse
import ipaddress
import json
import math
import socket
import time


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError('must be positive and finite')
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--targets', nargs='+', required=True, help='IPv4 destination addresses')
    parser.add_argument('--ports', nargs='+', type=int, required=True, help='UDP destination ports')
    parser.add_argument('--rate', type=positive, required=True, help='scheduled total packets per second')
    parser.add_argument('--duration', type=positive, required=True, help='seconds')
    args = parser.parse_args()
    try:
        targets = [str(ipaddress.IPv4Address(x)) for x in args.targets]
    except ipaddress.AddressValueError as exc:
        parser.error(str(exc))
    if any(not 1 <= p <= 65535 for p in args.ports):
        parser.error('ports must be in 1..65535')
    destinations = [(ip, port) for ip in targets for port in args.ports]
    attempted = succeeded = errors = 0
    start_wall = time.time()
    start = time.monotonic()
    deadline = start + args.duration
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while True:
            scheduled = start + attempted / args.rate
            now = time.monotonic()
            if scheduled >= deadline or now >= deadline:
                break
            if scheduled > now:
                time.sleep(scheduled - now)
            if time.monotonic() >= deadline:
                break
            target = destinations[attempted % len(destinations)]
            attempted += 1
            try:
                sock.sendto(b'phase11-pilot', target)
                succeeded += 1
            except OSError:
                errors += 1
    end = time.monotonic()
    print(json.dumps({'start_epoch': start_wall, 'end_epoch': time.time(),
                      'duration_s': end-start, 'scheduled_rate_pps': args.rate,
                      'attempted': attempted, 'send_succeeded': succeeded, 'send_errors': errors,
                      'targets': targets, 'ports': args.ports}, sort_keys=True), flush=True)
    if errors:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
