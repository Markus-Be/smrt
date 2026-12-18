#!/usr/bin/env python3
"""List the switches on the network"""
import argparse
import logging
import sys

import describe
import settings
from loglevel import loglevel
from network import InterfaceProblem, Network


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', '-i')
    parser.add_argument('--command', '-c', action='store_true', help="show the matching smrt.py command")
    parser.add_argument('--loglevel', '-l', type=loglevel, default='INFO')
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.loglevel)
    try:
        with Network(args.interface) as net:
            switches = net.discover(seconds=10)
            host = net.interface
    except (InterfaceProblem, OSError) as e:
        print("Error:", e, file=sys.stderr)
        return 1
    for mac, tlvs in switches.items():
        if args.command:
            interface = f"-i {args.interface} " if args.interface else ""
            print(f"./smrt.py {interface}--switch-mac {mac}")
            continue
        print(host.ip, host.mac, sep='\n')
        for number, value in tlvs:
            print((number, settings.NAMES.get(number, 'unknown'), describe.plain(number, value)))
        print('-' * 16)
    return 0


if __name__ == "__main__":
    sys.exit(main())
