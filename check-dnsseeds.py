#!/usr/bin/env python3
'''
Check the Bitcoin Core DNS seeds. Optionally verify that authoritative UDP
replies come from the IP address and port queried (RFC 2181 section 4).
Seeds are available from https://github.com/bitcoin/bitcoin/blob/master/src/kernel/chainparams.cpp
'''
import argparse
import ipaddress
import re
import secrets
import socket
import struct
import subprocess
import sys
import time

SEEDS_PER_NETWORK={
    'mainnet': [
        "seed.bitcoin.sipa.be",
        "dnsseed.bluematt.me",
        "seed.bitcoin.jonasschnelli.ch",
        "seed.btc.petertodd.net",
        "seed.bitcoin.sprovoost.nl",
        "dnsseed.emzy.de",
        "seed.bitcoin.wiz.biz",
        "seed.mainnet.achownodes.xyz",
    ],
    'testnet': [
        "testnet-seed.bitcoin.jonasschnelli.ch",
        "seed.tbtc.petertodd.net",
        "testnet-seed.bluematt.me",
        "seed.testnet.bitcoin.sprovoost.nl",
        "seed.testnet.achownodes.xyz",
    ],
    'testnet4': [
        "seed.testnet4.bitcoin.sprovoost.nl",
        "seed.testnet4.wiz.biz",
    ],
    'signet': [
        "seed.signet.bitcoin.sprovoost.nl",
        "seed.signet.achownodes.xyz"
    ],
}

def check_seed(x):
    p = subprocess.run(["host",x], capture_output=True, universal_newlines=True)
    out = p.stdout

    # Parse matching lines
    addresses = []
    for line in out.splitlines():
        if "has address" in line or "has IPv6 address" in line:
            addresses.append(line)

    if addresses:
        print(f"\x1b[94mOK\x1b[0m   {x} ({len(addresses)} results)")
    else:
        print(f"\x1b[91mFAIL\x1b[0m {x}")

def lookup_nameservers(zone):
    try:
        result = subprocess.run(
            ["host", "-t", "NS", zone], capture_output=True, text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"could not look up NS records for {zone}: {exc}") from exc
    return sorted({name.rstrip('.') for name in
                   re.findall(r"\bname server\s+(\S+)", result.stdout, re.I)})


def find_nameservers(seed):
    """Prefer the parent referral, which can differ from the child's NS RRset."""
    name = seed.rstrip('.')
    try:
        trace = subprocess.run(
            ['dig', '+trace', '+nodnssec', '+time=2', '+tries=1', name, 'A'],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"could not trace delegation for {seed}: {exc}") from exc
    delegation = []
    pattern = re.compile(rf"^{re.escape(name)}\.\s+\d+\s+IN\s+NS\s+(\S+)", re.I)
    for line in trace.stdout.splitlines():
        match = pattern.match(line)
        if match:
            delegation.append(match.group(1).rstrip('.'))
        elif line.startswith(';; Received') and delegation:
            parent_ns = sorted(set(delegation))
            child_ns = lookup_nameservers(name)
            if child_ns and child_ns != parent_ns:
                print(f"  DELEGATION WARNING: parent NS {', '.join(parent_ns)}; "
                      f"zone NS {', '.join(child_ns)}")
            return name, parent_ns

    # Names without their own delegation are served by the closest enclosing
    # authoritative zone.
    labels = seed.rstrip('.').split('.')
    for start in range(len(labels) - 1):
        zone = '.'.join(labels[start:])
        nameservers = lookup_nameservers(zone)
        if nameservers:
            return zone, nameservers
    raise RuntimeError(f"no authoritative nameservers found for {seed}")


def dns_query(seed):
    labels = seed.rstrip('.').encode('idna').split(b'.')
    if not labels or any(not label or len(label) > 63 for label in labels):
        raise ValueError(f"invalid DNS name: {seed}")
    qname = b''.join(bytes([len(label)]) + label for label in labels) + b'\0'
    if len(qname) > 255:
        raise ValueError(f"DNS name too long: {seed}")
    query_id = secrets.randbits(16)
    # Standard query, recursion disabled; A, class IN.
    return struct.pack('!HHHHHH', query_id, 0, 1, 0, 0, 0) + qname + struct.pack('!HH', 1, 1)


def probe_source(seed, family, destination, timeout):
    """Return the valid reply's source, or None if no reply arrives."""
    query = dns_query(seed)
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.sendto(query, destination)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            try:
                reply, source = sock.recvfrom(4096)
            except socket.timeout:
                return None
            if len(reply) >= 12 and reply[:2] == query[:2] and reply[2] & 0x80:
                return source


def endpoint(address, port):
    return f"[{address}]:{port}" if ':' in address else f"{address}:{port}"


def nameserver_addresses(nameserver):
    """Resolve both address families, even if getaddrinfo omits IPv6 locally."""
    addresses = []
    for record_type, pattern, family in (
        ('A', r'\bhas address\s+(\S+)', socket.AF_INET),
        ('AAAA', r'\bhas IPv6 address\s+(\S+)', socket.AF_INET6),
    ):
        try:
            result = subprocess.run(
                ['host', '-t', record_type, nameserver],
                capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"could not look up {record_type} for {nameserver}: {exc}") from exc
        for address in re.findall(pattern, result.stdout, re.I):
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if (family == socket.AF_INET and parsed.version == 4) or (
                    family == socket.AF_INET6 and parsed.version == 6):
                destination = (address, 53) if family == socket.AF_INET else (address, 53, 0, 0)
                addresses.append((family, destination))
    return list(dict.fromkeys(addresses))


def check_response_source(seed, timeout):
    try:
        zone, nameservers = find_nameservers(seed)
    except RuntimeError as exc:
        print(f"SOURCE FAIL {seed}: {exc}")
        return False

    print(f"  Authoritative zone: {zone}")
    passed = True
    for nameserver in nameservers:
        try:
            targets = nameserver_addresses(nameserver)
        except RuntimeError as exc:
            print(f"SOURCE FAIL {nameserver}: address lookup failed: {exc}")
            passed = False
            continue
        for family, destination in targets:
            label = f"{seed} via {nameserver} {endpoint(destination[0], destination[1])}"
            try:
                source = probe_source(seed, family, destination, timeout)
            except OSError as exc:
                print(f"SOURCE ERROR {label}: {exc}")
                passed = False
                continue
            if source is None:
                print(f"SOURCE TIMEOUT {label}: no matching UDP reply")
                passed = False
            elif (ipaddress.ip_address(source[0]) != ipaddress.ip_address(destination[0])
                  or source[1] != destination[1]):
                print(f"SOURCE FAIL {label}: reply from {endpoint(source[0], source[1])}")
                passed = False
            else:
                print(f"SOURCE OK {label}")
        if not targets:
            print(f"SOURCE FAIL {nameserver}: no IP addresses found")
            passed = False
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', action='append', metavar='HOST',
                        help='check only this seed (may be repeated)')
    parser.add_argument('--check-source', action='store_true',
                        help='check authoritative UDP reply source addresses and ports')
    parser.add_argument('--timeout', type=float, default=3.0, metavar='SECONDS',
                        help='per-address UDP timeout for --check-source (default: 3)')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')

    groups = {'selected': list(dict.fromkeys(args.seed))} if args.seed else SEEDS_PER_NETWORK
    passed = True
    for network, seeds in groups.items():
        if not args.seed:
            print(f"\x1b[90m* \x1b[97m{network}\x1b[0m")
        for hostname in seeds:
            check_seed(hostname)
            if args.check_source:
                passed = check_response_source(hostname, args.timeout) and passed
        if not args.seed:
            print()
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
