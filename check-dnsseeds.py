#!/usr/bin/env python3
'''
Simple script to check the status of all Bitcoin Core DNS seeds.
Seeds are available from https://github.com/bitcoin/bitcoin/blob/master/src/kernel/chainparams.cpp
'''
import argparse
import subprocess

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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', action='append', metavar='HOST',
                        help='check only this seed (may be repeated)')
    args = parser.parse_args()
    groups = {'selected': list(dict.fromkeys(args.seed))} if args.seed else SEEDS_PER_NETWORK
    for network, seeds in groups.items():
        if not args.seed:
            print(f"\x1b[90m* \x1b[97m{network}\x1b[0m")
        for hostname in seeds:
            check_seed(hostname)
        if not args.seed:
            print()


if __name__ == '__main__':
    main()
