# Host tools

Python 3.10+, standard library only.  The design is in
[../docs/DESIGN.md](../docs/DESIGN.md).

| Module | What |
|---|---|
| `authority/keys.py` | the key tree: BIP39 seed, BIP32, owner, watch-only and everyday keys, replacements |
| `authority/secp.py` | secp256k1, BIP340, anti-exfil (standard 0.21.0, BIP340 part) |
| `authority/hashsig.py` | the hash-based owner signature (SHA-256 only), reference for the firmware's C |
| `authority/message.py` | message rules, signed hashes, verification; `verify_owner` requires both signatures |
| `authority/screen.py` | the device's pages, computed exactly as the firmware does |
| `authority/ble.py` | Bluetooth LE transport: ATT over a kernel L2CAP socket, stdlib only |
| `authority/device.py` | serial/BLE/TCP client; checks every key and both signatures, runs the anti-exfil exchange |
| `authority/cli.py` | command line (`python3 -m authority.cli --help`) |

A walk through the tree with a device on USB, test seed loaded:

```
cd host
C="python3 -m authority.cli --device serial:/dev/ttyACM0"
$C test-seed                       # debug builds only
$C watchonly                       # the computer keeps the watch-only key
$C everyday 0                      # ...and everyday branch 0
$C address shop.example            # owner and everyday key, no device needed
$C pubkey shop.example             # the owner key pair; the hash-based key needs the device
$C sign-everyday shop.example "Log in at 09:00"
$C sign shop.example "Pay 40 USD"  # owner signatures on the device; the hash one goes to a file
$C verify-owner OWNER HASHKEY shop.example "Pay 40 USD" SIG authority-home/owner-signature.hashsig
$C replace shop.example 1          # "the computer leaked": move to generation 1
```

## Bluetooth LE (Linux)

Pair once with BlueZ, then use `--device ble:ADDR[/random|/public]`.
Normal builds advertise a private (random) address; the unattended test
build a fixed public one (the LilyGO: `ble:20:50:0D:81:79:A1/public`).
Without a suffix the address is taken as public.

```
bluetoothctl                 # power on, agent on, default-agent
  scan on                    # note the device's address, then: scan off
  pair AA:BB:CC:DD:EE:FF     # confirm the number on the device and in bluetoothctl
  trust AA:BB:CC:DD:EE:FF
  disconnect AA:BB:CC:DD:EE:FF   # bluetoothd may hold its own link; free it
python3 -m authority.cli --device ble:AA:BB:CC:DD:EE:FF/random ...
DEVICE=ble:AA:BB:CC:DD:EE:FF/random python3 -m unittest tests.test_device
```

The transport talks ATT itself and needs the bonded key, so an unpaired
device fails with an "insufficient encryption/authentication" error.

## Tests

```
./tests/c/build.sh                       # C drivers for the message rules, pages and hash signature, ASan + UBSan
python3 -m unittest tests.test_hashsig    # the firmware's hash signature matches the reference byte for byte
python3 -m unittest tests.test_crypto     # BIP340, BIP32, BIP39, anti-exfil vectors; the tree
python3 -m unittest tests.test_message    # C and Python agree on rules and every page
./build/fuzz_message 1000000 1            # random requests through the page layout
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device   # end to end: libjade, QEMU or hardware
```

The device tests need a debug build: they load the public test mnemonic
(`abandon ... about`).  Never put a real seed on a debug build: its debug
calls let the connected computer replace the seed.
