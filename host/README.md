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
| `authority/qr.py` | the air-gap QR transport against the libjade emulator (QR codes in and out of its camera and screen) |
| `authority/device.py` | serial/BLE/TCP client; checks every key and both signatures, runs the anti-exfil exchange |
| `authority/protocol.py` | the recognizer protocol's statements, challenge format and hash chain ([../docs/PROTOCOL.md](../docs/PROTOCOL.md)) |
| `authority/recognizer.py` | the reference recognizer: verifies everything, stores public data only, optional JSON store |
| `authority/holder.py` | the holder's side: `SoftwareHolder` (seeds, tests only) and `DeviceHolder` (owner actions on the device), each with one seed or a set, and the public record of each recognizer signed up at |
| `authority/secret_store.py` | where the computer keeps its secrets: the OS login keyring (Secret Service over a minimal D-Bus client) or files |
| `authority/server.py` | the reference site: the protocol over HTTP on 127.0.0.1, plus a small client |
| `authority/bip39-english.txt` | the BIP39 English word list (same bytes as libwally's, hash checked on load) |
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

## Unlocking

`unlock` asks the device to load the wallet: you type the PIN on the device, and the computer supplies the second factor, a 32-byte secret the device made when the PIN was set and handed over once, over the same cable or Bluetooth link.  It is kept in the OS login keyring (`--store keyring`, the default; with `--store files`, in `holder-secrets.json` in `--home`), and read back from the keyring before the device is told it is stored.  The everyday key is kept the same way.  `move-to-keyring` moves existing files from `--home` into the keyring and erases them only once every secret reads back.  The device keeps only a tag to recognise the secret, so it cannot unlock without this computer, and a wrong secret is refused before it costs a PIN attempt.  If it is lost, restore the device from its seed words.  Up to four holders can unlock the same device, for instance a computer and a phone: `add-holder` (you confirm on the device and enter the PIN there) keeps the new holder's secret in `--holder-home` (default `--home`), `holders` lists their ids and `remove-holder ID_HEX` removes one, though never the last.  Changing the PIN keeps only the holder you unlocked with.

## Air gap (QR)

A device with a camera can be used with no cable and no radio: the same messages, as animated QR codes
(BC-UR type `authority-rpc`), shown to the device's camera and read back off its screen.  The design is in
[../docs/DESIGN.md](../docs/DESIGN.md) ("The air-gap QR transport").  Here there is no webcam: `authority/qr.py`
is the computer's side against the libjade emulator built with a camera, a `Device` transport like serial and
Bluetooth, so `Device(QrTransport(control))` runs every call of this library over QR (an owner signature then
returns the whole hash signature in one reply).  `qr/build.sh` builds `build/libqrhost.so` from the firmware's own
QR, BC-UR and k_quirc sources, which `qr.py` loads with ctypes; no packages are needed.

```
libjade/make_libjade.sh --camera                      # in the firmware directory; or cmake -DCAMERA=CAMERA
build_linux/libjade/libjade_daemon --tcp 30135 &
cd host && qr/build.sh
DEVICE=tcp:127.0.0.1:30135 python3 -m unittest tests.test_qr_airgap      # about 5 minutes
```

The tests start the loop with the debug-build request `debug_airgap_start` (refused over QR like every `debug_*` method) rather than by navigating the menu.  They need the unattended CI build with a camera and wipe the device's stored wallet; they skip otherwise.
The emulator accepts one connection, so the transport sends its own requests (camera frames, button presses, the
screen) over the connection the test also uses for everything else.

## Protocol

Version 0 of the recognizer protocol, [../docs/PROTOCOL.md](../docs/PROTOCOL.md).  Run a site, then use
the same CLI against it (`--url`); CONTEXT is the context you expect, and the holder refuses any other.
Owner actions need the device; `--software-seed` does everything in software, for tests only.

```
python3 -m authority.server --context shop.example --port 8080 [--store FILE] [--cutoff UNIX_TIME]
python3 -m authority.cli new-test-seed          # a fresh 12-word mnemonic, TEST ONLY
C="python3 -m authority.cli --url http://127.0.0.1:8080 --software-seed 'MNEMONIC'"   # or --device ...
$C signup shop.example
$C signin shop.example
$C contact shop.example me@example.org 1       # sequence must grow; address "none" removes it
$C chain shop.example 1 100                    # register hash chain series 1, 100 values
$C signin-chain shop.example
$C replace shop.example 1                      # with --url: replace the everyday key on the server
```

The chain position and, for a software holder, the generation are kept in `--home`, with the list of recognizers signed up at.

With a set of seeds (2 of 3, say) the commands are the same; a device that holds a set needs no option.  In software, give
`--software-seed` once per seed in slot order, and `--threshold`.  After a seed is replaced:

```
$C recognizers                                 # where this holder signed up
$C swap shop.example 2                         # tell one recognizer about the new seed in slot 2, then replace the everyday key
python3 -m authority.cli --device ... swap-all 2   # the same at every recognizer in the list (no --url)
```

`swap-all` ends by naming every recognizer that still lacks the swap.  Until that list is empty, keep the old seed on
the device; `Remove old seed` in its Options drops it.  One seed, or a set where every seed must sign, is replaced the
same way: the old seed signs the swap.

On a new computer, after `unlock` and `everyday`, the account is found from the keys the device holds:

```
$C find shop.example                           # with --url; --account takes one by id when the choice is not clear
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
python3 -m unittest tests.test_protocol   # the protocol: software holder, HTTP, persistence; with DEVICE set, a device too
python3 -m unittest tests.test_crypto     # BIP340, BIP32, BIP39, anti-exfil vectors; the tree
python3 -m unittest tests.test_message    # C and Python agree on rules and every page
./build/fuzz_message 1000000 1            # random requests through the page layout
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device   # end to end: libjade, QEMU or hardware
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device_statements   # the device builds sign-up, chain and contact statements; free text is refused
```

`tests.test_device_keyset` covers sets of seeds on any debug build, a board included.  `tests.test_device_setup_ui` drives
the device's own setup, restore and replace screens, on an emulator built with `libjade/make_libjade.sh Debug --camera
--no-ci --display v1`; how to run it is at the top of the file.  `tests.test_device_storage` (emulator only) loads a
wallet stored by an earlier version.

The device tests need a debug build: they load the public test mnemonic
(`abandon ... about`).  Never put a real seed on a debug build: its debug
calls let the connected computer replace the seed.  A debug build says
"DEBUG BUILD" on its home screen; for a board you will keep a seed on, build
from `configs/sdkconfig_display_ttgo_tdisplay_release.defaults` (or the
`..._tdisplays3procamera_release.defaults`) instead.  Those turn debug mode
off; they do not turn on secure boot or flash encryption, which burn eFuses and
are your decision.
