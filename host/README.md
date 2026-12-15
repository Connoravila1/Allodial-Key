# Host tools

Python 3.10+, standard library only.

```
cd host
python3 -m authority.cli --device serial:/dev/ttyACM0 info
python3 -m authority.cli --device serial:/dev/ttyACM0 demo bank.example
```

| Module | What |
|---|---|
| `authority/statement.py` | build and strictly parse intents and grants |
| `authority/secp.py` | secp256k1, BIP340, anti-exfil (standard 0.21.0, BIP340 part) |
| `authority/keys.py` | BIP39 seed and the per-context key derivation (for tests and recovery) |
| `authority/device.py` | serial/TCP client; `Device.sign()` runs and checks the anti-exfil exchange |
| `authority/verify.py` | the verifier: direct intents and grant chains |
| `authority/agent.py` | software delegates that act under a grant |
| `authority/seal.py` | prototype: revocation and key rotation through Bitcoin single-use seals |
| `authority/cli.py` | command line |
| `tools/screens.py` | capture every approval screen from a libjade build as PNGs |

## Tests

```
./tests/c/build.sh                          # C parser drivers with ASan + UBSan
python3 -m unittest tests.test_crypto        # BIP340, BIP32, BIP39 and anti-exfil standard vectors
python3 -m unittest tests.test_statement     # C parser vs Python parser, hand-written + random + mutated
python3 -m unittest tests.test_verify        # grant-chain attacks
python3 -m unittest tests.test_seal          # seal chain on a private regtest bitcoind
DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_device   # end-to-end against libjade/QEMU/hardware
./build/fuzz_statement 1000000 1 < tests/vectors/fuzz_seeds.hex           # mutation fuzzing of the C parser
```

The device tests need a debug build: they load the public test mnemonic
(`abandon ... about`). Never put a real seed on a debug build: its debug
calls let the connected computer replace the seed.
