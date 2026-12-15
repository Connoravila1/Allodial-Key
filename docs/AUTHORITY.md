# Authority signer: design (v0, prototype)

Working name. A hardware signer that says yes for you: it signs exactly what
its own screen showed you, with keys nobody issued to you, and lets you hand
narrow, expiring pieces of that authority to software such as an AI agent.

This is a fork of Blockstream Jade 1.0.42. Everything Bitcoin-specific has
been removed; what remains is Jade's device core (seed, PIN, blind PIN
server, screens, buttons, the CBOR protocol) plus the new authority module.

## What it does

1. **Keys per relationship.** From one seed the device derives a separate key
   for each *context*, such as `bank.example`, `agent:homelab` or
   `ssh://me@host`. Two verifiers cannot link you by your key.
2. **Intents.** A signed statement that you approve one action, with its
   details: *pay, amount 400 USD, to Acme Travel, valid until 18:00*.
3. **Grants.** A signed statement that gives a delegate's key the right to
   act for you within limits: *travel agent may `pay` and `quote` at
   `bank.example`, amount at most 400, until Friday, cannot pass this on*.
   Delegates can pass on narrower grants if allowed. A verifier enforces
   every limit in the chain.
4. **Anti-exfil signing.** Every signature follows the BIP340 part of the
   Avila Labs anti-exfil standard (version 0.21.0), so even malicious
   firmware cannot hide the key in its signatures.

## Threat model in one paragraph

The computer the device is plugged into may be fully compromised. It can send
any bytes, lie about what it asks for, replay, and try to extract keys
through signatures. It cannot make the device sign anything the screen did
not show, and it cannot learn the key from what the device returns. Delegates
(agents) may be compromised; they can then do only what their grant allows,
until it expires or is revoked. What the prototype does *not* yet defend
against: someone who holds the device and extracts its flash (see
"Secure element"), a user who approves something misleading but accurately
displayed, and verifiers whose software is wrong.

## Design decisions

### Fork Jade, keep its core

Jade already solves the parts that are hard to get right: seed generation and
backup, PIN with a blind oracle, a screen the host cannot draw on, a strict
message protocol, a sensitive-memory stack that wipes secrets. It runs on the
LilyGO T-Display, which is the first target. We keep those and delete the
rest: wallet, PSBT, Liquid, multisig, descriptors, BIP85, OTP, camera and QR,
Bluetooth, Wi-Fi, OTA updates. Less code is less to attack and less to
review. Firmware is updated by USB flashing only.

### No secure element (yet): Jade's blind PIN oracle

The ESP32 has no secure element. Jade's answer, which we keep, is a blind PIN
server: the seed is stored encrypted under a key that needs both the PIN and
a secret held by a server, which learns neither the PIN nor the seed and
erases its secret after three wrong PINs. Someone who steals the device
cannot brute-force the PIN offline. The server can be Blockstream's, or
self-hosted (the `pinserver/` submodule); the device takes a new server URL
and key through `update_pinserver`, confirmed on screen.

The gap: someone who holds the device and can read its flash and RAM while
it is unlocked. ESP32 flash encryption and secure boot close much of that, but
they burn one-time eFuses, so they are left for Connor to decide. A board with
a secure element can come later without changing anything above the key
storage.

### A separate key tree, never a Bitcoin key

Keys are BIP32-derived from a root that branches off the seed's BIP32
master key one way. Jade keeps the master key, not the seed (the seed is in
memory only during setup), so the branch starts there:

```
m    = BIP32 master of the seed (HMAC key "Bitcoin seed"): key k_m, chain code c_m
root = HMAC-SHA512("authority/v0/root", ser256(k_m) || c_m), used as a BIP32 master
```

No Bitcoin wallet derives from that root, and nothing derived from it leads
back to m, so no authority signature can ever be a Bitcoin signature and the
same seed can back both without overlap. Per context:

```
h    = tagged_hash("authority/v0/context", context)
path = h[0:4]' / h[4:8]' / h[8:12]' / h[12:16]' / index'      (each & 0x7fffffff, hardened)
key  = BIP340 x-only key at that path
```

`index` lets you rotate a context's key without changing the seed. All
derivation is hardened, so a leaked context key reveals nothing about other
contexts.

### Statements: one canonical encoding, shown in full

The device signs only *statements*, never raw hashes from the host. A
statement is a small CBOR map with integer keys, in exactly one possible
encoding: shortest-form integers and lengths, definite lengths, keys in
increasing order, no floats, tags, negative numbers or other types. The
device parses the exact bytes it will sign, refuses anything else, shows
every field, and signs

```
id = tagged_hash("authority/v0/statement", statement bytes)
```

Because the encoding is unique, the bytes the user approved are the only
bytes that verify, and the same statement always has the same id.

Text the user reads is printable ASCII with no leading, trailing or double
spaces, so the screen cannot hide differences. Labels (field names) also
exclude `:`, because the screen shows `label:` above the value and a label
must not be able to fake that boundary. Contexts and action names are
lowercase letters, digits and a few separators, so `Bank.example` and
`bank.example` cannot both exist.

**Intent** (type 1):

| key | field | rule |
|---|---|---|
| 0 | type | 1 |
| 1 | context | 1-64 chars `a-z 0-9 . - _ : / @` |
| 2 | key index | 0 to 2^31-1 |
| 3 | action | 1-32 chars `a-z 0-9 . - _`, required |
| 4 | fields | 1-10 pairs [label 1-20, value 1-64], labels unique and without `:` (omit if none) |
| 5 | expires | unix seconds, optional |
| 6 | nonce | 8-64 bytes, optional: the verifier's challenge |

**Grant** (type 2):

| key | field | rule |
|---|---|---|
| 0-2 | type 2, context, key index | as above |
| 3 | delegate | 32-byte x-only public key, must be on the curve |
| 4 | name | 1-32 chars, shown to the user |
| 5 | actions | 1-8 distinct action names |
| 6 | caveats | 1-8 of `[1, field, max]`, `[2, field, text]`, `[3, field, [2-8 texts]]`, optional |
| 7 | expires | unix seconds, required |
| 8 | depth | 1-3: how many more times it may be passed on (omit for 0) |
| 9 | parent | id of the grant this one narrows (software delegates only; the device refuses it) |

A statement is at most 1024 bytes. Both parsers (C on the device, Python on
the host) enforce identical rules, and the tests run them against each other.

### What the screen shows

One screen per item: the action or grantee, the context (and key number if
not 0), each field, each permitted action, each limit, the expiry to the
second, the first 8 bytes of the verifier's challenge ("Session code") if
there is one, whether a grant may be passed on, then a confirm screen with
the first 8 hex digits of the id. The accept button appears only on the last
screen, and on that screen the reject button starts selected. Reject is
available on every screen. A grant shows the delegate's whole key, so you can
compare it with the key your agent displays.

Nothing is cut off. The device lays out every page with the real glyph
widths of its font, wrapping exactly as its display code does, against the
text area of the smallest supported screen (5 lines of 228 px on the
240x135 T-Display). A value too long for one screen continues on the next,
headed "(cont.)". Before showing anything the device checks that every page
fits, and refuses to sign a statement that would not; the format's length
limits make that unreachable for any statement the parser accepts, and the
tests and the fuzzer check it on every statement they generate.

### Anti-exfil signing

Every signature uses the two-round protocol of the anti-exfil standard
(BIP340 part, 0.21.0). The host commits to 32 random bytes `rho` before the
device commits to its nonce; the device must then use the nonce
`k0 + H(R0 || rho)`, which the host checks. A device that tried to leak the
key through its nonce would be caught on the first signature. The device runs
the host's checks itself before releasing a signature. There is no
non-anti-exfil signing path.

RPC:

```
authority_get_pubkey {context, index?}                -> 32-byte key   (user confirms)
authority_sign       {statement, ae_host_commitment}  -> {signer_commitment, pubkey, id}  (user steps through and accepts)
authority_signature  {ae_host_entropy}                -> 64-byte signature
```

### Verification

A verifier serves one context. It enrols your key for that context once (you
confirm on the device), then accepts an intent if:

- it is signed by your enrolled, unrevoked key directly, or
- it is signed by a delegate at the end of a chain of grants, where the first
  is signed by your key, each next one names the previous as its parent and
  is signed by the previous delegate, depth only decreases, and

  - the action is listed in **every** grant in the chain,
  - **every** limit of **every** grant holds for the intent's fields,
  - nothing has expired or been revoked,
  - the intent carries the verifier's challenge, if it issued one, and has not
    been used before.

Limits apply together, so a sub-grant can only narrow: a looser limit lower
in the chain changes nothing, and dropping a grant breaks the chain. `max`
compares plain decimal integers; any other value (`0400`, `400.00`, `4e2`)
fails the limit rather than being guessed at.

## The Bitcoin piece: memory without a referee (host prototype)

Expiry covers most revocation. For the rest (a stolen delegate key, a root
key rotation) verifiers need to agree on the current state of your keys
without anyone keeping the list. The plan is a single-use seal chain:

- The device derives a seal key on its own path. A Bitcoin output paying to it
  is seal 0.
- An update (rotate context X to index n, revoke grant G) is a statement the
  device shows and signs. It is published by spending the current seal in a
  transaction whose one new output pays to the next seal key, tweaked to
  commit to the update's hash (pay-to-contract). On chain it is an ordinary
  taproot spend.
- A verifier stores your current seal outpoint. If it is unspent, your state
  is current as of the chain tip. If it is spent, the spending transaction
  plus the update record moves it forward one step. A seal can be spent only
  once, so your history cannot fork.

`host/authority/seal.py` implements this with software seal keys and
`host/tests/test_seal.py` runs it on a private regtest node: revocation and
rotation records found and applied through the chain, forged, missing or
malformed records freezing the verifier, a seal that only its key can spend,
a seal that can be spent once, an unconfirmed update reported as pending,
and an outpoint whose spend cannot be found failing closed. The device side
(deriving seal keys, showing and signing updates) is not built yet.

Open points: verifiers who compare seal outpoints can link you (one seal chain
per persona, or per verifier at one output each); verifiers need a way to see
spends (their own node, Electrum, compact filters); and the cost is one
transaction per update batch.

## What is in this repository

| Path | What |
|---|---|
| `main/authority_statement.[ch]` | strict statement parser (no device dependencies) |
| `main/authority_pages.[ch]` | the text of every screen (no device dependencies) |
| `main/authority.[ch]` | key derivation, anti-exfil signing |
| `main/process/authority_rpc.c` | the RPC handlers |
| `main/ui/authority.c` | the screens |
| `host/authority/` | Python: statements, BIP340 + anti-exfil, derivation, verifier, delegates, device client (no third-party packages) |
| `host/authority/seal.py` | prototype seal chain: records, taproot commitments, spends, a follower |
| `host/tests/` | tests: crypto vectors, differential parser tests, sanitizer fuzzing, verifier attacks, device end-to-end |

## Known limits of the prototype

- Plain Python crypto on the host is not constant time. It verifies public
  data and runs test or delegate keys; for delegate keys that matter, use a
  constant-time library.
- The seal chain is host-only with software keys. A verifier given a
  `SealState` applies it on every check (frozen: refuse everything;
  revocations; key rotation for its context), but keeping that state
  current (`SealState.follow`, which needs a Bitcoin node) is the caller's job.
- Replay protection is in memory, per verifier instance. A verifier enforces
  its challenge only when it passes one.
- ASCII lookalikes remain (`l` and `1`, `rn` and `m`).
- The device has no clock; it shows expiry times but cannot check them.
- Flash encryption and secure boot are off until Connor decides.
