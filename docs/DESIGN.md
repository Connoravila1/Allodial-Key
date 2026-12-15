# Key tree design (draft 1)

This is the foundation the rest builds on: how one or two seed phrases turn
into every key a person uses, who holds which part, and what still works when
a part is lost.  It replaces nothing yet; the prototype on `main` and the
cut-down on `message-only-wip` predate it and will be brought in line once this
is settled.

Status: draft 2 for discussion, 15 Dec 2026.  Decided so far (Connor):
secp256k1 by default, BIP32, BIP39 seeds; ready for a post-quantum switch
from the start; companion on desktop first.  Everything else here is a
proposal.


## 1. What the device is for

A Bitcoin hardware wallet keeps one seed and derives from it as many wallets
and addresses as you like.  Here the same seed is the root of everything that
comes from you online:

- your **word**: what you sign, so nobody can speak as you;
- your **data**: what you lock, so whoever stores it cannot read it;
- your **machines and agents**: what obeys your keys.

The device holds the seed and never lets it out.  It hands out less powerful
keys to the things you carry every day, and it is the only place the most
powerful ones are used, after you approve on its own screen.


## 2. Words

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. |
| account | **wallet** | A separate branch: personal, work, anonymous. Wallets cannot be linked to each other. As many as you want. |
| address | **address** | The keys for one relationship (a site, a person, an app, one of your own vaults), named by a short **context** string. One relationship never sees another's keys. |
| xpub, watch-only wallet | **watch-only key** | Can make addresses and lock data for you. Cannot sign or read. |
| hot wallet | **everyday key** | A branch whose private key lives on your phone or laptop, for daily logins and signatures. Replaceable. |


## 3. The tree

Standard BIP32 on secp256k1, starting from the BIP39 seed's master key.

```
m / P' / w'                                   wallet w
         ├── 0'                               owner signing branch     ┐ their two xpubs together
         │    └── c1 / c2 / c3 / c4           owner signing key for c  │ are the watch-only key
         ├── 1'                               owner encryption branch  ┘
         │    └── c1 / c2 / c3 / c4           owner encryption key for c
         └── 2' / g'                          everyday branch, generation g: its xprv goes to your phone
              └── r' / c1' / c2' / c3' / c4'  everyday key for c (r = 0 signs, 1 encrypts; hardened)
```

- **P'** is a purpose number of our own, so the tree never meets a Bitcoin
  wallet's even on a shared seed.  There is no registry, only BIP-43's
  convention that the purpose equals a BIP number (10001-19999 reserved for
  SLIPs).  Provisionally **P = 75698983**, "KEYS" in ASCII decimal, the same
  trick as BIP85's 83696968 ("SEED").  It is below 2^31, collides with
  nothing we know of, and can change until anything real depends on it.
- **w'** numbers wallets from 0.  Hardened, so no key or xpub in one wallet
  says anything about another.
- **c1..c4** come from the context name:
  `h = SHA256(SHA256("authority/v0/context") || SHA256("authority/v0/context") || context)`,
  and `ci` is bytes `4(i-1)..4i-1` of `h`, big-endian, with the top bit
  cleared.  Four 31-bit words, 124 bits.  The name alone gives the path, so a
  seed restores every address whose name you remember, with no list.
- Signing and encryption keys sit on **separate hardened branches**.  BIP340
  advises against using one private key across different schemes, and
  separating them costs nothing.  It also allows a narrower export: a backup
  service can get only the encryption xpub, so it can deposit into your vault
  without even being able to recognise your signatures.

Why the owner branches are non-hardened below `0'` and `1'`, and the
everyday branch is hardened below `g'`:

- Owner addresses must be computable from the watch-only key, which only
  works for non-hardened steps.  The price is the BIP32 rule that a
  non-hardened child's **private** key plus the parent xpub gives away the
  parent private key.  So no private key under `0'` or `1'` ever leaves the
  device.
  The device only ever returns signatures and per-item keys made with them.
- Nobody needs to compute everyday addresses from a public key: your phone
  holds the private branch and tells each site its key at sign-up.  Hardened
  steps mean you can give one context's everyday keys to an agent or a second
  app without exposing any other context.

Context names: 1 to 64 characters from `a-z 0-9 . _ : / @ -`.  The device
shows the name before using any key under it, so the name is what you approve.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | seed (behind PIN) | everything below; owner signatures; open locked data; issue a new everyday generation | — |
| Phone or laptop | everyday xprv for wallet w, generation g; watch-only key | log in and sign as the everyday key for any context; make owner addresses; lock data | owner signatures; open the vault; change keys |
| Anything else: a backup service, a server, an agent | watch-only key, or one context's everyday keys | make addresses and lock data; or act for that one context | read; sign anywhere else |

Exporting the watch-only key and an everyday generation are both approved on
the device.  The everyday export is the one with real consequences, and the
screen says so.


## 5. An address in use

At sign-up with a site, the phone registers two public keys for its context,
with no device needed:

- the **everyday key**, which logs in day to day;
- the **owner key**, computed from the watch-only key, which the site stores
  and which alone may replace the everyday key later.

That is the hot/cold split Bitcoin users already run, per relationship: the
phone does the daily work, and the device in the drawer is what the site
trusts in the end.

The companion app keeps the list of your contexts so you can see and manage
them.  The list is itself locked to your own vault (section 6), so it can be
stored anywhere.  Losing it loses only the overview: any address whose name
you remember comes back from the seed.


## 6. Locking data

Data is locked to an address's encryption key (owner branch `1'`).  Your own data uses
contexts for your own vaults, for example `vault:photos`.

Locking is post-quantum from day one, not switched later: an item stored
today can be recorded and opened by whoever builds a quantum computer in
twenty years (section 8).  So every item key mixes a curve secret with an
ML-KEM-768 (FIPS 203) secret, and stays safe if either holds.

Each wallet has one ML-KEM key pair, made deterministically from the
device's private key at `m/P'/w'/1'` and tag `authority/v0/ml-kem`.  Its
public half travels with the watch-only key.

To lock an item (no device needed; anyone with the public keys can do it):

1. pick a fresh random `e`, compute `E = e·G`;
2. `S` = x-coordinate of `e·P`, where `P` is the address's encryption key;
3. `(C, s) = ML-KEM.Encaps(ek)` with the wallet's ML-KEM public key `ek`;
4. `K = SHA256(tag || tag || S || s || E || C || P)` with tag
   `authority/v0/item-key`;
5. encrypt with ChaCha20-Poly1305 (RFC 8439) under `K`, zero nonce (`K` is
   never reused, since `e` and `s` are fresh), and store `E` and `C` with the
   ciphertext.

To open it, only the holder of `p` and the ML-KEM private key can compute
`K`.  For owner keys that is the device, which shows the context and how many
items it is asked to open, returns the item keys `K` (never `p`, `S` or `s`),
and rejects any `E` that is not a valid curve point.

What this gives:

- A phone holding only the watch-only key can put new photos, notes or
  backups into your vault and cannot read them afterwards, or anything already
  there.  It can deposit and not withdraw, exactly like receiving bitcoin.
- The device can ration reading: one item, or one batch, per approval.

What it does not give: once an item key is released, whoever received it can
keep the plaintext.  The device decides who reads; it cannot make them forget.


## 7. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key leaks | Privacy only: whoever has it can link that wallet's owner addresses. Nobody can sign or read. | Same weakness as a leaked Bitcoin xpub. Use separate wallets for things that must stay apart. |
| Phone (everyday generation g) | The thief can act as your everyday key wherever it is registered, until replaced. | On the device, issue generation g+1 and sign, with each context's owner key, "the everyday key for this context is now ...". The companion sends these to each site. |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Seed | Everything under it. | The switch (section 8), if the switch pool comes from a second seed. |

A stolen seed is the case Bitcoin has no answer to except "move first".  Here
the second seed can be the answer, with no network, and it is the same
mechanism that answers a broken curve: see the next section.


## 8. Quantum

Two different problems, with different answers:

- **Signatures can switch later.**  A forged signature only matters once a
  forger exists, so it is enough that every address can move to a
  post-quantum key the moment it is needed, without registering anew.  This is
  QOP's idea, minus the consensus constraints: nothing here has to fit in a
  block.
- **Encryption cannot wait.**  Data recorded now can be opened later, so
  locking is hybrid from the start (section 6).

### The switch

- **Switch pool.**  Each wallet has a pool of one-time hash-based keys, the
  same construction as QOP's W (WOTS+C: 16 chains, w = 256, 128 bits, 4,080
  hashes to make one key).  The pool comes from the **recovery seed** if you
  keep one, otherwise from the main seed.  The device exports the hashes of
  the pool's public keys, 32 bytes each, 4,096 at a time; they travel with
  the watch-only key.
- **At registration** the phone gives each counterparty, next to the owner
  key, the next unused pool hash.  The hashes are unrelated random-looking
  values, so they link nothing.
- **To switch an address,** the device signs with that pool entry's one-time
  key a single message fixed by the seed: "entry i now answers to `Q_i`",
  where `Q_i` is an SLH-DSA (FIPS 205) public key derived from the same seed.
  The counterparty checks it against the stored hash and from then on accepts
  only SLH-DSA signatures from `Q_i`, including any later replacement of
  everyday keys.
- **No state.**  The one-time key only ever signs that one message, and the
  signature is deterministic, so signing it again, after a restore or on a
  second device, gives the same bytes.  This is the same reason QOP's dated
  keys need no state.
- **Recovery.**  The pool regenerates from the seed.  A counterparty can say
  which hash it holds, and the device finds the entry.  No list is needed.

Both halves stand on hash functions alone, like QOP's W: the one-time keys
and SLH-DSA.  Why a one-time key in front of SLH-DSA rather than committing to
SLH-DSA keys directly: making an SLH-DSA public key costs hundreds of
thousands of hashes, a one-time key 4,080.  A pool of 4,096 is about 17
million hashes, which a device can do; 4,096 SLH-DSA keys it could not.

### One mechanism for two failures

With the pool on a recovery seed kept somewhere else, the switch answers
both a broken curve and a stolen main seed:

- a thief with the main seed can sign as you until you act, but can never
  take an address over, because the only accepted successor comes from a seed
  they do not have;
- a quantum attacker who can forge every secp256k1 signature gets the same
  nothing, because the pool and `Q_i` are hash-based.

With one seed only, the switch still covers the quantum case, not theft.
The pool hash is KERI's pre-rotation idea, done per address so commitments
stay unlinkable, with the successor post-quantum.

Who decides when to switch: you, per address or all at once, and any
counterparty may also refuse curve signatures from a date it chooses.
Either way nothing is re-registered.


## 9. What needs a network

Bitcoin's network does three things: it puts events in one agreed order, tells
everyone the current state, and makes invalid things simply not happen.  Most
of this design needs none of that:

- **Locking data**: none.  The math enforces it, offline.
- **Signatures**: none to verify.
- **Making addresses, watch-only keys, everyday keys**: none.
- **Your own machines and agents**: none.  Your own code checks the key.
- **Replacing a key, or the quantum switch,** with a counterparty that
  registered you: none.  It stored your owner key and your pool hash, and
  checks against them.

What is left needs an agreed order:

- A counterparty who never saw your registration, shown a forged history.
- A thief holding **both** seeds, racing you with conflicting successors.
- "Was this signature made before the key was replaced?", including, after a
  quantum break, "was this curve signature made before forgers existed?"

These are rare, and they are exactly what Bitcoin is uniquely good at.  A
single-use seal (one Bitcoin output per wallet, spent once per change, each
spend committing to the new state) settles them for anyone who checks the
chain.  It is a later, optional layer; nothing above depends on it.


## 10. What the device does

The whole device interface, version 0:

| Request | Shows | Returns |
|---|---|---|
| watch-only key for wallet w | "Share watch-only key for wallet w?" | xpubs of `m/P'/w'/0'` and `m/P'/w'/1'`; ML-KEM public key |
| deposit-only key for wallet w | "Share deposit-only key for wallet w?" | xpub of `m/P'/w'/1'`; ML-KEM public key |
| switch pool for wallet w, entries a to b (from the loaded seed) | wallet, range | hashes of the one-time public keys |
| switch entry i | "Switch this address to its post-quantum key?" | one-time signature and `Q_i` |
| sign post-quantum: entry i, message | as for owner signatures | SLH-DSA signature |
| everyday key for wallet w, generation g | warning that this device can act as you; generation number | xprv of `m/P'/w'/2'/g'` |
| sign as owner: wallet, context, message | context, message (full text, every page) | BIP340 signature, with anti-exfil |
| open items: wallet, context, list of `(E, C)` | context, number of items | item keys `K` |

Anti-exfil (Connor's standard, BIP340 part) applies to every owner signature,
so a dishonest device cannot leak the seed through nonces.  The text and
paging rules already built for the message cut-down carry over unchanged.

Replacing an everyday key is a signed message with a fixed format, so the
device can show it as "Replace everyday key for <context>" rather than as raw
text.  That format is still to be written.


## 11. Decided and open

Decided (Connor, 15 Dec): secp256k1 by default, BIP32 tree, BIP39 seeds; a
post-quantum switch built in from the start; one device, companion app
separate from it, desktop first.

Open, each with why it is open and the next step:

- **Purpose number P.**  Provisionally 75698983 (section 3).  Final once the
  project has a name, or a BIP if it ever gets one.
- **Shared or separate seed from a Bitcoin wallet.**  The purpose number keeps
  the trees apart either way.  Next: Connor's call; nothing in the design
  depends on it.
- **Replacement message format and how counterparties are told.**  Needed for
  section 7.  Next: write it once the tree is agreed.
- **Recovery seed on the same device or a second one.**  Loading both seeds
  on one device puts both at risk together.  The recovery seed is only needed
  twice: to export the switch pool, and to switch.  Next: decide with the
  companion design.
- **Post-quantum code on the device.**  The one-time keys reuse QOP's code.
  SLH-DSA and ML-KEM need implementations: write our own from FIPS 203/205
  and their test vectors, or take a proven one.  Next: measure on the ESP32
  how long a pool of 4,096 takes and how long one SLH-DSA signature takes
  (unmeasured; these decide the pool size and whether SLH-DSA's small or fast
  parameter set fits).
- **Unswitched signatures after a break.**  Old curve signatures become
  forgeable once a quantum computer exists, so proving one predates the break
  needs a timestamp (section 9).
- **Companion app base.**  Surveyed 15 Dec.  Blockstream's app
  (`green_android`, GPL-3.0, Kotlin Multiplatform for Android, iOS and
  desktop) is about 110k lines, and nearly all the logic runs through its
  Bitcoin library (GDK): forking the whole app would mean carrying or ripping
  out roughly 40k lines of Bitcoin code.  Its `jade/` module (about 3.4k
  lines: USB, Bluetooth, CBOR RPC) has no dependency on any of that and can be
  lifted out on its own.  Proposal: a new, small companion built around that
  module, plus our existing Python host library for the desktop and tests.
  Unconfirmed: whether the module's USB transport covers iOS and desktop, or
  only Android.  Desktop comes first (Connor, 15 Dec), on the Python library.
- **Bitcoin seal layer.**  Optional, after everything above works.


## 12. Related work

Arrived at independently; each supports a part of the design.

- **LNURL-auth (LUD-05)**: per-domain keys at `m/138'/l1/l2/l3/l4`, four
  non-hardened 32-bit indices from a hash of the domain.  The same shape as
  our owner branch.
- **SLIP-0013 / SLIP-0017**: per-URI authentication and ECDH keys at
  `m/13'/...` and `m/17'/...`, all hardened, from SHA256 of the URI.  Trezor
  implements them.  Separate purposes for signing and ECDH, as here.
- **"Token meets Wallet"** (Hanzlik, Loss, Wagner, IEEE S&P 2023,
  ePrint 2022/084): BIP32-derived FIDO2 keys with global revocation that works
  with existing servers.
- **KERI**: pre-rotation, committing to the digest of the next key; duplicity
  as provable evidence of two histories (sections 8 and 9).
- **Single-use seals** (Peter Todd, 2016): section 9.
- **QOP** (our own Bitcoin proposal): the one-time key construction and the
  fixed-message trick that removes signing state.


## 13. What changes in the prototype

- Key derivation moves from the HMAC-separated root with hardened context
  words to the tree above (plain BIP32, purpose P).  Anyone with any BIP32
  implementation can then recover the keys from the seed.
- Signing becomes "sign as owner" under the tree; anti-exfil and the screens
  stay.
- New: export of watch-only and everyday keys, opening items, the switch
  pool, and the post-quantum primitives (WOTS+C, SLH-DSA, ML-KEM).
- Removed for good: intents, grants, caveats, verifier, agents, seal chain
  (history in commit `c16bdc61`).
