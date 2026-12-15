# Key tree design

How one or two seed phrases turn into every key a person uses, who holds
which part, and what still works when a part is lost.  Sections 2 to 7 are
built (branch `key-tree`); section 8 is designed and not built yet.

Decided (Connor, 15 Dec 2026):

- secp256k1 and BIP32, BIP39 seeds;
- **only primitives Bitcoin itself uses**: secp256k1 (BIP32, BIP340),
  SHA-256, HMAC-SHA512, PBKDF2 for BIP39.  Post-quantum means hash-based;
- a post-quantum switch built in from the start, as with QOP, but simpler,
  since there is no consensus to satisfy;
- no network: Bitcoin inspires the architecture and is not part of it;
- signing only: encryption is not part of the foundation (a later use could
  take an unused hardened branch without changing anything here);
- companion on desktop first.
- **no reset.**  The key is the thing, as with Bitcoin: nobody can restore
  or reissue it.  Stronger holder setups (2-of-3 and the like) come later,
  enforced by recognizers; not part of this phase.
- **nothing requires anyone to run anything for someone else.**  Whoever
  recognizes a key enforces the rules itself, on its own machine, from its
  own record, the way a full node verifies the chain: no registry, directory,
  relay or shared log that one party runs for others.  A shared record is
  allowed only if every party verifies it for itself.


## 1. What this is for

Bitcoin, as the biggest target there is, produced the strongest model we know
for an ordinary person to hold a secret: a seed you generate yourself and back
up as words, kept on a device that assumes everything around it is
compromised, and structured so that one seed safely serves any number of uses
at different levels of privilege.  Today that model protects one thing:
coins.

This project makes the model general: a Bitcoin-grade root that anything can
be anchored to.  The proof of concept tests a capability, not a use: does the
model carry over intact once the money is removed?  The device holds a seed,
derives a general key tree, hands out lower-privilege keys while the root
stays unreachable, survives a leak, is ready for a quantum switch, contains no
Bitcoin, and offers a plain interface any application could build on.

What can be built on it follows from the design, as it did for Bitcoin.
Uses are not part of this document.


## 2. Words

The Bitcoin names are kept for now, for clarity; better names are an open
question (section 9).

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. A second, **recovery seed** is optional (section 8). |
| account | **wallet** | A separate branch. Wallets cannot be linked to each other. As many as you want. |
| address | **address** | The keys for one relationship, named by a short **context** string. One relationship never sees another's keys. |
| xpub, watch-only wallet | **watch-only key** | Can make every owner key of a wallet and recognise its signatures. Cannot sign. |
| hot wallet | **everyday branch** | A branch whose private key a computer holds, to sign day to day. Replaceable. |


## 3. The tree

Standard BIP32 on secp256k1, from the BIP39 seed's master key.

```
m / P' / w'                                wallet w
         ├── 0'                            owner branch: its xpub is the watch-only key
         │    └── c0 / c1 / c2 / c3        owner key for context c   (non-hardened)
         ├── 1' / g'                       everyday branch, generation g: its xprv goes to a computer
         │    └── c0' / c1' / c2' / c3'    everyday key for context c (hardened)
         └── 2'                            reserved: quantum switch pool (section 8)
```

- **P'**: a purpose number of our own, so the tree never meets a Bitcoin
  wallet's even on a shared seed.  There is no registry, only BIP-43's
  convention that the purpose equals a BIP number.  Provisionally
  **P = 75698983**, "KEYS" in ASCII decimal, the same trick as BIP85's
  83696968 ("SEED").  It can change until anything real depends on it.
- **w'**: wallets from 0 to 2^31-1.  Hardened, so nothing in one wallet says
  anything about another.
- **c0..c3** come from the context name: `h = TH("authority/v0/context",
  context)`, `ci = be32(h[4i..4i+3]) & 0x7fffffff` (hardened where marked).
  `TH` is BIP340's tagged hash.  The name alone gives the path, so a seed
  restores every address whose name you remember, with no list.
- Every key signs as an untweaked x-only BIP340 key.

Why the owner branch is non-hardened below `0'` and the everyday branch is
hardened:

- Owner keys must be computable from the watch-only key, which only works for
  non-hardened steps.  The price is BIP32's rule that a non-hardened child's
  private key plus the parent xpub gives away the parent's private key.  So
  no private key on or under `0'` ever leaves the device.  It only returns
  signatures.  (`tests/test_crypto.py` demonstrates the rule.)
- Nobody needs to compute everyday keys from a public key.  Hardened steps
  mean one context's everyday key can go to an agent or another program
  without exposing any other context.

Context names: 1 to 64 characters from `a-z 0-9 . _ : / @ -`.  The device
shows the name before using any key under it, so the name is what you approve.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | seed (behind PIN) | everything; owner signatures; issue everyday branches; replace everyday keys | — |
| Computer | the watch-only key; an everyday branch, if given one | make owner keys for any context; sign day to day as the everyday key | owner signatures; replace keys |
| Anything else | the watch-only key, or one context's everyday key | recognise your owner keys; or act for that one context | sign anywhere else |

Every export is approved on the device.  The everyday export is the one with
real consequences, and the screen says so.


## 5. An address in use

At sign-up with anything that will check your signatures, the computer
registers, with no device needed:

- the **everyday key**, which signs day to day;
- the **owner key**, computed from the watch-only key, which the other side
  stores and which alone may replace the everyday key later;
- later, the next **switch pool hash** (section 8).

That is the hot/cold split Bitcoin users already run, per relationship: the
computer does the daily work, and the device in the drawer is what the other
side trusts in the end.


## 6. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key | Privacy only: whoever has it can link that wallet's owner keys. Nobody can sign. | Same weakness as a leaked Bitcoin xpub. Separate wallets for things that must stay apart. |
| Computer (everyday generation g) | The thief can sign as your everyday key until it is replaced. | The device signs, with each context's owner key, "the everyday key for this context is now the one from generation g+1" (`authority_replace`). |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Main seed | Everything under it. | The switch (section 8), once built, if its pool comes from the recovery seed. |
| Both seeds | Everything. | None, as with a stolen Bitcoin seed. |

The replacement: `TH("authority/v0/replace", len(context) || context ||
be32(g) || new everyday key)`, signed by the owner key.  The device derives
the new everyday key itself, so a host cannot slip in a key of its own.


## 7. What the device does

| Request | Shows | Returns |
|---|---|---|
| `authority_get_watchonly {wallet}` | "Share the watch-only key of wallet #w?" | chain code and public key of `m/P'/w'/0'` |
| `authority_get_everyday {wallet, generation}` | "Give this computer the everyday key...", "It can sign as you until the key is replaced." | chain code and private key of `m/P'/w'/1'/g'` |
| `authority_get_pubkey {wallet, context}` | the context | owner key |
| `authority_sign {wallet, context, message, ae_host_commitment}` | context, full message on as many pages as needed, ID | anti-exfil commitment, then signature |
| `authority_replace {wallet, context, generation, ae_host_commitment}` | context, generation, ID | new everyday key, anti-exfil commitment, then signature |

- Messages: 1 to 512 printable ASCII characters, no space at either end, no
  two together; signed hash `TH("authority/v0/message", len(context) ||
  context || message)`.
- The device chooses every line break and never breaks next to a space, so
  every space is visible; text it cannot show that way is refused.
- Anti-exfil (Connor's standard, BIP340 part) on every owner signature, so a
  dishonest device cannot leak the seed through nonces.
- `wallet` is optional (default 0).  Malformed input is refused, never
  crashes the device.


## 8. Quantum (designed, not built)

Signatures can switch later: a forged signature only matters once a forger
exists, so it is enough that every address can move to a post-quantum key
the moment it is needed, without registering anew.  This is QOP's idea,
minus the consensus constraints.

### The switch

Everything here is built from SHA-256 alone, the same as QOP's W.

- **Switch pool.**  Each wallet has a pool of one-time keys (WOTS+C as in QOP:
  16 chains, w = 256, 128 bits, 4,080 hashes to make one key), from
  `m/P'/w'/2'/i'`.  The pool comes from the **recovery seed** if you keep
  one, otherwise from the main seed.  The device exports the hashes of the
  pool's public keys, 32 bytes each, 4,096 at a time; they travel with the
  watch-only key.
- **At registration** the computer gives each counterparty the next unused
  pool hash (section 5).  The hashes are unrelated random-looking values, so
  they link nothing.
- **To switch an address,** the device signs with that pool entry's one-time
  key a single message fixed by the seed: "entry i now answers to `R_i`",
  where `R_i` is the root of a Merkle tree of 1,024 further one-time keys,
  derived from the same entry.  The counterparty checks the signature against
  the stored hash, and from then on accepts only signatures from that tree,
  including any later replacement of everyday keys.  The last key in a tree
  signs the root of the next one, so there is no limit.
- **No state for the switch itself.**  The pool key only ever signs that one
  message, and the signature is deterministic, so signing it again, after a
  restore or on a second device, gives the same bytes.  The same reason QOP's
  dated keys need no state.

After the switch: **stateful signing, stateless backup**, the same as QOP's W.

- Signing: each tree position signs once, so the device keeps a note of the
  next position for each switched address.
- Backup: the seed alone.  Losing the note costs nothing, because each
  address has exactly one verifier: the counterparty has seen every position
  used, tells a restored device where to continue, and refuses any position
  it has seen before.  A reused position can therefore never be used against
  it.
- A signature is 266 bytes plus a 320-byte Merkle path.  Nothing here has to
  fit in a block.

Cost on the device, unmeasured on the ESP32: a pool of 4,096 is about 17
million hashes, done once; a switch is about 4.2 million hashes per address,
to build its tree.

### One mechanism for two failures

With the pool on a recovery seed kept somewhere else, the switch answers
both a broken curve and a stolen main seed:

- a thief with the main seed can sign as you until you act, but can never
  take an address over, because the only accepted successor comes from a seed
  they do not have;
- a quantum attacker who can forge every secp256k1 signature gets the same
  nothing, because the pool and the trees are hash-based.

With one seed only, the switch still covers the quantum case, not theft.
The pool hash is KERI's pre-rotation idea, done per address so commitments
stay unlinkable, with a post-quantum successor.

You decide when to switch, per address or all at once.  A counterparty may
also refuse curve signatures from a date it chooses.  Nothing is
re-registered either way.


## 9. Open

Each with why it is open and the next step:

- **Names.**  "Wallet" and "address" are Bitcoin's words and fit this project
  only loosely (Connor, 15 Dec).  Kept for clarity until better ones come.
- **Purpose number P.**  Provisionally 75698983.  Final once the project has
  a name.
- **Shared or separate seed from a Bitcoin wallet.**  The purpose number keeps
  the trees apart either way.  Connor's call; nothing depends on it.
- **Recovery seed on the same device or a second one.**  Loading both seeds
  on one device puts both at risk together.  The recovery seed is only needed
  to export the switch pool and to switch.  Decide when building section 8.
- **Device speed for section 8.**  Measure on the ESP32 a pool of 4,096
  one-time keys and one 1,024-key tree (QOP's code).  Decides the pool batch
  size and the tree height.
- **Companion app.**  Desktop first, on the Python library (`host/`).
  Blockstream's app (`green_android`, GPL-3.0) runs nearly everything through
  its Bitcoin library; only its `jade/` module (about 3.4k lines: USB,
  Bluetooth, CBOR RPC) is worth lifting, for a phone later.


## 10. Related work

Arrived at independently; each supports a part of the design.

- **LNURL-auth (LUD-05)**: per-domain keys at `m/138'/l1/l2/l3/l4`, four
  non-hardened 32-bit indices from a hash of the domain.  The same shape as
  our owner branch.
- **SLIP-0013**: per-URI authentication keys at `m/13'/...`, all hardened,
  from SHA256 of the URI.  Trezor implements it.
- **"Token meets Wallet"** (Hanzlik, Loss, Wagner, IEEE S&P 2023,
  ePrint 2022/084): BIP32-derived FIDO2 keys with global revocation that works
  with existing servers.
- **KERI**: pre-rotation, committing to the digest of the next key.
- **QOP** (our own Bitcoin proposal): the one-time key construction, the
  fixed-message trick that removes signing state, and "stateful signing,
  stateless backup".
