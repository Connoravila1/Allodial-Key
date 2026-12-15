# Key tree design (draft 3)

This is the foundation the rest builds on: how one or two seed phrases turn
into every key a person uses, who holds which part, and what still works when
a part is lost.  It replaces nothing yet; the prototype on `main` and the
cut-down on `message-only-wip` predate it and will be brought in line once this
is settled.

Status: draft 3 for discussion, 15 Dec 2026.  Decided so far (Connor):

- secp256k1 and BIP32 by default, BIP39 seeds;
- **only primitives Bitcoin itself uses**: secp256k1 (BIP32, BIP340
  signatures, ECDH as in BIP324), SHA-256 and HMAC-SHA512, ChaCha20-Poly1305
  (BIP324), PBKDF2 for BIP39.  Nothing else, post-quantum included;
- ready for a post-quantum switch from the start, as with QOP, but simpler,
  since there is no consensus to satisfy;
- no network: Bitcoin inspires the architecture and is not part of it;
- companion app on desktop first.

Everything else here is a proposal.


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

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. A second, **recovery seed** is optional (section 8). |
| account | **wallet** | A separate branch: personal, work, anonymous. Wallets cannot be linked to each other. As many as you want. |
| address | **address** | The keys for one relationship (a site, a person, an app), named by a short **context** string. One relationship never sees another's keys. |
| xpub, watch-only wallet | **watch-only key** | Can make addresses. Cannot sign or read. |
| hot wallet | **everyday key** | A branch whose private key lives on your computer or phone, for daily logins and signatures. Replaceable. |
| — | **vault** | Your own locked data, named by a context such as `vault:photos`. |
| — | **deposit key** | Lets one app add to one vault without being able to read what is already there. |


## 3. The tree

Standard BIP32 on secp256k1, starting from the BIP39 seed's master key.

```
m / P' / w'                                    wallet w
         ├── 0'                                owner signing branch    ┐ xpubs: the
         │    └── c1 / c2 / c3 / c4            owner signing key for c │ watch-only key
         ├── 1'                                owner encryption branch ┘
         │    └── c1 / c2 / c3 / c4            owner encryption key for c (ECDH, for others to reach you)
         ├── 2' / g'                           everyday branch, generation g: its xprv goes to your computer
         │    └── r' / c1' / c2' / c3' / c4'   everyday key for c (r = 0 signs, 1 encrypts)
         ├── 3' / c1' / c2' / c3' / c4'        vault c: root secret, never leaves the device
         └── 4' / i'                           switch pool entry i (section 8)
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
  cleared (and set again where the step is hardened).  Four 31-bit words,
  124 bits.  The name alone gives the path, so a seed restores every address
  and vault whose name you remember, with no list.
- Signing and encryption keys sit on **separate hardened branches**.  BIP340
  advises against using one private key across different schemes, and
  separating them costs nothing.

Why the owner branches are non-hardened below `0'` and `1'`, and everything
else is hardened:

- Owner addresses must be computable from the watch-only key, which only
  works for non-hardened steps.  The price is the BIP32 rule that a
  non-hardened child's **private** key plus the parent xpub gives away the
  parent private key.  So no private key under `0'` or `1'` ever leaves the
  device.  The device only ever returns signatures and keys made with them.
- Nobody needs to compute everyday keys, vault secrets or pool entries from a
  public key.  Hardened steps mean you can give one context's everyday keys to
  an agent or a second app without exposing any other context.

Context names: 1 to 64 characters from `a-z 0-9 . _ : / @ -`.  The device
shows the name before using any key under it, so the name is what you approve.


## 4. Who holds what

| Holder | Holds | Can | Cannot |
|---|---|---|---|
| Device | seed (behind PIN) | everything; owner signatures; open vaults; issue everyday generations and deposit keys | — |
| Computer or phone | everyday xprv for wallet w, generation g; watch-only key; deposit keys for its own vaults | log in and sign as the everyday key for any context; make owner addresses; add to its vaults | owner signatures; read vaults; change keys |
| Anything else: a backup service, a server, an agent | a deposit key, the watch-only key, or one context's everyday keys | add to one vault; make addresses; or act for that one context | read; sign anywhere else |

Every export is approved on the device.  The everyday export is the one with
real consequences, and the screen says so.


## 5. An address in use

At sign-up with a site, the computer registers, with no device needed:

- the **everyday key**, which logs in day to day;
- the **owner key**, computed from the watch-only key, which the site stores
  and which alone may replace the everyday key later;
- the next **switch pool hash** (section 8), which the site stores and which
  alone may move the address to post-quantum keys.

That is the hot/cold split Bitcoin users already run, per relationship: the
computer does the daily work, and the device in the drawer is what the site
trusts in the end.

The companion app keeps the list of your contexts so you can see and manage
them.  The list is itself kept in a vault (section 6), so it can be stored
anywhere.  Losing it loses only the overview: any address whose name you
remember comes back from the seed.


## 6. Locking data

### Your own data: hashes and ChaCha20 only

Your own vaults need no public-key encryption at all, because the device
holds every key.  That makes them post-quantum from day one with nothing but
SHA-256 and ChaCha20-Poly1305: a quantum computer at best halves the strength
of a 256-bit symmetric key, leaving 128 bits.

- **Vault root.**  `V = SHA256(tag || tag || k)` with tag
  `authority/v0/vault`, where `k` is the private key at
  `m/P'/w'/3'/c1'/c2'/c3'/c4'`.  Never leaves the device.
- **Deposit key.**  Each app that may add to a vault gets its own stream `j`,
  approved once on the device ("Let this app add to vault:photos?").  Its
  starting key is `d_0 = TH("authority/v0/deposit", V || be32(j))`.
- **Epochs.**  The app moves to the next key every epoch, a day by default:
  `d_(t+1) = TH("authority/v0/next-epoch", d_t)`, and erases `d_t`.
- **Items.**  Item `n` in epoch `t` is encrypted with ChaCha20-Poly1305 (as in
  BIP324) under `K = TH("authority/v0/item-key", d_t || be32(n))`, zero nonce
  (every `K` is used once).  The stream, epoch and item numbers are stored in
  the clear next to the ciphertext.
- **Opening.**  The device recomputes `d_t` from `V` (`t` hashes) and returns
  the item keys `K` for the items you approve, never `V` or `d_t`.  It shows
  the vault name and how many items.

(`TH(tag, x)` is `SHA256(SHA256(tag) || SHA256(tag) || x)`, as in BIP340.)

What this gives:

- An app with a deposit key can add photos, notes or backups and cannot read
  anything from earlier epochs, because the hash only runs forward.  Stolen
  today, it gives up today's items, which it held anyway, and nothing older.
- No other app's stream is touched.
- The device rations reading: one item, or one batch, per approval.

What it does not give: once an item key is released, whoever received it can
keep the plaintext.  The device decides who reads; it cannot make them forget.

### Data for someone else: ECDH, curve only

To lock something for another person, there has to be public-key encryption:
they lock with your public key, you open with the private one.  Here that is
ECDH on secp256k1 to your owner or everyday encryption key, with the same item
key and ChaCha20-Poly1305 construction as above, as in BIP324.

This is the one place the design is **not** post-quantum, and cannot be with
Bitcoin's primitives: nobody knows how to build practical public-key encryption from
hash functions alone, and every post-quantum public-key encryption scheme is
outside what Bitcoin uses.  Whatever is sent this way today could be opened
by a future quantum computer.  See section 11.


## 7. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key leaks | Privacy only: whoever has it can link that wallet's owner addresses. Nobody can sign or read. | Same weakness as a leaked Bitcoin xpub. Use separate wallets for things that must stay apart. |
| Computer (everyday generation g) | The thief can act as your everyday key wherever it is registered, until replaced, and can read the current epoch's deposits. | On the device, issue generation g+1 and sign, with each context's owner key, "the everyday key for this context is now ...". Retire its deposit streams. |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Main seed | Everything under it. | The switch (section 8), if the switch pool comes from the recovery seed. |
| Both seeds | Everything. | None, as with a stolen Bitcoin seed. |


## 8. Quantum

- **Signatures can switch later.**  A forged signature only matters once a
  forger exists, so it is enough that every address can move to a
  post-quantum key the moment it is needed, without registering anew.  This is
  QOP's idea, minus the consensus constraints.
- **Encryption cannot wait,** because data recorded now can be opened later.
  Your own vaults are already post-quantum (section 6); data sent to others
  is not.

### The switch

Everything here is built from SHA-256 alone, the same as QOP's W.

- **Switch pool.**  Each wallet has a pool of one-time keys (WOTS+C as in QOP:
  16 chains, w = 256, 128 bits, 4,080 hashes to make one key), from
  `m/P'/w'/4'/i'`.  The pool comes from the **recovery seed** if you keep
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


## 9. With no network

Every check here is made by one counterparty against what it stored when it
registered you: your owner key and your pool hash.  None of it needs a
shared ledger:

- locking and opening data;
- verifying signatures;
- making addresses, watch-only keys, everyday keys and deposit keys;
- your own machines and agents, whose code checks your keys;
- replacing an everyday key, and the quantum switch.

What this leaves uncovered, stated plainly:

- **A counterparty that never saw your registration** has nothing to check a
  history against, and trusts what it is shown first.
- **Both seeds stolen**: everything is lost, as with a Bitcoin seed.
- **When something was signed**: there are no timestamps.  In particular,
  after a quantum break, a curve signature made before the switch cannot be
  told from a forgery.


## 10. What the device does

The whole device interface, version 0:

| Request | Shows | Returns |
|---|---|---|
| watch-only key for wallet w | "Share watch-only key for wallet w?" | xpubs of `m/P'/w'/0'` and `m/P'/w'/1'` |
| everyday key for wallet w, generation g | warning that the computer can act as you; generation number | xprv of `m/P'/w'/2'/g'` |
| deposit key: wallet, vault, stream j | "Let this app add to <vault>?" | `d_0` for stream j |
| open items: wallet, vault, list of (j, t, n) | vault, number of items | item keys `K` |
| switch pool for wallet w, entries a to b (from the loaded seed) | wallet, range | hashes of the one-time public keys |
| sign as owner: wallet, context, message | context, message (full text, every page) | BIP340 signature, with anti-exfil |
| decrypt for owner: wallet, context, `E` | context | item key from ECDH |
| switch entry i | "Switch this address to post-quantum keys?" | one-time signature and `R_i` |
| sign post-quantum: entry i, position, message | as for owner signatures | one-time signature and Merkle path |

Anti-exfil (Connor's standard, BIP340 part) applies to every owner signature,
so a dishonest device cannot leak the seed through nonces.  The hash-based
signatures are deterministic and leave no such channel.  The text and paging
rules already built for the message cut-down carry over unchanged.

Replacing an everyday key is a signed message with a fixed format, so the
device can show it as "Replace everyday key for <context>" rather than as raw
text.  That format is still to be written.


## 11. Decided and open

Decided: the list at the top.

Open, each with why it is open and the next step:

- **Data for others is curve-only.**  Section 6: no post-quantum public-key
  encryption exists within Bitcoin's primitives.  Options: accept it, as
  Bitcoin's own encrypted transport (BIP324) does; or exchange a symmetric key
  in person (a QR code scanned device to device), which is hash-only and
  post-quantum but needs a meeting.  Next: Connor's call.
- **Purpose number P.**  Provisionally 75698983 (section 3).  Final once the
  project has a name.
- **Shared or separate seed from a Bitcoin wallet.**  The purpose number keeps
  the trees apart either way.  Next: Connor's call; nothing in the design
  depends on it.
- **Replacement message format and how counterparties are told.**  Needed for
  section 7.  Next: write it once the tree is agreed.
- **Recovery seed on the same device or a second one.**  Loading both seeds
  on one device puts both at risk together.  The recovery seed is only needed
  twice: to export the switch pool, and to switch.  Next: decide with the
  companion design.
- **Device speed.**  Next: measure on the ESP32 a pool of 4,096 one-time keys
  and one 1,024-key tree (the one-time keys reuse QOP's code).  Decides the
  pool batch size and the tree height.
- **Epoch length for deposit keys.**  A day by default.  Shorter exposes less
  after a theft; the device does one hash per epoch elapsed when opening, so
  even an hour costs about 9,000 hashes a year.  Next: settle with the
  companion design.
- **Companion app base.**  Surveyed 15 Dec.  Blockstream's app
  (`green_android`, GPL-3.0, Kotlin Multiplatform for Android, iOS and
  desktop) is about 110k lines, and nearly all the logic runs through its
  Bitcoin library (GDK): forking the whole app would mean carrying or ripping
  out roughly 40k lines of Bitcoin code.  Its `jade/` module (about 3.4k
  lines: USB, Bluetooth, CBOR RPC) has no dependency on any of that and can be
  lifted out on its own.  Desktop comes first (Connor, 15 Dec), on our Python
  library; the Kotlin module is for a phone later.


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
- **KERI**: pre-rotation, committing to the digest of the next key.
- **Forward-secure symmetric keys** (Bellare and Yee, 2003): a key that only
  moves forward, so a theft today exposes nothing earlier.  Our deposit keys.
- **BIP324**: Bitcoin's own encrypted transport, the source of our ECDH and
  ChaCha20-Poly1305 choices.
- **QOP** (our own Bitcoin proposal): the one-time key construction, the
  fixed-message trick that removes signing state, and "stateful signing,
  stateless backup".


## 13. What changes in the prototype

- Key derivation moves from the HMAC-separated root with hardened context
  words to the tree above (plain BIP32, purpose P).  Anyone with any BIP32
  implementation can then recover the keys from the seed.
- Signing becomes "sign as owner" under the tree; anti-exfil and the screens
  stay.
- New: export of watch-only, everyday and deposit keys; opening items; the
  switch pool, one-time keys and their trees.
- Removed for good: intents, grants, caveats, verifier, agents, seal chain
  (history in commit `c16bdc61`).
