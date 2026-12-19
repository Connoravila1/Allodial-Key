# Key tree design

How one seed phrase turns into every key a person uses, who holds which
part, and what still works when a part is lost.  Everything described is
built (branches `key-tree` and `review-fixes`).

Decided (Connor, 15 Dec 2026):

- secp256k1 and BIP32, BIP39 seeds;
- **only primitives Bitcoin itself uses**: secp256k1 (BIP32, BIP340),
  SHA-256, HMAC-SHA512, PBKDF2 for BIP39.  Post-quantum means hash-based;
- post-quantum from the start: every owner signature is also a hash-based
  signature of our own, on SHA-256 alone, and recognizers require both
  (section 8);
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
stays unreachable, survives a leak, has a hash-based answer to a quantum
forger, contains no Bitcoin, and offers a plain interface any application
could build on.

What can be built on it follows from the design, as it did for Bitcoin.
Uses are not part of this document.


## 2. Words

The Bitcoin names are kept for now, for clarity; better names are an open
question (section 9).

| Bitcoin | Here | Meaning |
|---|---|---|
| seed | **seed** | 12 or 24 BIP39 words. The only backup. |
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
         └── 2'                            owner hash-based keys (section 8)
              └── c0' / c1' / c2' / c3'    hash-based owner key for context c (hardened)
```

- **P'**: a purpose number of our own, so the tree never meets a Bitcoin
  wallet's even on a shared seed.  There is no registry, only BIP-43's
  convention that the purpose equals a BIP number.  **P = 75698983**,
  "KEYS" in ASCII decimal, the same trick as BIP85's 83696968 ("SEED").
  Final (17 December 2026).
- **w'**: wallets from 0 to 2^31-1.  Hardened, so nothing in one wallet says
  anything about another.
- **c0..c3** come from the context name: `h = TH("authority/v0/context",
  context)`, `ci = be32(h[4i..4i+3]) & 0x7fffffff` (hardened where marked).
  `TH` is BIP340's tagged hash.  The name alone gives the path, so a seed
  restores every address whose name you remember, with no list.
- Every key signs as an untweaked x-only BIP340 key.
- **With several seeds** (section 6), each seed derives this same tree, and
  an account holds the owner keys of all of them.  The everyday key for a
  context and generation is made from every seed's everyday key there, `k1`
  to `kn`: the integer `TH("authority/v0/everyday-multi", k1 || ... || kn)`
  modulo the curve order (refused if zero), so a thief needs every seed to
  sign in.  The holder's software is given every everyday branch and combines
  them.  With one seed the everyday key is `k1`, as before.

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
| Device | one seed or several (behind one PIN) | everything; owner signatures (curve and hash-based); issue everyday branches; replace everyday keys | — |
| Computer | the watch-only key; an everyday branch, if given one | make owner keys for any context; sign day to day as the everyday key | owner signatures; replace keys |
| Anything else | the watch-only key, or one context's everyday key | recognise your owner keys; or act for that one context | sign anywhere else |

Every export is approved on the device.  The everyday export is the one with
real consequences, and the screen says so.


## 5. An address in use

At sign-up with anything that will check your signatures, the computer
registers:

- the **everyday key**, which signs day to day;
- the **owner key pair**, which the other side stores and which alone may
  replace the everyday key later: the curve key, computed from the
  watch-only key, and the hash-based key, which only the device can give
  (once per address, on approval), since hash-based keys have no public
  derivation.

That is the hot/cold split Bitcoin users already run, per relationship: the
computer does the daily work, and the device in the drawer is what the other
side trusts in the end.


## 6. When something is lost

| Lost or stolen | Effect | Recovery |
|---|---|---|
| Watch-only key | Privacy only: whoever has it can link that wallet's owner keys. Nobody can sign. | Same weakness as a leaked Bitcoin xpub. Separate wallets for things that must stay apart. |
| Computer (everyday generation g) | The thief can sign as your everyday key until it is replaced. | The device signs, with each context's owner key, "the everyday key for this context is now the one from generation g+1" (`authority_replace`). |
| Device | Nothing, if the PIN holds. | New device, same seed. |
| Seed (one-seed setup) | Everything. | None, as with a stolen Bitcoin seed. |
| One seed of a 2-of-3 set | Nothing alone. | The other two swap it out; see below. |

The replacement: `TH("authority/v0/replace", len(context) || context ||
be32(g) || new everyday key)`, signed by the owner key.  The device derives
the new everyday key itself, so a host cannot slip in a key of its own.

### Every Bitcoin arrangement

Bitcoin has no fix once a lone seed leaks: whoever moves the coins first
keeps them.  What it has instead is a set of arrangements that make one
leaked or lost secret not enough, and people pick the one that suits them.
All of them carry over, and which one is the holder's choice.  The protocol's
general form is a key set of `n` seeds, 1 to 15, with a threshold `m`
(PROTOCOL.md section 2).

| Bitcoin | Here | State |
|---|---|---|
| One seed | 1 of 1 | built |
| One seed plus a BIP39 passphrase | the same, the passphrase part of the seed | built, for each seed of a set too |
| SLIP-39 shares, Seed XOR | backup formats for any one seed; the recognizer cannot tell | planned, device only |
| Multisig, m of n, up to 15 | the key set's threshold | built, with all the seeds on one device |
| Each key on its own device | several devices sign one statement, the computer collecting signatures | planned, needs registration (below) |
| Collaborative custody (a company or a friend holds one key) | one slot held by them | follows from several devices; a choice, never required (the rule at the top of this document) |
| Timelocked recovery (Liana), decaying multisig, inheritance | recovery keys that count once the account has gone a set time with no owner action | planned, sketched below |
| Vaults (BIP345, proposed, not active) | key changes wait a set time and can be cancelled | planned, sketched below |

Two papers and a third seed held only by the device is also built, though
Bitcoin does not usually do it: the device makes the third seed and never
shows it.  A lost device leaves the two papers, which restore onto a new
device, make a fresh third seed and swap it in everywhere.  Losing the device
and a paper together leaves one seed, and owner actions are over.  Bitcoin
avoids keys without a backup; here the third is replaceable as long as two
papers survive.  The device refuses any set whose written-down seeds could not
reach the threshold without it.

**What a key set does.**  At sign-up the recognizer stores one owner key
pair per seed, curve and hash-based, and the threshold.  Every owner action
carries signatures from that many different slots.  Sign-in is unchanged; it
is the everyday key's job, and the everyday key is made from all the seeds
together (section 3), so a thief needs every seed to sign in.  With 2 of 3, a
stolen seed signs nothing alone, so there is no window in which the thief can
act, and a lost seed costs nothing.  Swapping a seed is an ordinary owner
action ("the keys from this seed are now these"), done at every recognizer
one by one from the computer's list.  One seed stays possible and behaves
like single-key Bitcoin, including the race.

**Several devices.**  Rule 3 of the protocol has the device compose any
statement that names a key from keys it derives.  With keys on other devices,
or handed to another person, it cannot.  Bitcoin's answer is multisig
registration: each device is shown the other keys once, as short
fingerprints, and the person compares them across the screens; from then on
the device signs only for key sets it has registered.  The same here.

**Timelocked recovery.**  An account may add a recovery set: its own keys,
threshold and a delay in days.  Its signatures count only once the
recognizer's own record shows no owner action by the main set for that long,
by the recognizer's own clock (Bitcoin uses block time; each recognizer here
keeps its own).  A "still here" owner statement resets the clock, as moving
coins resets a Bitcoin timelock.  Everyday sign-ins do not reset it, or a
stolen everyday key could hold recovery off forever.

**Delayed key changes.**  An account may ask that swaps wait a set number of
days before they count, with notice to the contact address, and that a
named set can cancel them in that time, as a vault's recovery key can.

What it does not change.  A device that holds several seeds behind one PIN
gives them all up if it is broken open; one seed per device answers that.
Papers kept together are one seed.

Cost.  Each extra signer adds a dual signature, about 9.5 KB of hash-based
signature and the device time to make it, and sign-up makes one hash-based
key per seed.  On the LilyGO over USB, in the self-approving test build and
with its short pause on every screen (18 December 2026, one run each):

| Set | Sign-up | Owner action |
|---|---|---|
| one seed | 4.7 s | 3.5 s |
| 2 of 2 | 8.3 s | 6.4 s |
| 2 of 3 | 8.8 s | 6.5 s |
| 3 of 5 | 12.5 s | 9.1 s |
| 8 of 15 | 31.0 s | 22.5 s |

**Replacing a seed on the device** works as moving to a new Bitcoin wallet
does: the old one is kept until it is empty.  The new seed takes the slot and
the old one stays beside it, marked old, until its holder removes it on the
device.  An owner action may be signed by the old seed of a slot in place of
the new one, for recognizers that have not had the swap yet, and the screen
says so.  That is what lets a lone seed, or a set where every seed must sign,
be replaced at all: the old seed signs its own swap.  The device knows nothing
of which recognizers have had the swap; the computer's list does.

- A slot holds at most one old seed.  Replacing the same slot again needs the
  old one removed first; other slots are free to change meanwhile.
- The old seed signs owner actions and nothing else.  Sign-ups and everyday
  keys come from the current seeds only.
- Removing it asks for confirmation and says what is at stake: a recognizer
  that still needs it is out of reach for good.
- The old words on paper are worth keeping until then too.  A device lost half
  way is rebuilt by restoring the old set and replacing again, choosing to
  enter the new seed's words.

The worst case, 15 seeds and 15 old ones, fits the LilyGO's 16 KB of storage
and took a dozen rewrites in a row (18 December 2026).

**A passphrase for each seed**, as Bitcoin allows for each key of a multisig.
At setup, restore and replacement each seed that has words can have none, one
the device asks for at every unlock and never stores, or one that stays on the
device.  Asking every time protects both the paper and a device broken open;
keeping it protects only the paper.  As in BIP39 any passphrase
gives some valid seed, so a mistyped one is not reported: its keys match
nothing, which the computer notices before anything is signed.  An old seed
keeps the arrangement it had.

Considered and set aside: committing at sign-up to a fingerprint of the next
owner key (pre-rotation, as in KERI).  It leaves the thief a window, and a
public form of the next key cannot include the hash-based key, since
hash-based keys have no public derivation.


## 7. What the device does

| Request | Shows | Returns |
|---|---|---|
| `authority_get_keyset {}` | nothing; it needs an unlocked device and uses no key | number of seeds, threshold, which are on the device only, which slots have an old seed |
| `authority_get_watchonly {wallet, slot}` | "Share the watch-only key of wallet #w?" | chain code and public key of `m/P'/w'/0'` from that seed |
| `authority_get_everyday {wallet, generation}` | "Give this computer the everyday key...", "It can sign as you until the key is replaced." | chain code and private key of `m/P'/w'/1'/g'`, one for each seed |
| `authority_get_pubkey {wallet, context, slot, old}` | the context, and "old seed" if it is one | that seed's owner key pair |
| `authority_sign {wallet, context, message, ae_host_commitment}` | context, full message on as many pages as needed, ID | commitments, then both signatures |
| `authority_replace {wallet, context, generation, ae_host_commitment}` | context, generation, ID | new everyday key, commitments, then both signatures |
| `authority_signup {wallet, context, generation, challenge, ae_host_commitment}` | "Create an account at" the context, "Everyday key generation #g", the challenge, ID | every seed's owner key pair, the threshold, the key set, the everyday key, commitments, then the signatures |
| `authority_chain {wallet, context, generation, series, length, ae_host_commitment}` | "Register a sign-in chain at" the context, series, length, generation, ID | the anchor it computed, commitments, then both signatures |
| `authority_contact {wallet, context, address, sequence, ae_host_commitment}` | "Set contact address at" the context, the address, "Sequence #n" (or "Remove contact address"), ID | commitments, then both signatures |
| `authority_swap {wallet, context, slot, sequence, ae_host_commitment}` | "Replace seed #i at" the context, "Sequence #n", ID | the new owner key pair, commitments, then both signatures |

With several seeds, each request that signs also takes `signers`, the slots
that sign: exactly as many as the threshold, the first ones if left out.  The
screen says how many of how many sign and which.  `old` lists the signers
whose old seed is to sign, shown as "old"; a sign-up takes none.  Each signer makes both
signatures and has its own anti-exfil exchange, so the request carries a list
of commitments and `authority_signature` a list of entropies.  With one signer
the messages are as in the table.

- Messages: 1 to 512 printable ASCII characters, no space at either end, no
  two together; signed hash `TH("authority/v0/message", len(context) ||
  context || message)`.
- **The device builds the statements that name keys.**  A sign-up statement
  names the account's key set and everyday key, a swap names the new seed's
  owner key pair, and a chain statement names an anchor.  `authority_signup`,
  `authority_swap` and `authority_chain` derive those themselves (the everyday
  key for the generation and context, the owner keys, the chain from the everyday key as docs/PROTOCOL.md section 6 gives it),
  compose the statement the recognizer expects and sign it; `authority_contact`
  composes the contact statement from an address and a number.  The host
  cannot put a key of its own in any of them.  `authority_sign` refuses any
  message that begins with `sign up `, `sign in `, `contact `, `chain ` or `swap ` (or
  is one of those words), which closes the free-text way round.  The host
  rebuilds each statement from what the device reports and checks it hashes to
  what was signed.
- **Counters stay low.**  The device signs no generation above 1023 (also for
  `authority_get_everyday` and `authority_replace`) and no sequence or series
  above 2^20, so none can be pushed to a ceiling.  It shows each in words
  ("generation #g", "Sequence #n", "Series #s").  A chain is at most 10,000
  steps; on the LilyGO the longest adds about a third of a second to the
  request.
- The device chooses every line break and never breaks next to a space, so
  every space is visible; text it cannot show that way is refused.
- Anti-exfil (Connor's standard, BIP340 part) on every owner signature, so a
  dishonest device cannot leak the seed through nonces.  The hash-based
  signature gets the same protection (section 8).
- An owner signature is an exchange: the request, then
  `authority_signature {ae_host_entropy}`, which returns the BIP340
  signature and the number of parts of the hash-based one, then
  `authority_hash_signature {part}` for each part in order (2 KB each, since
  a reply is at most 3 KB).
- **An exchange belongs to the source that began it.**  The signature
  exchange (`authority_signature`, `authority_hash_signature`) and the holder
  exchange (`authority_holder`, in unlock and in adding a holder) wait for the
  next message from the source that sent the request.  A message from another
  source (the camera while USB has the exchange, say) is answered with an error
  and the exchange goes on: it is not ended, and no PIN attempt is counted.
- Adding a holder asks for the PIN again, and counts it as an unlock does: an
  attempt is used before the check and restored if the PIN is right, and the
  last wrong one erases the device.
- `wallet` is optional (default 0).  Malformed input is refused, never
  crashes the device.

### The air-gap QR transport

A third way to carry the same CBOR messages, for a device that has a camera
(T-Display S3 Pro with the camera, and the emulator built with `--camera`):
no cable and no radio.  Choose "Air gap (QR)" on the device's home screen.

- **One UR type, `authority-rpc`.**  Its payload is one CBOR message, byte
  for byte what would go over serial.  Long messages are an animated
  sequence of codes (BC-UR fountain codes, as Jade's PSBTs were).
- **Both directions.**  The computer shows its request to the device's
  camera.  The device runs it through the normal handlers and shows the reply,
  or its own request (`holder_get`, `holder_store`), as an animated code on
  its screen.  When the computer has read the code the person presses the
  device's top-left button and the device is back to scanning.  The top-left
  button on the scan screen leaves the loop.
- **What it will run.**  `get_version_info`, `auth_user`, every `authority_*`
  message (the holder answers, the add, remove and list holder requests and
  the key and signature requests), and `cancel`.  Anything else is refused,
  every `debug_*` method included, and so are `logout`, `add_entropy` and
  `set_epoch`.  A payload that is not exactly one complete request is not
  passed on at all.
- **Nothing changes on the device.**  Every confirmation screen is as on
  USB and Bluetooth; the PIN is typed on the device; unlock is `auth_user`
  and the holder exchange, with the same rules for wrong secrets (refused
  before they cost an attempt) and wrong PINs.  A keychain unlocked over QR
  works for the QR transport only, and is locked again when the person leaves
  the loop.
- **The whole hash signature in one reply.**  Fetching it in 2 KB parts would
  be five more codes shown and scanned.  When `authority_signature` comes in
  over QR its reply also carries the whole 9,536-byte `hash_signature`
  (next to `signature` and `hash_signature_parts`), about 9.7 KB, shown as
  about a hundred codes.  Over USB and Bluetooth the reply is unchanged.
  The host checks it exactly as it checks the parts.
- **Round trips.**  One is a request code scanned by the device and the
  reply code shown back, with a press of the device's top-left button once
  the computer has read it.

  | Owner action | Round trips | Over USB |
  |---|---|---|
  | Unlock | 2: `auth_user` (reply `holder_get`), then `authority_holder` | 2 messages |
  | Sign-up statement, contact change, chain | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Replace | 2: the request, then `authority_signature` | 2 + 5 parts |
  | Watch-only key, owner keys, everyday key | 1 | 1 |

  The second round trip of a signature has the long reply: about 9.7 KB, in
  about a hundred codes at 134 bytes each.  The emulator, which shows them
  fast, takes about 12 s; on the device's screen at the normal rate
  (about 0.45 s a code) a full pass takes about 45 s, and the computer may
  need more than one pass.
- **Not covered.**  The holder app's own screen and webcam capture.  A half-read request (the computer
  stopped showing it part way) is dropped by leaving the loop and entering it again: the scanner keeps waiting
  for the rest of the message it started.
- **A note on `authority_get_everyday`.**  It returns the everyday private key, which over this transport is shown
  on the device's screen as a code, as over a cable it crosses the cable.


## 8. Quantum

A forged signature only matters once a forger exists.  What a forger must
never get is the owner's power, because the owner key decides which everyday
key counts: forge one owner signature and the address is taken over.  So the
owner signs everything twice from the start, once with BIP340 and once with
a hash-based signature, and a recognizer stores both owner keys at sign-up
and requires both signatures.  Everyday signatures stay curve-only: they are
the fast, convenient part, and they are replaceable.

When the curve is in doubt, each recognizer stops trusting curve signatures
on its own date, by its own decision.  Nothing is sent, nothing re-registered:
the hash-based half of every owner signature it has checked since sign-up
still stands.  The device and the seed do nothing different.

### The signature

Stateless, hash-based, on SHA-256 alone: the structure of SPHINCS+
(Bernstein et al., 2019), with our own parameters and our own tweakable hash,
not NIST's standard version of it.  Stateless means the device remembers
nothing between signatures, so there is no switch message, no pool of
one-time keys, no counter to lose, and a device restored from the seed signs
exactly as before.

| | |
|---|---|
| Key | `m/P'/w'/2'/c0'/c1'/c2'/c3'` (hardened); its 32-byte private key seeds the scheme |
| Hypertree | height 21, 7 layers of 8-leaf trees |
| Few-time layer | 36 trees of 64 leaves |
| One-time chains | w = 8, 46 chains |
| Hash | `SHA256(pk_seed, tag, address, input)`, first 16 bytes (128-bit outputs) |
| Public key | 32 bytes |
| Signature | 9,536 bytes |
| Lifetime | parameters chosen for at most 2^20 signatures per key, a million owner actions per address |

The parameters minimize what the person waits for: signing plus sending
over a 115,200-baud serial link, the slowest part of the device.  Measured
on the LilyGO T-Display (ESP32 at 240 MHz):

| Step | Time |
|---|---|
| Both signatures, on the device's two cores | 0.79 s |
| Sending the 9,536 bytes | 1.05 s |
| From the host's entropy to the last byte | 1.85 s |

Checking a signature takes about 1,500 hashes, instant on a computer.

**Anti-exfil.**  The scheme has one free value, its 16-byte randomizer, and a
dishonest device could hide seed bits in it.  So the randomizer is fixed by
both sides: with its commitment the device sends `rdev`, derived from its
key, the host's commitment and the message; after the host reveals its
entropy, the randomizer is `TH(rdev || host entropy)`.  Neither side can
steer it, and everything else in the signature follows from the key, the
randomizer and the message, so the host checks every byte before passing the
signature on.

**What it does not cover.**  A stolen seed, as in Bitcoin (section 6).


## 9. Open

Each with why it is open and the next step:

- **Names.**  "Wallet" and "address" are Bitcoin's words and fit this project
  only loosely (Connor, 15 Dec).  Kept for clarity until better ones come.
- **Shared or separate seed from a Bitcoin wallet.**  The purpose number keeps
  the trees apart either way.  Connor's call; nothing depends on it.
- **Everyday signing once the curve is cut off.**  Until then everyday keys
  are curve-only by design.  After a recognizer's cutoff, only owner
  signatures count for it.  Next step: decide whether everyday keys get a
  hash-based form, once real use shows how often they sign.
- **Companion app.**  Desktop first, on the Python library (`host/`).
  Blockstream's app (`green_android`, GPL-3.0) runs nearly everything through
  its Bitcoin library; only its `jade/` module (about 3.4k lines: USB,
  Bluetooth, CBOR RPC) is worth lifting, for a phone later.
- **A hang seen once on the LilyGO.**  On 18 December 2026 one run of the
  device tests over USB serial had three groups (2 of 3, 3 of 5, and 2 of 3
  with old seeds) fail and then wait for replies that never came.  The same
  firmware then passed each of those groups at least four more times, and
  after a wipe the full set, with the serial line recorded in all but one of
  these runs.  The hang did not come back.  A
  reply lost on the serial line fits the timing, but the failed run kept no
  recording, so the firmware is not ruled out.  Next step: record the serial
  line on every board run until it is caught; no real seed on a board before
  it is explained.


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
- **QOP** (our own Bitcoin proposal): a hash-based key beside the Schnorr
  key, so that a quantum forger gets nothing, from the start.
- **SPHINCS+** (Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld,
  Schwabe, CCS 2019): the stateless hash-based construction our signature
  follows.
