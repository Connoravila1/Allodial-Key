# The project

What this is, why it matters, what is decided, and what comes next.  The key
tree and the signatures as built are in [DESIGN.md](DESIGN.md).  The project
has no name yet.


## 1. The idea

Bitcoin, as the biggest target there is, produced the strongest model we know
for an ordinary person to hold a secret: a seed you generate yourself and back
up as words, kept on a device that assumes everything around it is
compromised, one seed serving any number of uses at different levels of
privilege.  Today that model protects coins.  This project makes it general:
a Bitcoin-grade root that anything can be anchored to.

In Bitcoin the keys are the wallet.  Here the keys are you: to every party
that has recorded them, whoever can sign with them is you, and nobody else
can be.  There is no account behind the keys for anyone to reset, suspend or
take over.


## 2. The problem it answers

Email is the root of nearly every online account.  It does three jobs:

1. **Identifier.**  You sign up with it.
2. **Recovery.**  "Forgot password" goes there, so whoever controls the
   mailbox controls every account behind it.  Most account takeovers go
   through recovery (SIM swaps, support desks talked into a reset), not
   through a broken password.
3. **Contact.**  Receipts, notices, messages.

The keys replace the first two.  The key is the identifier, and there is no
recovery path to capture: the seed words are the recovery, and only you hold
them.  Email goes back to being a mailbox, the third job only: a setting each
site keeps, changed with a signature like anything else.  Losing a mailbox,
or being banned from one, then loses a mailbox, not every account.

What the keys guarantee: nobody else can be you at a site, not the site, not
a thief, not a company.  What they cannot guarantee: that a site keeps
dealing with you.  It can drop you, as any service can refuse a customer
today.  No third party can cut you off from every site at once, because
nothing sits underneath them all.


## 3. Decided

From conversations with Connor, 15 December 2026.

- **Only primitives Bitcoin uses.**  "If it's good enough for Bitcoin, it's
  good enough for me."  secp256k1 (BIP32, BIP340), SHA-256, HMAC-SHA512, the
  BIP39 seed; whatever else Bitcoin uses passes too.  No P-256: its
  unexplained NSA seeds are reason enough, whatever their recent explanation.
- **No reset.**  The key is the thing.  Stronger holder setups (2-of-3 and
  the like) come later.
- **Nobody runs anything for anyone else.**  Each recognizer (a site, a
  program, a person checking your signatures) verifies for itself from its
  own record.  No registry, relay or shared log; no network, no chain, no
  tokens.  Nothing here is scarce, so nothing needs global agreement: "this
  signature came from this key" is true everywhere for everyone.
- **No secrets at the recognizer.**  A recognizer stores public keys only.
  Stealing its database yields nothing that can sign or log in as anyone.
- **Owner signatures do not rest on the curve.**  Every owner signature is
  also a stateless hash-based signature on SHA-256 alone; recognizers require
  both, and each stops trusting the curve on its own date (DESIGN.md
  section 8).  Everyday keys stay curve-only for now (section 6 here).
- **Signing only** in the foundation.
- **No secure element, no PIN server.**  The device's PIN works together with
  a key held by your own computer (section 5), not a company's server.
- **Built for this use, not bent around existing sites.**  Working with sites
  that do not adopt the protocol is a side door (section 7).
- **The device is needed once per address at sign-up,** to hand over the
  hash-based owner key, which has no public derivation.  Hot and throwaway
  use need no device: the everyday branch, or a seed kept in software.
- Desktop first; Bluetooth restored alongside USB.


## 4. Built

Branch `key-tree`, tested on the LilyGO T-Display (ESP32), the libjade
emulator and QEMU.

- The key tree: wallets, owner keys, the watch-only key, everyday branches,
  replacing a leaked everyday key (DESIGN.md sections 3 to 7).
- Owner signatures in both forms: BIP340 with anti-exfil, and the 9,536-byte
  hash-based signature, whose randomness both sides fix so the device cannot
  leak through it.  On the LilyGO: 1.85 s over USB, 1.55 s over Bluetooth,
  from the host's entropy to the last byte.
- Bluetooth LE, with a host client of our own (no outside packages).
- Unlocking with holders instead of a PIN server (section 5).
- The recognizer protocol (PROTOCOL.md), a reference recognizer, and holders
  in software and on the device.
- The browser flow: a reference site with "Sign in with your key" and the
  holder's local app, tried in Chrome with the LilyGO signing.  The same flow
  is on a local branch of the Avila Labs accounts server, as a second way
  into an existing account; not deployed.
- Fuzz harnesses for the host code, the verifiers (C and Python checked
  against each other) and the device's own messages.
- A command-line tool that walks all of it.


## 5. Unlocking the device (built)

"Unlocking" means the device loads the seed into its memory so it can sign;
it unlocks nothing outside the device.  The seed is stored locked by two
things: the PIN, and a long random key held by your computer (later also a
phone).  That is Jade's PIN server design with the server replaced by
something you own.

- Device stolen: a locked seed, and the key needed to try PINs is elsewhere.
- Computer stolen: half a key, no seed.
- Both stolen: the PIN is the last line; a longer PIN raises it.
- Computer lost: restore the device from the seed words.

Built: the device makes the secret (32 random bytes) and an id when the PIN is
set, hands both to the computer, and records the id and a tag of the secret
only after the computer confirms it saved them; at unlock it names the id and
gets the secret back, refuses a wrong one before any PIN attempt is counted,
and derives the key that opens the seed from the PIN and the secret together.

Up to four holders.  The seed is stored under a random wallet key, and each
holder has its own copy of that key, locked by the PIN and that holder's
secret, so a computer and a phone can each unlock it.  One PIN attempt
counter is shared.  Adding a holder needs an unlocked device and the PIN
entered again on it; removing one (never the last) makes a lost phone
useless against the device without touching any key.  Changing the PIN
keeps only the holder in use, since the device cannot re-lock the others'
copies without their secrets; it warns first.  The phone app is not built.  Requiring
two holders at once is possible later.  Nothing here changes the key tree or
anything a recognizer sees.


## 6. The protocol (built: [PROTOCOL.md](PROTOCOL.md))

What a recognizer does, independent of any transport; a reference
recognizer and holders are in `host/`:

- **Sign-up:** a challenge; the device's two owner signatures; the
  recognizer stores the owner key pair and the everyday key.  That is the
  whole account creation, with no email.
- **Sign-in:** a challenge signed by the everyday key.
- **Replace:** a new everyday key, signed by the owner pair.
- **Contact address:** optional, a setting changed by signature.
- **Curve cutoff:** the recognizer's own date after which curve-only
  signatures stop counting.
- **Everyday keys after the cutoff.**  A hash-based everyday tier.  The
  lightest candidate is Lamport's hash-chain login (1981): the recognizer
  stores the end of a chain of hashes, each login reveals the previous link,
  so a stolen record holds only used values and a replay fails.  SHA-256
  only; the counter is kept by the recognizer.

Possible carriers: our own messages, or the passkey standard with secp256k1
(ES256K) at sites that accept it.


## 7. Existing sites (later)

For sites that will not adopt the protocol, the device can derive per-site
secrets from the seed with hashing alone: passwords by BIP85 (a Bitcoin
standard), and authenticator-code secrets (HMAC-SHA1; Bitcoin's script has
SHA-1).  Restorable from the words, no curve involved.  A seed-derived
password is 256 random bits and sites keep only its hash, so a leaked
database cannot be reversed; an authenticator secret leaks usable, but alone
it does not get in.  Phishing remains; the device shows the site's name
before releasing anything.  A possible separate tool later, not part of
the project's claim.  Not done: addresses derived from the seed at a mail
domain; that would make email the recovery root again.


## 7a. Why a site would add it

Not fewer bots: keys are free, like Bitcoin addresses, and a bot can hold a
seed in software.  The reasons are costs sites carry today:

- **Nothing worth stealing.**  The recognizer stores public data only.  A
  breach leaks nothing anyone can sign in with: no password hashes to crack,
  no credentials to report.
- **No account takeover.**  Much of the abuse sites fight is not fake
  accounts but real ones taken over with leaked or reused passwords.  There
  is no password to leak, reuse or phish, and the holder checks the site's
  name before it signs, so a lookalike site gets nothing.
- **No takeover through recovery.**  Today whoever gets into the email
  account or the phone number can reset the account.  Here recovery is the
  owner key.
- **Less support:** no forgotten passwords, reset mails or locked-out users.
- **Nobody in the middle.**  No identity provider sees the site's users or
  can cut them off.
- **Less personal data held:** email is optional.
- **Owner actions are already post-quantum** (hash-based).


## 8. Open

- **The name.**  Not yet.
- **The everyday tier's hash-based form** (section 6): before it is needed,
  not after.  Prompted by December 2026's unconfirmed reports of classical
  weaknesses in 256-bit elliptic curves.
- **Shared records.**  Bitcoin's coins exist whatever any one party does,
  because the record is shared.  Standing here exists in each recognizer's
  own record.  A shared, self-verified record would change that and is
  allowed by the rules, but it is close to building a chain; only if a real
  need appears.
- **Encryption.**  Data locked to your keys is the closest thing to "the
  keys are the wallet" without any record at all.  Outside the foundation
  for now.
- **Fake accounts.**  How a site weighs accounts is its own policy; the
  protocol does not promise one key per person and sites should not count
  keys as people.  Research (15 Dec): email checks cost bots under a cent
  per account (Thomas et al., USENIX Security 2013), personhood tests get
  rented (Idena), social-graph defenses failed on real networks (Alvisi et
  al., IEEE S&P 2013).  No global "real or not" answer exists without an
  authority or a shared clock; trust measured from one viewer's standpoint
  can resist fakes (Cheng and Friedman 2005) if the links fakes need cost
  them something real.  What such a link could be, without people vouching
  for each other, is unsolved.
- **Handing over an account,** and **signing in from a borrowed computer.**
- **Phone.**  A holder for unlocking and a Bluetooth companion; desktop
  first.


## 9. Testing

Almost everything here can be tested without the device.  The host library
derives the whole tree from a seed, so software "hot" test seeds, public and
written in the open, stand in for the device while the protocol is shaped.
They are for testing only and never hold anything real.  The device comes in
for the end-to-end runs: same tree, same signatures, byte for byte.
