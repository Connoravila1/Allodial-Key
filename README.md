# Allodial Key

Forked from Jade, Allodial Key brings Bitcoin's way of holding a secret to
online accounts.

The model is simple. A seed is generated on the device and backed up as
words. The device assumes everything around it is compromised, and it shows in
words exactly what it is about to sign. One seed stands behind any number of
keys, each with its own level of privilege. Several seeds can share the job, the
way Bitcoin multisig does it.

Bitcoin uses that model to guard coins. Allodial Key uses it to guard identity
and recovery, the two jobs email does for almost every account today.


## The name

Allodial land is held outright, with no lord above it.

Most accounts today sit under an email provider, and whoever controls the
mailbox can reset everything behind it. An allodial key has nothing above it.
The seed words are the only way back in.

Not affiliated with Blockstream. Don't flash this onto official Jade units.


## Why another key

The pieces all exist. Nobody has put them together yet.

**YubiKey** has strong hardware, but the firmware is closed and can never be
updated. The EUCLEAK flaw found in 2024 was only fixed in keys made after it.
Lose the key and it's back to the site's email recovery.

**Passkeys** are easy, but synced ones live inside an Apple, Google or
password manager account. Getting them back means getting that account back.

**Trezor's FIDO2 support** is open source and restorable from the seed. It's
still FIDO though. The device is needed for every sign-in, and the site's
email recovery stays in place underneath.

**SQRL** is the closest design, with a seed-derived identity per site and a
rescue code. It's software only, and few sites ever picked it up.

**LNURL-auth, BitID, Nostr and SeedKey** come from the Bitcoin world.
LNURL-auth lives mostly in hot wallets. BitID can't replace a leaked key, and
Nostr hasn't settled how to. SeedKey is a browser extension, software only.

Allodial Key combines them. The root is held the way a Bitcoin hardware wallet
holds it, the whole stack is open source, and everyday sign-ins don't need the
device at all.


## How it works

There are two kinds of keys.

**Owner keys** never leave the device. They handle the big actions, like
signing up, changing a contact address or replacing a key. For each one the
device writes the statement itself, shows it in words, and signs it twice.

One signature is BIP340 Schnorr with anti-exfil, so the device can't leak the
seed through it. The other is hash-based, built on SHA-256 alone, so owner
actions don't depend on the elliptic curve holding up.

**Everyday keys** live on the computer and handle sign-ins without the device.
If the computer gets compromised, an attacker can sign in until the keys are
replaced. Replacing them takes one owner action, and the account itself stays
out of reach.

A few other things worth knowing.

- Every site sees a different key, so sites can't link accounts to each other.
  The seed words restore all of them.
- One seed is enough to start. A set of up to 15 works too, with any threshold,
  such as 2 of 3. Then one stolen seed signs nothing and one lost seed can be
  swapped out. All of them sit on one device for now.
- Any seed can be replaced, even a lone one. The device keeps the old seed
  around until every site has heard about the new one, much like an old wallet
  stays around until it's empty.
- Each seed can have its own passphrase.
- Sites store public keys only. A breach leaks nothing anyone could sign in
  with.
- There's no PIN server. The device's PIN works together with a secret held
  on the computer.
- It talks over USB, Bluetooth, or QR codes for an air gap, using Jade's QR
  reader.
- It only uses primitives Bitcoin uses, namely secp256k1, BIP32, BIP39,
  BIP340, SHA-256 and HMAC-SHA512.


## Status

Early. It runs on a LilyGO T-Display, a cheap ESP32 test board with no flash
encryption or secure boot, and on Jade's desktop emulator. It hasn't been
audited and no site supports it yet. It isn't meant to hold anything that
matters.


## More

- [PROJECT.md](docs/PROJECT.md) covers the idea and what's been decided.
- [DESIGN.md](docs/DESIGN.md) covers the key tree and the signatures.
- [PROTOCOL.md](docs/PROTOCOL.md) covers what a site does.
- [THREATS.md](docs/THREATS.md) walks through who can do what.
- [host/README.md](host/README.md) covers the host library, tools and tests.
- [BUILDING.md](docs/BUILDING.md) covers building, flashing and the emulator.


## License

Same as Jade. The collection is GPL v3 ([COPYING](COPYING)), and individual
components can be used under their own licenses. Blockstream's original files
are MIT ([LICENSE](LICENSE)).
