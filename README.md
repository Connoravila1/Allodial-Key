# Allodial Key

Forked from Jade, Allodial Key takes the model Bitcoin settled on for holding
a secret and points it at your online accounts.  You generate a seed yourself
and back it up as words.  A signing device assumes everything around it is
compromised, and shows you in words what it is about to sign.  One seed stands
behind any number of keys, each with its own level of privilege.  In Bitcoin
that model guards coins.  Here it guards what your email guards today: who you
are to every site, and who gets back in when something goes wrong.

Allodial land is land held outright, owing nothing to any lord above it.
Today almost every account you have sits under your email provider: whoever
controls the mailbox can reset everything behind it.  An allodial key has
nothing above it.  The seed words are the only recovery, and you are the only
one who holds them.

* Not affiliated with Blockstream.  Do not build or flash this firmware onto
  official Jade units.


## Why another key

The pieces exist.  Nobody has put them together:

- **YubiKey and other security keys.**  Strong hardware, but closed firmware
  that can never be updated: the EUCLEAK flaw found in 2024 was fixed only in
  keys made after it.  Lose the key and you fall back on the site's recovery,
  which is usually your email.
- **Passkeys.**  Easy to use, but synced passkeys live inside an Apple, Google
  or password-manager account, and getting them back means getting that
  account back.
- **Trezor's FIDO2 support.**  Open source and restorable from the seed, but
  it is still FIDO: the device for every sign-in, and the site's email
  recovery left in place underneath.
- **SQRL.**  The closest design: a seed-derived identity for each site, with
  a rescue code.  Software only, with no hardware signer, and few sites ever
  took it up.
- **LNURL-auth, BitID, Nostr, SeedKey.**  Keys from the Bitcoin world that
  sign you in.  LNURL-auth lives mostly in hot wallets.  BitID has no way to
  replace a leaked key, and Nostr has no settled one.  SeedKey is a browser
  extension, software only.

Allodial Key puts them together: the root held the way a Bitcoin hardware
wallet holds it, open source from the firmware to the host tools, and
everyday sign-ins that don't need the device at all.


## How it works

- **Owner keys never leave the device.**  Signing up, changing your contact
  address, replacing a key: each is an owner action.  The device writes the
  statement from its own keys, shows it in words, and signs it twice.  The
  first signature is BIP340 Schnorr with anti-exfil, so the device cannot leak
  the seed through its signatures.  The second is hash-based, on SHA-256
  alone, so owner actions do not rest on the elliptic curve.
- **Everyday keys live on your computer.**  The computer signs you in without
  the device.  If the computer is compromised, a thief can sign in until you
  replace its keys, which takes one owner action, but cannot take over the
  account.
- **Every site sees a different key.**  Sites cannot link you to each other,
  and the seed words restore every one of them.
- **Sites store public keys only.**  A breached site leaks nothing anyone can
  sign in with.
- **No PIN server.**  The device's PIN works together with a secret held by
  your own computer, not a company's server.
- **USB, Bluetooth, or QR codes.**  The air-gap mode uses Jade's QR code
  reader.
- **Only primitives Bitcoin uses.**  secp256k1, BIP32, BIP39, BIP340,
  SHA-256, HMAC-SHA512.


## Status

Early.  It runs on a LilyGO T-Display, a cheap ESP32 test board without flash
encryption or secure boot, and on Jade's desktop emulator.  It has not been
audited, and no site supports it yet.  Don't use it to hold anything that
matters.


## Read more

- [docs/PROJECT.md](docs/PROJECT.md): the idea, and what is decided
- [docs/DESIGN.md](docs/DESIGN.md): the key tree and the signatures
- [docs/PROTOCOL.md](docs/PROTOCOL.md): what a site does
- [docs/THREATS.md](docs/THREATS.md): who can do what, case by case
- [host/README.md](host/README.md): the host library, tools and tests
- [docs/BUILDING.md](docs/BUILDING.md): building, flashing and the emulator


## License

As with Jade, the collection is under the GPL v3 ([COPYING](COPYING)), and
individual components can be used under their own licenses.  Blockstream's
original files are MIT ([LICENSE](LICENSE)).
