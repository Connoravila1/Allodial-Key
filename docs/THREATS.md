# Who can do what: a walk-through

Checked against the code on branch `key-tree` (16 Dec), then against an
independent review of the same code; the fixes are in 0dea3d7e and 3f1932a2.  The bar is a Bitcoin
hardware wallet's, measured on the signer: the computer may be hostile, and
still it must not get the owner key, nor an owner signature on anything the
holder did not see and approve on the signer's own screen.  The everyday key
on a computer or phone is hot by design and is not held to that bar; what is
held to it is that losing the everyday key never reaches the owner, and that
the owner can always cut a lost everyday key off.

Each line: what the attacker gets, and whether the signer's bar holds.


## 1. Someone steals the laptop

- Gets: the watch-only key, a plain file, which gives the public keys for
  every site.  The everyday key and the holder secret (half of what unlocks
  the signer) are in the OS login keyring (`--store keyring`, the default;
  `host/authority/secret_store.py`), which is encrypted with the login
  password.  With the laptop off or locked, the thief has neither, even on an
  unencrypted disk, and a copy or backup of the home folder carries neither.
- With the login password, or a laptop taken while logged in and unlocked:
  the everyday key and the holder secret too.  With the everyday key they
  sign in wherever it is registered, until it is replaced.
- Does not get: the owner key, the seed, or the signer's PIN.
- Also learns: which account is the owner's at any site, since the
  watch-only and everyday keys give the public keys for every site.  Not a
  takeover; it is a privacy loss.
- Bar: holds while the laptop is off or locked.  With `--store files` both
  secrets are plain files again (`everyday-N.json`, `holder-secrets.json`),
  readable by anyone who can read the disk.

## 2. Someone takes the laptop and the signer together

- Gets: everything in 1, and the signer.  To unlock the signer they need the
  PIN: the signer allows 3 wrong PINs, then wipes itself
  (`storage_decrement_counter`, `main/storage.c`).  A wrong holder secret is
  refused before any attempt is counted.
- Bar: holds against guessing at the signer, as long as the PIN is not also
  stored or typed on the laptop (so a laptop PIN must never be the signer's
  PIN).  It does **not** hold against someone who reads the signer's flash
  chip: with the holder secret from the laptop (which takes the keyring open:
  the login password, or a laptop taken while unlocked) they can try all
  PINs off the device, about half an hour for six digits.  Flash encryption and secure
  boot close this; they write the chip's one-time fuses, so they go on the
  real board only, not the test LilyGO.

## 3. Malware on the laptop

- Gets: everything in 1, including the everyday key and the holder secret,
  and whatever is typed.  The keyring does not stop it: any program running
  as the logged-in user can ask the open keyring for an item.
- Can ask the signer for anything, but every owner action, every key it
  hands out and the everyday branch all wait for your approval on the
  signer's own screen (`approve()`, `main/process/authority_rpc.c`).  The
  BIP340 signature uses anti-exfil, and the hash signature's randomness is
  fixed by both sides, so a modified host cannot read a leak out of either.
- **Fixed: the signer used to sign a sign-up as raw text it could not
  check.**  The computer wrote `sign up everyday <key> hash <hash owner key>
  ...` and the signer signed any text.  Malware could name its own everyday
  and hash owner keys; the site then held the attacker's hash key, the
  attacker could sign in, and the owner's later actions failed (proven on the
  emulator).  Now the signer composes the sign-up, chain and contact
  statements itself from its own keys (`authority_signup`, `authority_chain`,
  `authority_contact`) and shows them in words; the free-text path refuses
  anything that starts like a statement.  Tests:
  `host/tests/test_device_statements.py`.
- **Fixed: numbers driven to their ceiling.**  A generation of 2^31-1 at
  sign-up or replace left no larger one, so the everyday key could never be
  replaced again; the contact sequence likewise.  Now the signer refuses
  generations above 1023 and sequences above 2^20, and the recognizer
  accepts sign-up below 1024, replace up to 16 ahead, sequence and series up
  to 1024 ahead.
- **Fixed: another connection could step into an exchange.**  During an
  unlock or a signature over one connection (QR, say), a message from
  another (USB) was accepted.  Now it is refused and the exchange carries on.
- **Fixed: adding a computer checked the PIN without counting.**  Now a wrong
  PIN there costs an attempt, as at unlock.
- Bar: holds, with the fixes above.  Tested on the emulator and on the
  LilyGO.


## 4. A site is breached

- Gets: public keys, generations, chain values already used, contact
  addresses.  None of it signs or signs in (PROTOCOL.md section 7).
- Bar: not involved; nothing reusable leaks.

## 5. A malicious site, or someone relaying between you and a site

- A statement is signed for one context (the site's name), and the holder
  app sends the answer only to a return address on that same name.  A
  phishing site can ask for bank.example's sign-in, but the answer goes to
  bank.example, not to it.
- In the browser, the site binds each challenge to the browser that asked
  (the "pre" cookie).  An attacker who starts a sign-in and gets you to
  approve it gets nothing: your browser is the one signed in, and the site
  refuses the answer if the challenge was not issued to it.
- A relay cannot swap keys: the sign-up statement names both owner keys and
  the everyday key, and replace names the new key (the hash key was added to
  the sign-up for exactly this).
- **Fixed: the answer could be posted to any page on the site.**  The return
  address is now fixed to `/authority/v0/return/<action>` on the site's own
  name.
- **Fixed: a planted cookie could defeat the login-forgery check.**  Over
  https the site's cookies carry the `__Host-` prefix and `Secure`.
- **Fixed: a session outlived a replacement.**  The session remembers the key
  generation it was made with and ends when the key is replaced; PROTOCOL.md
  now says a site must do this.
- Not fixed, documented: whatever listens on the holder app's fixed local
  port receives the request.  On a shared computer another user's program
  could answer in its place.
- Bar: holds.

## 6. QR air gap

- The codes pass between your computer and your signer, so a scanned code
  cannot come from a site.  Over QR the signer accepts only the unlock and
  the authority messages; leaving air-gap mode locks it again.
- The everyday key, when given over QR, is shown on screen as a code: a
  camera in the room could copy it.
- Bar: same as section 3, including its gap.

## 7. Forgotten PIN, lost signer, lost seed

- Forgotten PIN or lost signer: restore the seed onto a signer; every key
  comes back the same.  Reconnect your computers.
- Lost seed words with a working signer: the signer replaces the seed and
  keeps the old one, which can still sign, until the swap is done at every
  site.  This works for one seed and for any set.
- **The old seed is removed too soon.**  A site that has not had the swap may
  then have too few seeds it knows, and the account there is lost.  The signer
  cannot tell which sites are behind; the computer's list can, and `swap-all`
  ends by naming them.  The signer asks before removing.
- The signer is lost half way through a replacement: the old papers and the new
  one rebuild it.  If the old words were the thing that was lost, sites not yet
  swapped are lost when that seed was needed there.
- The computer is lost after a swap: the site finds the account from a current
  key (PROTOCOL.md section 5).
- A forgotten passphrase is a lost seed.  A mistyped one gives other keys, and
  nothing on the signer says so, as in Bitcoin.
- Lost seed and signer: with one seed nothing comes back, as in Bitcoin.  With
  a set, the papers that are left restore it if they reach the threshold.

## 7a. A stolen seed

- One seed: the thief has everything, and it is a race, as in Bitcoin.
- A set, fewer stolen than the threshold (one of a 2-of-3): no owner action,
  and no sign-in, since the everyday key is made from every seed.  They do
  learn that seed's public key at every site, so they can tell which accounts
  are the owner's.
- A site where the swap has not been done yet still counts the stolen seed,
  which stays short of the threshold there until more are stolen.
- The signer holds the whole set behind one PIN.  Whoever breaks the signer
  open gets every seed, old ones included, except those whose passphrase it
  asks for at every unlock.

## 8. Builds

- Debug builds (`CONFIG_DEBUG_MODE`) take `debug_set_mnemonic`,
  `debug_clean_reset` and, with `CONFIG_DEBUG_UNATTENDED_CI`, approve every
  request by themselves.  The LilyGO runs debug builds.  It
  is a test board and must never hold a real seed; real use needs a release build with debug mode off.  Release
  configs for both boards are tracked now, and a debug build says "DEBUG
  BUILD" on its home screen.

## 9. The accounts server (avilalabs.org branch)

- Found: a session made with the everyday key alone could add an owner key
  of its own to the account and remove yours, and a removed key's sessions
  lived on.  Fixed on the local branch (5616136): adding a key needs a
  password session and the password again; removing one needs the password,
  or a session made with that same key; removing a key ends its sessions,
  and a key session ends when its key is gone or replaced.  Not deployed.
