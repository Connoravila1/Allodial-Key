# Recognizer protocol, version 0

What a recognizer (a site, a program, a person) does to let someone sign up,
sign in and manage their account with keys alone: no email, no password, no
reset.  The keys and signatures come from [DESIGN.md](DESIGN.md); the reasons
are in [PROJECT.md](PROJECT.md).  Version 0 is for testing: it can change
freely until something real depends on it.


## 1. Rules

1. **The recognizer verifies everything itself,** from its own record.  It
   asks no one.
2. **It stores public data only.**  Nothing in its record can sign or log in
   as anyone (section 7).
3. **Every owner action is a statement a person reads.**  The device shows
   the exact text before signing; the recognizer rebuilds the same text and
   checks the signature against it.  Nothing is signed that was not shown.
   A statement that names a key (sign-up, a swap) or a value derived from one
   (a chain's anchor) is composed by the device itself from keys it derives, so
   the holder's computer cannot put a key of its own in it, and the device
   signs no free text that begins like a statement (section 2).  The
   replacement is the one statement that is not text: the device shows its
   fields (DESIGN.md section 7).
4. **Owner actions need both owner signatures,** BIP340 and hash-based, over
   the same hash, always, from as many of the account's seeds as its
   threshold (section 2).  Everyday actions need one everyday
   signature, until the recognizer's curve cutoff (section 6).
5. **Nothing is replayable.**  Sign-up and sign-in answer a fresh challenge;
   everything else carries a number that must grow.
6. **No number can be driven to its ceiling.**  Each counter may grow only a
   little at a time (sections 3 and 5), so whoever can sign once cannot push
   it so far that the next owner action is refused for good.


## 2. Names and values

- **Context:** the recognizer's own name, by the context rules (1 to 64
  characters, `a-z 0-9 . _ : / @ -`); for a website, its domain.  The
  holder's software must check that the context matches where it is
  connecting before asking the device for anything, since the context is what
  the person approves.
- **Seeds and slots.**  A holder has from 1 to 15 seeds, as Bitcoin
  multisig does (DESIGN.md section 6).  The account holds one owner key pair
  per seed, in slots numbered from 1: the curve key and the hash-based key.
  Its **threshold** `m`, from 1 to the number of slots `n`, is how many
  different slots must sign each owner action, and is fixed at sign-up.  With
  2 of 3, one stolen seed signs nothing and one lost seed costs nothing.
  How the seeds are backed up and which devices hold them is the holder's
  choice (DESIGN.md section 6); the recognizer cannot tell.
- **Key set:** `TH("authority/v0/keyset", m || n || curve_1 || hash_1 || ...
  || curve_n || hash_n)`, `m` and `n` one byte each.  It changes when a seed
  is swapped (section 5).
- **Account:** identified by the key set it was created with, which never
  changes afterwards.  The recognizer learns nothing else about the holder:
  not the wallet, not other contexts.
- **Challenge:** 16 random bytes from the recognizer, single use, valid for
  five minutes.
- **Statement:** a message by the message rules (printable ASCII, 1 to 512
  characters, no space at either end, no two together), signed as
  `TH("authority/v0/message", len(context) || context || statement)`.
- **Statements the protocol defines** begin with `sign up `, `sign in `,
  `contact `, `chain ` or `swap `.  The device signs a statement only through its own
  request for it (sections 3 and 5), and refuses any other message that begins
  with one of these (or is exactly one of these words).
- Hex is lowercase.  Numbers are decimal, without leading zeros.


## 3. Sign-up

1. The recognizer sends its context and a challenge.
2. The holder's computer gives the device the context, the generation and the
   challenge (`authority_signup`).  The device derives, for that context, the
   owner key pair from each seed it holds, and the everyday key for that
   generation, composes the statement

   `sign up keys <key set> everyday <everyday key> generation <g> challenge <challenge>`

   and signs it with the owner keys of as many slots as the threshold.  It
   returns the key pairs, the everyday key and the signatures.  It shows
   "Create an account at <context>", the wallet if not the first, the
   threshold and number of seeds ("2 of 3"), "Everyday key generation #g" and
   the challenge.  The
   computer rebuilds the key set and the statement from the keys the device
   reports and checks that it is what the device signed, and that the
   everyday key is the one it holds.  The key set names every hash-based key
   so that the curve signatures bind them: otherwise whoever relays the
   sign-up could keep the curve signatures and attach hash keys of their own,
   and own the account once the curve is cut off.  Because the device derives
   every key, the computer cannot name any other either.
3. The recognizer checks the challenge, that the generation is below 1024,
   that there are 1 to 15 key pairs and a threshold from 1 to their number,
   that no account exists for this key set, and the signatures.  It stores the key pairs, the everyday key and its
   generation, under the key set as the account.

That is the whole account.  The everyday key is bound by the owner's
signatures from the start, so the record proves itself to anyone who reads
it.


## 4. Sign-in

1. The recognizer sends a challenge.
2. The holder's computer signs, with the everyday key, the statement

   `sign in challenge <challenge>`

   and sends it with the account.
3. The recognizer checks the challenge and the everyday signature against
   the stored everyday key.

No device: day-to-day sign-in is the everyday key's job.


## 5. Managing the account

All owner actions; each needs the device, and each is signed by the slots
the account requires (section 2).  The computer says which slots sign; the
device holds the seeds for them.

- **Replace the everyday key.**  The device signs the replacement (DESIGN.md
  section 6) for generation `g` and the new everyday key.  The recognizer
  accepts only `g` greater than the stored generation and at most 16 more, so
  an old replacement replayed changes nothing and no replacement can jump to
  the top of the range.  The old everyday key stops working at once.  **A site
  must end the sessions it started with the old key**: a session records the
  everyday generation it was begun with, and is ended once the record's
  generation is greater (the reference site, `web.py`, does this on each
  request).
- **Contact address.**  The statement

  `contact <address> sequence <n>`

  sets where the recognizer may send notices (an email address, say), or
  `contact none sequence <n>` to remove it.  Accepted only if `n` is greater
  than the stored sequence and at most 1024 more.  Owner-signed, so a leaked
  everyday key cannot redirect notices away from you.  The device composes it
  from the address and the number (`authority_contact`) and shows "Set contact
  address at <context> to <address>" (or "Remove contact address") and
  "Sequence #n".
- **Register a hash chain** (section 6):

  `chain generation <g> series <s> anchor <anchor> length <n>`

  accepted only if `g` is the current generation and `s` is greater than the
  stored series (0 if none) and at most 1024 more.  The device derives the
  chain from the everyday key it holds, computes the anchor and composes the
  statement (`authority_chain`), showing "Register a sign-in chain at
  <context>", the series, the length and the generation.

- **Swap a seed:**

  `swap slot <i> curve <curve key> hash <hash-based key> sequence <n>`

  puts the owner key pair of a new seed into slot `i`, signed by as many
  current slots as the threshold, which may include slot `i` itself.  A key
  already in another slot is refused.  Accepted only if `n` is greater than
  the stored swap sequence and at most 1024 more.  The device derives the new
  pair from the seed it now holds in slot `i` and composes the statement
  (`authority_swap`), showing "Replace seed #i at <context>" and "Sequence
  #n".  The old key pair stops counting at once, and the account keeps its
  name.  For a seed that was stolen, lost or is being retired, the holder
  swaps it at every recognizer, one by one; the computer keeps the list.
  Until a recognizer has the swap, the other slots still sign there if they
  meet the threshold, so nothing breaks half way.  Handing an account to
  someone else would be the same swap, once per seed, but the statement would
  name a key that another person's device derived, which breaks rule 3 as it
  stands; DESIGN.md section 6 gives Bitcoin's answer, registering the other
  devices first.  Changing the number of seeds or the threshold is not defined
  yet.  The everyday key comes from all the account's seeds together
  (DESIGN.md section 3), so a generation made after a seed is replaced is a
  different key.  The computer keeps the everyday branches it already has, so
  sign-in goes on working at recognizers not yet swapped.  After a swap,
  replace the everyday key there too, before registering a new chain.  While a
  seed is lost, no new everyday generation can be made until it is replaced.
  A device that keeps the old seed until every recognizer has the swap
  (DESIGN.md section 6) can sign the swap with it, so a lone seed and a set
  where every seed must sign can be replaced as well.

- **Find the account.**  An account keeps its first name through every swap,
  and a restored device can only derive its current keys.  So a holder whose
  computer is gone asks with one curve key (`find`), and the recognizer returns
  every account holding that key in a slot now, with its public record: the
  key pairs, the threshold and the counters.  The contact address is left
  out.  The request is unsigned; whoever knows an owner key could already
  recognise it.  Someone else can name a holder's public key in an account of
  their own, so the holder takes only an account with its own number of seeds
  and threshold whose every slot holds a key it can derive, from a current or
  an old seed; with any slot unknown it asks the person.

The device itself signs no generation above 1023 and no sequence or series
above 2^20, and no chain longer than 10,000; the reference recognizer bounds
the length the same way.


## 6. The curve cutoff and hash-chain sign-in

Each recognizer may set a **cutoff date**, by its own decision, after which
it no longer trusts curve-only signatures.  From then on:

- owner actions work as before: their hash-based half carries them;
- everyday signatures are refused;
- sign-in continues through a hash chain, if one is registered, or else
  through the device.

**Hash-chain sign-in** (Lamport, 1981) uses SHA-256 alone.  The holder's
computer derives, from the everyday private key `k` for the context,

    x_0 = TH("authority/v0/chain/seed", k || be32(s))
    x_i = TH("authority/v0/chain", be32(i) || x_(i-1))      for i = 1 .. n

and registers the anchor `x_n` with an owner statement (section 5), which the
device composes from the same derivation, so the anchor is the one for the
everyday key it holds.  The
recognizer stores the anchor as the current value, at position `n`.  To sign
in, the computer sends the value one position lower; the recognizer hashes it
once at that position, compares with the current value, and on a match
stores the new value and position.  So:

- the record only ever holds values already used, which are worthless;
- a sign-in seen in transit cannot be used again;
- when the chain runs low, a new series is registered by the owner.

The position is in each step's hash so the same value cannot serve at two
positions.  A chain belongs to one everyday generation; replacing the
everyday key ends it.

Like a password, a chain value can be relayed by whoever intercepts it before
it arrives; the connection must protect it in transit.  An everyday
signature over a fresh challenge does not have that weakness, which is why
the chain is the fallback after the cutoff, not the default.  It can be
registered and tested before any cutoff.


## 7. What the recognizer stores

Per account:

| Field | Public? |
|---|---|
| account (the first key set) | yes |
| per slot: owner key, hash-based owner key | yes: public keys |
| swap sequence | yes |
| everyday key, generation | yes |
| contact address, sequence | the address is the holder's choice to share |
| chain: generation, series, current value, position | yes: used values only |
| the sign-up statement and its signatures | yes: proves the record |

A stolen copy of all of it signs nothing and logs in nowhere.


## 8. Transport

Version 0 runs over HTTP with JSON bodies, hex for bytes, under
`/authority/v0/`:

| Request | Body | Reply |
|---|---|---|
| `GET info` | | `{context, challenge, cutoff}` |
| `POST signup` | `{keys, threshold, everyday, generation, challenge, sigs}` | `{ok, account}` |
| `POST signin` | `{account, challenge, sig}` | `{ok}` |
| `POST replace` | `{account, generation, everyday, sigs}` | `{ok}` |
| `POST contact` | `{account, address, sequence, sigs}` | `{ok}` |
| `POST chain` | `{account, generation, series, anchor, length, sigs}` | `{ok}` |
| `POST swap` | `{account, slot, curve, hash, sequence, sigs}` | `{ok}` |
| `POST signin-chain` | `{account, value}` | `{ok, position}` |
| `POST find` | `{curve}` | `{ok, accounts}` |

`keys` is a list of 1 to 15 `{curve, hash}`, in slot order.  `sigs` is a
list of `{slot, sig, hash_sig}`, one per signing slot, slots counted from 1.
Refusals are `{ok: false, error}` with a short reason.  Other carriers (the
passkey standard with secp256k1, for instance) can carry the same statements
later.


## 9. In a browser

No browser extension and nothing from a browser vendor: the site sends the
browser to the holder's own local app, the way sign-in with a provider sends
it to the provider, except that the provider is your own computer.

1. The site's page links to `http://127.0.0.1:47110/authorize` with the
   context, a fresh challenge, the action (`signin`, `signup` or `contact`,
   with its address and sequence) and a return URL, which is exactly

   `https://<context>/authority/v0/return/<action>`

   (`http` only when the context is a loopback host, `127.0.0.1` or
   `localhost`), with no query and no fragment.  The site ties that challenge
   to a short-lived cookie in this browser.
2. The local app shows, in words, what is asked ("shop.example wants you to
   sign in") with Approve and Deny.  The link alone never signs.
3. On Approve the app signs for exactly that request and answers with a form
   that posts the body to the return URL.  It posts nowhere else: the return
   URL must be exactly the one above for the context and the action, over
   https except on the computer itself, so a signed answer is never posted to
   another path of the site (a page that stores or shows what it is sent) or
   to another site.  A page on evil.example can only ever obtain signatures
   for evil.example, so there is nothing to phish.  A site serves the same
   address (`/authority/v0/return/signin`, `.../signup`, `.../contact`).
4. The site stores the posted body under a single-use token and redirects to
   its own page, which acts only if the challenge was tied to this browser's
   cookie.  Someone else's signed answer pushed into your browser therefore
   cannot sign you in to their account.

A site that holds sessions should set its cookies so that no other origin can
plant them: over https, with the `__Host-` prefix and `Secure; Path=/` and no
`Domain` (the reference site, `web.py`, does so for its session and
pre-sign-in cookies).  Over a loopback `http` address, for local demos only,
the plain names are used and `Secure` is left off, because a browser does not
accept `__Host-` cookies there.

The local app must refuse to be driven by other sites: it signs only on a
POST from its own approval page carrying a single-use nonce that page was
given, checks the Host header (DNS rebinding) and the Origin and
Sec-Fetch-Site headers, and forbids framing.  The context is the site's host
as the browser sees it, and a site serves over https.

**The fixed local port.**  The app listens on a fixed port, `127.0.0.1:47110`,
which is what stands in for the person's own program when a site links to it.
On a computer shared with someone else, another local user can run a program
on that port first, or when the real app is not running, and it will receive
the sign-in links the browser follows: it sees what is asked (the context, the
challenge, the action) and can show an Approve page of its own.  What it
cannot do is sign: the keys stay with the device or the app that holds them,
and an answer is only ever posted to the site's own return address.  It can
refuse service, or show a person a request that was not made, so on a shared
computer the app should be started by the person, from a session of their own,
before they use a site that needs it, and a different port or a socket
reachable only by that user is the better arrangement.  Version 0 does not
provide one.


## 10. What the protocol does not promise

A key is not a person.  Keys are free to make, like Bitcoin addresses, and
nothing here limits how many anyone holds.  How a site weighs a new account
(votes, reviews, who may message whom) is its own policy; it should not
count keys as people.
