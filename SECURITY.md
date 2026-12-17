# Security

Allodial Key is early and runs on test boards, so it isn't ready to hold
anything that matters. Reports are still very welcome. A weakness found now
costs far less than one found later.


## Reporting

Vulnerabilities should be reported privately through GitHub, with the "Report
a vulnerability" button on the repository's Security tab. Please don't open a
public issue for one.

A good report says what the weakness is, how it could be used, what it would
affect and how to reproduce it. A proposed fix is a bonus.

Reports should never contain real seeds, private keys or personal data. Test
seeds work fine.


## Scope

Everything in this repository counts, including the firmware, the host tools,
and the protocol and its documents. [THREATS.md](docs/THREATS.md) lists what
the design already expects an attacker to try, which makes it a good place to
start.

A bug that also affects Blockstream's Jade should go to Blockstream as well,
through [Jade's own security policy](https://github.com/Blockstream/Jade/blob/master/SECURITY.md).


## After a report

It's a one-person project, so replies may take a few days. Fixed issues are
disclosed in the commit that fixes them, and reporters are credited there
unless they'd rather stay anonymous.
