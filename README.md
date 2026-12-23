# PassTools

[![CI](https://github.com/bastian-red/passtools/actions/workflows/ci.yml/badge.svg)](https://github.com/bastian-red/passtools/actions/workflows/ci.yml)

Password strength verifier and secure generator. It estimates how strong a
password is (entropy, common patterns, breach exposure) and generates strong
passwords and passphrases. Ships both a command-line tool and a small Flask web
interface that share one core library.

## Scope and legal note

This project is for **educational purposes only**, both defensively and
offensively. Use it only on your own passwords, machines, or controlled lab
environments. No warranty is provided.

Passwords are processed **in memory only**. They are never logged or persisted.
Breach checks use the Have I Been Pwned k-anonymity model: only the first 5
characters of a password's SHA-1 hash are ever sent over the network, never the
password or its full hash.

## Features

- **Strength analysis** combining a transparent character-set entropy estimate
  with [`zxcvbn`](https://github.com/dropbox/zxcvbn) (research-backed guess
  estimation plus pattern detection: dictionary words, sequences, repeats,
  dates, keyboard walks, l33t substitutions).
- **Breach check** against Have I Been Pwned's Pwned Passwords range API
  (k-anonymity, keyless), with an offline opt-out and graceful degradation when
  the network is unavailable.
- **Secure generation** of passwords and Diceware-style passphrases using the
  `secrets` CSPRNG (no modulo bias), with configurable character classes,
  guaranteed class coverage, and an option to avoid visually ambiguous
  characters.
- **Two interfaces**: an `argparse` CLI and a Flask single-page web app with a
  live strength meter, generator, and copy-to-clipboard.

## Architecture

```
passtools/
  analyzer.py    # entropy + zxcvbn -> AnalysisResult (pure, offline)
  generator.py   # secrets-based password & passphrase generation
  hibp.py        # Have I Been Pwned k-anonymity client
  wordlist.py    # loads the bundled EFF passphrase wordlist
  data/          # eff_wordlist.txt (7776-word EFF large list)
  cli.py         # `passtools` entry point: check / generate
  web/           # Flask app factory, JSON API, single-page UI
tests/           # pytest suite (network mocked)
```

The analysis core is intentionally pure and offline so it is fully unit
testable; the CLI and web layer attach the optional HIBP breach count on top.

## Installation

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt -e .
```

![passtools rating a leetspeak password as weak and naming the patterns it found, then generating a passphrase and three passwords](assets/cli.svg)

## CLI usage

```bash
# Generate (defaults: 16 chars, all classes, one of each guaranteed)
passtools generate
passtools generate --length 24 --count 3 --show-strength
passtools generate --avoid-ambiguous --no-symbols

# Generate a passphrase
passtools generate --passphrase --words 6 --capitalize --add-number

# Check a password. Omit the argument to be prompted securely (no echo);
# passing it inline can leak via shell history.
passtools check
passtools check --stdin < secret.txt
passtools check 'correct horse battery staple' --no-hibp
passtools check 'hunter2' --json
```

`check` exits non-zero when the password is weak (zxcvbn score < 3) or found in
a breach, which makes it usable as a guard in scripts or CI.

## Web usage

```bash
flask --app passtools.web:app run
# open http://127.0.0.1:5000
```

The page provides a live strength meter, an optional breach check toggle, and a
generator for passwords and passphrases.

### JSON API

| Method | Path           | Body                                          | Response                          |
| ------ | -------------- | --------------------------------------------- | --------------------------------- |
| POST   | `/api/analyze` | `{"password": str, "check_hibp": bool}`       | analysis result (+ `pwned_count`) |
| POST   | `/api/generate`| `{"length", "count", "passphrase", ...}`      | `{"results": [...]}`              |

## Testing

```bash
pytest
```

The suite (38 tests) covers entropy/score boundaries, pattern detection,
generator class guarantees and error cases, the HIBP client (hits, misses,
padding rows, network/HTTP errors, prefix-only transmission) with the network
mocked, and the web endpoints via the Flask test client.

## What this demonstrates

Basic cryptography (SHA-1 hashing, entropy estimation, CSPRNG generation),
privacy-preserving API consumption (k-anonymity), and security best practices
(no password persistence/logging, secure CLI input, graceful degradation).

## Credits

- Passphrase wordlist: [EFF large wordlist](https://www.eff.org/dice).
- Strength estimation: [`zxcvbn`](https://github.com/dropbox/zxcvbn).
- Breach data: [Have I Been Pwned](https://haveibeenpwned.com/).
