# Password Strength Checker

A password strength analyzer that scores passwords using **entropy math**,
**structural pattern detection**, and an **optional real breach-database
check** — instead of the naive "1 uppercase + 1 digit + 1 symbol" rule most
tutorials teach (which is easy to satisfy with `Password1!`, a password that
appears in nearly every breach corpus on earth).

Built as Project 1 of DecodeLabs' 2026 Cyber Security Industrial Training
Kit, then extended past the base spec — see [Design Decisions](#design-decisions--why-this-goes-beyond-the-spec) below for what
was added and why.

```
$ password-checker "Tr@ilheadFox92Kite"

Password analysis
  Strength : VERY STRONG  (100/100)
  [██████████████████████████████]
  Length          : 18
  Character types : lowercase, uppercase, digits, symbols
  Brute-force entropy : 118.26 bits (search-space estimate)
  Shannon entropy     : 71.06 bits (self-predictability)
  Feedback:
    - Looks solid. No obvious weaknesses detected.
```

## Why composition rules alone are not enough

Most "password strength" tools only check whether a password *contains*
certain character classes. That check is trivially gamed: `Password1!`
satisfies every composition rule (upper, lower, digit, symbol, 10+ chars)
and is still one of the first passwords any credential-stuffing tool tries,
because it's a known, extremely common pattern.

This tool treats composition as only one signal among several:

| Signal | What it catches | What it misses alone |
|---|---|---|
| **Character-class rules** | Trivially blank or single-class passwords | Common patterns that satisfy the rules (`Password1!`) |
| **Pool entropy** (search-space size) | Weak theoretical brute-force resistance | Predictable structure within an otherwise large space |
| **Shannon entropy** (self-predictability) | Repetition, low internal variety (`aaaaaaaa`) | Passwords that are internally varied but globally common |
| **Structural checks** | Keyboard walks (`qwerty`), sequences (`abcd`), repeats (`111`), year patterns | Anything not matching those specific shapes |
| **Breach-list match** | Passwords *known* to be attacked first, regardless of how they look | Passwords not yet in any public breach (nothing catches these) |

Combining these is what actually separates `Password1!` (fails the breach
check) from `Tr@ilheadFox92Kite` (passes everything).

## Features

- **Dual entropy model** — pool (brute-force search-space) entropy *and*
  Shannon (self-predictability) entropy, computed independently.
- **Structural pattern detection** — keyboard walks, sequential runs,
  repeated-character runs, year/date-based passwords.
- **Common-password blocklist** — checked case-insensitively against a
  curated list of frequently breached passwords.
- **Optional live breach check** (`--check-pwned`) — queries the
  [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
  using **k-anonymity**, so the real password (or even its full hash) is
  never sent over the network. See [`pwned.py`](password_checker/pwned.py)
  for the full explanation of how and why.
- **Three ways to run it**: interactive hidden prompt, single argument,
  or batch mode against a file of passwords.
- **JSON output** (`--json`) for scripting/CI integration.
- **Meaningful exit codes** so it can be used as an actual CI gate, not
  just a human-facing toy (see [Exit codes](#exit-codes)).
- **31 unit tests**, including mocked network tests for the HIBP
  integration so the suite runs fully offline.

## Installation

```bash
git clone https://github.com/taimoor-1101/password-strength-checker.git
cd password-strength-checker
pip install -e .              # base install, stdlib only
pip install -e ".[pwned]"     # + requests, for --check-pwned
pip install -e ".[dev]"       # + pytest, for running tests
```

No install needed to try it — it also runs directly as a module:

```bash
python -m password_checker.cli "your-password-here"
```

## Usage

```bash
# Interactive (hides input, like sudo)
password-checker

# Direct argument
password-checker "Tr@ilheadFox92Kite"

# Batch mode — one password per line
password-checker --file passwords.txt

# JSON output, for piping into other tools
password-checker "hunter2" --json

# Also check against real breach data (requires network + `requests`)
password-checker "hunter2" --check-pwned
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Strength is `strong` or `very strong` |
| `1` | Strength is `medium` |
| `2` | Strength is `weak` or `very weak` |
| `64` | Usage error (bad file path, empty batch file, etc.) |

In batch mode, the exit code reflects the *worst* password in the file —
useful as a pre-commit hook or CI step to reject weak default credentials
in config files.

## Architecture

```
Input (raw password string)
        │
        ▼
┌───────────────────┐
│   core.py          │  Pure, offline, deterministic:
│   analyze_password()│  entropy + structural checks + blocklist → PasswordAnalysis
└───────────────────┘
        │
        ▼ (optional, --check-pwned only)
┌───────────────────┐
│   pwned.py          │  The ONLY module that touches the network.
│   check_pwned_password()│  k-anonymity HIBP lookup, fails soft on any error.
└───────────────────┘
        │
        ▼
┌───────────────────┐
│   cli.py            │  I/O layer: argument parsing, interactive prompt,
│                      │  text/JSON rendering, exit code mapping.
└───────────────────┘
```

`core.py` has no knowledge of the terminal, JSON, or the network — it's a
plain function that takes a string and returns a dataclass. That means it
can be imported directly into a web backend, a Slack bot, or a CI script
without dragging along CLI-only concerns. The network-touching code is
isolated in one file (`pwned.py`) specifically so the rest of the tool stays
testable without mocking I/O everywhere.

## Design decisions — why this goes beyond the spec

The base project spec asked for: length check, character-class check
(numbers/symbols/uppercase), and a weak/medium/strong result. That's
implemented here, but a few things were added deliberately:

1. **Entropy instead of just rule-counting.** Counting "has 3 of 4 character
   classes" treats `Password1!` and `xQ7#mK2$` as similarly strong. They are
   not. Entropy math (and the breach-list check below) is what actually
   distinguishes them.
2. **A real breach-check path (`pwned.py`), not just a toy wordlist.** The
   bundled 60-entry list is enough to demonstrate the *pattern*, but it's
   explicitly documented as illustrative rather than production-grade.
   Rather than pretend a hardcoded list is "leaked password detection," the
   HIBP k-anonymity integration is the actual production answer, cleanly
   separated so it's opt-in and doesn't require network access to use the
   rest of the tool.
3. **Structural pattern detection** (keyboard walks, sequences, repeats).
   These are the patterns real cracking tools (`hashcat`, `John the Ripper`)
   check first, and they're invisible to a naive character-class check.
4. **Meaningful exit codes and JSON output**, so this isn't just a script
   you run once and read — it's usable as an actual automation component.

## Known limitations

- The bundled common-password list (`data/common_passwords.txt`) is a small,
  hand-curated set of ~60 classics, not a real breach corpus. Use
  `--check-pwned` for a real check against actual leaked-credential data.
- Entropy estimates assume the attacker knows the *character classes* in use
  but not the password itself — a standard simplifying assumption, but not a
  guarantee against attackers with additional context (e.g. dictionary +
  mutation attacks tailored to a specific target).
- This tool evaluates password *strength*, not password *hashing or storage*
  — see the companion [Project 2 (Basic Encryption & Decryption)](../caesar-cipher)
  for cryptographic transformation logic, and note that this project
  intentionally does not implement password hashing/storage itself, since
  that's a distinct and easy-to-get-wrong concern (bcrypt/Argon2id, salting,
  timing-safe comparison) outside this project's scope.

## Testing

```bash
pytest -v
```

31 tests covering entropy calculations, structural detection, scoring
boundaries, Unicode handling, and the HIBP integration (via mocked network
calls, so the suite runs offline).

## License

MIT — see [LICENSE](LICENSE).

---

*Part of the DecodeLabs 2026 Cyber Security Industrial Training Kit.*
