# JWT Analyzer

A small, zero-dependency Python tool that decodes a JSON Web Token and
audits it, without trusting it.

Decoding a JWT is not verification. The header and payload are only
base64url encoded, so anyone holding a token can read them, and the
contents mean nothing until the signature is checked with a trusted
key. This tool makes that distinction loud, shows what is inside the
token, and flags the problems that show up again and again in real
assessments.

## What it flags

- alg set to none, or a token with no signature at all
- A kid (key id) header: if the server uses it to look up the
  verification key without strict validation, kid is an injection
  point for path traversal, SQL injection and command injection
- A missing typ header (optional, but validators use it to tell
  token types apart)
- jku or x5u headers, which tell the verifier where to fetch the
  signing key. Unless that URL is strictly allowlisted, an attacker
  hosts their own key set, signs tokens with their own private key,
  and the server verifies them; fetching an attacker-chosen URL can
  also be turned into SSRF
- An x5c header embedding the signing certificate in the token
  itself, safe only if the verifier validates the chain against a
  trusted root instead of trusting what the token carries
- Missing exp, an expired token, or an exp more than 10 years out,
  with the actual dates printed, not just epoch numbers
- iat in the future, or an nbf (not-before) that has not been
  reached yet
- Missing iss or aud claims
- Sensitive-looking claims in the payload, such as password, secret,
  ssn or credit_card style key names (the payload is public to anyone
  holding the token)
- HS256, HS384 and HS512 tokens signed with a commonly used default
  secret. The tool tests a built-in list of 35 well-known defaults
  ("secret", "changeme", the jwt.io default "your-256-bit-secret",
  and similar tutorial and framework placeholders) against the
  signature with HMAC, and reports a critical finding naming the
  matched secret if one verifies

## Installation

There is nothing to install. Clone the repository and run the script
with Python 3.9 or newer:

```bash
git clone https://github.com/RahilSahu/jwt-analyzer.git
cd jwt-analyzer
```

The tool uses only the Python standard library, so there are no
third-party packages to add and no virtual environment to manage.

## Usage

```bash
python3 jwt_analyze.py "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
python3 jwt_analyze.py "eyJ..." --json
echo "eyJ..." | python3 jwt_analyze.py -
```

Exit code is 1 when a critical finding is present, 2 for a malformed
token, and 0 otherwise.

## Requirements

Python 3.9 or newer. No packages to install.

## Tests

The tests build real tokens with base64url and HMAC, including a
weak-secret token, an expired token, and an alg=none token, and run
fully offline:

```bash
python3 -m unittest discover -s tests
```

## Responsible use

Only analyse tokens from systems you own or are authorised to test.
A token is a credential: handle other people's tokens the way you
would handle their passwords, and never share a live token publicly.

## Output

Plain text by default: a warning that decoding is not verification,
the decoded header and payload, then one line per finding with its
severity. With `--json`, the full report (header, payload and
findings) is printed as a single JSON object.

## Project structure

```text
jwt_analyze.py               the tool itself, one self-contained file
tests/test_jwt_analyze.py    offline unit tests, run in CI on every push
CONTRIBUTING.md              how to propose a change
SECURITY.md                  how to report a security issue in this tool
LICENSE                      MIT license
```

## Development

The ground rules live in CONTRIBUTING.md: Python 3.9 or newer,
standard library only (pull requests must not add dependencies), all
tests passing, and new behaviour covered by new tests. The same test
command runs in GitHub Actions on every push and pull request through
`.github/workflows/tests.yml`, on Python 3.12. To report a security
issue in the tool itself, follow SECURITY.md instead of opening a
public issue.

## Author

Rahil Sahu, Penetration Tester and Application Security Engineer.

- GitHub: [@RahilSahu](https://github.com/RahilSahu)
- Portfolio: https://rahilsahu-portfolio.netlify.app

## License

MIT, see LICENSE.
