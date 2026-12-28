# Security policy

## Report a vulnerability

Write to **security@nouchix.com**. Do not open a public issue.

Tell us:

- the version or commit
- what you found, and what an attacker could do with it
- the steps to reproduce it, using made-up data

Describe the problem in words. Please do not send a patch, because we do not accept outside code.

Never send classified information, CUI, export-controlled data, customer data, license keys or private keys. If your report cannot be understood without something sensitive, say only that, and we will agree on what to do.

| Step | When |
|---|---|
| We confirm that we received your report | Within 48 hours |
| We give you a first assessment | Within 5 business days |
| We aim to release a fix for critical and high severity issues | Within 30 days of confirming them |

We will agree on a publication date with you, and credit you if you want.

## What you may test

- Test only copies that you installed yourself, or systems that you own.
- Do not access other people's data, disrupt services or use social engineering.
- Stop and tell us if you reach data that is not yours.

We will not take legal action over research that follows this policy. We cannot give permission for systems that belong to others.

## Supported versions

Security fixes go into the newest release.

## Cryptography

Signatures use ML-DSA-87 (FIPS 204) and key encapsulation uses ML-KEM-1024 (FIPS 203). This library has no FIPS 140-3 validation certificate of its own; see the README for the status of the Go Cryptographic Module.

## Scope

This repository is the cryptographic library that NouchiX products use, under the source-available license in [LICENSE](LICENSE).

Other questions: support@nouchix.com (support), sales@nouchix.com (licenses).
