# Security policy

Please report security problems **privately** first.

- Email: **security@offlineapp.org**
- Machine-readable policy: https://offlineapp.org/security.txt
- We reply within 72 hours and tell you what we will do and when.

## In scope

- Offline for iOS (this code and the builds in the App Store / TestFlight)
- The relay server behind offlineapp.org
- The cryptographic protocol: PQXDH handshake (X25519 + ML-KEM-768 + P-256),
  Double Ratchet, sealed sender, call signalling, local storage

## Out of scope

- Denial of service and volume attacks
- Social engineering and physical access to an unlocked phone
- Scanner output without a working proof of concept

## What we ask

- Give us a reasonable time to fix the problem before you publish it
  (normally 90 days, shorter if it is already being exploited).
- Don't access or change other people's data, and don't break the service.

We credit reporters in the release notes unless you ask us not to.
