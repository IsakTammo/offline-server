# Contributing

Thanks for helping. Bug reports, reviews of the crypto and pull requests are
all welcome.

## Before you start

- **Security problems:** do not open a public issue. See `SECURITY.md`.
- For bigger changes, open an issue first so we can agree on the approach.
- Keep pull requests small and focused; explain *why*, not only *what*.
- Never commit secrets (keys, passwords, `.env` files, certificates). Server
  secrets live only on the server.

## Crypto changes

Changes to anything under the handshake, ratchet, sealed sender or key storage
need a clear description of the threat model they affect and, where possible,
a test. We only use audited libraries (`@noble/*`) for primitives; please do
not add home-made cryptography.

## Contributor licence agreement

The project is licensed under AGPL-3.0. The iOS app is also distributed
through Apple's App Store, whose terms add restrictions that the AGPL does not
allow on its own. To be able to keep shipping the app there, we need a little
more permission from contributors than the AGPL gives.

By submitting a contribution (code, documentation or other material) you
agree that:

1. You wrote it yourself, or you have the right to submit it under these
   terms.
2. You keep your copyright. You grant the Offline project a perpetual,
   worldwide, non-exclusive, royalty-free, irrevocable licence to use, copy,
   modify, sublicense and distribute your contribution, as part of Offline,
   under the AGPL-3.0 and also under other terms needed to distribute it
   through app stores (such as Apple's App Store and TestFlight).
3. Your contribution is always also available to everyone under the AGPL-3.0.

Add this line to the description of your first pull request:

> I have read CONTRIBUTING.md and agree to the contributor licence agreement.

## Style

- JavaScript: follow the existing code, run `npx eslint` on files you touch.
- Go: `gofmt` and `go vet`.
