# Offline servers

The servers behind offlineapp.org, written in Go.

- **The relay** (`server/`) stores public keys, keeps encrypted packets until
  they have been delivered, wakes phones with push and issues short-lived
  credentials for calls. Packets have no ID on them: the relay is not told who
  a message is from or who it is for.
- **The gates** (`server/mid/`) stand between the phones and the relay. A gate
  can never open what passes through it, and it does not tell the relay where
  a packet came from. Each gate also signs the public key log, so a relay
  that shows different keys to different people is found out.

None of them can ever read a message or listen to a call.

Website: https://offlineapp.org · iOS app: the `offline-app-ios` repository.

## Running the server

```bash
cd server
go build -o offline-server .     # the relay
go build -o offline-mid ./mid    # a gate
```

The version of Go and of every library is fixed in `go.mod` and `go.sum`. The
same source gives the same program on any machine, byte for byte:

```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o offline-server . && sha256sum offline-server
```

Configuration comes **only** from the environment, never from the code:

| Variable       | What                                                   |
|----------------|--------------------------------------------------------|
| `DATABASE_URL` | PostgreSQL URL (required; the server will not start without it) |
| `TURN_SECRET`  | Same value as `static-auth-secret` in coturn           |
| `TURN_HOST`    | TURN host name, default `turn.offlineapp.org`          |
| `PORT`         | Listen port, default `8080`                            |

The settings of a gate stand in `main()` in `server/mid/main.go`.

## Licence

AGPL-3.0, see `LICENSE`. If you run a modified version of the server for
others, the AGPL requires you to offer them its source. The name and logo are
not covered by the licence, see `TRADEMARKS.md`. Contributions:
`CONTRIBUTING.md`. Security reports: `SECURITY.md`.
