# Browsarr container

A small container you run at home so the Browsarr phone app can open your self-hosted apps by their private
addresses (`http://192.168.0.10:8989`) from anywhere, without putting each app behind a reverse proxy.

**Status: early.** The container runs, its security tests pass, and the Android app (0.1.8 and later) can pair with
it and open apps through it. The iPhone app does the same in its tests on the iOS Simulator, but it is not
distributed yet. Nobody outside the project has reviewed it. If you already use WireGuard or Tailscale, you do not need this.

## How it works

```
phone app ══ TLS 1.3, both sides authenticated ══▶ Browsarr ─TCP─▶ 192.168.0.10:8989
(key in the phone's secure hardware)             (one open port)   (only inside the scope you set)
```

- **No password.** A phone is known by a key made inside its secure hardware. There is nothing to guess.
- **No certificate authority, no DNS trust.** The phone pins the container's key at pairing (from a QR code on your
  own terminal). A hijacked domain name gets nothing.
- **No invented cryptography.** Secrecy, authentication, replay and downgrade protection are TLS 1.3 from Go's
  standard library. The container's own format is a 8-byte header plus a destination, sent inside that connection.
- **Deny by default.** Unknown keys fail inside the TLS handshake. Destinations outside the scope, loopback,
  link-local (cloud metadata), multicast, the container's own addresses and the public internet are always refused.
  Without `BROWSARR_SCOPE` the container does not start.
- **The container's own surroundings are closed too.** Its own published address is never a destination (no loops),
  and the network it sits on itself (in Docker: the bridge network, whose gateway is the Docker host) is only
  reachable through a rule written for exactly that network or address, never through a wide scope.
- **No admin page.** Phones are added and removed with commands inside the container.
- **One dependency** (`rsc.io/qr`, vendored, for the terminal QR code). The image is `FROM scratch` with one
  static binary: no shell, no libc. It runs as a non-root user with a read-only root filesystem and no
  capabilities.

## What it does not protect

- An app that speaks plain http is plain between the container and that app, inside your network. Any reverse proxy
  has the same property. Turn on https in the app itself if that matters.
- A scan of the port shows that a TLS service is there, and the container's self-signed certificate (which names
  nobody). It is not silent the way WireGuard is.
- If the container is compromised, the attacker can reach what its scope allows.
- An unlocked, stolen phone has its owner's access until you revoke it.
- Someone who floods the port can slow new connections down. Places in the handshake are limited, the longest
  waiting connection gives way to a new one, and failed handshakes slow an address down, but a large enough
  flood is a denial of service like against any open port. If an attacker shares your phone's public address
  (carrier NAT), their failures can delay your phone's new connections for a while.

## Run it

```sh
mkdir browsarr && cd browsarr
curl -fsSLO https://raw.githubusercontent.com/Namho-Kang/browsarr/main/server/compose.yml
mkdir data && sudo chown 65532:65532 data && chmod 700 data
# edit BROWSARR_SCOPE and BROWSARR_ENDPOINTS in compose.yml, then:
docker compose up -d
```

Forward one TCP port on your router to the container's 8443.

The image is built by this repository's workflow (`.github/workflows/image.yml`) for amd64 and arm64 and
signed without a key: the signature says which workflow run built it. To check it before you run it:

```sh
cosign verify ghcr.io/namho-kang/browsarr:0.1.2 \
  --certificate-identity-regexp '^https://github.com/Namho-Kang/browsarr/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To build it yourself instead: `git clone` this repository and `docker build -t browsarr:local server`.

| Setting | Meaning |
|---|---|
| `BROWSARR_SCOPE` (required) | What paired phones may reach: private networks (`192.168.0.0/24`) and/or single addresses with a port (`192.168.0.10:8989`), comma separated. Public address space is refused. |
| `BROWSARR_ENDPOINTS` (required) | How phones reach the container, public name first: `myhome.example.org:8443,192.168.0.5:8443` |
| `BROWSARR_LOG_DAYS` | Days the audit log is kept (default 30). |

Apps that run in Docker on the same machine as the container: use the machine's own address in your network
(`192.168.0.5:8989`), not an address inside Docker. The Browsarr container's own Docker network is closed unless you add a rule
written for it.

## Phones

```sh
docker exec -it browsarr /browsarr pair --name "my phone"     # QR code and pairing text; then confirm the phone's fingerprint
docker exec -it browsarr /browsarr devices
docker exec -it browsarr /browsarr revoke "my phone"           # ends access at once, open connections too
docker exec -it browsarr /browsarr scope "my phone" --set 192.168.0.10:8989,192.168.0.11:7878
docker exec -it browsarr /browsarr log -n 100
```

In the app: Settings > Browsarr > scan the QR code (or paste the text under it) > Pair. The app shows the phone's key
fingerprint; the terminal shows the same one and asks `[y/N]`.

Once paired, every app you registered at a private address (`192.168…`, `10…`, `172.16…`, a name without a dot)
is opened through your Browsarr container, at home and away. That way the other end is always your own container,
never a stranger's device that happens to have the same address on some other network.

A pairing code works once, for ten minutes, and the phone is only enrolled after you compare its key
fingerprint with the one on your terminal and answer `y`.

The audit log records time, device, destination, result and byte count. It never records request contents,
paths, headers, codes or keys.

## Build and test

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -race ./...
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadRequest -fuzztime 30s ./internal/proto
docker build -t browsarr:local .
```

The tests state the security properties by name: `TestUnauthenticatedPeerLearnsNothing`,
`TestTLS12AndWrongALPNRejected`, `TestRevokedDeviceIsCutAtOnce`, `TestResumedSessionsAreCheckedToo`,
`TestPairingCodeIsSingleUseAndExpires`, `TestTheOwnerMustConfirmAndARefusalSpendsTheCode`,
`TestDestinationsOutsideTheScopeAreRefused`, `TestLoopbackLinkLocalAndOwnAddressAlwaysRefused`,
`TestPublicInternetRefused`, `TestHostnameIsResolvedOnceAndPinned`, `TestPhoneCannotWidenItsOwnScope`,
`TestStartupFailsClosed`, `TestAuditLogHasNoSecrets`, `FuzzReadRequest`.

## Review

2026-11-29: a hostile review by a second AI model found four problems and four notes; all are fixed and each has
a regression test: the Docker host and the container's own published address were reachable through a wide scope
(`TestTheContainersOwnNetworkNeedsARuleWrittenForIt`, `TestTheContainersOwnPublishedAddressIsNeverADestination`,
`TestADeviceCannotReachTheDockerHostThroughAWideScope`); silent connections could occupy every place in the
handshake (`TestStalledConnectionsCannotKeepTheOwnerOut`); a paired phone could grow the audit log without bound
(`TestAFloodOfEventsCannotGrowTheLogWithoutBound`, `TestTheLogFileHasASizeLimit`); a phone could claim a name
with invisible or direction-changing characters (`TestMalformedIsRefused`); a phone waiting for approval was kept
connected after the owner's terminal left (`TestAPhoneWaitingForApprovalIsLetGoWhenTheWindowCloses`); network and
broadcast addresses counted as hosts (`TestNetworkAndBroadcastAddressesAreNotHosts`). No human security
professional has reviewed the container yet.

## Wire format

Inside TLS 1.3 (ALPN `browsarr/1`, client certificate required), one request per connection, big endian:

```
"BRSR" | version=1 | type | length(2) | payload (at most 512 bytes)
type 1 CONNECT : port(2) | host_len(1) | host            -> status(1), then the raw byte stream
type 2 ENROLL  : code(16) | name_len(1) | name           -> status(1) after the owner answers
type 3 STATUS  : -                                       -> status(1) | length(2) | JSON
status: 0 ok, 1 refused, 2 unreachable, 3 bad request
```

## Reporting a problem

If you find a way around any of the above, please open an issue, or a private security advisory on this
repository if it should not be public yet.
