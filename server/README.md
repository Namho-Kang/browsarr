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

There are two ways for the phone to get to the container, and you can use either or both:

1. **A forwarded port** (below, "Run it"): your router forwards one TCP port straight to the container.
2. **Through Nginx Proxy Manager** (below, "Run it behind Nginx Proxy Manager"): no new port on the router. You add
   a proxy host like for any other app, and the same connection runs inside it:

```
phone app ── https ──▶ Nginx Proxy Manager ── WebSocket ──▶ Browsarr ─TCP─▶ 192.168.0.10:8989
          ╚═════ the same TLS 1.3, both sides authenticated, inside ═════╝
```

The proxy is not trusted with anything. It carries bytes it cannot read or change, it cannot pretend to be the
container or the phone, and it gets no way into your network: the keys are in the phone and in the container, and
neither is in the proxy.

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
- Behind a reverse proxy, the proxy (and whoever runs or breaks into it) sees what the internet between phone and
  home sees anyway: that a phone is talking to Browsarr, when, how much, and from which address. It can cut
  connections. It cannot read them, change them or start its own.
- Behind a reverse proxy every connection reaches the container from the proxy's address. The container therefore
  cannot tell strangers apart there: all connections through the proxy share 64 places in the handshake, the
  longest waiting one gives way, and no address is slowed down for failures (that would slow down everyone at
  once). A flood through the proxy can keep phones from connecting through the proxy while it lasts; it cannot
  touch the forwarded port, and nothing stays blocked when it ends. The container does not use what the proxy
  says about the visitor's address (`X-Forwarded-For`, `X-Real-IP`): Nginx Proxy Manager, as it comes, lets a
  visitor from a private or CDN address choose that value. Limits per visitor belong in the proxy, which knows
  the real addresses.
- Anyone who asks the proxy's name the right way learns that a Browsarr container is behind it (the WebSocket
  handshake is answered). Every other request gets an empty `404`; a path of your own choosing in the address
  (`wss://browsarr.example.org/some-words`) keeps passers-by from getting even the handshake answered.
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

## Run it behind Nginx Proxy Manager

Use this when you already run Nginx Proxy Manager (NPM) and do not want to open another port on your router. You
need a name that points to your home (`browsarr.example.org`), the same way your other proxy hosts have one.

The container side of this is in 0.1.3. The phone apps learn it in a coming version; until then the released
app only uses the forwarded port.

**1. Start the container** on the Docker network your NPM container is on:

```sh
mkdir browsarr && cd browsarr
curl -fsSL -o compose.yml https://raw.githubusercontent.com/Namho-Kang/browsarr/main/server/compose.npm.yml
mkdir data && sudo chown 65532:65532 data && chmod 700 data
docker inspect nginx-proxy-manager --format '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}'   # NPM's network; use your NPM container's name
# edit compose.yml: BROWSARR_SCOPE, BROWSARR_ENDPOINTS (wss://your-name) and the network name at the bottom, then:
docker compose up -d
```

This file publishes no port at all: only NPM can reach the container.

**2. Add the proxy host in NPM**: Hosts > Proxy Hosts > Add Proxy Host.

| Tab | Field | Value |
|---|---|---|
| Details | Domain Names | `browsarr.example.org` |
| Details | Scheme | `http` |
| Details | Forward Hostname / IP | `browsarr` |
| Details | Forward Port | `8080` |
| Details | **Websockets Support** | **on** |
| Details | Cache Assets, Block Common Exploits | either |
| Details | Access List | Publicly Accessible (a password in front would only keep the app out: the app proves itself with its key, inside) |
| SSL | SSL Certificate | "Request a new SSL Certificate" or one you have |
| SSL | Force SSL | on |
| SSL | HTTP/2 Support | either |
| Advanced | | leave empty |

**3. Check it.** Open `https://browsarr.example.org` in a browser. An empty page with error `404` is the container
answering: all is well. `502 Bad Gateway` means NPM cannot reach the container (wrong network, name or port).

**4. Pair a phone** as described under "Phones". The pairing code now holds `wss://browsarr.example.org`, and the
app connects to that name. At home it uses the same name.

Recommended: tell the container that only NPM may connect to that port. Find the network's address range with
`docker network inspect <the network> --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'` and set
`BROWSARR_WS_PROXY` to it (or to NPM's own address if you gave it a fixed one).

Both ways at once: add `ports: ["8443:8443"]` and the `host:port` addresses to `BROWSARR_ENDPOINTS` next to the
`wss://` one. The app tries what it has.

NPM closes a connection nothing has moved through for 90 seconds. The container sends a WebSocket ping every 25
seconds, so a quiet connection, or a phone waiting for your `y` at pairing, stays open. Other reverse proxies that
forward WebSockets (Caddy, Traefik, a Cloudflare tunnel) should work the same way; only NPM has been tested.

The image is built by this repository's workflow (`.github/workflows/image.yml`) for amd64 and arm64 and
signed without a key: the signature says which workflow run built it. To check it before you run it:

```sh
cosign verify ghcr.io/namho-kang/browsarr:0.1.3 \
  --certificate-identity-regexp '^https://github.com/Namho-Kang/browsarr/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To build it yourself instead: `git clone` this repository and `docker build -t browsarr:local server`.

| Setting | Meaning |
|---|---|
| `BROWSARR_SCOPE` (required) | What paired phones may reach: private networks (`192.168.0.0/24`) and/or single addresses with a port (`192.168.0.10:8989`), comma separated. Public address space is refused. |
| `BROWSARR_ENDPOINTS` (required) | How phones reach the container, public name first: `myhome.example.org:8443,192.168.0.5:8443`. Behind a reverse proxy: `wss://browsarr.example.org` (a port and a path of letters, digits and `-_.~/` may follow: `wss://browsarr.example.org:8443/some-words`). |
| `BROWSARR_WS_LISTEN` | Turns on the port for a reverse proxy, e.g. `:8080`. Not set: that port does not exist. Needs a `wss://` address in `BROWSARR_ENDPOINTS`, and the other way round. |
| `BROWSARR_WS_PROXY` | The reverse proxy's address or network (`172.18.0.3` or `172.18.0.0/16`, comma separated). When set, nothing else can connect to the `BROWSARR_WS_LISTEN` port. |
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

The audit log records time, device, destination, result and byte count, and `"via":"proxy"` for what came through
the reverse proxy (the address in those lines is the proxy's; the visitor's address is in the proxy's own log). It never records request contents,
paths, headers, codes or keys.

## Build and test

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -race ./...
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadRequest -fuzztime 30s ./internal/proto
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadRequest -fuzztime 30s ./internal/ws
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzFrames -fuzztime 30s ./internal/ws
docker build -t browsarr:local .
```

The tests state the security properties by name: `TestUnauthenticatedPeerLearnsNothing`,
`TestTLS12AndWrongALPNRejected`, `TestRevokedDeviceIsCutAtOnce`, `TestResumedSessionsAreCheckedToo`,
`TestPairingCodeIsSingleUseAndExpires`, `TestTheOwnerMustConfirmAndARefusalSpendsTheCode`,
`TestDestinationsOutsideTheScopeAreRefused`, `TestLoopbackLinkLocalAndOwnAddressAlwaysRefused`,
`TestPublicInternetRefused`, `TestHostnameIsResolvedOnceAndPinned`, `TestPhoneCannotWidenItsOwnScope`,
`TestStartupFailsClosed`, `TestAuditLogHasNoSecrets`, `FuzzReadRequest`.

For the way through a reverse proxy: `TestThroughAReverseProxyTheSameSessionRuns`,
`TestThroughAReverseProxyAnUnknownKeyLearnsNothing`,
`TestTheProxyListenerSaysTheSameToEverythingThatIsNotItsHandshake`, `TestSlowPeersAreCutOffThroughTheProxyListener`,
`TestConnectionsThroughTheProxyShareBoundedPlaces`, `TestFailuresThroughTheProxyAreNotHeldAgainstAnAddress`,
`TestOnlyTheNamedProxyMayConnect`, `TestAQuietConnectionThroughAProxyIsKeptAwake`,
`TestAProxyThatOpensTheSessionFailsOnBothSides`, `TestAProxyThatChangesAByteEndsTheSession`,
`TestTheProxyListenerIsOffUnlessAskedForAndNeverHalfOn`, `TestTheContainersOwnProxiedNameIsNeverADestination`,
`TestThePairingTextCarriesBothKindsOfAddress`, `TestATunnelStillCarriesDataAfterTheRequestTimeHasPassed`, and in `internal/ws`: `TestMalformedRequestsAreRefused`,
`TestFramesThatBreakTheRulesEndTheConnection`, `FuzzReadRequest`, `FuzzFrames`.

`test/refclient` is a phone for the command line that speaks both ways in (it is not in the image):
`go run ./test/refclient -dir ./phone pair < pairing-text`, then `... get http://192.168.0.10:8989/`.
`test/mitm` stands in the proxy's place and tries what a hostile proxy could.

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

2026-11-30: the way through a reverse proxy was added in 0.1.3. It has its own tests (above) but has not had a
hostile review yet. Found while testing it: up to 0.1.2 the time limit of the request (5 seconds) stayed in force for
everything the container wrote to the phone afterwards, so a tunnel that was still in use 5 seconds after it was
opened lost its connection. Fixed in 0.1.3 (`TestATunnelStillCarriesDataAfterTheRequestTimeHasPassed`).

## Wire format

Inside TLS 1.3 (ALPN `browsarr/1`, client certificate required), one request per connection, big endian:

```
"BRSR" | version=1 | type | length(2) | payload (at most 512 bytes)
type 1 CONNECT : port(2) | host_len(1) | host            -> status(1), then the raw byte stream
type 2 ENROLL  : code(16) | name_len(1) | name           -> status(1) after the owner answers
type 3 STATUS  : -                                       -> status(1) | length(2) | JSON
status: 0 ok, 1 refused, 2 unreachable, 3 bad request
```

Through a reverse proxy the same TLS 1.3 session runs as the payload of a WebSocket (RFC 6455) that the proxy
forwards to `BROWSARR_WS_LISTEN` as plain HTTP:

```
GET <path of the wss:// address> HTTP/1.1, Upgrade: websocket, Sec-WebSocket-Version: 13,
Sec-WebSocket-Protocol: browsarr.v1, no Origin            -> 101, Sec-WebSocket-Protocol: browsarr.v1
then binary frames in both directions; their payloads, in order, are the bytes of the TLS session above
any other well-formed request -> an empty 404; anything malformed -> the connection is closed without an answer
limits before the phone is authenticated: request head 8192 bytes (one line 4096, 64 header lines), 3 s for the
request and 3 s for the TLS handshake, frame payload 1 MiB, no extensions, no text frames, client frames masked
the container sends a ping every 25 s and frames of at most 16384 bytes
```

## Reporting a problem

If you find a way around any of the above, please open an issue, or a private security advisory on this
repository if it should not be public yet.
