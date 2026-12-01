# Browsarr container

A small container you run at home so the Browsarr phone app can open your self-hosted apps by their private
addresses (`http://192.168.0.10:8989`) from anywhere, without putting each app behind a reverse proxy.

**Status: early.** The container runs, its security tests pass, and the Android app (0.1.8 and later) can pair with
it and open apps through it. Adding a phone from the container's web page needs app 0.1.19 or later for its
button (0.1.20 or later for the button of container 0.1.5); older apps still pair with the text from the page or the terminal. Finding the apps at home through the container (0.1.6) needs app 0.1.21 or later. Since 0.1.7 the port for the reverse proxy sends a browser that opens it directly to the https page, and the page has PNG icons; app 0.1.23 shows them on its tiles and keeps the https address for a tile that was made with that port. The iPhone app does the same in its tests on the iOS Simulator, but it is not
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
- **One web page, behind a login** (0.1.4). You add, rename and remove phones on it. It runs on the same port as
  the phones (the TLS handshake tells a browser from the app), has one account, one small script of its own (it reloads a waiting page, notices when no app took the "Connect this phone" link and copies the pairing text), and can be limited to
  your home network or turned off (`BROWSARR_WEB`). The commands inside the container all still work.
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
- The web page is a login form on the open port (and on your proxy name, if you set one up). Anyone who finds it
  can try passwords: the container allows 5 wrong ones in a row and then one every 30 seconds per address, the
  same for all public addresses together, and the same for everything through the proxy together. A long
  password is what keeps it safe; there is no second factor. While someone keeps guessing through the proxy, you
  may have to wait or log in at home by the address instead. See "The web page" below for everything it shows
  before the login.
- **The first person who opens the page makes the account.** Make it right after you start the container. If
  you open the page and it asks you to log in although you never made an account, someone else made it: run
  `docker exec -it browsarr /browsarr admin reset` and make it again (then check the phone list), or remove the
  container and its `data` folder and start over.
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

`BROWSARR_ENDPOINTS` starts with this machine's address at home (`192.168.0.5:8443`). Add your own name when you
have one: `myhome.example.org:8443` if your router forwards a port to 8443, or `wss://browsarr.example.org` if
Nginx Proxy Manager is the way in (below). The phones learn these addresses when they are added.

## The web page and the account

Open `https://192.168.0.5:8443` (this machine's address, port 8443) in a browser.

**The browser warns** that the connection is not private: the container made its own certificate, because no
certificate authority knows your home address. To check that it is your container, compare the certificate's
SHA-256 (the browser shows it under the warning's details) with the line `its SHA-256, as browsers show it` in
the container's log (`docker logs browsarr`, or Portainer > Containers > browsarr > Logs). Through Nginx Proxy
Manager there is no warning: the proxy's own certificate is used.

**The first time, the page asks you to create the account**: a user name and a password of at least 10
characters. There is one account. Once it exists, the page only ever shows the login. Do this right after you
start the container: until then, whoever opens the page first makes the account.

If the page asks you to log in and you never made an account, someone else did. Start over in one of two ways:
`docker exec -it browsarr /browsarr admin reset` removes the account (and ends every login) and lists the
phones, so you can remove any you do not know with `browsarr revoke`; or remove the container and its `data`
folder and install again, which also removes every phone and gives the container a new key.

Forgot the password: `docker exec -it browsarr /browsarr admin reset`, then create the account again. Phones stay
connected. The password can be changed on the page (that logs out every other browser).

To make the account in the compose file instead of on the page, put the password in a file and give it to the
container as a Docker secret:

```yaml
    environment:
      BROWSARR_ADMIN_USER: "admin"
      BROWSARR_ADMIN_PASSWORD_FILE: /run/secrets/browsarr_password
    secrets: [browsarr_password]
secrets:
  browsarr_password:
    file: ./browsarr_password.txt   # readable by uid 65532
```

It is used only when there is no account yet. `BROWSARR_ADMIN_PASSWORD` (a password in the environment) is
refused: it would show in `docker inspect`.

## Add a phone

1. In the phone's Browsarr app: Settings > Browsarr. Type the page's address there and press **Open in browser**
   (or open the page any other way).
2. Log in and press **Add a phone**.
3. - On the phone itself: press **Connect this phone**. The app opens and connects.
   - On a computer: in the app, press **Scan QR code** and scan the code on the page (or copy the text under
     **Enter as text** into **Paste text**).
4. The page says **Connected: <the phone's name>** and the phone is in the list.

There is nothing to compare and nothing to allow (since 0.1.5; the owner's decision). Having the code is what
lets a phone in: the code behind the button, the QR code and the text is the same 128-bit random value, made only
for someone logged in on the page (or at a terminal on the server), it works once and for ten minutes, and up to
three can be open at once. The first phone that uses it is added; a phone you did not mean shows up in the list
with its name and fingerprint, and **Remove** ends its access at once. Each new code and each added phone is a
line in the audit log (name, fingerprint, where the code was made).

If **Connect this phone** does not open the app (the app is not on the phone, or it is older than 0.1.20), the
page says so after a moment and opens **Enter as text**: **Copy text**, then in the app Settings > Browsarr >
Paste text. In an Android browser the button is an `intent:` link for the app's package (`app.browsarr`), so that
no other app can take the code, and Chrome opens the container's short page saying so (with a link back to the text) when the app is missing;
elsewhere it is `browsarr://pair/...`. Opened inside the Browsarr app (as a tile), the app takes the link itself.

The app connects at once when the link is for the page the app itself just opened (**Open in browser** on its
Browsarr screen, or the page open in one of its tiles) and pairs through that address only. A link that comes
from anywhere else shows the container's address in the app and asks first: otherwise any web page could pair the
phone with a container of its own choosing.

On the page: rename a phone, remove it (its open connections are cut at once and it cannot come back), see when
it was last seen and what it may reach. What a phone may reach is changed at the terminal (`browsarr scope`).

At the terminal, as before:

```sh
docker exec -it browsarr /browsarr pair --name "my phone"     # QR code and pairing text; says "Connected" when the phone used it
docker exec -it browsarr /browsarr devices
docker exec -it browsarr /browsarr revoke "my phone"           # ends access at once, open connections too
docker exec -it browsarr /browsarr scope "my phone" --set 192.168.0.10:8989,192.168.0.11:7878
docker exec -it browsarr /browsarr log -n 100
docker exec -it browsarr /browsarr admin reset                 # remove the web page's account
```

Once paired, every app you registered at a private address (`192.168…`, `10…`, `172.16…`, a name without a dot)
is opened through your Browsarr container, at home and away. That way the other end is always your own container,
never a stranger's device that happens to have the same address on some other network. If the container only
knows its address at home, the app says so: it then works on your home Wi-Fi only, until you add a way in from
outside (a forwarded port or Nginx Proxy Manager) and add the phone again.

## Find the apps at home (0.1.6)

In the app, **Find apps on my network** (and, on the Browsarr screen once connected, **Find apps at home and add
them**) asks the container to look around your home network: the container tries the ports self-hosted apps use
on the addresses the phone may reach and tells the phone which ones are open; the phone then opens each of them
through the container, like a tile, to see which app it is, and lists them to add as tiles. It works away from
home too. With a container from before 0.1.6 the phone looks at the Wi-Fi it is on by itself, and says that
searching from away needs 0.1.6.

What the container does, and does not do:

- **Only for a paired phone**, inside the same authenticated connection as everything else. An unknown key fails
  in the handshake as always.
- **Nothing a phone could not reach anyway.** Every address and port it tries passes the same check as a connection
  of that phone (its own scope, the container's `BROWSARR_SCOPE`, and the rules that are always on: never loopback,
  link-local, multicast, the public internet, the container itself, its published address, or its own Docker
  network without a rule written for it). A phone limited to single addresses (`browsarr scope`) has only those
  tried. Network and broadcast addresses are skipped.
- **A plain TCP connect scan.** From a Docker bridge network nothing else gets out (no ARP, no mDNS, no
  broadcasts). The container opens a connection and closes it at once; it sends nothing, reads nothing and fetches
  no page. Which app answers is found out by the phone through ordinary connections, so the container never acts as
  a web client that could be steered.
- **Bounded.** At most 1024 addresses per search (a /22). A scope wider than that (`10.0.0.0/8`,
  `172.16.0.0/12`) is not searched as a whole: only the /24 around each private address of the container in
  `BROWSARR_ENDPOINTS` (the machine it runs on, e.g. `192.168.0.5:8443` -> `192.168.0.0/24`); without one, the phone
  is told the scope is too wide and how to narrow it. The phone names the ports (at most 128, from its catalog of
  apps, plus at most 8 ports used only to tell whether a machine is there), so the container needs no update when
  the catalog grows. A machine counts as there when one of those few ports answers or refuses within 0.4 s; its app
  ports get 0.7 s each. At most 128 connection attempts at once, 64 machines at once, 120 s for a whole search, 512
  open ports reported at most. One search at a time per phone, two at once in the container, 10 s between the end of
  a phone's search and its next. The phone sees the progress and can stop it; closing the connection ends it in the
  container at once, and so does removing the phone or changing its scope.
- **Logged without the results.** The audit log gets who searched which networks with how many addresses and
  ports, how it ended, how many open ports it found and how many attempts it made (`search`, `search_end`,
  `search_busy`), never which addresses answered.

A paired phone could already find the same by opening connections one by one; the search only makes it fast, and the
limits above keep it from loading your network.

## Behind Nginx Proxy Manager

Use this when you already run Nginx Proxy Manager (NPM) and do not want to open another port on your router. You
need a name that points to your home (`browsarr.example.org`), the same way your other proxy hosts have one. The
one proxy host serves both the web page and the phones' connections.

**1.** In `compose.yml`, add the name to `BROWSARR_ENDPOINTS`: `"192.168.0.5:8443,wss://browsarr.example.org"`,
then `docker compose up -d`.

**2. Add the proxy host in NPM**: Hosts > Proxy Hosts > Add Proxy Host.

| Tab | Field | Value |
|---|---|---|
| Details | Domain Names | `browsarr.example.org` |
| Details | Scheme | `http` |
| Details | Forward Hostname / IP | this machine's address, `192.168.0.5` (or `browsarr` with `compose.npm.yml`) |
| Details | Forward Port | `8080` |
| Details | **Websockets Support** | **on** |
| Details | Cache Assets, Block Common Exploits | either |
| Details | Access List | Publicly Accessible (a password in front would only keep the app out: the app proves itself with its key, inside, and the page has its own login) |
| SSL | SSL Certificate | "Request a new SSL Certificate" or one you have |
| SSL | Force SSL | on |
| SSL | HTTP/2 Support | either |
| Advanced | | leave empty |

**3. Check it.** Open `https://browsarr.example.org`: the Browsarr login (or "create the account") appears.
`502 Bad Gateway` means NPM cannot reach the container (wrong address or port). Through the proxy the page lets
nobody log in (or create the account) until the browser has opened a WebSocket through that same proxy host, so
a proxy host with Websockets Support off shows only how to turn it on, instead of letting you in and failing
later on the phone; this check needs JavaScript in the browser.

**4. Add a phone** as above, from this page. The pairing code now holds `wss://browsarr.example.org`, and the app
connects to that name, at home and away.

The page through the proxy works only over https: its login cookie is marked `Secure`, so a browser does not keep
it over plain http. Opening the 8080 port directly (`http://192.168.0.5:8080`, or with a name of the https port)
sends the browser (GET and HEAD) to the https page at home since 0.1.7: a `302` to the address in
`BROWSARR_ENDPOINTS` whose host is the one the browser asked for, else the first address there that is inside the
home network (a private or link-local IP address, a name without a dot, or a name under `.local`, `.lan`, `.home`,
`.home.arpa` or `.internal`), with the header `Browsarr-Page` naming the same address (the phone app recognises the
container's listener by it and keeps the https address for the tile). The target is always one of those configured
addresses, never anything taken from the request. Without such an address the note to use the https port stays,
with a link to `https://<that IP address>:8443/` when the browser asked for a private IP address. A name that is
not in `BROWSARR_ENDPOINTS` still gets `421`. The container does not use what the proxy says about the visitor (`X-Forwarded-For`, `X-Real-IP`,
`X-Forwarded-Proto`) for anything.

`compose.npm.yml` is the same container with no port published at all, on NPM's Docker network (Forward
Hostname `browsarr`). With it, `BROWSARR_WS_PROXY` set to that network's range (`docker network inspect <the
network> --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'`) makes sure nothing but NPM can connect to the port.

NPM closes a connection nothing has moved through for 90 seconds. The container sends a WebSocket ping every 25
seconds, so a quiet connection stays open. Other reverse proxies that
forward WebSockets (Caddy, Traefik, a Cloudflare tunnel) should work the same way; only NPM has been tested.

## The web page: what it shows and to whom

Before the login, to anyone who reaches it: the login form (or, before the account exists, the form to create
it), the Browsarr name and mark (`/favicon.svg`, and since 0.1.7 the same mark as `/favicon.ico` with 16, 32 and
48 pixels and `/apple-touch-icon.png` with 180, made by `webassets/gen_icons.go`, so a phone or browser that cannot
draw SVG shows the mark too), its style sheet and its one script, and short error pages. Through the proxy,
before that: a page that checks for WebSockets, and the answer to that check (a WebSocket that is opened and
closed at once, only for a browser that got its id from that page, from the page's own origin). Not the version, not the phones, not the
addresses, not whether a user name exists ("the user name or password is wrong" either way, and the check takes
the same time). The https port's certificate (the container's own, naming nobody) was visible before 0.1.4 too.

After the login: the phones (name, fingerprint, dates, what they may reach), the container's version,
fingerprint and the addresses phones use, and the pairing codes you open.

How it is built: Go's standard `net/http` with explicit time and size limits (request head 8 KiB, form 8 KiB, 5 s
for the head, 15 s for the request, at most 32 page connections at once), pages made with `html/template`, one
script of 10 lines that reloads a page while it waits for a phone (everything works without it), `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: same-origin` (with `no-referrer` browsers send `Origin: null` with the page's own forms), `Cache-Control: no-store`. The login cookie is `__Host-browsarr`: `Secure`,
`HttpOnly`, `SameSite=Strict`, a random 256-bit id kept on the server, ending after 30 minutes without use, 12
hours at most, at logout, at a password change and at a restart. Every form carries a token of its session and
is refused when the browser says it came from another site (`Origin`, `Sec-Fetch-Site`). The page answers only to
an IP address or a name in `BROWSARR_ENDPOINTS` (a page elsewhere that points its own name at your address gets
nothing). The password is kept as PBKDF2-HMAC-SHA256, 600,000 rounds, random salt; at most two are checked at
once. The audit log records logins, failed logins, account creation (with the address it came from), password
changes, phones added, renamed and removed; never a password, user name typed at a failed login, cookie or code.

| `BROWSARR_WEB` | |
|---|---|
| `on` (default) | on the https port and through the proxy host |
| `lan` | only on the https port and only from private addresses that are not Docker's own (Docker's port forwarding for IPv6, for the host itself and for rootless Docker makes connections look as if they came from the container's own network; those are refused). Better still: do not forward the port and do not add a proxy host. |
| `off` | no page: a browser gets no answer, as before 0.1.4; phones are added at the terminal |

The image is built by this repository's workflow (`.github/workflows/image.yml`) for amd64 and arm64 and
signed without a key: the signature says which workflow run built it. To check it before you run it:

```sh
cosign verify ghcr.io/namho-kang/browsarr:0.1.7 \
  --certificate-identity-regexp '^https://github.com/Namho-Kang/browsarr/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To build it yourself instead: `git clone` this repository and `docker build -t browsarr:local server`.

| Setting | Meaning |
|---|---|
| `BROWSARR_SCOPE` (required) | What paired phones may reach: private networks (`192.168.0.0/24`) and/or single addresses with a port (`192.168.0.10:8989`), comma separated. Public address space is refused. |
| `BROWSARR_ENDPOINTS` (required) | How phones reach the container, comma separated: `192.168.0.5:8443`, `myhome.example.org:8443`, and behind a reverse proxy `wss://browsarr.example.org` (a port and a path of letters, digits and `-_.~/` may follow: `wss://browsarr.example.org:8443/some-words`). The web page answers to these names and to IP addresses. |
| `BROWSARR_WS_LISTEN` | Turns on the port for a reverse proxy, e.g. `:8080`. It carries the web page and the phones' connections for the `wss://` names. |
| `BROWSARR_WS_PROXY` | The reverse proxy's address or network (`172.18.0.3` or `172.18.0.0/16`, comma separated). When set, nothing else can connect to the `BROWSARR_WS_LISTEN` port. |
| `BROWSARR_WEB` | `on` (default), `lan` or `off`: see above. |
| `BROWSARR_ADMIN_USER`, `BROWSARR_ADMIN_PASSWORD_FILE` | Make the account at the first start instead of on the page (the password from a file). |
| `BROWSARR_LOG_DAYS` | Days the audit log is kept (default 30). |

Apps that run in Docker on the same machine as the container: use the machine's own address in your network
(`192.168.0.5:8989`), not an address inside Docker. The Browsarr container's own Docker network is closed unless you add a rule
written for it.

The audit log records time, device, destination, result and byte count, and `"via":"proxy"` for what came through
the reverse proxy (the address in those lines is the proxy's; the visitor's address is in the proxy's own log). It never records request contents,
paths, headers, codes, passwords or keys.

## Build and test

```sh
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -race ./...
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadRequest -fuzztime 30s ./internal/proto
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadEvent -fuzztime 30s ./internal/proto
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzReadRequest -fuzztime 30s ./internal/ws
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzFrames -fuzztime 30s ./internal/ws
docker run --rm -v "$PWD":/src -w /src golang:1.25 go test -mod=vendor -run xxx -fuzz FuzzProxyHead -fuzztime 30s ./internal/server
docker build -t browsarr:local .
```

The tests state the security properties by name: `TestUnauthenticatedPeerLearnsNothing`,
`TestTLS12AndWrongALPNRejected`, `TestRevokedDeviceIsCutAtOnce`, `TestResumedSessionsAreCheckedToo`,
`TestPairingCodeIsSingleUseAndExpires`, `TestTheFirstPhoneWithTheCodeIsAddedAtOnceAndTheCodeIsSpent`, `TestAClosedTerminalOfferTakesNoPhone`,
`TestDestinationsOutsideTheScopeAreRefused`, `TestLoopbackLinkLocalAndOwnAddressAlwaysRefused`,
`TestPublicInternetRefused`, `TestHostnameIsResolvedOnceAndPinned`, `TestPhoneCannotWidenItsOwnScope`,
`TestStartupFailsClosed`, `TestAuditLogHasNoSecrets`, `FuzzReadRequest`.

For the search of the network (0.1.6): `TestSearchReportsTheOpenPortsAndNothingElse`, `TestAnUnknownKeyCannotSearch`,
`TestASearchTouchesNothingAConnectRefuses`, `TestAPhoneWithANarrowScopeSearchesOnlyItsOwnAddresses`,
`TestAWideScopeIsSearchedOnlyAroundTheContainersOwnAddress`, `TestASearchLooksAtNoMoreThan1024Addresses`,
`TestTheSearchRequestIsBounded`, `TestTheSearchStopsAt512OpenPorts`, `TestOneSearchAtATimeAndACoolDown`,
`TestClosingTheConnectionEndsTheSearch`, `TestTheSearchEndsAtItsTimeBudget`, `TestARevokedPhonesSearchEndsAtOnce`,
`TestTheAuditLogSaysWhoSearchedWhereButNotWhatWasFound`, `TestStatusSaysTheContainerCanSearch`, and in
`internal/proto`: `TestMalformedSearchIsRefused`, `TestSearchVectors` (the same `search-vectors.json` the apps test
against), `FuzzReadRequest`, `FuzzReadEvent`. `go run ./test/refclient -dir ./phone search` runs a search from
the command line and prints its events.

For the way through a reverse proxy: `TestThroughAReverseProxyTheSameSessionRuns`,
`TestThroughAReverseProxyAnUnknownKeyLearnsNothing`,
`TestTheProxyListenerSaysTheSameToEverythingThatIsNotItsHandshake`, `TestSlowPeersAreCutOffThroughTheProxyListener`,
`TestConnectionsThroughTheProxyShareBoundedPlaces`, `TestFailuresThroughTheProxyAreNotHeldAgainstAnAddress`,
`TestOnlyTheNamedProxyMayConnect`, `TestAQuietConnectionThroughAProxyIsKeptAwake`,
`TestAProxyThatOpensTheSessionFailsOnBothSides`, `TestAProxyThatChangesAByteEndsTheSession`,
`TestTheProxyListenerIsOffUnlessAskedForAndNeverHalfOn`, `TestTheContainersOwnProxiedNameIsNeverADestination`,
`TestThePairingTextCarriesBothKindsOfAddress`, `TestATunnelStillCarriesDataAfterTheRequestTimeHasPassed`, and in `internal/ws`: `TestMalformedRequestsAreRefused`,
`TestFramesThatBreakTheRulesEndTheConnection`, `FuzzReadRequest`, `FuzzFrames`.

For the web page (0.1.4): `TestABrowserGetsThePageOnTheHTTPSPortAndIsNeverAskedForACertificate`,
`TestWithThePageOffABrowserGetsNoHandshake`, `TestTheFirstVisitorCreatesTheAccountAndAfterThatOnlyTheLoginIsShown`,
`TestTheAccountCanBeSetInTheComposeFileWithThePasswordInAFile`, `TestLoginsAreLimitedAndComeBackByThemselves`,
`TestSessions`, `TestAFormFromAnotherSiteIsRefused`, `TestOnlyKnownHostNamesAreServed`,
`TestEveryAnswerCarriesTheSecurityHeaders`, `TestAPhoneWithThePagesCodeIsAddedAtOnce`,
`TestACancelledExpiredOrAlreadyKnownRequestEnrolsNothing`, `TestTheConnectLinkHasAFormForEachBrowserAndAWayOnWhenNoAppTakesIt`,
`TestThePageOriginThroughTheProxyIsTheConfiguredAddress`, `TestThePageKeepsAtMostThreeOffersOpen`,
`TestThePageAndThePhonesShareTheProxyHost`, `TestWithThePageOnlyAtHomeTheProxyDoesNotServeIt`,
`TestAnAccountResetEndsSessionsAndKeepsPhones`, `TestNothingSecretReachesTheAuditLog`, `TestPairingVectors`,
`TestThroughAProxyThePageWantsAWebSocketFirst`, `TestALoginFormSentWithAStillValidSessionLogsIn`,
`TestABrowserThatRefusesTheCertificateDoesNotSlowItsAddressDown`,
`FuzzProxyHead`.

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
connected after the owner's terminal left (since 0.1.5 there is no approval to wait for:
`TestAClosedTerminalOfferTakesNoPhone`); network and
broadcast addresses counted as hosts (`TestNetworkAndBroadcastAddressesAreNotHosts`). No human security
professional has reviewed the container yet.

2026-11-30: the way through a reverse proxy was added in 0.1.3. It has its own tests (above) but has not had a
hostile review yet. Found while testing it: up to 0.1.2 the time limit of the request (5 seconds) stayed in force for
everything the container wrote to the phone afterwards, so a tunnel that was still in use 5 seconds after it was
opened lost its connection. Fixed in 0.1.3 (`TestATunnelStillCarriesDataAfterTheRequestTimeHasPassed`).

2026-12-01: the web page (0.1.4) is new. It has its own tests (above) and was checked with a real browser engine
and a real Nginx Proxy Manager, but it has not had a hostile review. Neither has the rest of 0.1.4.

2026-12-01: 0.1.5 adds the phone that presents a valid code at once (no Allow on the page, no y at the terminal),
gives "Connect this phone" a form for each kind of browser and a way on when no app takes it. Not reviewed yet.

2026-12-01: 0.1.6 adds the search of the network for a paired phone (above, "Find the apps at home"). It reuses the
policy of CONNECT for every attempt and has its own tests (above), a fuzzed request parser and an end-to-end run in
Docker (a dropping machine, a machine outside the scope whose log shows no connection). Found while testing it with
the apps: more than four handshakes at once from one address push each other out (the limit of handshakes in
progress per address), so the apps read at most three pages through the container at once. Not reviewed yet.

2026-12-01: 0.1.7 sends a browser on the reverse-proxy port to the https page (above, "Behind Nginx Proxy Manager")
and serves the mark as PNG icons before the login. Tests: `TestTheProxyListenerOpenedDirectlySendsTheBrowserToTheHTTPSPage`,
`TestTheProxyListenerWithoutAHomeEndpointLinksToHTTPS`, `TestTheIconsAreServedBeforeLogin`. Not reviewed yet.

## Wire format

The https port speaks to two kinds of client, told apart in the TLS handshake by ALPN: a client that offers
`browsarr/1` (the app) gets exactly what it got before 0.1.4: TLS 1.3, a client certificate required, an unknown key
refused inside the handshake. Any other client (a browser) gets the web page: TLS 1.2 or 1.3, `http/1.1`, no client
certificate asked. With `BROWSARR_WEB=off` every client gets the app's handshake, as before.

Inside TLS 1.3 (ALPN `browsarr/1`, client certificate required), one request per connection, big endian:

```
"BRSR" | version=1 | type | length(2) | payload (at most 512 bytes)
type 1 CONNECT : port(2) | host_len(1) | host            -> status(1), then the raw byte stream
type 2 ENROLL  : code(16) | name_len(1) | name           -> status(1); since 0.1.5 at once (0 ok, or 1 when the key is known already)
type 3 STATUS  : -                                       -> status(1) | length(2) | JSON; since 0.1.6 the JSON has "search":1
type 4 SEARCH  : alive_count(1) | alive ports(2 each, at most 8) | count(1) | ports(2 each, 1 to 128); no port 0,
                 none twice                              -> status(1): 0, then events until the container closes;
                                                            5 busy, then seconds to wait(2); 1 too many connections
  event: kind(1) | length(2) | JSON (at most 1024 bytes)
    1 start    {"networks":[...],"hosts":n,"ports":n,"wide":[...],"skipped":[...],"more":n}
    2 progress {"done":n,"total":n}   (machines looked at, at most every 250 ms)
    3 found    {"host":"192.168.0.10","port":8989}
    4 end      {"reason":"done"|"time"|"limit","found":n}   (none when the phone left or was removed)
  the phone ends a search by closing the connection (or sending any byte)
status: 0 ok, 1 refused, 2 unreachable, 3 bad request, 4 (ENROLL, 0.1.4) nobody answered in time or the offer
was cancelled, 5 (SEARCH, 0.1.6) not now. An app from before 0.1.4 reads every status but 0 as "not enrolled".
A container from before 0.1.6 closes a SEARCH without an answer, like any request it does not know.
```

The pairing text (QR code, the text to paste) is `browsarr:` + base64url(JSON) `{"v":1,"pin":"<64 hex>","code":"<base64url, 16 bytes>","endpoints":[...],"ws":[...]}`.
When the page was opened by an IP address on the https port, that address is added to `endpoints`.
The page's "Connect this phone" link (0.1.5) carries the same base64url part: `browsarr://pair/<it>`, or in an
Android browser `intent://pair/<it>#Intent;scheme=browsarr;package=app.browsarr;action=android.intent.action.VIEW;category=android.intent.category.BROWSABLE;S.browser_fallback_url=https://<the page>/noapp?id=<offer>;end`
(the fallback only when the page knows its own address). Up to 0.1.4 the link was the pairing text itself.

Through a reverse proxy the same TLS 1.3 session runs as the payload of a WebSocket (RFC 6455) that the proxy
forwards to `BROWSARR_WS_LISTEN` as plain HTTP:

```
GET <path of the wss:// address> HTTP/1.1, Upgrade: websocket, Sec-WebSocket-Version: 13,
Sec-WebSocket-Protocol: browsarr.v1, no Origin            -> 101, Sec-WebSocket-Protocol: browsarr.v1
then binary frames in both directions; their payloads, in order, are the bytes of the TLS session above
any other well-formed request -> an empty 404 (with BROWSARR_WEB=on: the web page instead, for requests without
an Upgrade header); anything malformed -> the connection is closed without an answer
limits before the phone is authenticated: request head 8192 bytes (one line 4096, 64 header lines), 3 s for the
request and 3 s for the TLS handshake, frame payload 1 MiB, no extensions, no text frames, client frames masked
the container sends a ping every 25 s and frames of at most 16384 bytes
```

## Reporting a problem

If you find a way around any of the above, please open an issue, or a private security advisory on this
repository if it should not be public yet.
