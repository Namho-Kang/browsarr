# Guide for agents

This file is for an AI agent that a person has asked to install or update the Browsarr container on their Docker host. Follow it top to bottom. The full reference is [server/README.md](server/README.md).

## What you are installing

One container named `browsarr`. Phones the owner adds can reach addresses inside the home network through it. It listens on two ports:

| Port in the container | Purpose | Who connects |
|---|---|---|
| 8443 | The web page (https, the container's own certificate) and the phones' connections | Browsers and phones at home; phones from outside if the router forwards a port to it |
| 8080 | Plain http for a reverse proxy: the same web page and the phones' connections as WebSocket | Only the reverse proxy (for example Nginx Proxy Manager). Never forward it on the router |

The image is `ghcr.io/namho-kang/browsarr:<version>`. Take the version from `server/compose.yml` on `main`.

## Ask the user before you start

Ask only for what you cannot find out yourself.

1. The Docker host's address on the home network, for example `192.168.0.5`. You can usually read it from the host (`ip -4 -o addr show scope global`); confirm it with the user if there is more than one.
2. The home network range phones may reach, for example `192.168.0.0/24`. Default to the /24 around the host's address.
3. How phones get in from outside. One of:
   - not at all (home Wi-Fi only),
   - a router port forwarded to 8443, with a name such as `myhome.example.org`,
   - Nginx Proxy Manager, with a name such as `browsarr.example.org`.

Check yourself whether ports 8443 and 8080 are free on the host (`ss -ltn`). If 8080 is taken, publish another host port to the container's 8080, for example `"8444:8080"`, and use that number as the proxy's forward port.

## Install

```sh
mkdir -p /opt/browsarr && cd /opt/browsarr
curl -fsSLO https://raw.githubusercontent.com/Namho-Kang/browsarr/main/server/compose.yml
mkdir data && chown 65532:65532 data && chmod 700 data
```

Edit `compose.yml`:

- `BROWSARR_SCOPE`: the network range from question 2.
- `BROWSARR_ENDPOINTS`: a comma-separated list. Put the host's home address first (`192.168.0.5:8443`). Then add the way in from outside, if there is one: `myhome.example.org:8443` for a forwarded port, or `wss://browsarr.example.org` for a reverse proxy. The web page answers only to these names and to IP addresses.
- `ports`: keep `"8443:8443"`. Keep the 8080 line only if a reverse proxy will be used, and change its host side if 8080 is taken.

If the host runs Watchtower or a similar updater, add this label so the container is updated on purpose and not by surprise:

```yaml
    labels:
      com.centurylinklabs.watchtower.enable: "false"
```

Start it:

```sh
docker compose up -d
```

A named volume works in place of `./data` and needs no `chown`:

```yaml
    volumes:
      - browsarr-data:/data
volumes:
  browsarr-data:
```

## Check the result

Run these and compare with the expected output.

```sh
docker exec browsarr /browsarr version     # the version you installed
docker exec browsarr /browsarr health      # exit code 0
docker logs browsarr                       # "Browsarr <version> listening on :8443", the scope, the web page addresses
curl -sk -o /dev/null -w '%{http_code}\n' https://<host address>:8443/       # 200
```

If a reverse proxy will be used, check the proxy port with the public name as the Host header:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: browsarr.example.org' http://<host address>:<8080 or the port you chose>/   # 200
```

A `421` from that port means the Host name is not in `BROWSARR_ENDPOINTS`. Requests to that port by IP address get a `302` to the https page at the home address in `BROWSARR_ENDPOINTS` (since 0.1.7; `421` when no home address is there); that is expected.

## Nginx Proxy Manager

If the user chose Nginx Proxy Manager, the proxy host needs these values. Set them yourself only if the user gave you access to it.

| Field | Value |
|---|---|
| Domain Names | the name, for example `browsarr.example.org` |
| Scheme | `http` |
| Forward Hostname / IP | the Docker host's home address |
| Forward Port | `8080`, or the host port you published for it |
| Websockets Support | on |
| SSL | a certificate for the name, Force SSL on |
| Advanced | empty |

Do not point the proxy at 8443. That port speaks a protocol of its own and the proxy will answer 502.

Opening `https://browsarr.example.org` should show the Browsarr page. A page that says WebSocket is off means Websockets Support is not on for that proxy host. `502 Bad Gateway` means the proxy cannot reach the forward address or port.

## Hand over to the user

Stop here and tell the user to do these steps themselves:

1. Open `https://<host address>:8443` (or the public name) in a browser and create the account now. Until an account exists, whoever opens the page first creates it. The browser warns about the certificate on the home address because the container made its own; that is expected.
2. In the Browsarr phone app: Settings > Browsarr, type the page's address, press "Open in browser".
3. Log in, press "Add a phone", then "Connect this phone".

Tell the user which address to open, which port you published for the proxy if you changed it, and where the compose file is.

## What not to do

- Do not create the web account for the user, and do not choose or store their password.
- Do not run `browsarr pair` and show or log its output. The QR code and the pairing text are a secret that adds a phone. If the user wants terminal pairing, give them the command to run themselves: `docker exec -it browsarr /browsarr pair --name "my phone"`.
- Do not forward or expose the 8080 port to the internet. Only the reverse proxy may reach it.
- Do not set `BROWSARR_ADMIN_PASSWORD`. The container refuses to start with it. If the user wants the account in the compose file, use `BROWSARR_ADMIN_USER` with `BROWSARR_ADMIN_PASSWORD_FILE` and a Docker secret, as described in [server/README.md](server/README.md).
- Do not widen `BROWSARR_SCOPE` beyond what the user asked for. Paired phones can reach everything inside it.
- Do not stop, restart or change any other container on the host.
- Do not run `browsarr admin reset` or `browsarr revoke`, and do not delete the data folder or volume, unless the user asks. They remove the account or cut off phones.

## Update

```sh
cd /opt/browsarr
docker exec browsarr /browsarr devices        # note the phones before
sed -i 's#ghcr.io/namho-kang/browsarr:[0-9.]*#ghcr.io/namho-kang/browsarr:<new version>#' compose.yml
docker compose up -d
docker exec browsarr /browsarr version
docker exec browsarr /browsarr health
docker exec browsarr /browsarr devices        # the same phones after
```

The data folder holds the container's key, the account and the phones. Keep it across updates and phones stay connected. Some app features need a minimum container version and the reverse; the status paragraph at the top of [server/README.md](server/README.md) lists them.

## Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| The container exits with "not starting: BROWSARR_SCOPE is not set" | A required setting is missing | Set `BROWSARR_SCOPE` and `BROWSARR_ENDPOINTS` |
| Permission error on `/data` at start | The data folder is not owned by uid 65532 | `chown 65532:65532 data && chmod 700 data`, or use a named volume |
| `502` through the proxy | The proxy forwards to 8443, or to the wrong address or port | Forward to the 8080 port with scheme `http` |
| The page says WebSocket is off | Websockets Support is off on the proxy host | Turn it on |
| `421` | The name used is not in `BROWSARR_ENDPOINTS` | Add `wss://<name>` and run `docker compose up -d` |
| The login page appears but the user never made an account | Someone else opened the page first | See "The web page and the account" in [server/README.md](server/README.md) |
| The phone connects at home but not away | No way in from outside, or the phone was added before one existed | Add the forwarded port or proxy name to `BROWSARR_ENDPOINTS`, then add the phone again |

## Remove

```sh
cd /opt/browsarr && docker compose down
```

Ask the user before deleting the data folder or volume. Deleting it removes the account, every phone and the container's key.

## Working on this repository

The container source is in `server/` (Go, standard library plus a vendored QR encoder). `docker build server` runs the tests as part of the build. The test, fuzz and build commands are under "Build and test" in [server/README.md](server/README.md). Releases are made by pushing a tag `v<version>`; the workflow in `.github/workflows/image.yml` tests, builds, publishes and signs the image.
