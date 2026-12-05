# Browsarr

Browsarr is a phone browser for the web apps you host yourself: Sonarr, Portainer, Jellyfin, Home Assistant and the rest. Each app is a tile. You tap it and the app opens, already signed in.

![Browsarr on an Android phone: the home screen, an app opened, a desktop table shown as cards, and the add screen](docs/img/android.png)

![Browsarr on an iPhone: the same four screens](docs/img/iphone.png)

This repository holds the Browsarr container (the part you run at home), its documentation and the privacy policy. The phone app's source is not published here.

## Status

Early. The Android app is in testing on Google Play and is not public yet. The iPhone app builds and passes its tests on the iOS Simulator but is not distributed. The container runs on the author's own home server. Nobody outside the project has reviewed the security of any of it.

## What the app does

- Keeps a tile for each app, with a catalog of about a hundred self-hosted apps that fills in the name, icon and usual port.
- Saves the sign-in for an app if you want and fills it in for you. The password is encrypted with a key held by the phone (Android Keystore, iPhone Keychain).
- Gives each app its own cookies and page data, so two apps on the same server do not sign each other out.
- Makes desktop-only pages usable on a phone: wide tables become cards, and pages without a mobile layout are scaled to fit.
- Adds apps for you. It can search the network you are on, read the proxy hosts from Nginx Proxy Manager, or read the running containers from Portainer.
- Holds several addresses on one tile, for example a public name and the address at home, and opens the first one that answers.
- Runs in Korean when the phone is set to Korean and in English otherwise.

There is no account, no advertising and no analytics. The developer runs no server that the app talks to. See the [privacy policy](PRIVACY.md).

## Reaching your apps from outside

An app at `http://192.168.0.10:8989` opens at home and nowhere else. Browsarr gives you three ways around that.

| Way | What you set up | What stays the same |
|---|---|---|
| A public name for each app | A reverse proxy and a name per app, as you may already have | Nothing changes in Browsarr; add the tile with that name |
| The Browsarr container | One small container at home, and one way in: a forwarded port or one Nginx Proxy Manager host | Tiles keep their home addresses and open from anywhere |
| Tailscale inside the app | Tailscale on the server; sign in once in the app | The phone's VPN slot stays free for another app |

The second way is what this repository is for.

## The Browsarr container

The container lets phones you have added reach addresses inside your home network, and nothing else. The phone and the container authenticate each other with keys (TLS 1.3, both sides), so a reverse proxy in the path carries only encrypted bytes. What a phone may reach is limited to the network range you write in the compose file.

Run it:

```sh
mkdir browsarr && cd browsarr
curl -fsSLO https://raw.githubusercontent.com/Namho-Kang/browsarr/main/server/compose.yml
mkdir data && sudo chown 65532:65532 data && chmod 700 data
# edit BROWSARR_SCOPE and BROWSARR_ENDPOINTS in compose.yml, then:
docker compose up -d
```

Then:

1. Open `https://<the server's address>:8443` in a browser. The browser warns about the certificate because the container made its own. Create the account right away: until an account exists, whoever opens the page first creates it.
2. In the phone app, go to Settings > Browsarr, type that address and press "Open in browser".
3. Log in, press "Add a phone", then "Connect this phone". The app opens and connects.

From then on, tiles with a home address open through the container, at home and away. In the app, "Find apps at home and add them" asks the container to look around your network and lists what it finds.

To use it away from home the container needs a way in. Forward a router port to 8443, or add one proxy host in Nginx Proxy Manager with Websockets Support on. Both are described in [server/README.md](server/README.md), along with what the container protects and what it does not, every setting, the terminal commands and the wire format.

If you already use WireGuard or Tailscale for everything, you do not need the container.

## For AI agents

If you are an agent asked to install the container for someone, read [AGENTS.md](AGENTS.md) first. It lists what to ask the user, the exact steps, how to check the result and what to leave to the user.

## Images and versions

Images are built by this repository's workflow for amd64 and arm64, published to `ghcr.io/namho-kang/browsarr`, and signed with cosign. Each release has a tag (`v0.1.7` builds image `0.1.7`). The compose file on `main` names the current version.

```sh
cosign verify ghcr.io/namho-kang/browsarr:0.1.7 \
  --certificate-identity-regexp '^https://github.com/Namho-Kang/browsarr/\.github/workflows/image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Reporting a problem

Open an issue in this repository. For a security problem, see "Reporting a problem" at the end of [server/README.md](server/README.md).

## License

Apache-2.0. See [LICENSE](LICENSE). Product names and logos shown in the app belong to their owners and are used only to identify the apps.
