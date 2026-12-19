# Quick start

From a clone to a running identity plane (haven-idp + Postgres), plus the local console UI.

[Back to the README](https://github.com/zyvorai/zyvor-haven#readme) · [Documentation map](documentation-map.md)

---

## No cluster

Haven needs **Go 1.27.1 or newer** to build from source. Ubuntu 24.04's `golang-go` package is far older (it will not build this module), so use the official tarball (any 1.27.x at or above 1.27.1; pick the current one from <https://go.dev/dl/>):

```bash
GOVER=1.27.5
curl -fsSLO "https://go.dev/dl/go${GOVER}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf "go${GOVER}.linux-amd64.tar.gz"
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile && . ~/.profile
go version            # go version go1.27.5 linux/amd64
```

Use `linux-arm64` on ARM hosts; on macOS install Go from <https://go.dev/dl/> or with Homebrew.

```bash
go build -o haven-idp ./cmd/haven-idp
./haven-idp dev                          # prints an issuer URL, a test user and an admin secret
./haven-idp dev --persist ~/.haven-dev   # keep the data between restarts
```

## Local cluster

```bash
git clone https://github.com/zyvorai/zyvor-haven.git
cd zyvor-haven

# 1. Operators (once per cluster): CloudNativePG and cert-manager
./deploy/operators/install.sh

# 2. Postgres + haven-idp
make dev     # builds haven-idp from this clone, loads it into kind/k3d/k3s/minikube, applies the overlay
make wait
make doctor
make admin
```

| | |
|---|---|
| Issuer | `http://auth.127.0.0.1.nip.io/realms/platform` |
| Admin user | `admin` in realm `platform` |
| Admin password | `make admin` prints the `kubectl` command to read secret `platform-idp` (key `admin-password`) in namespace `identity` |

```bash
# UI local
make ui-install && make ui-dev   # http://localhost:5173
```

More: [Getting started](getting-started.md) · [Deploy haven-idp (native)](deploy-native.md) · [Lab host](lab-host.md).
