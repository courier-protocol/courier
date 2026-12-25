# Gateway in a container

The image contains one static program and the certificates of the public authorities.
It has no shell and runs as user 65532. The gateway holds no keys of devices, stores
nothing and opens no port. It speaks to BlueZ of the host over the system bus.

| File | Purpose |
|---|---|
| `build.sh` | Builds the images for amd64 and arm64 |
| `host/prepare.sh` | Prepares a host or a node |
| `compose.yaml` | The gateway on one machine |
| `compose.private.yaml` | Addition for a server in the own network |
| `../kubernetes/base` | DaemonSet for nodes with a Bluetooth adapter |
| `../kubernetes/private` | The same for a server in the own network |

## Quick start

Build on a machine with Docker. The result is one image per processor (4.4 MB for
arm64, 4.6 MB for amd64, compressed).

```sh
deploy/container/build.sh courier-gateway:dev
```

On the machine with the adapter:

```sh
cd deploy/container
sudo host/prepare.sh                # user, bus policy, AppArmor profile
host/prepare.sh check               # no line may start with MISSING
COURIER_GATEWAY_IMAGE=courier-gateway:dev-amd64 docker compose up -d
docker compose logs -f
```

The gateway prints `scan started` and `online`. Without an adapter or without BlueZ it
ends with an error, and Docker starts it again.

## What the host needs

- Linux with BlueZ 5 as a running service, and one Bluetooth adapter. The gateway uses
  the first adapter.
- The user `courier-gateway` with the number 65532. The bus reads the number of the
  process from the socket and closes the connection if the host has no such user. The
  error in the gateway is then `Did not receive a reply`.
- The bus policy `host/dbus-courier-gateway.conf`. The socket gives the container
  access to the complete system bus. The policy permits BlueZ only, without pairing and
  without an agent.
- On a host with AppArmor and a bus that asks it (Ubuntu), the profile
  `host/apparmor-courier-gateway`. The default profile of Docker refuses each message
  to the bus. On a host without AppArmor, remove the line `apparmor=courier-gateway`
  from `compose.yaml`, or `appArmorProfile` from `gateway.yaml`.

`host/prepare.sh` installs the last three points.

## Rights

The container is not privileged. It has no capability, no device file, no host network
and a read-only root file system. The only access to the host is the directory
`/run/dbus`, mounted read-only. The directory is mounted and not the socket, because a
new start of the bus makes a new socket.

Every program with access to BlueZ can use all functions of the adapter that the policy
permits: it can scan, connect, and read and write characteristics of every device that
is known to BlueZ. Use a separate adapter host if other Bluetooth devices matter.

A user namespace changes the number of the user that the bus sees. Rootless Docker,
`userns-remap` and `hostUsers: false` therefore do not work with this setup.

## Server in the own network

The gateway trusts the public authorities and refuses private addresses
(specification, address filter of the gateway). For an own server, for example Dovecave
without internet access, two options change this:

- `--allow-private` permits private addresses. It switches the complete filter off,
  also for loopback and link-local addresses. Restrict the outgoing connections with a
  firewall to the server and DNS.
- `--ca FILE` names the own authority in PEM. It replaces the public authorities. The
  gateway then serves only devices whose server has a certificate of this authority.

```sh
cp /path/to/ca.pem ca.pem
docker compose -f compose.yaml -f compose.private.yaml up -d
```

The name of the server must be in the DNS of the network. For a machine without
internet access, move the image with `docker save` and `docker load`.

In a container network the filter knows only the addresses of the container. It does
not know public prefixes of the host network. Block them with a firewall if servers
with public addresses in this network must not be reachable.

## Kubernetes

```sh
sudo host/prepare.sh                                       # on each node with an adapter
kubectl label node NODE courier-gateway/bluetooth=true
cd ../kubernetes/base
kustomize edit set image courier-gateway=registry.example.org/courier-gateway:dev-amd64
kubectl apply -k .
```

The images have one tag per processor. For nodes with different processors, make a
manifest list in your registry (`docker manifest create`), or two overlays with
different node selectors.

The pod fulfils every rule of the Pod Security level `restricted` except one: it needs
a `hostPath` volume for the bus. The namespace therefore has the level `privileged`.
Put no other pod into it.

`base/networkpolicy.yaml` permits DNS and HTTPS to public addresses. For a server in
the own network, copy the authority to `../private/ca.pem`, write the address of the
server into `../private/networkpolicy.yaml` and apply `../private`.

Without an adapter the pod ends in `CrashLoopBackOff`. After a lost adapter, the kubelet
waits up to 5 minutes before it starts the pod again.

## What was tested

2026-12-24, arm64, a virtual machine without a Bluetooth adapter.

| Test | Result |
|---|---|
| Read-only root, no capabilities, `no-new-privileges` | Starts |
| No bus | `Failed to connect to socket /run/dbus/system_bus_socket`, exit 1 |
| Bus of Ubuntu 24.04 without BlueZ, with the AppArmor profile | `The name org.bluez was not provided`, exit 1 |
| The same with the default profile of Docker | Refused by AppArmor |
| Bus with a simulated BlueZ and an adapter, with user, policy and AppArmor profile | `scan started`, `online`, exit 0 after a stop |
| The same bus without the user on the host | Connection closed, exit 1 |
| Policy: other services, pairing, agent | Refused |
| Manifests with `kubeconform`, DaemonSet in kind without the AppArmor line | Valid; the pod starts and reports the missing bus |
| `--ca` and `--allow-private` against Dovecave, program on macOS with a simulated device | Device synchronizes; each option alone is refused |

Not tested: a real adapter and a connection to a real device from the container, the
amd64 image (built, not started), hosts with SELinux, a bus with `dbus-broker`, Podman.
