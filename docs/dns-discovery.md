# DNS TXT discovery

EasyTier can fetch signed, encrypted seed peers and outbound zone proxy profiles from DNS. Run `easytier-cli disc` on the publishing host and install the shared discovery key and the pinned public keys on each EasyTier node.

## Generate keys

Run the commands in a directory writable only by the publisher.

```sh
easytier-cli disc keygen
easytier-cli disc keygen --standby
```

The first command creates `discovery.key` and `discovery-signing.key`. The second creates `discovery-standby.key` for the same shared key. Both print a public key and an eight-character signer ID. Keep the two signing files on the publishing side. Copy `discovery.key` to clients with mode `0600`. Nodes and the CLI refuse key files that group or other users can read.

## Publish and verify a record

For a seed record, write `seeds.toml` with the sequence number and the peer URLs.

```toml
seq = 1
entries = ["tcp://seed.example.net:11010", "udp://seed.example.net:11010"]
```

Generate the zone-file line with the publisher's current signing key.

```sh
easytier-cli disc publish --sk discovery-signing.key --key discovery.key \
  --kind seeds --exp 1d --zone example.net --network my-network seeds.toml
```

Publish the output as one TXT record. If your DNS provider has a separate field for each quoted string, put all strings in the same record in the printed order. Preserve the generated text for retries. Each new publication for a name and kind requires a higher `seq`.

For `--kind proxies`, use `[[entries.profiles]]` and `[[entries.zones]]`. Their fields match `[[proxy_profile]]` and `[[zone_proxy]]` in the node configuration.

```sh
easytier-cli disc verify --zone example.net --network my-network \
  --key discovery.key --pubkey "$CURRENT_PUBKEY,$STANDBY_PUBKEY"
```

Use `--via tcp://1.1.1.1,system` to select resolvers or `--kind seeds` to check one kind. The command prints verified record names, kinds, and sequences.

## Configure nodes

Add discovery to the same TOML file that sets `[network_identity]`. Use the same network name as the publisher.

```toml
[discovery]
zones = ["example.net"]
pubkeys = ["CURRENT_PUBKEY", "STANDBY_PUBKEY"]
key_file = "/etc/easytier/discovery.key"
cache_file = "/etc/easytier/discovery.cache"
poll_interval_secs = 1200
min_seq = 1
```

Put the current public key first. The cache path and poll interval shown above are the defaults. Polls vary by up to 20 percent. The daemon account needs write access to the cache directory. By default, nodes query IP-literal DoH endpoints, direct TCP DNS, and eligible system nameservers. Set `resolvers` to a list of `https://IP/dns-query`, `tcp://IP[:port]`, `udp://IP[:port]`, or `system` values to choose upstreams.

A cached seed record can still bootstrap a node after expiry. Expired proxy profiles are excluded from new dials. Nodes use cached sequence numbers before the system clock reaches January 1, 2024, which allows discovery during OpenWrt boot before time synchronization.

To revoke the current signer, add `revoke = ["CURRENT_ID"]` at the top level of the input and publish with the standby signing key and a higher sequence. Nodes that accept the record persist the revocation across restarts.

## Build

Discovery is behind the `dns-discovery` cargo feature, which is on by default. It also gates the `easytier-cli disc` subcommand. To leave it out, for example on small OpenWrt images, build with `--no-default-features` and list the other default features.
