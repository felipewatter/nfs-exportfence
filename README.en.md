# NFS ExportFence

**Offline Linux NFS exports security regression gate.** Version `1.0.0` · Python 3.11+ · MIT · [Felipe Silva](https://github.com/felipewatter)

Read the full [Portuguese README](README.md), [architecture](docs/ARCHITECTURE.md), [semantics](docs/SEMANTICS.md), [threat model](docs/THREAT_MODEL.md), and [rule catalog](docs/RULES.md).

## What is it?

NFS ExportFence validates explicitly provided copies of `/etc/exports` using a strict parser and an independently versioned JSON policy. It identifies high-risk NFS access controls, including `no_root_squash`, wildcard write access, unapproved networks and paths, missing transport controls, `insecure_locks`, dangerous `crossmnt`, and excessive CIDR scope. It can compare baseline and proposed exports, explain client selector precedence, and emit text, JSON or SARIF 2.1.0 reports for CI pipelines.

**This is a static model, not an authoritative NFS access oracle.** It does not contact hosts, resolve DNS/NIS, execute NFS utilities, mount shares, or verify kernel state. Unsupported semantics such as repeated security-flavor groups fail closed; uncertain identity matches return `indeterminate`.

## Quick start

```bash
python -m pip install -e .
nfs-exportfence scan --exports examples/proposed.exports --policy examples/policy.json --fail-on high
nfs-exportfence compare --baseline examples/baseline.exports --proposed examples/proposed.exports --policy examples/policy.json --format json
nfs-exportfence explain --exports examples/baseline.exports --path /srv/public --client 192.0.2.10
```

Exit codes: `0` no gate violation; `1` gate violation; `2` invalid input/configuration; `3` inconclusive explanation.

## Security properties

- No runtime third-party dependencies, server/network access, DNS lookup, shell execution of user data, or privileged operations.
- Strict JSON policy schema, size limits, symlink rejection, explicit files, deterministic findings and stable fingerprints.
- Conservative class precedence: single host > IP network > wildcard hostname > NIS netgroup > anonymous selector.
- GitHub Actions runs cross-platform tests before a tag-triggered release can publish.

For the complete policy schema, supported syntax, examples, risk rules, test instructions, and limitations, see the [Portuguese README](README.md). All supplied inputs are synthetic; do not commit production exports containing sensitive details.
