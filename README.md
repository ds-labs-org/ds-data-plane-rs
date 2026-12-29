# ds-data-plane-rs

The part that every data plane of ours shares. A data plane gives the operations of one tool, such as
*send a message in this room*, to callers that hold an agreement. This runtime serves them over HTTP,
checks each call, and remembers the writes, so that a call sent twice acts once.

**It knows nothing of a given tool.** A connector implements the trait `Operation` of
[`contreforts-core`](https://github.com/contreforts-ai/contreforts-core), feature `operations`.

| Crate | Is |
|---|---|
| `data-plane-runtime` | the call, its checks, and the memory of calls |
| `agreements-files` | who may call what, from a signed file |
| `data-plane-conformance` | a program that plays the caller and the tool against a data plane, in any language. [What it needs](crates/data-plane-conformance/README.md) |
| `conformance-fixture` | the runtime with a false connector, to run this program on it. Not to deploy |

**Not there yet:** events, then the agreements of the dataspace.

## A call

`POST /operations`, with a bearer token:

```json
{
  "operation": "matrix.notify", "version": 1, "contract": "sha256:…",
  "key": "9f2ab4…", "firstTried": "2026-12-28T14:02:11Z",
  "input": { "text": "Incident opened" }
}
```

The answer is `{ "output": …, "repeated": false }`, or a problem document (RFC 9457) whose `code` says
what happened, and whose `outcome` says what became of the tool in this try: `not-done` or `unknown`.

`GET /operations`, with the same token, gives the documents of the operations that it opens, with their
schemas and the `contract` to send.

**Before anyone has an access,** the program of a data plane prints the description of this endpoint
(`Operations::describe`): an OpenAPI 3.1 document, with the input of each operation, the answers, and the
documents of the operations in `x-contreforts-operations`. The deployment pipeline puts
this document in the catalog, as a text in the entry of each asset, with the operations of this asset only
(`Operations::only`). The control plane doesn't call the data plane for it.

## A write

1. The call is saved as *started*, on the disk, before the tool is called.
2. When it is done, its output is saved, then given. The same key gets it again, with `"repeated": true`.
3. When the tool said no, or wasn't reached, the key is forgotten: a new try calls the tool.
4. In any other case the outcome is unknown, also after a crash. The tool is called again only if the
   operation says that the tool recognises the key (`safeFor`), and only for that long.

Calls are remembered for 30 days. An older key is answered `outcome-unknown`, never taken for a new one.

**The memory** is one `redb` file, opened by one process. The inputs aren't stored, and the outputs are
encrypted. The caller, the operation, the key and the date are readable. `Memory::backup` copies it while
calls go on. A copy can't be opened as it is, because the calls made since are missing from it:
`Memory::accept_restored` takes them for unknown.

## Who may call what

The runtime asks an `AgreementSource` what a token opens: one asset, its operations, and a policy.
`OdrlPolicy` then decides on the policy at each call, with
[`ds-odrl-engine-rs`](https://github.com/ds-labs-org/ds-odrl-engine-rs). Nothing is allowed by default, and
a prohibition wins. The only condition so far is on `dateTime`. A policy with anything unknown in it is
refused, because without that part it could allow more.

`agreements-files` is the source for an installation without a dataspace. The deployment pipeline writes one
file for each data plane and signs it:

```json
{
  "proxy": "matrix", "number": 12,
  "issued": "2026-12-29T08:00:00Z", "expires": "2027-01-28T08:00:00Z",
  "callers": [{ "name": "engine", "key": { "kty": "OKP", "crv": "Ed25519", "x": "…" } }],
  "assets": [{ "id": "support", "target": "!abc:example.org", "operations": ["matrix.notify@1"], "settings": {} }],
  "agreements": [{
    "caller": "engine", "asset": "support",
    "policy": { "permission": [{ "action": "create" }] }
  }]
}
```

```sh
openssl genpkey -algorithm ed25519 -out pipeline.pem
sign-agreements public pipeline.pem              # for the settings of the data plane
sign-agreements pipeline.pem agreements.json > agreements.jws
```

- **A file is refused** if no known key signed it, if it is for another data plane or expired, if it holds
  anything unknown, or if its number isn't higher than the last one. To go back, sign the old content with
  a new number.
- **Each data plane needs a name of its own,** such as `matrix-test` and `matrix-production`. Two with the
  same name and keys would take each other's files and tokens.
- **A refused file changes nothing:** the last good one stays in use until it expires. After that, nothing
  is allowed. The log warns 7 days before.
- **`settings`** can be left out. The connector reads them, and the data plane passes them on unread. The
  file is signed but not encrypted, so a secret never goes there.
- **A change needs no restart** (`SignedFiles::watch`).
- **The last number is in the memory of calls.** After a restore, `Memory::agreements_at_least` tells it
  the number of the last file signed. Otherwise an older one would pass.
- **To change a key,** the settings can hold two keys of the pipeline, and the file two entries for a caller.

A caller signs its own tokens with its key (`caller_token`): `iss` its name, `aud` the data plane, `asset`,
and `exp` at most 10 minutes later.

## Development

```sh
cargo test --workspace     # with the conformance test
```

Licence: Apache-2.0.
