# ds-data-plane-rs

The part that every data plane of ours shares. A data plane gives the operations of one tool, such as
*send a message in this room*, to callers that hold an agreement. This runtime serves them over HTTP,
checks each call, and remembers the writes, so that a call sent twice acts once.

**It knows nothing of a given tool.** A connector implements the trait `Operation` of
[`contreforts-core`](https://github.com/contreforts-ai/contreforts-core), feature `operations`.

| Crate | Is |
|---|---|
| `data-plane-runtime` | the call, its checks, and the memory of calls |
| `data-plane-conformance` | a program that plays the caller and the tool against a data plane, in any language. [What it needs](crates/data-plane-conformance/README.md) |
| `conformance-fixture` | the runtime with a false connector, to run this program on it. Not to deploy |

**Not there yet:** who may call what. The runtime asks an `AgreementSource` and a `Policy`, and only the
tests have one. Signed files come first, then events, then the dataspace.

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

## Development

```sh
cargo test --workspace     # with the conformance test
```

Licence: Apache-2.0.
