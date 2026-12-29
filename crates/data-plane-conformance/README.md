# Conformance test of a data plane

Plays the caller against a data plane, in any language, and checks that it follows *The call*
(`docs/architecture/connectors/call.md` in `contreforts-architecture`): each answer of its tables, a
data plane killed before the tool acts, after it, and after the result is saved, and a memory restored
from a backup. **No case may end in a second write that nobody asked for.**

It also plays the tool. That is how it kills the data plane at the right moment, without any code for
it in the data plane.

```sh
cargo run -p data-plane-conformance -- subject.json
```

```json
{
  "command": ["./my-data-plane", "--test"],
  "tokens": {
    "caller": "…", "otherCaller": "…", "refused": "…", "policyRefused": "…",
    "mandateRequired": "…", "mandateRefused": "…", "cannotVerify": "…"
  }
}
```

Every token but `refused` opens the same asset, with its three operations. `caller` and `otherCaller`
may call them. For the others, the check fails as the name says. `mandateRequired`, `mandateRefused` and
`cannotVerify` are left out when the source of agreements has no such case, as with signed files.

## What the program under test does

It is a build for this test, with the real runtime and a connector for the false tool.

| Argument added | It |
|---|---|
| `describe` | prints an OpenAPI 3.1 document of `/operations`, with the published documents of its operations in `x-contreforts-operations`. No variable below is set |
| `describe <operation>…` | the same for these operations only, each as `conformance.read@1`. It fails if it doesn't have one of them |
| `serve` | listens on a free port of `127.0.0.1`, then prints its address on the first line, such as `http://127.0.0.1:4567` |
| `backup <file>` | makes a backup of its memory. Nothing is served at that time |
| `restore <file>` | puts this backup in place of its memory. The same |

| Variable | Is |
|---|---|
| `CONFORMANCE_DIR` | the directory for its files, the same after a restart. It may not exist yet |
| `CONFORMANCE_TOOL` | the address of the false tool |

The asset has the target `the-target` and these operations, in version 1:

| Operation | Effect | `repeat` | Longest call |
|---|---|---|---|
| `conformance.write` | write | `ask` | 2 s |
| `conformance.write-safe` | write | `safeFor` 5 s | 2 s |
| `conformance.read` | read | | 2 s |

Their input is `text`, a string of 100 characters at most, and `target`, a string that may be absent.
No other field is accepted. Their output is `{ "text": … }`, and their only business error is
`NOT_FOUND`. Each one sends `{ "key", "text" }` to the tool with `POST /act`, and reads its answer. This `key` is
the same at every try of a call, and never the same for two callers or two operations, whatever `key` they gave:
the tool would take their calls for one.

| The tool | The operation |
|---|---|
| `200`, `{ "text": … }` | is done, with this output |
| `404` | ends in the business error `NOT_FOUND` |
| `503`, or no connection | was not done |
| anything else, or no answer | has an unknown outcome |
