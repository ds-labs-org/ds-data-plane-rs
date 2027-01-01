# ds-data-plane-rs

The part that every data plane of ours shares. A data plane gives the operations of one tool, such as
*send a message in this room*, to callers that hold an agreement. This runtime serves them over HTTP,
checks each call, and remembers the writes, so that a call sent twice acts once.

**It knows nothing of a given tool.** A connector implements the trait `Operation` of
[`contreforts-core`](https://github.com/contreforts-ai/contreforts-core), feature `operations`.

| Crate | Is |
|---|---|
| `data-plane-runtime` | the call, its checks, the memory of calls, and the queues of events |
| `agreements-files` | who may call what, from a signed file |
| `data-plane-conformance` | a program that plays the caller and the tool against a data plane, in any language. [What it needs](crates/data-plane-conformance/README.md) |
| `conformance-fixture` | the runtime with a false connector, to run this program on it. Not to deploy |

**Not there yet:** the agreements of the dataspace.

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

`GET /assets` gives the assets that the caller may use now, each with these documents and the kinds of its
events: `{ "assets": [{ "asset": "support", "operations": […], "events": ["matrix.message@1"] }] }`. With the signed
files, its token names no asset (`listing_token`): it lists those of the agreements of this caller, and calls nothing.
The target of an asset is never told. An asset is listed whatever its policy says: that is decided at each call.

`GET /catalog`, with the same token, gives the assets that the caller may **see**, with or without an agreement: a DCAT
catalog in JSON-LD, a part of the one of the participant. Each asset has its id, the `identifier` that an access
token names, a title, and the description of its own operations and events. The connector decides who sees what
(`Visibility`), and without that nobody sees anything. The catalog gives no offer (`hasPolicy` is empty) and
no address, so it isn't a complete catalog of the Dataspace Protocol. It depends on who asks: whoever copies it for others
has to apply the same rules.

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

## Events

What happens in the tool, such as a message in a room, goes to each consumer that has an agreement for it. The
data plane pushes it to the address of the consumer:

```http
POST /events HTTP/1.1
Authorization: Bearer <a token signed by the data plane>

{ "id": "5d1c…", "asset": "support", "kind": "matrix.message", "version": 1, "time": "2026-12-29T14:02:11Z", "data": { … } }
```

- **`204` means stored,** nothing more. After any other answer, or none, the event is sent again, after 1 second,
  then 2, up to 5 minutes. It has the same `id` each time, so that the consumer ignores one that it has.
- **In order, and one at a time.** An event that its consumer always refuses holds the next ones, for this consumer
  on this asset only.
- **Nothing is lost.** The connector gives its events to `Events::accept` with its position in the tool. Both are
  saved at once, encrypted, in the file of the memory of calls. After a stop, it goes on from this position.
- **A full queue stops the reading of this target:** after 10,000 events that nobody confirmed
  (`Events::with_limit`), `accept` refuses, and the connector has to give the same events again later. Its other
  consumers then wait too. An event is never dropped for its age.
- **An access that is withdrawn takes its queue with it:** the events that wait are forgotten. When the agreements
  have only expired, they are kept, and nothing is sent.
- **An event can be for one consumer only,** such as the answer to its question (`NewEvent::only_for`). `Events::consumer`
  says first whether that consumer receives this kind of event.
- **A connector can read more than what consumers listen to,** such as the rooms where people answer it
  (`Events::with_targets`). `SignedFiles::accesses` says what each caller may still do, long after its call.
- **What the connector has to remember,** such as the questions that it asked, goes in `Notes`: the same file, so the same
  encryption and backups. The keys of the notes are readable.
- `Events::status` says for the health page how many wait, since when, and why the last push failed.

The policy has to permit `read`, and is looked at again before each push. `Operations::register_event` puts a kind of
event in the description, as a `webhook` of OpenAPI.

## Who may call what

The runtime asks an `AgreementSource` what a token opens: one asset, its operations, and a policy.
`OdrlPolicy` then decides on the policy at each call, with
[`ds-odrl-engine-rs`](https://github.com/ds-labs-org/ds-odrl-engine-rs). Nothing is allowed by default, and
a prohibition wins. The only condition so far is on `dateTime`. A policy with anything unknown in it is
refused, because without that part it could allow more.

The policy is ODRL in JSON-LD, and the engine's strict reader reads it. Without a `@context`, `create` and the
other actions of ADR 0011 are those of our profile, `https://contreforts.ds-labs.org/ontologies/actions#create`;
`read` and `use` are ODRL's. An empty list is refused, since it could be taken for "any". A date has its offset.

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
- **`settings`** can be left out. Only the connector reads them. It can give a check of all the assets
  (`Settings::check`), and a file that fails it is refused; `sign-agreements` doesn't know this check. The
  file is signed but not encrypted, so a secret never goes there.
- **Events:** an asset names the kinds that it gives, `"events": ["matrix.message@1"]`, and the file who receives
  them: `"events": [{ "caller": "engine", "asset": "support", "push": "https://engine.example/events" }]`. The
  caller also needs an agreement on the asset. The data plane signs with a key of its own (`Settings::event_key`),
  and the consumer checks it with `check_event_token`. Use `https` outside a private network: the texts are in the
  event.
- **A change needs no restart** (`SignedFiles::watch`).
- **The last number is in the memory of calls.** After a restore, `Memory::agreements_at_least` tells it
  the number of the last file signed. Otherwise an older one would pass.
- **A person can sign a file in a browser** with a security key: see below.
- **To change a key,** the settings can hold two keys of the pipeline, and the file two entries for a caller.

A caller signs its own tokens with its key (`caller_token`): `iss` its name, `aud` the data plane, `asset`,
and `exp` at most 10 minutes later.

### A file signed by a person

With a security key such as a YubiKey, by WebAuthn: build feature `security-key` of `agreements-files`, off by
default. Without it, such a key is refused in the settings. The page registers the key once, for ES256:

```js
const origin = location.origin, rpId = location.hostname;
const created = await navigator.credentials.create({ publicKey: {
  rp: { id: rpId, name: "Agreements" },
  user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "approver", displayName: "Approver" },
  challenge: new Uint8Array(32), // Nobody checks this answer.
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  authenticatorSelection: { authenticatorAttachment: "cross-platform", userVerification: "required" },
} });
const spki = created.response.getPublicKey();
const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", key);
const setting = { kty, crv, x, y, rpId, origin }; // One of `Settings::keys`.
const id = created.rawId; // The page keeps it.
```

Then it has the key sign `file`, the text of the file:

```js
const signed = new TextEncoder().encode("contreforts-agreements\0" + file);
const challenge = await crypto.subtle.digest("SHA-256", signed);
const answer = await navigator.credentials.get({ publicKey: {
  rpId, challenge, userVerification: "required", allowCredentials: [{ type: "public-key", id }],
} });
const assertion = answer.toJSON().response; // For `seal(file, assertion)`, which makes the signed file.
```

- **The key shows nothing of what it signs,** so the person trusts the page. It computes the challenge from the
  text that it shows, as above. `challenge(file)` gives the same one, and refuses what a data plane would refuse.
- **The exact text is signed,** so a member that is there twice is refused: the person may have read the first one,
  and the last one would count.
- **A passkey that an account copies to other devices is refused:** who has the account would have the key.
- **The data plane says in its log why an approval doesn't count,** such as another page or no PIN. `seal` already
  refuses what it can see without the key.
- **The same file can be signed again** with the same number. The signature changes, and the content doesn't.

## Development

```sh
cargo test --workspace     # with the conformance test
```

Licence: Apache-2.0.
