# x-data-classification Envoy filter

Logs every request and response that passes through Envoy, redacted by the
[`x-data-classification`](https://spec.openapis.org/registry/extension/x-data-classification) annotations in
your OpenAPI document. The application needs no change, and the traffic is never modified.

This is a proof of concept. It carries the design of [x-log-policy](https://github.com/ma-sharifi/x-log-policy)
over to the registered OpenAPI extension, and moves it out of the application.

```
Bruno ──► Envoy ──────────────► service      POST /v1/messages
            │ ext_proc (gRPC)
            ▼
          filter ──► one JSON line per call on stdout
```

A field in [`demo/messages-api.yaml`](demo/messages-api.yaml), and what the log shows of it:

```yaml
email:
  type: string
  x-data-classification:
    category: contact
    masking: { strategy: regex, pattern: "^(.).*(@.*)$", replacement: "$1***$2" }
```

```json
{"method":"POST","route":"/v1/messages","operation":"createMessage","status":201,"durationMs":7,"complete":true,
 "request":{"headers":{"x-caller-id":"tok_06d915730d8ca093","_undeclared":7},
            "body":{"channel":"EMAIL","subject":"***","sender":{"fullName":"***","email":"a***@example.com"},
                    "payment":{"cardNumber":"************1111","amount":"***","currency":"EUR"}}},
 "response":{"headers":{"_undeclared":4},"body":{"id":"98dad5bd-ea75-4bfe-8926-439a257dde5d"}}}
```

## Run it

Needs Docker only.

```bash
docker compose up -d --build --wait
docker compose logs -f filter
```

In [Bruno](https://www.usebruno.com), open the collection `demo/bruno`, select the environment `Local` and send:

- **Create message**: every sensitive field, covering all six masking strategies.
- **Create message with an unknown field**: a field that is not in the OpenAPI document is only counted.

Bruno shows the real response, the log shows the redacted one, and the message id links the two. After changing
`demo/messages-api.yaml` or `demo/filter.yaml`, run `docker compose restart filter`.

Envoy is a sidecar: the service and the filter share its network namespace and listen on loopback, so nothing
reaches the service except through Envoy. If the Envoy container is restarted on its own, the other two lose that
namespace; run `docker compose up -d --force-recreate --wait`.

| Command | What it does |
| --- | --- |
| `mvn package` | Runs the unit tests; needs JDK 17+ and Maven |
| `demo/e2e.sh` | Sends sensitive values through Envoy in every position and checks that none is logged; stops the filter and checks that calls continue and the alert fires. Needs curl and jq, and removes the demo containers when done |

Prometheus runs on `localhost:9090`; the alert is `ExchangesNotLogged`.

## What gets logged

The first rule that applies decides:

1. **Classified**: the declared masking is applied, whatever the `sensitivity`. The extension does not say
   that `public` lifts the masking, so it does not.
2. **On the safe list** in [`demo/filter.yaml`](demo/filter.yaml): logged as it is.
3. **Declared, but neither of the above**: `***`.
4. **Not in the OpenAPI document**: only counted, as `_undeclared`. The name comes from the caller and could be
   sensitive itself.

| Strategy | Log output |
| --- | --- |
| `full` | `***` |
| `partial` | Four characters kept (`last-4` or `first-4`); values of four or fewer are fully masked |
| `regex` | The replacement; fully masked if the pattern does not match |
| `hash` | `sha256:` and 16 hex digits. Not keyed, so guessable for short values: prefer `tokenize` for those |
| `tokenize` | `tok_` and 16 hex digits of an HMAC keyed with `TOKEN_SECRET`; the same value gives the same token |
| `remove` | The field is left out |

If several schemas describe one value (`allOf`, `oneOf`, `$ref`), the strictest masking wins. An invalid
annotation means a full mask and a warning at startup.

The same rules cover path, query, header and cookie parameters. `Authorization`, `Cookie` and `Set-Cookie` can
never be put on the safe list. A body that is malformed, incomplete, compressed, over 256 KB, or neither JSON
nor a form is logged as a reason and a size. A path that is not in the document is logged as `unmatched`.

**Only put a field on the safe list if you trust what callers put in it.** The filter cannot tell that someone
typed an email address into an `id`.

## When the filter is down

Envoy lets the call through without a log line (`failure_mode_allow`) and counts it, which raises the alert.
A filter that can no longer write its log stops itself, so that raises the alert too. The same happens if
the filter takes longer than `message_timeout` (0.5 s) to answer, which can affect a few
calls right after a cold start.

## Limits

- Bodies are streamed to the filter. Envoy's `BUFFERED_PARTIAL` mode was tried first, but with Envoy 1.40.2 some
  calls with bodies over the buffer limit never finished.
- The OpenAPI document must be one file (3.0 or 3.1). External `$ref`s are rejected at startup.
- Compressed bodies are not unpacked.
- Do not turn on debug logging for gRPC in the filter or for `ext_proc` and `http` in Envoy where real data
  flows: those logs contain raw traffic.
- The connection between Envoy and the filter is plain text, over loopback. Use TLS if you separate them.
- `partial` and `tokenize` still let someone link log lines about the same person. Use `remove` or `full` where
  nobody needs that link.

## Branches

Work goes to `develop`; `main` holds releases.
