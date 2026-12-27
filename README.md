# x-data-classification Envoy filter

Logs every request and response that passes through Envoy, redacted by the
[`x-data-classification`](https://spec.openapis.org/registry/extension/x-data-classification) annotations in
your OpenAPI document. The application needs no change, and the traffic is never modified.

This is a proof of concept. It carries the design of [x-log-policy](https://github.com/ma-sharifi/x-log-policy)
over to the registered OpenAPI extension, and moves it out of the application: the filter is a separate Go
program that Envoy calls through its
[external processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
filter. It works with any application, whatever its language.

```mermaid
flowchart LR
    bruno["Bruno"] <-->|"POST /v1/messages"| envoy["Envoy"]
    envoy <--> service["Service"]
    envoy <-->|"gRPC (ext_proc)"| filter["Classification filter"]
    filter --> log[("Redacted log")]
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

| Command | What it does |
| --- | --- |
| `go test ./...` | Runs the unit tests; needs Go 1.27+ |
| `demo/e2e.sh` | Sends sensitive values through Envoy in every position and checks that none is logged; stops the filter and checks that calls continue, the alert fires, and logging resumes afterwards. Needs curl and jq, and removes the demo containers when done |

Prometheus runs on `localhost:9090`; the alerts are `ExchangesNotLogged` and `ClassificationFilterStopped`.

## Documentation

[How it works](docs/how-it-works.md) covers the architecture, the redaction rules, the log format, failures and
alerts, configuration, and how to use the filter with your own API.

## Branches

Work goes to `develop`; `main` holds releases.
