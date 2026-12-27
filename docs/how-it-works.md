# How the x-data-classification filter works

The filter logs every HTTP request and response that passes through Envoy. What the log may show of each value is
declared once, in the OpenAPI document, with the
[`x-data-classification`](https://spec.openapis.org/registry/extension/x-data-classification) extension. The
application does not change and its traffic is never modified.

- [Architecture](#architecture)
- [One call, step by step](#one-call-step-by-step)
- [How a value is redacted](#how-a-value-is-redacted)
- [The annotation](#the-annotation)
- [The safe list](#the-safe-list)
- [The log line](#the-log-line)
- [When something fails](#when-something-fails)
- [Configuration](#configuration)
- [Use it with your own API](#use-it-with-your-own-api)
- [The code](#the-code)
- [Tests](#tests)
- [Security notes and limits](#security-notes-and-limits)
- [Design decisions](#design-decisions)

## Architecture

Envoy is a sidecar: every call to the service goes through it. Envoy passes a copy of each call to the filter over
gRPC, using its
[external processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
(`ext_proc`) filter.

```mermaid
flowchart LR
    client["Client<br/>(Bruno)"]
    subgraph pod["Shared network namespace"]
        envoy["Envoy<br/>port 10000"]
        service["Service<br/>127.0.0.1:8080"]
        filter["Classification filter (Go)<br/>127.0.0.1:9000"]
    end
    spec[/"messages-api.yaml<br/>OpenAPI document"/]
    config[/"filter.yaml<br/>address and safe list"/]
    log[("Redacted log<br/>stdout")]
    prometheus["Prometheus<br/>port 9090"]

    client <-->|HTTP| envoy
    envoy <-->|HTTP| service
    envoy <-->|"gRPC (ext_proc)"| filter
    spec -->|read at startup| filter
    config -->|read at startup| filter
    filter -->|one JSON line per call| log
    prometheus -->|reads metrics| envoy
```

| Part | Role | Demo file |
| --- | --- | --- |
| Envoy | Forwards the calls and streams a copy to the filter | [`demo/envoy.yaml`](../demo/envoy.yaml) |
| Filter | Matches the call to the OpenAPI document, redacts it and logs it | [`main.go`](../main.go), [`internal/`](../internal) |
| Service | The application, which knows nothing about any of this | [`demo/service/`](../demo/service) |
| Prometheus | Raises an alert when calls may not have been logged | [`demo/alerts.yaml`](../demo/alerts.yaml) |

The service and the filter listen on loopback only, so nothing reaches the service except through Envoy.

The filter is a process of its own, in its own container. It can stop, crash or be replaced while Envoy and the
service keep running. In Docker the reverse does not hold: the containers share Envoy's network namespace, so after
a restart of the Envoy container they must be recreated with `docker compose up -d --force-recreate --wait`.

## One call, step by step

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as Envoy
    participant F as Filter
    participant S as Service

    C->>E: POST /v1/messages
    E->>F: request headers
    F-->>E: continue, unchanged
    E->>S: request headers
    loop each chunk of the body
        E->>F: request body
        F-->>E: continue, unchanged
        E->>S: request body
    end
    S-->>E: 201 and the message id
    E->>F: response headers
    F-->>E: continue, unchanged
    loop each chunk of the body
        E->>F: response body
        F-->>E: continue, unchanged
    end
    E-->>C: 201 and the message id
    E->>F: end of the stream
    Note over F: only now: match, redact, log
    F->>F: write one JSON line
```

- Envoy opens one gRPC stream per call. The filter answers every message at once with "continue, unchanged", and
  Envoy is configured to ignore any change (`mutation_rules: disallow_all`).
- Redaction and logging start after Envoy has ended the stream, so they do not add to the response time. The round
  trips between Envoy and the filter do.
- The filter keeps at most 256 KB of each body. A longer one still reaches the service in full, but the log only
  states its size.

## How a value is redacted

After the call, the filter finds the operation by method and path, and then the schema of each part of the call. For
every value, the first rule that applies decides:

```mermaid
flowchart TD
    value(["A value in the call"]) --> declared{"Declared in the<br/>OpenAPI document?"}
    declared -->|no| count["Only counted<br/>as _undeclared"]
    declared -->|yes| classified{"Has<br/>x-data-classification?"}
    classified -->|yes| masking["Declared masking<br/>is applied"]
    classified -->|no| object{"Object or list?"}
    object -->|yes| inside["Each value inside<br/>is judged on its own"]
    inside --> value
    object -->|no| safe{"On the safe list?"}
    safe -->|yes| readable["Logged as it is"]
    safe -->|no| mask["Logged as ***"]
```

What follows from this:

- **A new field is hidden until someone decides about it.** Forgetting an annotation costs a readable log, not a leak.
- **A classification always wins**, over the safe list and whatever the `sensitivity`. The extension does not say that
  `public` lifts the masking, so it does not.
- **The name of an undeclared field is not logged**, because the name comes from the caller and can be sensitive too.
- **A classified object** becomes a single `***`. In a classified list, each item is masked.
- **Several schemas for one value** (`allOf`, `oneOf`, `anyOf`, a `$ref`): the strictest masking wins, in the order
  `remove`, `full`, `tokenize`, `hash`, `partial`, `regex`. Two different maskings of the same kind become `full`.
- **An unexpected type** is no way around the rules: an object sent where a safe text was declared is searched like any
  other object, and its undeclared fields are only counted.

### Which parts of a call are covered

| Part | Where the filter looks for the declaration |
| --- | --- |
| JSON body, form body | `requestBody` and `responses`, by media type and status (`201`, `2XX`, `default`) |
| Path, query, header and cookie parameters | `parameters` of the operation and of its path |
| Response headers | `headers` of the response |
| Any other header, query parameter or cookie | Not declared, so only counted, unless its name is on the safe list |

## The annotation

```yaml
email:
  type: string
  x-data-classification:
    category: contact            # required
    sensitivity: confidential    # optional
    masking:                     # required
      strategy: regex
      pattern: "^(.).*(@.*)$"
      replacement: "$1***$2"
```

`category` is one of `PII`, `financial`, `government-id`, `health`, `secret`, `credential`, `contact` or `other`.
`sensitivity` is one of `public`, `internal`, `confidential` or `restricted`. The filter checks both but only acts on
`masking`.

| Strategy | Parameters | Example | In the log |
| --- | --- | --- | --- |
| `remove` | | `737` | The field is left out |
| `full` | `maskChar` | `Ada Lovelace` | `***` |
| `tokenize` | | `+31612345678` | `tok_71137e11cd208824` |
| `hash` | `algorithm: sha256` | `6f1c2f4e-8f0b-4c57-9a55-0d3f3f6f1a10` | `sha256:9f1773254d7083fe` |
| `partial` | `keep: last-4` or `first-4`, `maskChar` | `4111111111111111` | `************1111` |
| `regex` | `pattern`, `replacement` | `ada@example.com` | `a***@example.com` |

- **`tokenize`** is an HMAC with `TOKEN_SECRET` as key. The same value gives the same token, so log lines can be linked
  without knowing the value.
- **`hash`** has no key. Anyone can hash all phone numbers or birth dates and compare, so use it for random values
  only and `tokenize` for the rest.
- **`partial`** masks values of four characters or fewer completely. It shows at most 32 mask characters.
- **`regex`** masks a value completely if the pattern does not match it. Patterns use
  [Go syntax](https://pkg.go.dev/regexp/syntax), which has no lookaheads or backreferences.

An invalid annotation is reported at startup, and its field is masked with `***`.

Which strategy to choose:

```mermaid
flowchart TD
    start(["A sensitive field"]) --> needed{"Does anyone need<br/>to see it in the log?"}
    needed -->|no| remove["remove"]
    needed -->|only that it was sent| full["full"]
    needed -->|to link calls| random{"Is it a long<br/>random value?"}
    random -->|yes| hash["hash or tokenize"]
    random -->|no| tokenize["tokenize"]
    needed -->|to recognise it| part["partial or regex,<br/>showing as little as possible"]
```

## The safe list

The registered extension has no way to say "this field may be read". That is what `safe` in
[`demo/filter.yaml`](../demo/filter.yaml) is for.

| Entry | Allows |
| --- | --- |
| `Message.channel` | The property `channel` of the schema `Message` in `components/schemas` |
| `Message.sender.name` | A property of an object that is declared inline within `Message` |
| `createMessage.request.channel` | A property of a body that is declared inline: operation id, then `request` or `response` |
| `path:id`, `query:limit`, `cookie:theme` | A parameter, declared or not |
| `header:x-request-id` | A header, in requests and responses, declared or not |

- The items of a list have the name of the list.
- If several schemas declare the same property, all of their names must be listed.
- `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` cannot be made safe.
- Only list a field if you trust what callers put in it. The filter cannot tell that someone typed an email address
  into a field called `id`.

## The log line

One line of JSON per call, on standard output. This is the first Bruno request, shortened and formatted:

```json
{
  "ts": "2026-12-27T13:20:45.115005278Z",
  "method": "POST",
  "route": "/v1/messages",
  "operation": "createMessage",
  "status": 201,
  "durationMs": 63,
  "complete": true,
  "request": {
    "headers": { "_undeclared": 7, "x-caller-id": "tok_06d915730d8ca093" },
    "body": {
      "channel": "EMAIL",
      "payment": { "amount": "***", "cardNumber": "************1111", "currency": "EUR", "iban": "**************4300" },
      "sender": { "email": "a***@example.com", "fullName": "***", "phoneNumbers": ["tok_71137e11cd208824"] },
      "subject": "***"
    }
  },
  "response": {
    "headers": { "_undeclared": 4 },
    "body": { "id": "64cd5437-5df9-441b-8d7a-0f8f585022fc" }
  }
}
```

| Field | Meaning |
| --- | --- |
| `ts` | When the line was written, in UTC |
| `method` | The HTTP method, or `OTHER` if it is not a standard one |
| `route` | The path template from the OpenAPI document, or `unmatched`. The real path is never logged |
| `operation` | The `operationId`, or method and path template if there is none |
| `status` | The HTTP status; missing if there was no response |
| `durationMs` | From the request headers to the end of the call, as the filter saw it |
| `complete` | `false` if the call was broken off |
| `request`, `response` | `path`, `query`, `cookies`, `headers` and `body`, as far as present |
| `_undeclared` | How many names at this place are not in the OpenAPI document |
| `bodyBytes` | The size of the body, for `unmatched` calls only |

Instead of a body that cannot be redacted reliably, the log has its size and one of these reasons, for example
`{"_omitted":"too large","bytes":600013}`:

| `_omitted` | Cause |
| --- | --- |
| `malformed` | Not valid JSON |
| `incomplete` | The end of the body never came |
| `too large` | Over 256 KB |
| `encoded` | Compressed (`Content-Encoding`) |
| `unsupported type` | Neither JSON nor a form |
| `line too long` | The log line would be over 64 KB; request and response are both replaced |

Texts are cut off after 512 characters and lists after 100 items.

## When something fails

Calls come first: if the filter cannot do its work, the call continues without a log line and an alert is raised.

```mermaid
flowchart TD
    call(["Call arrives at Envoy"]) --> up{"Does the filter<br/>answer in 0.5 s?"}
    up -->|yes| forward["Call continues"]
    forward --> done{"Is the log line<br/>written?"}
    done -->|yes| logged(["Logged"])
    done -->|"no, disk full or crash"| stops["Filter stops,<br/>Envoy loses the connection"]
    stops --> alert2["Alert:<br/>ClassificationFilterStopped"]
    stops --> restart["Docker restarts the filter"]
    up -->|"no: down, slow or overloaded"| open["Call continues<br/>without a log line"]
    open --> metric["Envoy counts it:<br/>failure_mode_allowed"]
    metric --> alert1["Alert:<br/>ExchangesNotLogged"]
```

| Alert | Fires when | Meaning |
| --- | --- | --- |
| `ExchangesNotLogged` | `envoy_http_ext_proc_failure_mode_allowed` went up in the last minute | Envoy let calls through that the filter did not see completely |
| `ClassificationFilterStopped` | `envoy_cluster_upstream_cx_destroy_remote` for the filter went up in the last minute | The filter crashed, was killed, or stopped because it could not write its log. Its last calls may not be logged. A planned restart does not fire it |

- The filter handles 1,000 calls at the same time. It refuses the ones above that, which Envoy counts.
- On `SIGTERM` the filter first finishes the calls in progress.
- Prometheus only sees an increase if it has read the metric before. A single lost call right after Envoy has started
  can therefore go unnoticed.
- The demo shows alerts at `localhost:9090/alerts`. Sending them on, for example by mail, needs an
  [Alertmanager](https://prometheus.io/docs/alerting/latest/alertmanager/).

## Configuration

### The filter

The program takes one argument, the path of its config file:

| Key | Meaning |
| --- | --- |
| `listen` | Address and port for Envoy. Keep it on `127.0.0.1` when the filter runs next to Envoy |
| `openapi` | The OpenAPI document, relative to the config file |
| `safe` | The [safe list](#the-safe-list) |

| Environment variable | Meaning |
| --- | --- |
| `TOKEN_SECRET` | Key for `tokenize`. Without it the filter makes one up, and tokens change on every restart |

Both files are read at startup only. The filter refuses to start if a file cannot be read, the config has an unknown
key, the document is not OpenAPI 3, or a `$ref` points nowhere or to another file.

### Envoy

These settings in [`demo/envoy.yaml`](../demo/envoy.yaml) matter for the filter:

| Setting | Value | Why |
| --- | --- | --- |
| `request_body_mode`, `response_body_mode` | `STREAMED` | See [Design decisions](#design-decisions) |
| `request_trailer_mode`, `response_trailer_mode` | `SEND` | With trailers, they are what marks the end of a body |
| `failure_mode_allow` | `true` | Calls continue when the filter does not answer |
| `message_timeout` | `0.5s` | The longest a silent filter can hold up a call |
| `mutation_rules.disallow_all` | `true` | The filter cannot change the traffic, even by mistake |

## Use it with your own API

1. Add `x-data-classification` to the sensitive fields in your OpenAPI document. It must be one file; bundle it first
   if it is split up.
2. Copy `demo/filter.yaml`, set `openapi`, and put the few fields that must stay readable under `safe`.
3. In `compose.yaml`, mount both files into `filter`, replace `service` with your application, and set your own
   `TOKEN_SECRET`. Let the application listen on `127.0.0.1`.
4. In `demo/envoy.yaml`, set the port of your application in the cluster `service`.
5. Run `docker compose up -d --build --wait`, send a call, and read `docker compose logs filter`. Warnings about
   invalid annotations are at the top.

After a change to the OpenAPI document or the config file, `docker compose restart filter` is enough.

The filter also runs without a container:

```bash
go build -o filter .
TOKEN_SECRET=change-me ./filter demo/filter.yaml
```

## The code

```mermaid
flowchart LR
    main["main.go<br/>config, server, stdout"]
    subgraph extproc["internal/extproc: the Envoy side"]
        server["server.go<br/>answers Envoy"]
        exchange["exchange.go<br/>collects one call"]
        log["log.go<br/>parses it, builds the line"]
    end
    subgraph policy["internal/policy: the rules"]
        spec["spec.go<br/>reads OpenAPI, matches calls"]
        redact["redact.go<br/>decides per value"]
        masking["masking.go<br/>annotation and strategies"]
    end
    main --> server
    main --> spec
    server --> exchange
    server --> log
    log --> spec
    log --> redact
    redact --> spec
    redact --> masking
    spec --> masking
```

`internal/policy` knows nothing about Envoy, and `internal/extproc` knows nothing about masking. Raw data only gets
into a log line through the `Redactor` in `redact.go`; everything else in `log.go` writes names from the OpenAPI
document, sizes and fixed texts.

The OpenAPI document is turned into a compact structure once, at startup. No call reads the file or parses an
annotation again.

## Tests

| Command | What it checks |
| --- | --- |
| `go test ./...` | The rules, the reading of OpenAPI documents, and the protocol with a simulated Envoy. Needs Go 1.27+ |
| `demo/e2e.sh` | The whole demo in Docker. Needs curl and jq, and removes the demo containers when done |
| Bruno collection `demo/bruno` | The two demo requests, by hand |

`demo/e2e.sh` sends a marker in the place of every sensitive value: in bodies, headers, cookies, the path and the
query, also malformed, compressed and oversized. It then fails if the marker turns up in any container log or in
Envoy's metrics. It also stops the filter, and checks that calls continue, that the alert fires, and that logging
resumes when the filter is back.

## Security notes and limits

- The annotations are only as good as the document. A sensitive field without an annotation is still masked, but one
  that is wrongly on the safe list is not.
- `partial`, `regex`, `hash` and `tokenize` leave something of the value in the log. Tokens still link the calls of one
  person, so tokenized logs can count as personal data.
- Protect `TOKEN_SECRET`. Whoever has it can test guesses against the tokens.
- Do not turn on debug logging for gRPC in the filter, or for `ext_proc` and `http` in Envoy, where real data flows.
  Those logs contain raw traffic.
- The connection between Envoy and the filter is not encrypted. That is fine over loopback; use TLS if you separate
  them.
- Compressed bodies are not unpacked, and a document in several files is not supported.
- This is a proof of concept. It has not been tested under production load.

## Design decisions

| Decision | Reason |
| --- | --- |
| A separate process instead of code inside Envoy | It can fail, restart and be updated without Envoy, and works with any application |
| Undeclared and unannotated values are hidden | A forgotten annotation must not become a leak |
| Calls continue when the filter is down | Logging must not take the service down; the alert makes the gap visible |
| Redaction after the call | The caller does not wait for it |
| Streamed bodies | Envoy's `BUFFERED` mode returns an error for bodies over its limit. With `BUFFERED_PARTIAL`, some calls over the limit never finished in our tests with Envoy 1.40.2 |
| A filter that cannot log stops | A filter that runs but does not log would go unnoticed |
| Go | One small static program without a runtime to install |
