# Web Authoring And Ownership

This slice is a real loopback HTTP server, not a production identity adapter.
App decisions still run in the pure native Roc worker. Rust owns HTTP, sessions,
CSRF, transaction dispatch, rendering, asset admission and mandatory auditing.

The current Links proof of concept uses ordinary app-owned HTML/Jinja templates,
CSS and native browser modules. Roc supplies typed query data and business
commands, not a page-building DSL. See [UI-POC.md](UI-POC.md) for the file map.

## Sandboxed prototype pages

A small app can expose an HTML document that calls one registered input-free query. The [Slack dashboard](../examples/slack-dashboard/README.md) is a runnable example. Its owner can save an edit from the browser and share the returned revision URL without rebuilding the app. Each viewer signs in and invokes the query with their current operation and resource grants.

The app provides `prototype/index.html` and `prototype/page.json`. The latter names the fully qualified query. Inside the sandbox, `day2.call("history")` invokes the query named `history` in the example. The trusted shell owns session credentials, loads the selected revision, and returns the checked query result on a message port. The frame accepts inline presentation code. Its browser policy denies external scripts, network fetches and nested frames. A prototype author entrusted with provider data remains responsible for what their page displays.

An editable app also declares an owner-only save command with input `{html: Str}` and output `{id: U64}`, a local revision query with input `{id: U64}` and output `{html: Str}`, and a separate publication entry point in `prototype/App.roc`. Revisions must be immutable. The pilot stores each save as a fresh row and exposes no update or deletion operation. The maximum HTML size is 16 KiB. The publishable app source has a 512 KiB budget.

The owner's source download substitutes the selected HTML and publication entry point into the captured source and binds the declared business operations to the published namespace. The result is an ordinary app source tree for review, CI, an independent resource grant and deployment. After admission its root serves the packaged page when the app has no other pages. The preview and published app use the same frame renderer.

### Confirmed submissions

A prototype can declare one public business command in its admitted
`prototype/page.json` alongside its query, for example
`"submit_command": "vendorintake.submit_request"`. The compiled command owns its
input schema, audience and local storage effects. Flat text, boolean and integer
fields are supported. Read-only preparation can check current membership and its
resource grants. External effects, child-command requests and credential operations
are rejected at admission. Publication carries the same command suffix into the
new app's namespace. Its installation activates its own authority.

From a button click handler in the HTML, call
`await day2.submit("submit_request", fields)` with exactly the command's fields.
For a form, use a `type="button"` control and call `form.reportValidity()`
before invoking the bridge. The sandbox disables native form submission.
Use a JavaScript `bigint` for integers outside the safe `Number` range. The trusted
Day2 shell shows the installed operation name and the exact values. The viewer
can cancel or confirm with a second action outside the sandbox. The approved
body goes to the pinned revision's fixed command endpoint. It uses the viewer's
current session, CSRF token, and ordinary typed command, policy, idempotency and
audited invocation handling. The promise returns the typed business result.
If the outcome is uncertain, retry the same values on the open page to recover
the same receipt. A completed, confirmed submission can be made again deliberately.

Trusted review and provider effects such as spend-program creation run through
separately authorized operations. A query-only prototype exposes `day2.call`.

## Experimental request-time presentations

An opt-in `ui_scene` call transforms current authorized query data through an
independently approved bounded renderer, returning typed scene records for
ordinary escaped templates. Declarations do not approve executable bytes;
build-time UI assembly never runs on requests. Apps without declarations are
unchanged.

[RUNTIME-PRESENTATIONS.md](RUNTIME-PRESENTATIONS.md) defines the ABI, operator
pin, ports, limits and failure behavior.
[Chart Live verification](../examples/chart-live/VERIFICATION.md) separates
deterministic simulations, real adapters, builds and remaining browser/full gates.

## Cached anonymous startup shells

An input-free page without preparation or live updates may declare one
`data-ui-startup-cache="anonymous"` element. Admission checks every template
branch and include again with only `company.name`, assets and route helpers;
query/actor/input references, forms and request-time presentations are refused.
This validation also runs on artifacts produced by older builders.

The same element may declare `data-ui-startup-render="app"` if the app needs
to restore browser-local presentation before first paint. This adds
`blocking="render"` to the app's admitted entry module in the document head.
Keep its startup work synchronous and small. Start session and query reads
asynchronously so their responses never gate paint.

Only a successful ordinary GET for that page receives
`Cache-Control: private, max-age=86400`. A response issuing a session cookie,
a query-cache proof response, an error and ordinary signed pages remain
`no-store`. The cached document contains no actor, session token or signed form.
An async `/assets/platform/startup.js` module checks the document after paint
using `fetch(..., {cache: "no-store"})`, throttled to once per minute across tabs.
This avoids locking the HTTP cache while a new tab is reading it. A changed
document (including branding/module versions) reloads once and warms the cache; failed module loads trigger one guarded recovery.
The bootstrap never persists HTML or credentials in localStorage. App code owns
any bounded saved-data preview and must validate its current session and native
query proof before publishing fresh forms or enabling native actions.

Fresh cached navigations need no server round trip. The first visit, a browser
hard reload and an evicted/expired cache still require the server. This is not an
offline authorization mechanism; fresh session, query and command requests retain
all existing authority checks.

## Checked reactive GET forms

A non-live page may opt a registered query form into the host's latest-read
coordinator. The declaration is inert metadata: it accepts no app callback or
executable expression, and the app needs no JavaScript for it. This is additive;
existing app presentation scripts and templates are unaffected:

```html
<form id="report-search" data-page="search" data-query-on="input"
      data-query-results="report-search-results" data-query-status="report-search-status"
      data-query-debounce="150">
  <label for="term">Title contains</label>
  <input id="term" name="term" type="text" value="{{ search.term }}">
  <button type="submit">Search</button>
  <section id="report-search-results"><!-- Server-rendered results --></section>
  <p id="report-search-status" role="status"></p>
</form>
```

The existing route/input contract supplies native GET action/method and remains
usable without JavaScript. This initial reactive port admits uniquely named
text/search/hidden inputs and textareas, not choice controls or native resets.
Ordinary query forms retain their existing control support. External form
controls and submitter transport overrides are not admitted. Field names such as
`action`, `method`, `elements` or `id` keep working: the coordinator resolves form
and document members from their prototypes, never through named properties.

`data-query-results` references 1–8 owned, disjoint `div`/`section` containers
with unique stable IDs. They may contain reviewed CUI presentation, including
Number, but may not be component roots or contain editable controls, nested
forms/regions or the status node. The status is an owned accessible
`p`/`div`/`span`/`output` that holds only text: the host replaces that text, so
it may not contain result regions, controls or other markup. Live/timed-live page updates cannot share this writer.

Input edits invalidate old replies immediately; requests share one 0–1000ms
debounce, cancellation and timeout. All region identities and any echoed U64
revision validate before synchronous publication. Focused drafts remain intact;
Roc/server HTML supplies accepted field values and all formatted labels. Failures
retain and explicitly mark old results stale. Teardown stops pending work.
`data-query-revision` names an unsigned hidden echo field; optional
`data-query-commit-field` names a hidden Boolean, and `data-query-commit-input`
selects the text input whose blur sets it. A commit stays pending until Roc
answers it: a read that supersedes it, such as the submit that follows the blur
of a mouse click, still sets the field while that input holds the committed
value. These are transport metadata, not business parsing or financial calculations.

An unnamed native range may declare `data-query-input` and `data-query-labels`
for an editable text/search target and owned datalist. Literal JS-safe integer
bounds/step, at most 2048 reachable steps/options and coverage of every reachable native step
are checked. Labels come from option `label` or text; the host does not format
money. Optional preset buttons use checked `data-query-input`, `data-query-value`
and `data-query-label`. Native selection/progress geometry is presentation only.

[Reactive query search](../fixtures/reactive-query-search/ui/pages/search.html), a
source overlay on a staged copy of Reports, is a second independent consumer
alongside Equity. Deterministic DOM/HTTP substitutes test coordination;
they are not browser, visual, CSP or animation qualification.

Before replacing each result region's children, the coordinator dispatches a
bubbling `cui:before-patch` event on the current region with
`detail: {current, incoming}`. This is the bridge contract documented by Clanker
UI: its reviewed Number installer may move an owned node with a matching stable
`id` into `incoming`, copying only Number presentation attributes, so a value
can animate after the synchronous replacement. Platform does not interpret the
event, add selectors or parse values. To animate a formatted value inside a
result region, declare `<cui-number id="…" value="{{ … }}" motion="roll" />` or
`<cui-metric … value-motion="roll" value-id="…" />` with a literal id that is
unique in the page; without a stable id the value is replaced statically. These
declarations need a reviewed Platform release whose
`build-dependencies/clanker-ui.json` pins a CUI package containing the `number`
contract; release 0.1.1 / vanilla 0.7.1 does not. CUI keeps Number and Metric
motion `adapter-required` until a real host build and browser review qualify them.

## Live queries over SSE

SSE is the platform transport for live frontend updates. A live page subscribes
to its existing registered query; there is no third operation kind, app-owned
subscription handler, WebSocket endpoint, or arbitrary I/O in Roc. Normal query
API calls still return one JSON result and commands retain their HTTP POST,
CSRF, authority and durable invocation contracts.

Call `.live()` on a `Page` to refresh after local business writes. Call
`.live_refresh_every(1000.U64)` for a query with external reads or time-dependent
output; this also enables live updates and adds a server refresh interval.
Nonzero intervals must be between 1000 and 60000 milliseconds. Zero means no
periodic refresh. Dependency freshness is an explicit author responsibility:
the current operation catalog does not identify external or clock dependencies.
Defaults and live options can be chained in either order.

Templates mark display regions with literal, unique IDs and the empty
`data-live` attribute, for example `<section id="report-result" data-live>`.
Admission checks every structural variant: region roots must exist with the
same IDs in every branch, stay outside loops, and cannot nest or contain forms,
editable controls, or contenteditable elements. Loops and conditionals are
allowed inside a stable region. Command forms on live pages also require stable,
unique literal IDs outside loops. Runtime checks validate the actual targets.

The host renders the initial full HTML and generates a Datastar initializer
outside the patched main region. It opens `GET /_live?path=<encoded page URL>`;
the shared route codec validates that URL and all query inputs. The endpoint
requires the current session, a Datastar request, and same-origin fetch metadata
when supplied. Datastar's optional signals parameter must be an empty object;
it cannot override the typed page inputs. The `/_live` namespace is reserved.

The stream sends an initial authorized snapshot as a `datastar-patch-elements`
event, then morphs only changed live regions. Command responses separately patch
the acknowledgement and replace the submitted form after success. Rejections
retain the draft and its original signed ticket/version; a stale edit requires
a deliberate reload. Live data never silently rebases an in-progress edit.
If a prepared page read conflicts with a concurrent completion, the host retries
that query with fresh invocation IDs, up to three attempts. It never reissues the
command for rendering. Transport failures retain the form and show a prompt to
retry it using the same durable invocation ticket.

The storage interpreter advances a durable per-app revision in the same
transaction as each model change. Rollbacks, duplicate invocation delivery,
query receipts and ordinary audit writes do not advance it. Both initial command
decisions and later completion writes participate, regardless of their caller.
The server checks the revision every 250 ms and coalesces changes before rerunning
the query; browsers do not poll. Each subscription samples the revision before
rendering, so a concurrent commit forces another pass instead of being missed.
This first version invalidates broadly across the app and does not infer a
precise dependency graph or share rendered data between actors.

Each refresh keeps the existing bounded query interpreter, output validation,
read guards and audit evidence. Idle streams hold no worker, database transaction
or ordinary HTTP request slot. A host permits at most 64 live streams and one
queued patch per stream. Heartbeat comments are sent every ten seconds. Slow
clients and transient failures reconnect through Datastar and obtain fresh
snapshots; intermediate states are not an event-delivery guarantee. Transient
SSE admission failures use an interrupted SSE body so Datastar's native network
retry applies, while authentication failures remain terminal.

Session, binding and current authority are checked even when data is unchanged,
and again after rendering before releasing data. Policy changes cause refresh;
revoked sessions or access clear live regions and terminate the stream. Shutdown
stops stream producers. The platform status region surfaces connection failures.
Query evaluations currently retain the writer-lock and receipt cost of ordinary
queries, so this is a bounded local implementation, not a high-fanout runtime.

[Reports](../examples/reports/README.md) demonstrates live list updates,
asynchronous analysis completion, periodic notification-status refresh and draft
preservation across two browser windows.

## Built-in JSON API And OpenAPI

Every admitted app has the same platform-owned endpoints when served with
`serve-local`, including apps that register no pages:

| Endpoint | Purpose |
| --- | --- |
| `GET /openapi.json` | OpenAPI 3.1.1 document generated from checked operation contracts |
| `GET /docs` | Searchable API reference with schemas and a request console |
| `GET /api/session` | Current actor and session-bound CSRF token |
| `GET /api/session?operation=<public-query>` | The same session plus a current query-presentation cache token and host time |
| `GET /api/{operation}` | A registered query, with URL query parameters |
| `POST /api/{operation}` | A registered command, with an `application/json` body |
| `POST /mcp` | MCP discovery and tool calls from the shared operation catalog |

For example, Reports exposes `GET /api/reports.list?after=&limit=20` and
`POST /api/reports.submit`. Methods come from the declared command/query kind;
apps do not maintain HTTP bindings or a separate schema. The same platform
catalog supplies dispatch and documentation. Inputs and successful JSON results
use the admitted Roc wire contracts, including typed command results, typed
reference IDs, opaque cursors, bounded collection pages and nominal text domains.
Domain constructor validation still runs in Roc; the spec describes the wire
shape and identifies constraints that require application validation.

The first path segments `api`, `docs`, `openapi.json`, and `mcp` are reserved. Admission
rejects app pages and redirect route prefixes that use those namespaces, including descendants, encoded
aliases and dynamic path segments that could overlap them. There is no app
configuration to rename, disable or replace these endpoints. Platform dispatch
also handles them before app routes. Datastar `/actions`, HTML pages, assets,
audit, verification and internal command handlers are excluded from the
business API specification. Unregistered operations are never dispatched.

Docs, spec and API calls require the app's existing session. The raw spec is
machine-readable but not anonymous. Any actor with access to a public operation
can read the app's full public contract; individual operations enforce current
authority on every call. No production API credential mechanism is introduced.
An app without pages redirects its root to `/docs` after sign-in. App templates
can link to these fixed URLs with `platform.docs()` and `platform.openapi()`.

Queries require every declared field, even fields that have defaults on an HTML
page. Use scalar URL parameters; `OptionalText` parameters carry JSON, such as
`"None"` or `{"Some":"value"}`, before URL encoding. Missing, extra, duplicate,
malformed or out-of-range fields fail with HTTP 400. GET calls cannot invoke
commands. Unsupported methods receive HTTP 405 with an `Allow` header.

Commands require the session cookie plus these headers:

| Header | Value |
| --- | --- |
| `Content-Type` | `application/json` |
| `Origin` | The exact app origin; supplied automatically by browsers |
| `X-CSRF-Token` | `csrf_token` from `GET /api/session` |
| `Idempotency-Key` | 1–128 ASCII letters, digits, underscores or hyphens |

Keys are scoped to the authenticated requester and app installation, not the input or operation.
Retry an uncertain command with the same key and identical input. Reusing a key
with different input or another command returns HTTP 409; a successful retry
returns the original typed result without repeating committed effects. Choose a
new key for each new command. Success returns the typed JSON result directly,
with `X-Day2-Invocation` identifying the durable business invocation. Queued
background work may still be running after the command succeeds.

Failures use `{"error":{"code":"…","message":"…"}}`. The spec documents
authentication/authorization errors, conflicts, application rejection and
transport failures.

Requests beyond the host's execution permits wait in arrival order rather than
being refused; only a request that waits more than ten seconds, or arrives when
256 are already waiting, receives `503` with `Retry-After: 1`. Signed webhook
deliveries wait at most three seconds for a permit and three more to be recorded,
so a busy host answers `503` inside a provider's delivery timeout (GitHub's is ten
seconds) instead of recording a delivery the provider has already abandoned. Writes to an app
database are likewise served in arrival order within the host, so a burst of
commands queues behind SQLite's single writer instead of racing for it. A write
that still cannot get the database fails as `503 storage_busy`, never
`internal_error`; nothing committed, so retry the same request with the same
idempotency key. Requests retain the host's 64 KiB body, 8192-byte URI and
three-second body-read limits. Responses remain `Cache-Control: no-store`.
The docs console sends commands only when explicitly submitted, preserves the
key for retries, and forwards JSON text without rounding 64-bit integers.
It uses embedded platform CSS/JS with ETag revalidation, a strict CSP, and no
app scripts, CDN dependencies or package installation.

### Acting on behalf of another actor

The session-authenticated JSON operation API supports a request-scoped
`X-Day2-Act-As: customer` header. It selects the effective actor; it does not
authenticate the requester. The requester always comes from the server's session
record. Forwarded-user headers and business input fields cannot replace either
identity. Omitting the header preserves ordinary direct-request behavior.

Every request carrying this header, including a GET query or status read, must
send exactly one `Origin` matching the app origin and a valid `X-CSRF-Token`
from `GET /api/session`. The target header must occur exactly once and contain a
valid nonempty actor. Cross-site fetch metadata is rejected. The host requires an
active operator delegation rule with `paths: ["request"]`, then independently
checks the target's membership, operation, model and row permissions. A rule
for `ingress` is not usable by a session. The target is one principal, never a
`domain:` entry, though its membership may come from one. See [AUTHORITY.md](AUTHORITY.md).

For example, a signed-in support client can send:

```http
GET /api/delegation.who HTTP/1.1
Origin: http://127.0.0.1:PORT
Cookie: SESSION_COOKIE
X-CSRF-Token: SESSION_CSRF_TOKEN
X-Day2-Act-As: customer
```

Command requests add the ordinary JSON and idempotency headers. Preserve the
target, operation, input and key on retry: changing the target under the same
requester's key returns 409. `Prefer: respond-async` works unchanged. Follow its
`Location` with the same authenticated requester, target header, origin and CSRF
token; status access checks both identities and the current delegation rule.
Revocation blocks subsequent admission and on-behalf-of status access, including
retries of completed commands. Authority revisions also invalidate pending work
under the normal runtime rules.

The header never changes the session; `/api/session` continues to identify the
requester. A principal with only a request delegation rule can sign in and read
the public contract, but has no direct business-operation permission. This does
not add an impersonation picker to the docs console. HTML, signed forms, SSE,
MCP, audit, login and documentation routes reject the header rather than silently
interpreting it as a direct request. Production SSO/gateway authentication remains
outside this loopback slice.

Roc reads the effective actor through `context.actor()` and the verified
requester/rule through `context.acting()`. Generated imported queries inherit the effective
actor; the callee independently authorizes it and sees the immediate calling
application through `context.caller()` and `context.acting()`. Admission,
execution, replay and mandatory audit preserve these identities. The audit event
`actor` is the effective actor and `initiator` is the verified requester at that
hop. See the executable [conformance fixture](../fixtures/delegation-conformance/README.md).

## Descriptions And Examples

OpenAPI, MCP and this reference share one admitted operation catalog. Each
operation's required contract in `App.definition` supplies structured intent,
complete field meaning, typed examples and typed relationships. See the
[application contract](APP-CONTRACT.md) and [MCP guide](MCP.md).

Typed `Ref(Models.Report)` fields generate string schemas with the model's saved
prefix, exact length, UUIDv7 pattern, and valid examples. Shared `Id_<prefix>`
components appear in OpenAPI. Use typed references in output contracts as well
as inputs; converting an ID to `Str` discards that metadata. See [IDs](IDS.md)
for storage, prefix assignment, and the explicit integer-ID migration.

Numeric domains are retained from the checked Roc types. `U8`, `U16`, `U32`,
and `U64` inputs and outputs have a minimum of zero and their exact width's
maximum; generated codecs and host validation enforce those bounds. `I64`
remains signed. Standard app fields use 64-bit types: `U64` for nonnegative
counts and `I64` for signed quantities. Smaller widths remain supported for
explicitly narrower contracts. SQLite model fields support `U8`, `U16`, and
`U32` with matching integer checks. Persistent `U64` fields use eight-byte
big-endian blobs, preserving the full range and ordering without rounding or
signed overflow. Generated codecs and API responses still use JSON numbers.
Changing an existing integer column to `U64` requires a schema migration;
the current migration planner refuses automatic field-type changes.

Use `pf.RowVersion` for host row revisions. It wraps `U64` but accepts only
`1..=I64.max`, matching the host's SQLite revision counter. It encodes as a
JSON number and generates `format: uint64` and `minimum: 1`, with the same
maximum enforced at runtime. `Model.Entity.version` already has
this type; preserve it in response fields and expected-version inputs. Construct
examples with `RowVersion.one` or the checked `RowVersion.from_u64(number)`.
`from_i64` remains available as a checked bridge for signed host values.
There are no field-name guesses or documentation-only numeric overrides.

The reference derives methods, paths, types, required fields, built-in bounds,
collection structure and errors from the checked contracts. It renders field
descriptions, nested fields, status-specific response examples, raw JSON Schema,
and copyable HTTP requests in cURL, JavaScript (Node.js), Python, Go, Java and C#.
The samples use standard HTTP clients and are also published as `x-codeSamples`
in OpenAPI. They are generated examples, not separate language SDKs.

Descriptions are required values passed to each `Api.command` and `Api.query`.
See [Reports SubmitReport.roc](../examples/reports/commands/submit/SubmitReport.roc), which
keeps the contract beside its handler and checks. Field records must exactly match each checked
input/result, including nested collection fields. Typed examples use generated
codecs and must satisfy declared domains during build admission. They remain
illustrative and need not identify live database rows.

Generated selectors preserve field types for relationships and form bindings.
Descriptions cannot override requiredness, nominal identity or standard bounds.
Comments are ordinary comments and are never scraped. Empty required prose,
stale fields and missing operation contracts fail the normal build.
Native-client samples use `DAY2_SESSION_COOKIE` (full `name=value`), plus
`DAY2_CSRF_TOKEN` and a stable `DAY2_IDEMPOTENCY_KEY` for commands. They preserve
raw JSON number precision and never embed session credentials.

For an anonymous, read-only preview, run
`day2 docs-preview ARTIFACT_DIRECTORY PORT` (use `0` for an available port).
This loads the built artifact directly, requires no instance directory or
database, and serves only the documentation snapshot and its assets. Its cookie
scheme is marked as installation-specific; the live app's spec supplies the
concrete binding. Request execution is disabled in this preview.

## Page Authoring

The app registers typed `Read(input, output)` and `Write(input, output)` handles.
It explicitly chooses a page name, title, route and generated template handle:

```roc
directory = Page.define(
    { name: "links", title: "Links", path: "/", template: Templates.directory },
    Reads.list,
).with_defaults({ after: Cursor.start, limit: PageSize.default })
details = Page.define(
    { name: "link", title: "Link details", path: "/links/{link_id}", template: Templates.details },
    Reads.detail,
)
all = [directory.register(), details.register()]
```

`Page(input)` retains the query's input type. `register()` erases that input
parameter into an opaque `PageBinding` for the heterogeneous product catalog.
The binding contains metadata, not an alternate query handler. Private page
dispatch resolves the registered query and executes that exact operation, just
as RPC does; a separate same-name `Read` cannot replace its behavior.
Admission and dispatch require the page's input and output handle names to
match the registered query, even when two nominal DTOs have the same wire shape.
The read supplies its checked output contract and encoder; page registration
does not repeat an `Outputs` argument. Generated opaque `Templates` handles
refer to actual packaged page files, independently of the public page name.
There is no public template constructor accepting an arbitrary filename.

The host compiles one route catalog for matching requests, typed URL building
and template validation. Path placeholders must name fields from the query's
generated input contract. `.with_defaults(input)` accepts the complete typed
query DTO, infers its field types, and uses the read's generated input encoder.
For a route with path fields, `.with_query_defaults({ limit: 20.I64 })` accepts
only the non-path query fields; the host validates this partial record at build
and artifact load, not through Roc's type checker. No fabricated reference IDs
are needed for path inputs. Defaults methods replace, rather than merge, a
previous defaults record. Without either method the defaults record is empty.

Use `.with_query_aliases([{ name: "pageSize", field: "limit" }])` to let
existing URLs supply a page's query input under another name. The target must
be a declared non-path input. Alias names must be distinct from each other and
from declared input names. A request may supply each input once, either by
its canonical name or an alias. Both spellings use the checked input codec.
Generated links use canonical query names.

Partial numeric literals need explicit types: unconstrained Roc numbers encode
as decimals and are rejected by integer input codecs. The platform does not
coerce decimal JSON to integers. Complete `.with_defaults(...)` values do not
need these annotations because the query's existing DTO supplies their types
and encoder, including nominal wrappers.

Partial-default and URL admission checks declared wire shapes and built-in
codecs, not arbitrary app-defined domain predicates. For a custom text wrapper,
the host checks the string representation and size; the generated Roc input
decoder invokes its `from_str` constructor when the query executes. A value
that passes structural admission can therefore still be rejected by domain
validation at request time. Template route checking has the same boundary.

Unknown, duplicated, malformed or conflicting routes and inputs fail closed.
A nonempty catalog must explicitly register `/`, with all its query fields
defaulted. The first page in a list is never an implicit landing page.

Apps choose routes but supply no HTTP server or router implementation. Queries
remain independently invocable as JSON through the CLI and receive only
transactional read capabilities.

### Ordered GET preparation

A page can explicitly prepare local state before its normal GET query:

```roc
launcher = Page.route(
    { title: "Launcher", path: "/", template: Templates.launcher },
    Reads.launcher,
).before_read(Commands.resolve_membership)
 .before_read(Commands.refresh_directory)
 .on_prepare_failure(Reads.launcher_unavailable)
```

Each command has fixed empty input; the host supplies the authenticated actor,
clock and invocation identity. Admission permits at most four distinct registered
public commands with create/update-only effects and no credential issuance,
external writes, child-command requests, restore or deletion. Runtime effect
checks still apply. The fallback must be a registered query with exactly the
primary query's input and output handles.

The adapter validates page input and preflights every required operation before
preparation I/O. It invokes commands in declaration order as separate ordinary
transactions, then runs the read-only query. Earlier committed preparation is
not retried or rolled back when a later stage fails. An authorized successful
fallback receives the original page input and renders the normal template with
HTTP 503. Authority/input failures remain denials; fallback failure never becomes
a successful page. Authority, appearance and session bindings are rechecked at
delivery.

Preparation applies to normal page GETs, not POST/action rendering, live/SSE
reads, HEAD or OPTIONS. It runs only when browser Fetch Metadata identifies a
real top-level document navigation (`Sec-Fetch-Mode: navigate`,
`Sec-Fetch-Dest: document`) and either `Sec-Fetch-User: ?1` indicates a user
activation or `Sec-Fetch-Site: none` identifies browser-initiated navigation.
This admits direct entry from an external site and extension navigation. An
explicit same-origin HTML refresh is also admitted when `Sec-Fetch-Site` is
`same-origin`, mode is `cors` or `same-origin`, destination is `empty`, user
metadata is absent, and Accept includes `text/html`. Cross-site fetches, speculative requests, duplicated
or missing metadata remain refused. Declaring preparation grants no operation or
resource authority; normal session and admission checks still apply.

The actual output types inferred from registered operation callbacks generate the Roc
`Outputs` module and JSON shape contract from compiler metadata. App developers
do not write a parallel JSON schema. The query result must match its typed
output handle, and the host independently validates the returned JSON shape.

MiniJinja renders the app's HTML templates with query data under the page name
(`links.items`, for example) and separate company metadata (`company.name`).
Internal links use checked helpers such as
`{{ routes.link(link_id=link.id) }}` or `{{ routes.links() }}` inside `href`.
`{{ platform.audit() }}` names the reserved audit route; `{{ platform.docs() }}`
and `{{ platform.openapi() }}` link to the API reference and raw specification.
These helpers take no arguments. The same route catalog
checks helper names, field names and value shapes and encodes their URLs;
templates do not maintain a second list of route strings. Context names
`company`, `asset`, `routes` and `platform` are reserved.
Template type checking is structural: a projected string ID does not retain
Roc's nominal `Ref(Model)` identity in HTML. Its concrete value must pass the
registered reference codec at runtime. There is no separate Roc `Page.link`
API in this slice; all template navigation uses the shared host codec.
Templates compose ordinary HTML, loops, conditionals and literal local includes
such as `{% include "components/link-row.html" %}`. The app chooses every
element, class, label, control and layout. Build admission checks template
references against the output, command and asset contracts, including included
components and conditional branches. Undefined data and invalid rendered
markup are rejected independently at runtime.

`ui_key(field)` accepts scalar identity fields, including checked nominal `Ref(Model)`
fields and typed loop items; constants, computed expressions and booleans are rejected.
Normal output decoding still validates model prefixes and canonical UUIDv7 values.

The supported template subset includes scalar field access, selected typed
operators, `length`, `asset`, `if`, list `for` and literal includes, not full
Jinja. Admission expands at most 256 structural variants and rejects larger
branch combinations. Loops must have balanced HTML bodies. Source/render
budgets, include depth, HTML depth and interpreter fuel are bounded; see
[UI-POC.md](UI-POC.md) for the limits. These checks examine symbolic branches,
not just whichever branch one fixture happens to render.

Forms declare `data-command="links.create"` and ordinary named inputs. Their
command name, complete field binding and control shapes are checked against
the generated command contract. Declared hidden row inputs, such as a row ID
and expected version, become validated bound values in the signed ticket.
The host supplies action/method, CSRF, ticket and Datastar submission behavior;
apps never construct those credentials or choose an alternate command route.
Sign-out uses a `data-platform="sign-out"` form.

Form signing is not authorization or stale-edit protection by itself. The
instance's explicit authority policy controls which commands the actor may
perform and which rows/fields they may change. For an Edit command, the host
maps the declared reference/version inputs and checks the caller's version in
the transaction before starting Roc. It does not infer this from a hidden field's
name. Unauthorized operation forms are omitted; row authority is independently
enforced on execution. A permitted operation with a visible form is not a grant
to every row. See [AUTHORITY.md](AUTHORITY.md).

Command forms currently support one scalar value per field: text-like,
numeric and date/time/color inputs, `textarea`, single `select`, or declared
hidden bindings. Checkbox/radio/file inputs, multiple-value controls, disabled
named fields/fieldsets and optional-text command fields are unsupported. A
boolean can use a single select with `true`/`false` values. Unsupported controls
must fail admission/binding, not silently submit a partial command.

Dynamic text and ordinary attribute values are escaped. Unescaped output
filters and interpolation into executable Datastar expressions are not
permitted. Static app-authored Datastar expressions are executable browser
code, not Roc-checked business logic. Script/style loading belongs to the
admitted resource pipeline. HTML templates provide no runtime filesystem or
network I/O capability to the pure Roc worker.

The host supplies the document envelope and outer `main#day2-main` patch region;
the app owns its content and header. App documents do not load the platform's
default UI stylesheet. Ordinary pages replace the whole main region after a
command. Live pages patch admitted display regions over SSE and keep command
acknowledgements and submitted-form replacements separate. Custom document-head
APIs remain follow-up work. Tickets and browser randomness are added outside core replay.
New builds use artifact format 12 with required complete application contracts. Fresh API invocations and HTTP serving require
that current contract; older HTML adapters are not a compatibility bypass.
Formats 1 through 11 remain loadable for inspection, replay, and explicit operator
recovery of accepted work. Upgrade requires draining accepted invocations and
pending invocations, then explicit migration and activation. Company authority is
still required for execution; loading a legacy artifact grants no permission.

### App-owned failure pages

A page whose query or rendering fails on the server normally answers the
platform error page. An app can render its own page instead, such as a warning
beside a hypothetical calculator:

```roc
dashboard : Page(GetDashboardTypes.Input)
dashboard = Page.route({ title: "Equity", path: "/", template: Templates.dashboard }, Reads.get_dashboard)
    .with_defaults({})
    .on_failure(dashboard_unavailable)

dashboard_unavailable : Page(GetDashboardTypes.Input)
dashboard_unavailable = Page.route(
    { title: "Equity", path: "/unavailable", template: Templates.dashboard_unavailable },
    Reads.dashboard_unavailable,
).with_defaults({})
```

Register both pages under `App.definition.pages`. The typed combinator binds the
fallback by its registered path, mirroring a redirect's `on_not_found`. Route
admission refuses an absent page, the page itself, a different input type, a live
fallback and a fallback that declares its own failure page.

Only server failures use the fallback: internal, storage, worker and timeout
failures, which answer 500, 503 or 504. The response keeps that status, so
monitors and clients still see a failure. Invalid input, sign-in, authority,
conflict, not-found and declared application failures keep their usual platform
answers. The original failure is logged and its query audited exactly as before.

The fallback query receives the page's complete decoded input and runs under its
own grant and audit; it adds no authority. Nothing about the failure reaches Roc
or the template: no error code, message, stack or invocation detail. Prefer a
fallback query that reads nothing, or reads less, than the page it replaces. If
the fallback fails too, including for lack of its grant, the person sees the
platform error page for the original failure with its original status.

`on_failure` governs the page's own GET response. Command responses, live
refreshes, `/api/*` JSON and MCP calls answer the same failures unchanged. The
fallback remains an ordinary page at its own path. The executable
[redirect conformance fixture](../fixtures/redirect-conformance/README.md) binds
one to its directory and exercises it in `crates/day2/tests/redirect_routes.rs`.

## App contract export

Export a normally built, admitted artifact as deterministic typed JSON:

```console
bazel run //crates/xtask:xtask -- app-contracts artifacts/ARTIFACT_DIGEST --output app-contracts.json
```

Schema 1 includes commands, all registered queries, routes, forms, schedules and
redirects. Query input/output schemas and route `contextKey` describe template
bindings; shared context such as `company` is separate. Named view types are not
derived (`viewType: null`, `viewTypes: {}`). Export is limited to 4 MiB and does
not execute operations or grant authority.

The output parent must be operator-owned with no concurrent namespace mutation.
Publication is private and atomic; initially absent outputs are no-clobber,
existing regular outputs are replaced without truncating a hardlinked inode.
Native local-dev also writes `app-contracts.json`; use `--status` and match its
served artifact and file digest. An export error is not a current contract file.

## Redirect Routes

A redirect route is a GET path that runs one of the app's commands and answers
`302 Found` with a URL that command returned. It is the shape of a go-link
service: `go/<name>` counts a visit and sends the browser to the link's
destination. A page renders a query's result; a redirect route answers with one
field of a command's result. GETs never run commands otherwise.

An app opts one command into one route explicitly, in its source, and registers
it under `App.definition.redirects`:

```roc
# pages/Redirects.roc
Redirects :: [].{
    prefixed : Redirect(VisitLinkTypes.Input)
    prefixed = Redirect.route(
        { path: "/go/{path..}", location: "url", schemes: AnyScheme, not_found: [Errors.missing_link] },
        Commands.visit,
    )

    bare : Redirect(VisitLinkTypes.Input)
    bare = Redirect.route(
        { path: "/{path..}", location: "url", schemes: AnyScheme, not_found: [Errors.missing_link] },
        Commands.visit,
    )
}

# App.roc
redirects: { prefixed: Redirects.prefixed.register(), bare: Redirects.bare.register() },
```

A redirect is its own declaration rather than a kind of page because it binds a
command, has no template or live region of its own, and answers only the paths nothing
else claims; page routes keep their query-only, non-overlapping catalog. The
declaration mirrors a schedule or webhook: a platform-owned trigger for an
existing command, adding no handler of its own.

Admission checks each declaration against the bound command's compiled contract:

| Field | Rule |
| --- | --- |
| `path` | Literal segments, then exactly one rest parameter `{field..}`. The first literal may not be a reserved platform name. Two routes may not share a literal prefix. At most eight routes. |
| rest parameter | Names the command's only input field, which must be text. It receives the remaining segments, percent-decoded and joined by `/`. |
| command | A registered public command. Internal commands, queries and mismatched input/output handles are refused. |
| `location` | A top-level text field of the command's typed result. It is the only source of `Location`. |
| `schemes` | `Web` (http and https only) or `AnyScheme` (any absolute URI, for app deep links such as `slack://` or `zoommtg:`). |
| `not_found` | Application failures the command declares that mean "nothing is at this address"; they answer 404. |
| `on_not_found(page)` | Optional registered, non-live `Page` with the same nominal input type as the command. Requires at least one `not_found` failure. Its query and template render the 404 with the original decoded input. |

The location field is named as text, like a page path placeholder names an input
field, because the host must read it from the typed result and a Roc selector
cannot cross the worker boundary. Admission, not a runtime lookup, rejects a
misspelled or non-text field.

Templates link to redirect routes with the same typed navigation helpers as
pages: `<a href="{{ routes.bare(path=link.name) }}">Visit</a>` or
`{{ routes.prefixed(path=link.name) }}`. Page and redirect names must be distinct.
Admission checks the required text argument; rendering splits its logical value
at `/`, validates every segment and percent-encodes each exactly once. A literal
`%2F` becomes `%252F` and reaches the command as `%2F`, so commands must not
percent-decode their input again. Helpers preserve the usual route precedence;
use the prefixed helper for names such as `docs` that a platform endpoint owns.

### App-owned missing-link pages

A go-link app can offer creation instead of the generic platform error page:

```roc
missing_link : Page(VisitLinkTypes.Input)
missing_link = Page.route(
    { title: "Go Link Not Found", path: "/new", template: Templates.missing_link },
    Reads.missing_link,
).with_defaults({ path: "" })

bare = Redirect.route(
    { path: "/{path..}", location: "url", schemes: AnyScheme, not_found: [Errors.missing_link] },
    Commands.visit,
).on_not_found(Routes.missing_link)
```

Register the page under `App.definition.pages` as well as the redirect under
`redirects`. The typed combinator binds the page by its registered path; admission
refuses an absent page, mismatched input, live page or empty failure list. The
fallback query receives the command's complete decoded input, not the request's
query string, and runs under its own ordinary grant. It adds no authority.

The response stays HTTP 404, includes the visit's `X-Day2-Invocation`, uses the
app's admitted presentation resources and binds command forms with the usual
signed tickets and CSRF checks. A fallback-query failure answers its ordinary
platform status instead. Creation remains a separate POST command; neither the
failed visit nor rendering creates a link. Direct API calls to the visit command
still return its original failure. Without the combinator, behavior is unchanged.

### Matching and precedence

Platform paths are dispatched first, page routes next; a redirect route answers
only what remains. A path any page route has the shape of stays the page's,
including one the page refuses with 400. Between redirect routes the longest
literal prefix wins, so with the routes above `/go/docs` visits `docs` and a bare
`/go` visits a link named `go`.

A redirect never matches a platform path. Beneath `api`, `assets`, `health`,
`ingress` and `_live` nothing is a link. The single platform endpoints `/docs`,
`/audit`, `/login`, `/logout`, `/actions`, `/mcp`, `/openapi.json`, `/pages` and
`/api` are never links either, so a link with one of those names is reachable only
through a prefixed route such as `/go/docs`. A longer path beginning with the same
word is not the platform's: `/docs/intro` reaches a `docs/%s` link. Encoded
spellings of platform names are treated as the names.

Each remaining segment is strictly percent-decoded as UTF-8. Empty segments
(including a trailing slash), `.`, `..`, control characters and an encoded slash
(`%2F`, which would make a segment boundary ambiguous) answer 400 without running
the command, as do paths over 4096 bytes or 128 segments. Noncanonical but
unambiguous encodings such as `%7E` are decoded. The query string is ignored: it
never reaches the command or the response.

### Admission, authority and audit

The request is admitted exactly as a page is: at the edge its IAP assertion must
verify and the person must be admitted to the app; in development it needs the
session. The command then runs through the ordinary invocation path, so the
person must hold the command's own grant in the instance authority policy, its
input is validated, and the mandatory audit records the admission and outcome.
There is no separate redirect permission. Each followed link is a new
invocation with a fresh `redirect-<random>` id, returned in `X-Day2-Invocation`:
following a link twice counts two visits, and a GET has no idempotency key to
replay.

| Outcome | Response |
| --- | --- |
| Success with an allowed destination | `302 Found`, `Location` from the result, empty body, `Cache-Control: no-store` |
| A declared `not_found` failure | 404 app-owned page if bound with `on_not_found`; otherwise the platform error page with the failure's declared description |
| Any other application failure | 422 platform error page with its description and recovery |
| Authority, conflict and host failures | The platform's usual status and error page, such as 403 |
| Accepted but still running | 202 page; nothing is redirected |
| Success with a refused destination | 500 page; the command's writes are committed |
| No route, or an invalid path | 404 or 400 page; no command runs |

### Destination safety

`Location` comes only from the named result field; nothing from the request is
reflected into it. The value must contain no whitespace or control characters
(URL parsers silently drop some of them, so `java\nscript:` is refused rather than
parsed), must parse as an absolute URL without a base (relative, `//host` and
bare-host values are refused), must use a scheme the declaration allows, and is
never `javascript`, `vbscript`, `data`, `blob`, `file` or `filesystem`, which carry
executable/inline content or address local files. The WHATWG
serialization of the parsed URL is sent, so the browser follows exactly what was
checked. At most 8 KiB.

GoLinks v1 accepted any absolute URI with any scheme, including app deep links;
`AnyScheme` preserves that except for the refused schemes, which the application
may still store but the host will not redirect to. A destination refused after
the command committed still counts that visit.

### Cross-site requests, prefetch and methods

A redirect runs a command on a GET, so the host admits only a request a person
made as a navigation. When a browser sends fetch metadata, `Sec-Fetch-Dest` must
be `document` and `Sec-Fetch-Mode` `navigate`; an `<img>`, frame or `fetch()`
from another site answers 403 without running the command. A cross-site top-level
navigation, such as a link clicked in chat or a document, is admitted and counts
a visit, as it did in GoLinks v1; that is the purpose of a go link, and the route
can do nothing but run its declared command. Speculative requests (`Sec-Purpose`
or `Purpose: prefetch`, `X-Purpose: preview`, `X-Moz: prefetch`) answer 503 so
the browser fetches again only when the person follows the link. Clients that
send no fetch metadata, such as `curl`, are treated as navigations. Only GET runs
a redirect; HEAD, POST and other methods are refused. The development session
cookie is `SameSite=Strict`, so cross-site navigations reach a redirect only at
the edge, where each request carries its own assertion.

The executable [redirect conformance fixture](../fixtures/redirect-conformance/README.md)
declares the GoLinks shape and is exercised end to end at the edge by
`crates/day2/tests/redirect_routes.rs`.

## Native UI Resources

The required `App.definition.presentation` explicitly names stylesheet and script
entries under `ui/`; empty strings mean absent. Modules can import other
local admitted `.js` modules with relative paths. The one host import
`/assets/platform/navigation.js` exposes `canonicalPageURL` and
`createPageNavigation` from embedded platform bytes. It owns named-route query
serialization and live-stream replacement; apps supply view-specific response
checks and UI feedback. Its admitted regions exclude forms and editable controls
so command drafts survive navigation. Other absolute imports remain forbidden.
A Rust Oxc parser rejects bare,
remote, computed, escaping and missing module imports; no npm, Node server or
app build scripts run. The complete source graph and resource hashes are bound
to the app artifact and verified again on load/serve. HTML templates and their
include graph are separately admitted, hashed and rendered on the server;
they are not browser module entrypoints. Datastar is a fixed platform dependency.

### Optional UI assembly

Clanker UI is a standard, build-only dependency of the Platform distribution.
`xtask cli` executes the same `ops/UiDependency.roc` setup recipe locally and in
the Linux tooling image: obtain the reviewed target archive, verify its pinned
identity, extract a bounded regular-file closure, verify all package/tool/legal
bytes, and publish the installation atomically. A verified existing installation
requires no network. Corrupt installations fail closed rather than being silently
replaced. `xtask bootstrap-ui` runs that recipe independently of rebuilding the CLI.

The reviewed release catalog is `build-dependencies/clanker-ui.json`. This release
supports Mac ARM64 and Linux x86-64; unsupported targets fail explicitly. The
complete release, including notices and licenses, stays beside the builder under
`cli/build-dependencies/`. Downloading the bundle is Platform setup, never app
build automation. Ordinary app builds are offline and never install dependencies.

`day2 platform ui-lock SOURCE` initializes a new app's `ui/ui.lock.json` from the
installed package. It does not silently replace a different existing package pin.
Schema 2 locks identify the provider and exact package name/version/digest/inputs;
they contain no filesystem path. The app cannot nominate a download URL or an
executable. Installing a trusted Platform distribution establishes approval of
its catalog-pinned build tool. No provider environment override or separate UI
provider configuration is needed. Apps without a UI lock do not invoke assembly.

The host discovers the installed dependency, captures the locked closure, and
translates the authored lock into the pinned compiler's private input contract.
The temporary package path is host-owned. Admission verifies generated lock metadata
separately as `ui-provider/input-lock`; the original schema-2 lock remains unchanged
and content-addressed as app source. Assembly runs in that private snapshot, then
the host independently admits the returned templates/resources.
Installation builds capture and materialize the same complete
verified dependency into their offline job, binding its identity to the builder
and evidence. The v0.2.2 bundle (vanilla 0.8.2) also retains and verifies the chart worker,
its presentation ABI 1 contract and legal closure. This does not authorize worker
execution or add chart runtime support: matching host support and separate
operator approval are still required. GoLinks does not request that worker.
Vanilla 0.8.2 retains the `number` contract and opt-in Metric value motion; both
remain `adapter-required` upstream. Compatible value updates retarget persistent
CSS digit columns. The host dispatches `cui:before-patch` for reactive query forms;
v0.2.2 captures current strip positions and restores continuity after the host's
synchronous detach/reinsert replacement, correcting v0.2.1's transition cancellation.
The package pin alone is not consumer qualification: rebuild the locked app and
verify its actual reactive path, reduced-motion behavior and served-byte identity.
Roc/app code still owns formatted values and business calculations.
The assembly provider is never loaded while serving pages. App models,
commands, routes and authorization remain app-owned; normal form, resource, CSP
and runtime checks still apply.

Only protocol 2 / binding ABI 2 with Minijinja 2.12.0 is accepted. See the released
[protocol](https://github.com/clankernative/clanker-ui/blob/v0.2.2/docs/native-assembly-protocol.md)
for the envelope and generic `ui_*` helpers. The distribution-approved executable is
trusted operator tooling, not a hostile-code sandbox. The upstream v0.2.2 assets
are unsigned; reviewed hashes identify exact bytes, not a claim of upstream
signature verification. A Platform upgrade does not silently update app UI locks.

The host loads an admitted `ui-package.js` component entry only when assembly
recorded the approved provider executable in the artifact's source identity.
Live refresh rechecks authority after rendering images and regions through the
same sequence used by the seeded simulations.

Query forms require explicit `value="true"` for Boolean checkboxes and reject
controls omitted by disabled fieldsets. Controls in a disabled fieldset's first
legend retain HTML's normal exception.
Remote image hosts must also be safe CSP source tokens; URL-valid policy
delimiters are rejected before an origin enters the document policy.

CSS is parsed with cssparser. Layout, custom properties and responsive media
queries are allowed. CSS `@import` and external CSS font/image URLs are rejected;
local WOFF2 fonts require admitted resource closure. HTML images use checked
`{{ asset('name') }}` references to the admitted app image catalog. A generic
`ui_image` capability also checks credential-free HTTPS image sources and retains
host-owned provenance and CSP checks; it does not fetch an image.
Browser JS is ordinary native code, not a capability sandbox. CSP restricts script
sources to the admitted app resource prefix and pinned platform Datastar file;
`unsafe-eval` is necessary for Datastar expressions. Import admission is dependency
governance, not proof that app code cannot synthesize executable code.
The new backend authority checks do not change that browser trust model. App
scripts can submit commands allowed to the signed-in session; neither a ticket
nor a valid Edit precondition proves a human intended the action.

#### Upgrading an app UI lock

Choose the reviewed Platform release whose `build-dependencies/clanker-ui.json`
pins the desired Clanker package. Install that release through normal Platform
setup and make the same builder available in CI before committing the app lock.
Review the catalog's release, package version and package digest first; the
builder supports exactly its bundled package, not an independently edited version.

Start in the app repository with a clean Git working tree and a committed
`ui/ui.lock.json`. The lock command only initializes a missing lock or confirms
an identical one. To authorize a different pin, remove the old source lock and
regenerate it with the selected Platform distribution:

```console
git status --short
rm ui/ui.lock.json
/path/to/reviewed-platform/cli/day2 platform ui-lock "$PWD"
git diff -- ui/ui.lock.json
```

Review the schema, provider, package name/version/digest and complete per-file
input closure. Do not hand-edit only the version or digest, copy dependency files
into the app, or configure a provider override. Running `ui-lock` again with the
same package confirms the pin without rewriting the file.

Build and run the app's required verification using that same distribution:

```console
/path/to/reviewed-platform/cli/day2 platform build "$PWD"
/path/to/reviewed-platform/cli/day2 platform check "$PWD"
```

Exercise the affected browser journeys separately, then commit the regenerated
lock with any required template/style changes. Build and product checks do not
establish browser interaction or visual conformance. If generation or review
fails, `git restore -- ui/ui.lock.json` restores the previously committed source
lock; select its matching Platform release before rebuilding. This procedure
changes source inputs, not application data or the active installation.

## Asset Owners

| Owner | Inputs | Runtime URLs |
| --- | --- | --- |
| Platform | Embedded Datastar and security-page/audit assets | `/assets/platform/...` |
| App | Its own `assets/` directory, bundled in its immutable artifact | `/assets/app/<scope>/<artifact>/<key>/<digest>.png` |
| App and installation operator | The app's `private-images.json` and a separately provisioned PNG pack | `/assets/private/<digest>.png` |
| App | Its `ui/` browser modules and styles | `/assets/ui/<scope>/<artifact>/<relative-path>` |
| Company instance | Independently built branding bundle | `/assets/instance/<scope>/<brand>/<key>/<digest>.png` |

Scopes and identities in URLs are computed hashes. URLs are never filesystem
paths. A request must match a catalog entry in the bound artifact/bundle. App
assets require an authorized session; company branding is public to its local
origin so the sign-in page can use it. CORP, no-sniff and same-origin CSP apply.
Wrong scopes, unregistered assets and changed bytes fail closed. The same app
artifact can run unchanged under entirely different companies and brands.

For a library of reviewed, non-executable PNG images, an app can commit
`private-images.json` containing format `1`, a `page_operation`, and an
`images` array of `{"digest":"sha256:…","bytes":…}` entries strictly
sorted by digest. The operation must serve a declared app page. A request
requires a current session authorized for that operation. All images in
the pack share this permission.

Before serving an artifact that pins the manifest, place the exact manifest
and its PNGs beside the instance file in
`private-images/<app-id>/<manifest-digest>/`. Directory and file names use
bare lowercase hex digests, with `.png` appended for images. The installation
operator supplies the pack on a read-only mount. Startup verifies the manifest
and every declared PNG. A pack is bounded to 2,048 images, 4 MiB per image
and 256 MiB total, with bounded PNG dimensions. Requests recheck image bytes
against the digest before serving or returning a 304. The responses use
`private, no-cache` so cached images require revalidation.

Asset GET and HEAD responses carry a strong content-derived `ETag`. Public
branding images and theme CSS use their bundle/content-addressed URLs with
`Cache-Control: public, max-age=31536000, immutable`. Existing platform CSS,
icons and Datastar URLs use `no-cache`, so browsers may store their bytes but
must revalidate before reuse. The host emits its Datastar/forms/query-coordination
module URLs with an exact content digest in `?v=`; those URLs are public immutable.
The server verifies that digest and rejects mismatches, duplicate or extra query
fields before reuse. A version in a filename alone is not a content-addressing guarantee.

App images, CSS and browser modules use `private, max-age=31536000, immutable`.
Their scope/artifact/content-addressed URLs select identical static bytes for every
actor; they contain neither query results nor command credentials. A browser can
reuse downloaded bytes across sign-in changes. Requests that reach the server,
including conditional requests, still require current session authorization. Matching `If-None-Match` requests return a bodyless 304
with the same ETag and cache policy only after scope, authorization and packaged
byte checks succeed. Weak validators, lists and wildcard conditions are
supported; malformed conditions are ignored and receive the full response.
HEAD returns GET's headers without a body. Validation still performs server
work and verifies disk bytes; it saves transfer, not those checks.

Rendered pages, Datastar event streams, commands, sign-in/sign-out, audit and
error responses retain `no-store`, except the explicitly checked anonymous startup
shells described above. Ordinary HTML templates are not static browser
documents: rendering inserts current query data and expiring session-bound
command tickets. Browser-held query presentation data requires the explicit freshness contract below. Public
immutable assets already cached by a browser may remain reusable after a
branding change; the new binding produces different URLs.

```text
links-app/
  App.roc
  pages/Routes.roc
  storage/Models.roc
  ui/
    pages/directory.html
    pages/details.html
    components/link-row.html
    app.css
    app.js
  assets/
    directory_logo.svg
    icons/
      plus.svg
      archive.svg
```

No app image manifest is handwritten. Templates use `asset('directory_logo')`,
`asset('icons_plus')` and `asset('icons_archive')` inside image `src` attributes.
Unknown keys fail template admission. The host resolves them to its scoped
catalog URLs and verifies the image bytes independently. Apps author their own
image sizes, classes and alternate text. The legacy Roc HTML path retains
generated opaque `Assets` handles.

Use lowercase snake_case filenames and directories. Nested names flatten with
underscores; collisions, unsupported files, symlinks and special files are
rejected. Assets.roc is platform-generated, never app-authored. Markdown notices
may accompany source assets; they are not executable or served as app resources.

PNG, JPEG and WebP are decoded and re-encoded as PNG, stripping metadata and
trailing payloads. SVG is parsed with roxmltree and rasterized with resvg/usvg,
with all image resource resolvers disabled. A closed subset allows basic paths,
shapes, groups, gradients and clipping. Scripts, event attributes, foreignObject,
style, embedded images, text/fonts, use, DTDs and processing instructions are
rejected. Convert unsupported artwork to a raster image or outlined paths.
Untrusted SVG source never reaches the browser. Trusted platform SVG icons are
separate vendored code assets.

Budgets: 64 images, 4 MiB per source/output, 16 MiB per source/output bundle,
2048 px per edge, and four nested directories. SVG also has source, XML-node,
nesting and attribute budgets. Decoder allocation limits are defense in depth;
this is not a certified hostile-image build sandbox or hard CPU/memory proof.

## Company Branding

Company owners supply a small branding source directory:

```text
company-instance/
  instance.json
  branding/
    source/
      brand.json
      assets/
        logo.png
```

`brand.json` accepts only the name and accent:

```json
{ "name": "Example Company", "accent": "#8b3150" }
```

The optional asset named `logo` is the conventional company logo. The accent
must be a six-digit hex color with adequate contrast against white text; it is
compiled into a tiny external stylesheet, never interpolated as arbitrary CSS.

```text
bazel run //crates/xtask:xtask -- brand ../company-instance/branding/source ../company-instance/branding/bundles
```

The command prints the immutable bundle directory. Set the instance's optional
`branding` to that directory relative to the instance root, for example
`branding/bundles/<printed-digest>`. The loader rejects absolute paths, parent
traversal, symlinks and mismatched content identities. No app rebuild or app
schema migration is needed to change brands. Restart the local server after
changing a binding; an existing server fails closed on a changed binding.
Without branding, the installation name and platform defaults are used.

## Receipts And Audit

The one-time local sign-in link expires after ten minutes and requires a
same-origin confirmation POST. Sessions are server-side, have an eight-hour
expiry, and use hashed tokens in SQLite plus HttpOnly/SameSite cookies. The
plain HTTP development cookie is not Secure; do not expose this server publicly.
Host is checked exactly; forwarded actor headers are never identity inputs.

Form POSTs require exact same-origin checks, a session-bound CSRF token and an
HMAC-signed action ticket. Tickets bind actor, scope, artifact, page, command,
editable fields and hidden row inputs. The nonce becomes the durable invocation
ID. Retrying the same ticket/input does not repeat a write, including after a
restart or a lost post-commit response. Different input with the same nonce is
an idempotency conflict. The host secret and sessions persist privately.
Receipt reuse additionally requires the original authority epoch and revision
and current authorization; an activation denies access to historical results
instead of rerunning the action. Legacy receipts without that evidence also deny.
Edit guards also reject distinct new invocations carrying a stale caller version.
Such pre-worker rejections have durable failure receipts and replayable host
guard evidence, without starting the business handler or committing row changes.

All successful row mutations and their redacted field-change records commit
with the invocation receipt and completion audit entry. Failed transactions
leave no committed changes; audit failure prevents a successful business commit.
Actor, operation, artifact, row identity and versions are host-derived. Apps
cannot disable capture or write the audit tables. UPDATE/DELETE/replacement guards enforce
append-only audit behavior under the host contract, not against a local DB admin.

The reserved `/audit` viewer requires ownership: membership in the enabled app
policy's `admins`. No membership or operation grant extends platform audit access,
and `admins` never accepts a `domain:` entry.
It has actor/operation/status filters and bounded cursor pagination. Values are
redacted by default. Read-only page queries also get completion entries. Separate
`day2_web_events` record request admission/status, including rejected requests,
without bodies, tokens or query strings. The common `audit-events` CLI stream also
includes invocation admission/rejection, interruptions and command execution attempts;
it is owner-only, redacted and cursor-paged.

The generated `/docs` **Platform** section exposes two authenticated JSON reads:

- `GET /api/audit` (`platform.audit`) lists completion receipts and redacted row
  changes. Optional `actor`, `operation` and `status` filters select completions;
  `model` and `record_id` select a record's revision timeline. `record_id` requires
  `model`. Every matching entry retains all changes in that transaction.
- `GET /api/audit/events` (`platform.audit_events`) lists the full lifecycle stream,
  including admission, rejected attempts, retry reuse, interruptions and HTTP
  events. Optional `actor`, `operation`, `kind`, `identity` and `outcome` filters
  select events. `identity` follows a particular invocation across attempts.

Both return `{ "items": [...], "next_cursor": "..." }` in descending sequence.
Omit `cursor` or pass an empty string for the newest page; copy `next_cursor` for
older pages and stop when it is empty. `limit` defaults to 50 and accepts 1–50.
Filters are exact; omitted or empty filters match all. Continuations are opaque
256-bit random handles, expire after 24 hours, and are bound to the app, artifact,
actor, view, filters and limit. Every page rechecks current owner authority.
Newer writes do not shift older page boundaries. Cursor storage is capped at
10,000 active handles per app database; it fails closed without evicting active
continuations when full. Expired handles are reclaimed as new pages are issued.
Neither endpoint runs app code. Their HTTP access is itself recorded without
query strings or bodies. Auditors can sign in and use these APIs/docs without
permission to execute an application operation. Ordinary app permissions still
apply to application APIs.

These platform timelines replace application audit tables; they do not reconstruct
old or new business field values. A deletion reason, when it is business data,
belongs on the business record and remains governed by that record's access
policy. The audit records that its field changed without copying its value.
The `/audit` HTML page remains the completion view; the lifecycle stream is
available through the Platform API/docs and CLI. See
[SDK-CAPABILITIES.md](SDK-CAPABILITIES.md) for schema and limits.
Internal invocation inputs/traces, including captured Edit precondition rows,
still contain business values in the protected database: redacted audit views
are not an at-rest encryption, secret-handling or retention policy.

Normal forms work without JavaScript. Vendored Datastar 1.0.1 enhances form
submissions with HTML updates. App modules provide local search, filtering and
copy actions without changing the Roc transaction path. Production identity,
per-app production origins, fine-grained row policy, uploads/media storage,
company-approved library catalogs, strict-CSP Datastar
migration and full audit retention/export remain follow-up work. Deterministic
simulation covers the Roc core and recorded host observations, not arbitrary
native browser execution.

## Freetool private resource credentials

Freetool resource editors link to `GET /__freetool/credentials/{resource_id}` using
`{{ platform.freetool_credentials(resource_id=ui_key(selected.id)) }}`. The helper
requires a canonical `res` identity and emits a complete, provenance-checked
navigation value; concatenated paths and arbitrary internal URL strings remain
forbidden. A link grants no credential-management authority.
This is a native secret-entry surface, not an app command form. It loads no
scripts and uses ordinary same-origin POSTs with session-bound CSRF and signed
30-minute tickets. The ticket fixes the installation, artifact, caller/session,
resource kind/revision, custody version, approved destination and operator grant.
A status delay is followed by another live session and Roc authority check before
mutation. A stale resource, changed target/policy, expired grant or revoked
session refuses the mutation. Custody supplies CAS and durable attempt replay.

Enable this route only with an activated resource binding on
`freetool.credential_enrollment_access`: `FreetoolStatus` observation permission,
a `FreetoolExecutor` target naming the exact approved business resource IDs,
and an explicit `credential_managers` set containing the authenticated actors.
The target service ID must match its live connection ID. Execution/result-read
grants do not grant credential management. The native host invokes the admitted
Roc query using only `{resource_id}`; its safe response contains
`resource_id`, `space_id`, `revision`, `resource_kind`, and `can_enroll`.
The query must independently enforce current effective edit-resource permission.

The private executor must allow the same installation/environment, artifact,
actor and operation. The native host signs only the four allowlisted custody
paths and retrieves the service transport key from operator custody. Form values
are not sent to Roc, saved as ordinary invocation inputs, or included in errors.
HTTP bearer/basic/private-header and PostgreSQL password forms are separate from
ordinary resource configuration. The executor's transport key and vault key must
be distinct. Its configured target—not a browser-supplied URL—selects the secret's
destination. Simulated-provider sessions never open custody sockets or claim that
a real credential has been enrolled.

### Browser-held query presentation data

`GET /api/session?operation=<name>` checks the current session and the named public
query's complete ordinary authority, including complete-row requirements. It does
not invoke the query or advance the business revision. Its `cache_token` binds the
installation/environment/app scope, artifact, actor, operation, authority epoch and
revision, durable business-data revision, and the current availability of each bound
resource lease. Crossing a resource grant expiry changes the token without requiring
a policy or model write. Commands, unknown operations, duplicate
or extra fields and malformed query encodings are refused. Responses remain `no-store`.
The token is a state/permission comparison, never an operation result or credential.
`server_time_ms` lets clients check externally bounded expiry without trusting their
local wall clock; conservatively include the probe round trip in elapsed time.
Clients must also key their presentation cache by every query input.

An HTML GET can request `X-Day2-Query-Cache: true`. The host checks the page query's
token before and after rendering, after any declared preparation. A successful
response carries the same header only if the token stayed unchanged. A client may
store data under that token only after checking the current session/token again.
A changed actor, permission denial, epoch/revision change, artifact change or
business revision invalidates the verified cache. An A -> B -> A grant cannot
make its old proof current.
The application must additionally bound expiry by all external/time-dependent
observations used by the query. Persist data only, never rendered HTML, CSRF tokens
or signed command forms. A permission denial or verified account change clears
the view immediately. An app may separately show an explicitly bounded saved
presentation before validation finishes, including during an outage. That preview
must have its own short display deadline and age limit, contain no native forms,
and must never be treated as a current grant or extend the original native proof.

Every page template can address its checked output through `view`, independent of
the registered page name. `view` is a reserved page context name. This lets warm
and explicitly prepared routes share one typed template.

A shell restoring HTTPS icon URLs before its catalog request can explicitly declare
`data-ui-image-policy="https"` on an app-owned element. That document's `img-src`
allows HTTPS image origins; other documents retain the exact rendered-origin policy.
Only this literal policy is admitted, and every rendered remote URL still passes
the existing credential-free HTTPS checks. This changes browser image presentation,
not operation/resource authority. Live refresh recognizes the declared HTTPS policy.

At startup the host walks the digest-checked static JavaScript import graph. Pages
preload those dependencies so entrypoint loading does not create a second network
round trip. Dynamic `import()` modules remain lazy.
