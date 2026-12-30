# Database-load scenarios

Run only against an isolated, provisioned test environment. These are closed-loop
load tests: each worker waits for its response before sending another request.
They are not a substitute for an open-loop overload test. The driver requires
Node.js 22 or later and prints aggregate request rate, HTTP status counts,
failures, and p50/p95/p99 end-to-end latency in milliseconds. Nonzero failures
produce a nonzero exit status. It never prints request bodies, response bodies,
tokens, callback URLs, credentials, or transport-error details.

Set `RCIAM_LOAD_ORIGINS` to a comma-separated list of HTTP(S) origins and
`RCIAM_LOAD_TENANT` to a tenant slug. Origins are selected round-robin, so
listing direct replica endpoints can exercise multiple replicas. Ensure each
endpoint is accessible with the correct TLS and issuer configuration; otherwise
test through the normal load balancer. Set `RCIAM_LOAD_REQUESTS` (default 1000),
`RCIAM_LOAD_CONCURRENCY` (default 10), and `RCIAM_LOAD_TIMEOUT_MS` (default
10000) as appropriate. Request count is capped at 100000 and concurrency at
1000 to bound driver memory.

Run one scenario at a time:

```sh
RCIAM_LOAD_SCENARIO=discovery node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=jwks node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=introspection node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=introspection-hint node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=device node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=federation node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=email-otp-send node tests/performance/load.mjs
RCIAM_LOAD_SCENARIO=email-otp-verify node tests/performance/load.mjs
```

For `email-otp-send` and `email-otp-verify`, set `RCIAM_LOAD_OTP_FIXTURES` to a
private JSON file containing an array of test destinations (and freshly issued
codes for `email-otp-verify`):

```json
[{ "email": "loadtest@example.com", "code": "12345678", "purpose": "login_otp" }]
```

`email-otp-send` accepts HTTP `200` or `202`. `email-otp-verify` expects HTTP
`200`. Neither scenario prints email addresses, codes, or response bodies.

For introspection, provide `RCIAM_LOAD_CLIENT_ID`, `RCIAM_LOAD_CLIENT_SECRET`
and an active, unexpired `RCIAM_LOAD_TOKEN` belonging to a real user session.
Use the same token throughout a run to measure same-session row contention.
The driver checks `active: true`; inactive or expired tokens are failures.
Obtain credentials and tokens through the normal test provisioning process;
do not place them in source control or shared shell history.

For device polling, set `RCIAM_LOAD_DEVICE_FIXTURES` to a private JSON file
containing at least one unique, unexpired, pending device code per request:

```json
["first-test-device-code", "second-test-device-code"]
```

Set `RCIAM_LOAD_CLIENT_ID` and, for confidential clients,
`RCIAM_LOAD_CLIENT_SECRET`. Omit the secret for public clients. Provision the
codes for that client, set the request count no larger than
the number of codes, and poll only after their permitted polling interval.
The driver sends each code once and counts anything other than
`authorization_pending`, including `slow_down`, as a failure.

For federation, set `RCIAM_LOAD_FIXTURES` to a private JSON array containing
one distinct, freshly generated callback per request. A callback is consumed
only once. GET and POST callbacks are supported; redirect expectations must
include a location prefix that indicates successful flow continuation:

```json
[
  {
    "method": "GET",
    "path": "/t/example/federation/oidc/callback?state=test-state&code=test-code",
    "expectedStatus": 302,
    "expectedLocationPrefix": "/t/example/"
  },
  {
    "method": "POST",
    "path": "/t/example/federation/saml/acs",
    "contentType": "application/x-www-form-urlencoded",
    "body": "SAMLResponse=test-response&RelayState=test-state",
    "expectedStatus": 302,
    "expectedLocationPrefix": "/t/example/"
  }
]
```

These are schema examples, not valid protocol fixtures. Provision valid flows
and exact success redirects for the test deployment. The driver does not follow
redirects. Protect fixture files and environment variables as secrets and
remove the specific test files after use. Authentication state is one-use and
must be regenerated for each run.

## Comparing measurements

Record the commit, schema, data volume, hardware, pool size, replica count,
connections, client concurrency, issuer settings and fixture generation method.
Use the same dataset and workload before and after each change. Exercise both
warm and cold discovery/JWKS caches separately; allow entries to expire or
restart isolated test replicas between cold runs. For each workload save the
driver output and capture, over the same window:

- PostgreSQL pool wait/saturation, active connections, lock waits, WAL bytes and
  table/index growth. If `pg_stat_statements` is already enabled, take snapshots
  of per-database totals before and after and compare deltas; do not reset shared
  statistics. Calculate database calls per successful request.
- Server and database CPU/memory, request errors, maintenance duration, audit
  `dropped_total` warnings, and Argon2 saturation/queueing where available.
- Valkey memory/capacity, evictions, unavailable nodes, replication health and
  failover events, plus cache hit/miss and invalidation delay where instrumented.

Do not label telemetry with tokens, states, user IDs, client secrets or other
unbounded identifiers. Missing measurements must be reported as unavailable,
not inferred from HTTP latency. Establish numerical targets with the deployment
owner; these scripts do not prescribe production SLOs.

For isolated diagnostic runs, selectively enable DEBUG tracing for
`rciam_application::cache`, `rciam_adapters_outbound::federation`,
`rciam_adapters_outbound::crypto`, `rciam_server::state`, and
`rciam_server::workers`. These emit cache hit/miss events, state-store command
durations, Argon2 permit wait durations, invalidation delivery delay, and
periodic database pool and cleanup snapshots. Events do not include cache keys,
tokens or state values. Do not enable all DEBUG logs indiscriminately: other
components may log request information, and per-request tracing adds load.
Cache event counts are per process; database pool snapshots do not measure queue
length. SQLx also logs slow pool acquisitions at its configured threshold.
Invalidation delay uses clocks on different replicas and starts immediately
before notification publication; clock skew and the earlier database
write/notification gap mean it is not a consistency guarantee.

Test the driver itself with `node --test tests/performance/load.test.mjs`.
See [RESULTS.md](RESULTS.md) for a limited isolated comparison.
