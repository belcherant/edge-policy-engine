# Edge API Security Policy Engine (Java)

A policy engine that decides whether to allow or deny each request arriving at an API edge. It chains three checks in a fixed order: a per-IP token-bucket rate limiter, authentication with object-level authorization (BOLA) checks, and a strict allowlist schema validator. Anything it does not recognize is denied.

A write-up of the design and the ordering tradeoff is on my portfolio: https://belcherant.github.io/

## What I implemented vs. what was provided

This was a course project (networks). The instructor supplied the harness and test traces, and the policy class was left as stubs.

**Written by me:**
- `EdgePolicy.java`: `allowRateLimit` (per-IP token bucket), `checkAuthAndBola` (identity, route shape, ownership), `validateSchema` (allowlist validation of method, path, and body), and `evaluate` (the pipeline that combines them)

**Provided by the instructor (not my code):**
- `Main.java` (the trace driver), `Makefile`, and the five trace files in `test_tr/`

## Requirements

- Java 21 or newer
- `make`

## Build and run

```sh
make                              # compiles with -Xlint:all -Werror
java Main test_tr/clean.trace     # run one trace
make test                         # run all five traces
```

## Sample output

From `test_tr/ratelimit.trace` (bucket capacity 3, refill 1 token/second):

```
ALLOW req=0 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=2 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
DENY req=3 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
DENY req=4 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=5 ip=10.0.0.2 user=bob method=GET path=/users/bob/profile status=200
ALLOW req=6 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
STATS total=7 allowed=5 denied=2 rate_limited=2 auth_denied=0 schema_denied=0
```

All five traces are in [`sample-output.txt`](sample-output.txt).

## Limitations

- State is in memory only, and buckets are never evicted, so a flood of distinct IPs would grow the map without bound.
- It is single-threaded; the maps are plain `HashMap`s.