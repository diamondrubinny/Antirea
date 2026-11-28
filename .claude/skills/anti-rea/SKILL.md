---
name: anti-rea
description: Assess and implement layered protection against REA and other reverse-engineering or scraping tools in an authorized project. Use when asked to protect proprietary web logic, browser assets, source maps, or APIs from inspection, copying, or automated harvesting.
---

# Protect a project against REA

Use this workflow only for a project the user owns or is authorized to protect.
Inspect the actual project and deployment before changing it. Implement the
smallest effective defenses that fit its stack; do not assume it uses Express,
Node, a CDN, or Antirea already.

## Security model

- Anything delivered to a browser, including JavaScript, WASM, source maps,
  decrypted bundles and client-side checks, can be inspected or copied.
  Detection, obfuscation and decoys raise cost; they are not access control.
- Keep secrets, private data and valuable algorithms on a trusted server.
  Even then, authorized callers can infer behavior by sampling inputs and
  outputs. Minimize outputs and apply authentication, authorization, validation
  and abuse controls.
- REA signatures are heuristics, not proof of identity. They can change, be
  spoofed or produce false positives. Do not promise complete protection or
  attribute every match to REA.
- Do not attack analysts, run destructive countermeasures, exfiltrate data, or
  interfere with systems outside the authorized project.

## 1. Discover the exposure

1. Identify the framework, package manager, runtime and build/deployment
   pipeline; inspect client/server boundaries, routes, authentication, build
   output, source-map handling, static assets, CDN/proxy topology, existing
   security controls and tests. Do not print or transmit secrets while searching.
2. Identify what the user wants protected and its expected users, public APIs,
   offline and latency requirements. Find which sensitive logic and data are
   actually shipped to clients, including transitive imports and source maps.
   Record evidence rather than assuming a file is server-only.
3. Determine whether requests reach the application before a CDN/cache serves
   assets, and whether a trusted proxy sanitizes forwarded headers. Identify
   legitimate automation, search crawlers, accessibility tools and debugging
   workflows that must continue to work.
4. If the required scope, acceptable UX impact, architecture change or
   enforcement policy is unclear, ask the user before making that decision.
   If a defense cannot be enforced in this deployment, report the gap rather
   than implying it works.

## 2. Establish the trust boundary

Prioritize the highest-value exposed logic. Move only suitable functions to a
server-only module and expose the minimum operation needed through an existing
authenticated API, preserving behavior. Validate inputs and enforce per-user
authorization on the server; do not trust client-calculated prices, roles,
entitlements, or client-supplied detection signals. Keep credentials in the
deployment's secret manager, never in the browser, repository, logs or examples.

If appropriate for a compatible Node project, consider
[`@antirea/secure-fn`](https://github.com/diamondrubinny/Antirea/blob/main/docs/SECURE-FN.md)
instead of inventing a transport. Check the installed version and documentation
before using its API. Its session token is **not user authentication**; add
application authentication and per-operation authorization separately. Validate
arguments at runtime. Its nonce and rate-limit state is per process: replay and
limits are not global across instances. Its web adapter requires a Node runtime,
not an edge runtime. For other stacks, use their existing server-side patterns
and equivalent controls rather than forcing an incompatible dependency.

Remove the old client implementation and verify production bundles and publicly
accessible maps no longer contain it. Use representative unique markers and
inspect the import graph; absence of one marker alone is not proof. Test
authorized, unauthorized, malformed and rate-limited requests, and handle
network failures, timeouts and offline behavior in the UI.

## 3. Reduce exposure and add measured detection

- Review source-map publishing. Do not publish private sources or secrets;
  prefer private error-reporting uploads where supported. Verify deployed
  responses and `sourceMappingURL` headers/comments, including CDN caches.
  Removing maps does not hide shipped code.
- If an Express/connect origin actually sees the relevant asset requests,
  consider [`@antirea/honeypot`](https://github.com/diamondrubinny/Antirea/blob/main/docs/REA-SIGNATURES.md).
  Place it before static serving and scope `protect` to intended paths. Start
  with `mode: "shadow"` and no tarpit; verify real traffic and inspect
  `would_decoy` events before any enforcement. A source-map canary is optional:
  follow the documentation, route its prefix to the middleware, and exclude it
  from caching. A hit means a map consumer accessed it, not necessarily REA.
- Check the exact library version's IP handling. The current honeypot reads the
  **leftmost** `X-Forwarded-For` value: do not rely on IP-based scoring,
  allow/block lists or bot verification unless a trusted edge strips incoming
  forwarded headers and supplies a trustworthy value, and the origin cannot be
  reached around it. The collector and secure-fn use different proxy settings;
  configure each according to its own documentation and actual topology.
- Shared caches can bypass the middleware or serve the wrong response to other
  users. Verify routing, cache keys and cache behavior with the real CDN;
  prevent caching of personalized/decoy responses. Do not assume a middleware
  registered at the origin covers a CDN cache hit.
- Where client telemetry is justified, consider `@antirea/guard` with `silent`
  mode. Its CDP probe uses a `debugger` timing trap **even in silent mode**;
  set `cdpProbe: false` if pauses during legitimate debugging are unacceptable,
  and explain the lost detection coverage. Signals are forgeable; never use
  them as the sole authorization decision. Do not enable obstruct/aggressive
  modes without explicit approval and an accessibility/rollback plan.
- Consider targeted rate limits, quotas and, only where suitable,
  [`@antirea/challenge`](https://github.com/diamondrubinny/Antirea/blob/main/docs/BOT-DEFENSE.md)
  proof-of-work on expensive routes. Account for low-power devices, automation,
  distributed deployments and shared IPs. Obfuscation, CSP, SRI, domain locks
  and encrypted bundles have distinct purposes and are not secrecy boundaries;
  follow the [hardening guide](https://github.com/diamondrubinny/Antirea/blob/main/docs/HARDENING.md).

Use only the packages needed, check runtime/framework compatibility and current
package availability, and follow the project's dependency and lockfile
conventions. Don't silently change existing security policy or deploy a
collector. If telemetry is enabled, minimize collected data, avoid URL queries
and secrets, restrict access, set retention/origins, and follow the project's
privacy requirements. Do not send project data to an external AI service
without explicit authorization.

## 4. Verify and roll out

Add focused tests for the changed behavior and run the project's relevant
checks. Where applicable verify:

1. The server-only implementation is absent from production client assets and
   publicly served source maps, while legitimate functionality still works.
2. Authentication, authorization and input validation fail safely; rate-limit
   and network error behavior are usable and observable.
3. Normal browsers, accessibility tooling, legitimate bots, developer tools and
   the project's own automated tests remain usable. Shadow mode serves the real
   asset and records a simulated suspicious request without enforcing a decoy.
4. Proxy header spoofing, direct-origin access, CDN caching and canary routing
   are tested against the actual deployment where possible. If not, mark them
   as deployment verification still required.
5. In a controlled environment, an approved live-mode test returns a decoy for
   a known flagged request, does not contaminate the shared cache, and can be
   rolled back. Never turn on live enforcement merely because a fixture passes.

Report the changes, what was actually verified, deployment/configuration steps,
remaining client-side exposure, multi-instance and false-positive limitations,
and any tests or environment checks that could not be run. Recommend shadow
observation and explicit approval before a staged live rollout.
