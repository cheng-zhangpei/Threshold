# SAGE Sidecar Domain Contract

> Status: architecture agreed; the binding/resolution layer is implemented.
> Sidecar gRPC execution is deliberately not yet enabled in the forwarding
> path.

## 1. Goal and boundary

Threshold already establishes a trusted request identity and resolves traffic
into an application isolation scope. SAGE is an additional, domain-local
information-flow guard. It must not become a global observer of arbitrary
traffic, and it must never infer a scenario from raw transport bytes.

The binding chain is therefore:

```text
authenticated device/request
  -> Threshold route resolution
  -> isolation scope (app / route / tenant)
  -> SAGE domain binding
  -> canonical operation event
  -> SAGE PreCommit decision
  -> effect
  -> Commit or Abort
```

The isolation scope answers *where the request is allowed to go*. A SAGE
domain answers *which tool/data-flow policy and shared taint state apply to the
operation*. They are not a strict containment hierarchy: one logical SAGE
domain may have bindings in one or more Threshold application scopes. Every
participant binding must reference the same sidecar, manifest generation, and
commit protocol, so it reaches one authoritative runtime state. A single agent
is only a degenerate case, not the design unit.

## 2. Design invariants

1. **Explicit binding only.** Traffic outside all managed scopes bypasses
   SAGE. An unknown operation inside a managed scope is denied.
2. **Deterministic selection.** A request maps to at most one enabled SAGE
   domain. Ambiguous bindings reject configuration at startup/reload.
3. **No raw-payload semantics.** A thin binder consumes a protocol-aware,
   normalized operation, not an arbitrary TCP frame.
4. **Versioned policy.** Every decision carries a domain ID, manifest digest,
   and policy version. A decision is valid only for that exact generation.
5. **Fail closed inside a protected domain.** An unavailable SAGE sidecar,
   malformed response, timeout, or generation mismatch prevents the effect.
6. **Logical-domain state.** Taint state, resources, and manifests are shared
   by bindings of the same logical SAGE domain, not by different domain IDs.
   A topology drift at any participant stales the complete logical domain.
   Current Threshold support is local multi-binding reuse of one runtime; it
   does not yet implement replicated or multi-node SAGE state.
7. **One semantic source.** `reads`, `writes`, `gen`, labels, and policy exist
   only in the SAGE manifest. Threshold never duplicates or infers them.
8. **Untrusted agents.** Agent identity is not an authentication prerequisite.
   The binding chooses an action identity declared in the manifest; SAGE still
   protects against an untrusted agent issuing that action.

## 3. Proposed configuration shape

The existing `sidecar_pipeline` registers a sidecar process. The following
block will later live beside it under `security_runtime`; it binds trusted
Threshold scopes to registered SAGE sidecars.

```yaml
security_runtime:
  sidecar_pipeline:
    enabled: true
    fail_closed: true
    sidecars:
      - name: sage
        type: grpc
        endpoint: 127.0.0.1:50061
        stage: transactional
        enabled: true
        timeout_ms: 50

  sage_domains:
    enabled: true
    default_action: bypass       # no implicit global SAGE enforcement
    bindings:
      - id: support-external-notify
        sidecar: sage
        scope:
          app_id: support-agent
          methods: [POST]
          paths: [/v1/notify/external]
        manifest: ./policies/support-notify.sage.yaml
        domain_version: 1
        invocations:
          - method: POST
            path: /v1/tickets/{ticket_id}/notify
            agent: ops
            tool: send_slack
            params:
              ticket_id: path.ticket_id
              channel: body.channel
```

### Binding fields

| Field | Meaning |
| --- | --- |
| `id` | Stable SAGE-domain identifier; not a display name. |
| `sidecar` | Reference to an enabled `sidecar_pipeline.sidecars[].name`. |
| `scope` | Match only on facts established by Threshold: resolved `app_id`, normalized HTTP method/path, and later an authenticated tenant ID. |
| `manifest` | SAGE manifest containing the sole formal definition of actions and flow semantics. |
| `domain_version` | Exact active SAGE generation expected by Threshold. |
| `invocations` | Thin HTTP-to-declared-action bindings; they contain no flow semantics. |

`target`, unauthenticated headers, arbitrary query parameters, and LLM output
must not select the domain. They may be inputs to a domain's normalized
operation only after the binding is fixed.

## 4. Canonical event boundary

The first implementation target is parsed HTTP tool calls. The binder produces
only the fields accepted by the existing SAGE runtime protocol:

```text
Decide {
  domain_id, expected_domain_version,
  agent, tool, params
}
```

The important separation is that Threshold provides authenticated routing and
maps the HTTP request to `agent/tool/params`, while the confirmed SAGE manifest
provides `reads/writes/gen`, labels, policy, and formal state. The caller is
never allowed to submit flow metadata in a decision request.

For the first demonstration, the `support-external-notify` domain can map:

```text
POST /v1/notify/external
  -> tool: send_log
  -> reads: [ticket-log:{ticket_id}]
  -> writes: [external-channel]
```

SAGE then looks up the exact declared action and derives event taint from the
manifest-defined action and state. The prototype does not claim automatic
discovery of hidden backend reads or undeclared tool effects.

## 5. Transaction protocol to implement later

```text
Threshold             SAGE sidecar               backend/tool
    | PreCommit(event)      |                         |
    |---------------------->|                         |
    | Allow(decision_id)    |                         |
    |<----------------------|                         |
    |                                                  | effect
    |------------------------------------------------->|
    | Commit(decision_id, observed_effects)            |
    |---------------------->|                         |
```

- `Deny` stops forwarding before any effect.
- Backend failure, client cancellation, or forwarding timeout yields `Abort`.
- `Commit` is idempotent using `request_id` and `decision_id`.
- The first version may restrict domains to operations whose effect is known
  before forwarding. Streaming and partially committed operations remain out
  of scope until their compensation semantics are explicit.

## 6. Rollout plan

1. ~~Add parser/validator for `sage_domains` and overlap detection.~~ Done.
2. ~~Add a deterministic `DomainResolver` and atomic reload behavior.~~ Done.
3. Wire the resolver after SR authorization and before forwarding.
4. Add gRPC `Decide`, then `Commit`/`Abort`, with fail-closed behavior.
5. Add end-to-end tests: allowed operation, same-invocation tainted read
   denied, sidecar timeout denied, policy reload uses a new generation.

## 7. Decisions still requiring discussion

- The confirmed SAGE manifest is the current source of resource and label
  semantics. Model/implementation conformance remains a deployment assumption.
- Is `tenant_id` available as an authenticated Threshold fact, or should the
  first prototype remain app-local?
- Do we need a separate control-plane API for activation, rather than a local
  manifest reference in server YAML? This can follow the first end-to-end path.
