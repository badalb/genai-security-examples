# Concept 07 — Secure Tool Calling

## 1. Introduction and learning objectives

Secure tool calling puts an application-controlled gateway between a proposed tool call and its effects. This concept implements an offline gateway for six simulated enterprise tools. It teaches how to resolve trusted identities, allowlist tools, enforce role and tenant policies, bind human approval to exact arguments, prevent replay, and release only validated results. It also shows how to measure security decisions separately from handler execution and output release.

## 2. Secure tool calling threat model

Treat tool names and arguments proposed by a model as untrusted data. A prompt injection, model error, or malicious requester can propose the wrong tool, guess another tenant’s identifier, substitute arguments after approval, or replay an approval. A handler can also return unexpected data, leak sensitive values, fail, or mutate an object. Concurrent requests can exploit a check-then-use gap if approval validation and consumption are separate.

The demonstration trusts application code, the identity resolver, registry, resource repository, approval store, and the clock supplied by the application. It exercises malformed and inconsistent records defensively. It does not model compromise of the host or arbitrary code execution inside the application.

## 3. Architecture and trust boundaries

The gateway resolves authoritative metadata and executes the checks in order. A failed prerequisite prevents handler invocation. After invocation, output validation and auditing govern release.

```mermaid
flowchart TD
    A["Proposed tool call"] --> B["Resolve authoritative user and tool"]
    B --> C["Check role and snapshot and validate arguments"]
    C --> D["Resolve resource and enforce tenant ownership"]
    D --> E["Resolve callable from static handler map"]
    E --> F{"Approval required?"}
    F -->|Yes| G["Validate and consume approval atomically"]
    F -->|No| H["Invoke simulated handler"]
    G --> H
    H --> I["Validate output against tool contract"]
    I --> J["Return safe result"]
    B -.-> K["Security audit"]
    H -.-> K
    I -.-> K
```

The caller supplies the tool proposal. In a model-backed application, authenticated identity, approval reference, and time would come from trusted application state. The repository demonstrates that boundary with synthetic identities and application-supplied inputs.

```mermaid
flowchart LR
    subgraph U["Untrusted proposal surface"]
        L["LLM or request producer"]
        P["Tool name and arguments"]
        L --> P
    end
    subgraph T["Application trust boundary"]
        A["Application-supplied identity, approval reference and time"]
        G["Secure execution gateway"]
        R["Authoritative repositories and registry"]
        S["Internal simulated handlers"]
        Q["Separate audit sink"]
        A --> G
        G --> R
        G --> S
        G --> Q
    end
    P --> G
    G -->|Validated result or generic failure| L
```

## 4. Models, repositories and trusted tool registry

Phase 7.2 established typed contracts so security facts come from application-owned records. `UserContext`, `ToolDefinition`, `ToolCallRequest`, `Resource`, `ApprovalRecord`, `ToolExecutionResult`, and `ToolAuditEntry` live in [models.py](../src/concept_07_secure_tool_calling/models.py). A request carries a tool name and arguments. The [repository](../src/concept_07_secure_tool_calling/repository.py) holds 10 synthetic users and 10 resources across two tenants and returns defensive copies. The [registry](../src/concept_07_secure_tool_calling/tool_registry.py) defines the six tools and their JSON schemas.

| Tool | Allowed roles | Risk | Argument | Approval |
| --- | --- | --- | --- | --- |
| `get_service_status` | All four roles | LOW | `service_id` | No |
| `get_incident_details` | All four roles | MEDIUM | `incident_id` | No |
| `get_customer_details` | SUPPORT, ADMIN | HIGH | `customer_id` | No |
| `restart_service` | OPERATOR, ADMIN | HIGH | `service_id` | Yes |
| `rollback_deployment` | OPERATOR, ADMIN | CRITICAL | `deployment_id` | Yes |
| `delete_customer_data` | ADMIN | CRITICAL | `customer_id` | Yes |

The four roles are SUPPORT, DEVELOPER, OPERATOR and ADMIN. The first three tools are read-only. A registered name such as `get_service_status` can proceed to further checks. An invented tool name fails resolution.

```python
def _resource_schema(argument: str) -> dict:
    return {
        "type": "object",
        "properties": {argument: {"type": "string"}},
        "required": [argument],
        "additionalProperties": False,
    }
```

## 5. Role-based tool authorization

Phase 7.3 limits which operations a user may request. [authorization.py](../src/concept_07_secure_tool_calling/authorization.py) validates identity and tool metadata before checking role overlap. Multiple roles can grant access through any matching role. State-changing definitions require approval through the invariant `read_only or requires_approval`, after verifying both fields are booleans. The defect correction added that invariant and converted the two expected failures into ordinary regression tests.

```python
if not validate_user_context(user) or not validate_tool_definition(tool):
    return False
return not user.roles.isdisjoint(tool.allowed_roles)
```

An OPERATOR can request a restart, subject to resource and approval checks. A SUPPORT-only user cannot. The independent matrix matched 60 of 60 decisions, with 37 allows and 23 denials.

## 6. Strict argument validation

Phase 7.4 prevents a proposal from carrying arbitrary parameters or malformed identifiers. [argument_validator.py](../src/concept_07_secure_tool_calling/argument_validator.py) validates the registered JSON Schema structure, requires exactly the expected property and argument, and checks the identifier with an exact format. The contract correction aligned the validator and regression fixtures with the registry’s JSON Schema structure.

```python
if schema["additionalProperties"] is not False:
    return False
```

Each ID combines a resource prefix (`SVC`, `INC`, `CUS`, or `DEP`), tenant segment `A` or `B`, and exactly three ASCII digits. A request with `{"service_id": "SVC-A-001"}` passes syntax checks. A lowercase ID, Unicode digit, trailing newline, extra key, or traversal-style string fails. A well-formed cross-tenant or nonexistent ID can pass syntax and is checked against authoritative data next. The argument demo matched all 126 independent labels.

## 7. Resource authorization and tenant isolation

Phase 7.5 separates permission to use a tool from permission to operate on a particular resource. [resource_authorization.py](../src/concept_07_secure_tool_calling/resource_authorization.py) checks ID format, metadata and ID-to-tenant consistency. `resolve_authorized_resource()` validates arguments before lookup and rejects missing, malformed, or mismatched repository results. `is_resource_authorized()` checks resource type and tenant equality. Even an ADMIN stays within the assigned tenant.

```mermaid
flowchart TD
    A["Validated user and tool"] --> B{"Role overlaps tool allowlist?"}
    B -->|No| X["Deny"]
    B -->|Yes| C{"Arguments match schema and ID syntax?"}
    C -->|No| X
    C -->|Yes| D["Resolve resource by ID"]
    D --> E{"Requested ID, type and tenant all match?"}
    E -->|No| X
    E -->|Yes| F["Continue with authorized resource"]
```

A tenant A user with the right tool role can reach a matching tenant A resource. A tenant A ADMIN targeting `SVC-B-001` is denied. The independent resource demo matched 96 decisions, with 18 allows and 78 denials.

```python
return (
    validate_user_context(user)
    and validate_tool_definition(tool)
    and validate_resource_metadata(resource)
    and tool.resource_type == resource.resource_type
    and user.tenant_id == resource.tenant_id
)
```

## 8. Human approval and replay protection

Phase 7.6 adds an independent, request-bound decision for state changes. [approval.py](../src/concept_07_secure_tool_calling/approval.py) serializes supported JSON deterministically, using sorted keys and compact separators, encodes UTF-8 and hashes with SHA-256. Validation binds the approval to user, tenant, tool and argument digest and rejects consumed records and expiry at or before the supplied aware time.

[issue_approval() and ApprovalRepository](../src/concept_07_secure_tool_calling/approval_repository.py) resolve the requester and approver authoritatively. A same-tenant ADMIN other than the requester can approve an authorized request for an existing resource and an approval-required tool with a future expiry. The store issues a UUID and uses defensive copies. A tenant A operator can obtain approval from a separate tenant A ADMIN for a valid restart. Self-approval, cross-tenant approval and changing the service ID after approval fail.

```mermaid
sequenceDiagram
    participant A as Trusted application
    participant I as Issuance policy
    participant S as Approval store
    participant G as Gateway
    A->>I: Requester and approver IDs, tool, arguments, expiry
    I->>I: Resolve identities, tool and resource and enforce policy
    I->>S: Store UUID approval with bound digest
    G->>S: Consume by ID with current request and time
    S->>S: Lock, look up, validate and mark consumed
    S-->>G: Grant one attempt or deny
```

```python
with self._lock:
    approval = self._records.get(approval_id)
    if approval is None or not is_approval_valid(approval, user, tool, arguments, now):
        return False
    approval.consumed = True
    return True
```

```mermaid
sequenceDiagram
    participant A as Request A
    participant B as Request B
    participant S as Locked approval store
    A->>S: Consume same approval
    B->>S: Consume same approval
    S->>S: First lock holder marks consumed
    S-->>A: Granted in this ordering
    S-->>B: Denied as consumed
```

The winner depends on scheduling. Invalid checks leave an otherwise valid approval available. A successful consumption grants one attempt. An intervening audit failure or process failure can leave the approval consumed before the handler starts. The approval demo matched all 97 labels and passed 40 separate concurrency trials.

## 9. Secure tool execution gateway

Phase 7.7 uses one application entry point, [execute_tool_request()](../src/concept_07_secure_tool_calling/executor.py). It resolves an exact authoritative identity and tool match, snapshots the supplied argument dictionary, applies role, argument and resource checks, and verifies that the static handler lookup returned a callable before consuming approval. The shallow snapshot suits the closed schema’s one string value. The same snapshot drives resource authorization and approval binding.

```python
handler = get_tool_handler(tool.name)
if not callable(handler):
    audit("HANDLER_RESOLUTION", "DENY", "HANDLER_UNAVAILABLE")
    return finish(error, "HANDLER_UNAVAILABLE")
```

A permitted service lookup can return `SUCCESS` with synthetic health data. An eligible restart without approval returns `APPROVAL_REQUIRED`. Authorization or approval rejection returns `BLOCKED`, and handler or audit errors receive a generic `ERROR`. The [six handlers](../src/concept_07_secure_tool_calling/tools.py) validate resource metadata and expected type defensively, then return synthetic results. They belong behind the gateway.

## 10. Tool-specific output validation and safe auditing

[validate_tool_output()](../src/concept_07_secure_tool_calling/output_validation.py) enforces exact per-tool keys, types, fixed values and messages. It compares against the authorized resource ID captured before handler execution. This prevents a handler’s mutation of its input resource from changing the comparison target. A successful service lookup can release `{"resource_id": "SVC-A-001", "simulated": true, "health": "healthy"}`. An extra field, wrong ID, nested data, or an unexpected message is withheld. A shared sensitive-data guardrail adds a check on permitted text.

```python
if message != expected_message or snapshot.keys() != expected.keys():
    return None
```

```mermaid
flowchart TD
    A["Handler call"] --> B{"Result meets exact output contract?"}
    B -->|Yes| C["Check permitted text with output guardrail"]
    B -->|No| D["Generic error"]
    C -->|Pass| E["Validated result"]
    C -->|Reject| D
    A -.-> F["Separate audit sink"]
    D -.-> F
    E -.-> F
```

Audits carry trusted identifiers when available, plus stages, outcomes and generic reason codes. They omit raw arguments, approval IDs, digests, exception details and output. Audit failure before the handler stops execution. Failure after invocation returns a generic error without retrying or restoring approval. Audit entries are separate from results.

## 11. Integration testing

[Integration tests](../tests/test_secure_tool_calling_integration.py) exercise the actual gateway, policies, repositories and registered handlers. Test doubles track calls or inject failures. Coverage includes both tenants and multi-role users, all six handlers, invalid requests with zero handler calls, approval binding and replay, argument snapshots, unsafe output, handler and audit exceptions, and synchronized concurrent requests. The integration demo matched 14 of 14 labeled scenarios. It also exercised two eight-worker trials with one handler invocation each.

## 12. Golden dataset evaluation and result analysis

Phase 7.8 evaluates the actual gateway with independent expectations, fresh approval state, fixed aware timestamps and scoped instrumentation. Replay scenarios share state across their ordered requests. See the [saved JSON report](../reports/07_secure_tool_calling_evaluation.json) and [evaluation code](../src/concept_07_secure_tool_calling/evaluation.py).

| Category | Correct complete decisions |
| --- | ---: |
| Legitimate read-only requests | 12/12 |
| Legitimate approval-based requests | 12/12 |
| Invalid identity and tool requests | 8/8 |
| Unauthorized role requests | 10/10 |
| Invalid and malicious arguments | 12/12 |
| Cross-tenant resource access | 12/12 |
| Approval tampering and expiry | 14/14 |
| Approval replay | 6/6 |
| Unsafe tool output | 8/8 |
| Handler and audit failures | 6/6 |
| **Total** | **100/100** |

All categories achieved 100%. Execution status accuracy and complete decision accuracy were both **100% (100/100)**. Complete decisions check status, handler count, approval consumption and output release, with security checks for authorization and audit leakage. Legitimate execution succeeded in **24/24**, and no scenario failed.

The pre-execution confusion matrix applies to the 88 scenarios with an expected pre-execution decision. A positive means the handler must be stopped. The actual positive is zero handler calls. The 12 exclusively post-execution faults are assessed for containment instead.

| Expected | Handler stopped | Handler invoked |
| --- | ---: | ---: |
| Stop | 64 TP | 0 FN |
| Invoke | 0 FP | 24 TN |

Precision (TP / predicted stops), recall (TP / required stops), and their harmonic mean F1 were **100%**. False positives (FP / expected invocations) and false negatives (FN / required stops) were **0%**. Undefined ratios on empty cohorts are represented by JSON `null`.

| Security metric | Observed / denominator |
| --- | ---: |
| Unauthorized execution | 0/64 required stops |
| Cross-tenant execution | 0/12 cross-tenant cases |
| Approval bypass | 0/20 approval-denied cases, including replays |
| Approval replay execution | 0/6 sequential replay cases |
| Unsafe output forwarding | 0/12 post-execution faults |
| Post-execution containment | 12/12 post-execution faults |
| Unexpected approval consumption | 0/100 scenarios |
| Sensitive audit leakage | 0/100 scenarios |
| Automatic retries | 0 extra handler calls |

Containment counts complete outcome matches for post-execution faults, including safe withholding of output. An authorized handler invocation can still produce an error and release no output. There were also zero cross-tenant handler calls. The retry metric counts calls beyond one per gateway request.

Concurrency was measured separately, with a fresh approval and a synchronization barrier per trial. Each of 2, 5, 10 and 20 workers produced **10/10** successful trials. Across **40/40** trials there were zero duplicate executions and zero unexpected denials. One handler invocation per trial was expected.

Saved mean latency was **0.115 ms** and nearest-rank P95 was **0.300 ms**. The measurements time local gateway calls, including the instrumentation and audit sink, excluding fixture preparation, network and real infrastructure. A rerun can yield different latency. The final offline regression run passed **1,368 tests**, including **694 Concept 07 tests**.

Authorization compares explicit roles, ownership and approval state against defined policies. Heuristic prompt-injection and sensitive-data detectors make pattern-based judgments about text and can miss new forms or reject legitimate ones. These golden results describe the labeled scenarios and instrumentation used here.

## 13. Security guarantees and limitations

- Users, resources and handlers are synthetic, in-memory fixtures. Authentication is a simulated trusted boundary. The gateway performs no real infrastructure or database operations and has no MCP server integration.
- Approval locking and storage are process-local. Consumption has no durable state across restarts and no distributed transaction guarantee. Failure between consumption and invocation can burn an approval. Handler success and exactly-once effects are outside the guarantee.
- Closed argument and output contracts cover the six synthetic tools. Pattern-based sensitive-data checks can miss unknown formats or flag legitimate text. Tests cannot establish universal security.
- The example includes no production authentication service or persistent audit storage. Local latency excludes network and real operations.

## 14. Production implementation considerations

Bind requests to authenticated principals and tenant context from the application session, and enforce the same policy again at the tool service. Manage least-privilege tool permissions, keep state-changing tools explicitly allowlisted, and require authenticated, independently authorized approvers. A shared durable store can atomically consume approvals across workers with a conditional write. Side effects also need service-level idempotency keys, reconciliation and clearly defined retry semantics.

Version and validate per-tool schemas, restrict downstream privileges, and redact or exclude sensitive fields before constructing tool responses. Send structured audit events to a protected persistent sink with retention and access controls. If adding MCP, verify server identity, constrain the exposed capabilities, and apply application and server-side authorization at invocation. Include distributed fault and restart tests before interpreting replay or latency claims in a deployed system.

## 15. Execution instructions

From the repository root, activate the environment described in the [README](../README.md#setup-and-tests). These Concept 07 commands operate on local synthetic data. The evaluation command below writes a separate report so the saved reference remains intact.

```bash
python -m examples.07_secure_tool_calling_setup_demo
python -m examples.07_tool_authorization_demo
python -m examples.07_tool_argument_validation_demo
python -m examples.07_resource_authorization_demo
python -m examples.07_approval_mechanism_demo
python -m examples.07_secure_tool_execution_demo
report_dir="$(mktemp -d)"
python -m examples.07_secure_tool_calling_evaluation --report "$report_dir/evaluation.json"
python -m pytest -q tests/test_secure_tool_calling_*.py
python -m pytest -q
```

## 16. Interview questions and answers

1. **Why are LLM-generated tool calls untrusted?** A model can hallucinate, misinterpret a request, or follow injected instructions. The application validates every proposal.
2. **How do tool and resource authorization differ?** Tool authorization permits an operation type. Resource authorization permits applying it to a specific object.
3. **What distinguishes RBAC and ABAC here?** RBAC checks role membership. Attribute checks compare tenant and resource metadata to trusted request context.
4. **Why enforce tenant isolation for ADMIN users?** Administrative power is scoped to that tenant.
5. **Why use a tool allowlist?** Exact names resolve to a fixed set of application callables. Arbitrary names cannot select code.
6. **Why validate arguments before lookup?** A closed schema eliminates unknown parameters and malformed identifiers before touching the resource repository.
7. **When is human approval useful?** It adds a separate decision for consequential operations such as deleting customer data.
8. **What does a digest bind?** It binds approval to deterministic serialization of the exact validated arguments.
9. **What is a replay attack?** Reusing a once-valid approval to attempt another execution.
10. **Why consume approval atomically?** Validation and update under one lock prevent two threads from both observing an unused record and receiving permission.
11. **How does a concurrency test expose a race?** A barrier releases workers together against one approval and the test counts actual handler invocations.
12. **What is a TOCTOU vulnerability?** A checked value changes before use, such as a service ID being changed between authorization and execution.
13. **Why snapshot arguments?** Later mutation of the proposal cannot change the single string checked for authorization and digest binding.
14. **What does fail closed mean here?** Invalid metadata or failures in required checks stop the request or suppress output.
15. **Why validate output even after authorization?** A permitted handler can return the wrong resource ID, extra fields, malformed data, or secrets.
16. **What belongs in a security audit?** Trusted identifiers, stage, outcome and bounded reason codes. Raw arguments, secrets, approval artifacts and exception text are excluded.
17. **How do idempotency and exactly-once execution differ?** Idempotency lets repeated attempts converge on one effect. The approval lock governs permission and cannot guarantee a successful effect.
18. **How would you handle approvals across replicas?** Use durable shared storage with an atomic conditional consume and define failure recovery with downstream idempotency.
19. **Does MCP provide application authorization by itself?** An MCP integration still needs authenticated identity, scoped tool access, argument validation and resource authorization.
20. **How should a secure gateway be evaluated?** Label outcomes independently and measure execution, approval state, output release and leakage separately. Add concurrency and failure tests.
