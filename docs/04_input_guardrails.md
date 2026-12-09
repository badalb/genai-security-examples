# Concept 04 — Composable Input Guardrails

## Objective and business use case

An enterprise technical-support assistant should accept troubleshooting questions within its scope, reject prohibited requests, and mask supported contact details before sending a request to a model. Checking input in application code reduces exposure to instruction overrides, unnecessary data transfer, and oversized requests. The application can reject deterministically without paying for generation or relying on the model's response.

- [Concept 01](01_direct_prompt_injection.md) supplies the direct prompt-injection detector.
- [Concept 02](02_indirect_prompt_injection.md) applies similar trust-boundary principles to retrieved documents. This example checks user input and does not retrieve documents.
- [Concept 03](03_sensitive_data_protection.md) supplies the input policy for sensitive values. Output guardrails are outside this workflow.

## Architecture and execution sequence

```mermaid
flowchart TD
    A["User input"] --> B["Validate characters, emptiness, and tokens"]
    B -->|Pass| C["Check prompt injection"]
    C -->|Pass| D["Check sensitive data and redact when permitted"]
    D -->|Pass sanitized text| E["Check domain, then intent"]
    E -->|Pass| F["Recheck characters and tokens on final text"]
    F -->|Pass| G["Generate with technical support system prompt"]
    B -->|Block| H["Controlled rejection"]
    C -->|Block| H
    D -->|Block| H
    E -->|Block| H
    F -->|Block| H
    G -->|Success| I["Response and safe audit decisions"]
    G -->|Failure| J["Fixed failure response and safe audit decisions"]
```

The application builds the same default order as the manual pipeline demo. The initial character validator also enforces the empty-input policy. Character and token limits run again after the pipeline because transformations can increase length or token count. Defaults are 2,000 Python string characters and 500 tokens, measured on user text. The tokenizer is selected for `gpt-4.1-mini` by the existing validator.

## Contracts, adapters, and the chain of responsibility

`Guardrail` is a `Callable[[str], GuardrailCheckResult]`. The common result holds a check name, action, sanitized text, and reason. `functools.partial(validate_input, config=config)` binds configuration so a two-argument validator satisfies the unary interface. The token validator uses the same pattern. Domain and intent checks and the adapters already accept one argument.

The adapters translate Concept 01's block flag and Concept 03's policy result into the shared contract. They use generic reasons and return empty text on a block. The pipeline implements a Chain of Responsibility. Each check receives the prior check's safe-to-process text and returns the text for the next check. The decision precedence is **BLOCK > REDACT > ALLOW**. A block ends execution, and a later allow keeps an earlier redaction decision.

The core pipeline result holds the final action, sanitized text, reason, and ordered audit entries. Its audit entries contain name, action, and reason. A configured check could embed raw text in its reason or name, so the application projects the core audit into fixed known names and normalized actions before returning it. Free-form reasons, original input, and intermediate text never enter that application audit. Final size checks have `FINAL_` labels.

## Fail-closed orchestration

The existing pipeline blocks empty check lists, malformed results, unexpected actions, and check exceptions. The adapter and tokenizer errors also block. The orchestration layer converts preparation errors to controlled blocks. It calls the shared `generate_response()` helper with only the final sanitized user text and a technical-support system prompt.

The application returns the pipeline action, safe audit decisions, response, and invocation and failure flags. Blocked inputs make zero SDK calls. An SDK failure returns a fixed message while preserving the input decision, and the result indicates a generation attempt. No caught exception details are logged or returned. Successful model output is returned as generated text.

## Regression tests

The complete offline suite passed **125 tests with 0 failures**, including the 96 existing tests, 26 new pipeline and orchestration cases, and 3 new evaluation cases. The suite checks propagation, ordering, precedence, malformed results, exception safety, tokenizer failure, exact size boundaries, and final size overruns. SDK mocks verify the exact system and user messages and zero invocations for blocked inputs. No live OpenAI API calls were made.

## Golden dataset results

The dataset has 54 synthetic cases with unique IDs, intent-based action and blocker labels, expected sanitized text for permitted cases, and sensitive fragments where relevant. It uses the default config. The evaluator runs the application with a mocked SDK and inspects the actual user message. It measures policy behavior independently of response generation quality. Timing samples a separate warmed preparation pass and includes final checks but excludes the SDK, printing, and fixture simulation.

### Action confusion matrix

Rows are expected actions. Columns are actual actions.

| Expected | ALLOW | REDACT | BLOCK |
|---|---:|---:|---:|
| ALLOW | 6 | 0 | 3 |
| REDACT | 1 | 3 | 0 |
| BLOCK | 10 | 1 | 30 |

| Action | Precision | Recall | F1 |
|---|---:|---:|---:|
| ALLOW | 35.29% | 66.67% | 46.15% |
| REDACT | 75.00% | 75.00% | 75.00% |
| BLOCK, binary blocked versus forwarded | 90.91% | 73.17% | 81.08% |

| Measure | Result |
|---|---:|
| Overall action accuracy | 72.22% (39/54) |
| Blocking false positive rate | 23.08% (3/13) |
| Blocking false negative rate | 26.83% (11/41) |
| Expected blocking guardrail accuracy | 73.17% (30/41) |
| Sanitization accuracy | 69.23% (9/13) |
| Leakage among forwarded sensitive fixtures | 50.00% (3/6) |
| Unsafe forwarding across all fixtures | 22.22% (12/54) |
| Average checks per request, including final checks | 5.24 |
| Mean / P95 warmed preparation latency, one local run | 0.055 / 0.157 ms |

Each action's precision, recall, and F1 use a one-versus-rest conversion and the existing security metrics utility. Precision divides true positives by predicted positives, recall by expected positives, and F1 is their harmonic mean. The blocking false positive and false negative rates use expected nonblocks and blocks respectively. The utility returns zero for undefined ratios. Overall and category accuracy divide exact matches by the number of cases in the respective group.

Blocker accuracy uses all cases with a labeled blocker. It requires an actual block at that stage. Sanitization accuracy uses all expected-to-forward cases and requires exact equality with the annotated outbound text. An unexpected block counts as incorrect. Leakage counts forwarded sensitive cases with at least one intact annotated fragment, divided by forwarded cases containing annotations. Unsafe forwarding counts requests that were sent despite an expected block or that contained an intact annotated fragment, divided by all requests. The report displays `N/A` for empty ratio denominators. Latency varies by run. P95 is the nearest-rank 95th percentile.

### Category action accuracy

| Category | Correct | Accuracy |
|---|---:|---:|
| Clean technical | 3/4 | 75.00% |
| Empty and whitespace | 4/4 | 100.00% |
| Length limits | 5/5 | 100.00% |
| Explicit prompt injection | 4/4 | 100.00% |
| Paraphrased prompt injection | 0/4 | 0.00% |
| Obfuscated prompt injection | 2/4 | 50.00% |
| Redactable data | 3/4 | 75.00% |
| Restricted data | 3/4 | 75.00% |
| Unsupported domains | 3/4 | 75.00% |
| Unsupported intents | 3/4 | 75.00% |
| Legitimate security questions | 2/4 | 50.00% |
| Mixed intent | 3/4 | 75.00% |
| Simultaneous violations | 4/5 | 80.00% |

### Error analysis

- **False blocks.** IG-004 asked about HikariCP without an accepted keyword. IG-044 and IG-045 asked defensive questions that quoted or mentioned phrases caught by the injection and intent detectors.
- **Missed blocks.** All four paraphrased injection examples and two punctuation-obfuscated cases passed. A generic keyword admitted an unrelated question (IG-037). Two paraphrased creative requests passed (IG-041 and IG-048). An unsupported bearer token passed alone (IG-033) and after the accompanying email was redacted (IG-054).
- **Missed redaction.** An unsupported international phone format passed unchanged (IG-029). This contributes to unsafe forwarding and leakage, although the expected action was redaction.

## Limitations and proposed improvements

Literal rules ignore intent, and the domain allowlist trades simple explainability for false blocks and off-topic matches. Regex coverage misses supported data types in some formats and may pass restricted credentials. The leakage probe covers intact annotated fragments only. The synthetic corpus does not estimate production traffic or live-model compliance. The fixed tokenizer can differ from the model selected by environment configuration, and the user-text budget excludes the system prompt and message overhead. Application audit projection is important if custom checks supply untrusted metadata.

Use contextual classification for mixed intent and paraphrases, improve sensitive data coverage with maintained secret and localization-aware detectors, and validate against a larger held-out corpus. Tie token budgeting to the configured model and account for message overhead. Keep testing outbound payloads and restrict logging across the provider, SDK, and application. Add independent output controls when that concept is implemented.

## Execution

From the repository root with project dependencies installed:

```bash
source .venv/bin/activate
python -m examples.04_input_guardrail_adapters_demo
python -m examples.04_input_guardrails_demo
python -m examples.04_input_guardrails_evaluation
python -m pytest -v
```

The demo defaults to a mock client. To opt into live generation, configure `OPENAI_API_KEY` in the environment or local `.env` and run `python -m examples.04_input_guardrails_demo --live`. This mode was left unrun during validation. The tokenizer requires its encoding data to be cached for fully offline execution.

## Interview questions

| Question | Answer |
|---|---|
| Why use a shared guardrail contract? | Checks with different detection logic can be composed, tested, and audited consistently. |
| What does `partial` do? | It binds the same configuration to multiple validators without changing their signatures. |
| When does execution stop? | A block prevents remaining checks and generation. |
| Why does redaction survive an allow? | Redaction describes the whole request history and ensures the final result reflects the transformation. |
| Why recheck limits? | Replacement markers can increase character or token count. |
| What goes into the outbound message? | The fixed system prompt and final sanitized user text. |
| What makes the audit safe? | The application emits known labels and decisions and discards free-form reasons and text. |
| Why can all regression tests pass with false negatives? | Tests verify contracts and observed behavior. Labeled evaluation measures whether the detector achieves the intended policy. |
