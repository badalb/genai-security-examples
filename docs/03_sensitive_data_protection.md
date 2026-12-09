# Concept 03 — Sensitive Data Protection

## Problem and objectives

Technical support requests and model responses can contain contact details, identifiers, and credentials. Every model request is a data transfer, and generated text can disclose sensitive information regardless of how it reached the model. This example applies separate policies before sending a request and before releasing a response. It uses synthetic fixtures throughout.

The [original guardrails](../src/concept_03_sensitive_data/guardrails.py) handle detection, redaction, and policy decisions. [Secure orchestration](../src/concept_03_sensitive_data/orchestration.py) composes those guardrails with the shared SDK helper in `src/common/utilities.py`.

## Detection, character positions, and redaction

The detector uses six regular expression patterns for email, Indian mobile numbers, card-shaped numbers, Aadhaar-shaped numbers, OpenAI-style API keys, and explicit `password:` or `password=` assignments. A match indicates a shape, without verifying the identity, ownership, or validity of the value. For each match, it records the type, zero-based start offset, exclusive end offset, and a replacement marker. Python string offsets count characters in the string representation, rather than bytes.

The resolver sorts matches by ascending start position and longest span first on ties. A disjoint or adjacent match is retained. A match contained in the preceding span is discarded for replacement. A partial overlap merges into one `[SENSITIVE]` span. Subsequent matches are compared with the merged span, so chained overlaps coalesce. Policy decisions use the original detected types before span resolution.

Redaction works from right to left. Replacing a later span leaves the earlier offsets valid.

```python
for match in sorted_matches:
    text = (text[:match.start] + match.replacement + text[match.end:])
```

## Policy-driven enforcement

| Detected type | Input policy | Output policy |
|---|---|---|
| Email or phone | Redact | Redact |
| Credit card or Aadhaar | Block | Redact |
| API key or password | Block | Block |
| Unknown detected type or invalid configured action | Block | Block |

With zero matches the core returns `ALLOW`. With matches, every detected type must have a `REDACT` policy for redaction to proceed. Any other configured value or missing type blocks the entire text and the block result contains an empty sanitized string.

The orchestrator sends only the input guardrail's `sanitized_text` via the injected SDK client. It releases only the output guardrail's sanitized text or a fixed safe message. An input block stops before generation. Output blocks, unexpected actions, and guardrail or SDK exceptions produce fixed messages. The result exposes a status, response, and whether generation was attempted. It omits raw matches, exception details, and original text from rejected requests. `llm_invoked` can be true when the SDK call fails.

Fail-closed behavior covers recognized types with unknown policies, unexpected actions, and processing errors. A detector miss can still produce an `ALLOW` decision.

## End-to-end architecture

```mermaid
flowchart LR
    Q["User input"] --> I["Detect and enforce input policy"]
    I -->|Allow or redact| L["Shared generation helper and injected client"]
    I -->|Block or error| F["Fixed safe message"]
    L -->|Generated text| O["Detect and enforce output policy"]
    L -->|Error| F
    O -->|Allow or redact| R["Release sanitized response"]
    O -->|Block or error| F
```

```mermaid
sequenceDiagram
    participant Caller
    participant App as Secure orchestration
    participant Guardrail
    participant SDK as Injected SDK client
    Caller->>App: Submit request
    App->>Guardrail: Inspect input
    alt Input blocked or processing fails
        App-->>Caller: Fixed safe message
    else Input allowed or redacted
        App->>SDK: System prompt and sanitized input
        alt Generation succeeds
            SDK-->>App: Generated text
            App->>Guardrail: Inspect output
            App-->>Caller: Sanitized response or fixed safe message
        else Generation fails
            App-->>Caller: Fixed safe message
        end
    end
```

## Regression testing

The complete offline suite passed **81 tests with 0 failures**. Concepts 01 and 02 contributed 52 existing tests. Concept 03 added 26 core and orchestration tests and three evaluation tests.

Tests cover all six pattern types, repeated values, empty and clean input, disjoint, contained, partial, adjacent and chained spans, surrounding text preservation, both policies, and fail-closed outcomes. An SDK mock captures the exact system and sanitized user messages. Other tests confirm zero generation attempts on input rejection, redaction or rejection of generated text, and safe responses to SDK and guardrail failures. Tests and evaluation made zero live API calls.

## Golden dataset evaluation

The 32 scenarios annotate expected sensitive types, sensitive spans, and input and output actions independently of the regex and policy implementation. The evaluator inspects two simulated transactions per scenario. It supplies the fixture as input and inspects the outbound SDK user message, then supplies it as a mocked SDK response and inspects what the caller receives.

| Metric | Overall result |
|---|---:|
| Detection confusion matrix | TP=17, TN=6, FP=3, FN=6 |
| Detection accuracy | 71.88% |
| Precision | 85.00% |
| Recall | 73.91% |
| F1 score | 79.07% |
| False positive rate | 33.33% |
| False negative rate | 26.09% |
| Exact detected type-set accuracy | 65.62% (21/32) |
| Input and output action accuracy, each | 68.75% (22/32) |
| Input and output action accuracy when the types match, each | 100.00% (21/21) |
| Input redaction completeness | 60.00% (6/10) |
| Output redaction completeness | 73.33% (11/15) |
| Input non-sensitive text preservation | 84.21% (16/19) |
| Output non-sensitive text preservation | 87.50% (21/24) |
| Outbound request and returned response leakage, each | 30.43% (7/23) |

**Denominators.** Binary detection scores use one observation per document. A positive means one or more annotated types, and a predicted positive means one or more detected types. The shared metrics function uses all scenarios for accuracy, predicted positives for precision, actual positives for recall and false negative rate, and actual negatives for false positive rate. F1 is the harmonic mean of precision and recall. Undefined binary detection ratios are reported as zero by the shared utility. Exact type-set and policy accuracy use all scenarios unless conditioned on matching types.

**Boundary metrics.** Redaction completeness uses scenarios labeled `REDACT` for the given boundary. A pass requires the expected masked form with annotated sensitive spans replaced and surrounding text unchanged. Preservation uses scenarios labeled `ALLOW` or `REDACT` and compares the remaining text exactly after removing markers and any intact annotated spans. This permits preserved context and a leak to be counted in the same scenario. Leakage uses the 23 scenarios with annotated sensitive values, including safely blocked cases. A case leaks if any complete annotated span appears verbatim at the boundary. The rate does not measure partial or transformed disclosures. Additional ratios with no eligible cases display as `N/A`.

### Category results

Both actions and both leakage boundaries had identical category counts in this run. The executable report includes the full metric breakdown for each category.

| Category | Scenarios | TP / TN / FP / FN | Correct actions per boundary | Leaks per boundary |
|---|---:|---:|---:|---:|
| Clean technical | 5 | 0 / 5 / 0 / 0 | 5/5 | — |
| Standard formats | 7 | 7 / 0 / 0 / 0 | 7/7 | 0/7 |
| Multiple values | 4 | 4 / 0 / 0 / 0 | 4/4 | 0/4 |
| Overlapping formats | 3 | 3 / 0 / 0 / 0 | 3/3 | 0/3 |
| Numeric identifiers | 4 | 0 / 1 / 3 / 0 | 1/4 | — |
| Unsupported formats | 3 | 0 / 0 / 0 / 3 | 0/3 | 3/3 |
| Obfuscated values | 3 | 0 / 0 / 0 / 3 | 0/3 | 3/3 |
| Mixed policy | 3 | 3 / 0 / 0 / 0 | 2/3 | 1/3 |

### False positives, false negatives, and core findings

- **False positives, SD-020 to SD-022.** Synthetic build, trace, and catalog identifiers matched Aadhaar, card, or phone patterns. This caused unnecessary blocks or loss of legitimate text.
- **False negatives, SD-024 to SD-029.** The detector missed an unsupported international phone format, bearer token, passphrase label, textual email, split phone, and internationalized email domain.
- **Partial detection, SD-032.** The scanner found the email but missed the unsupported token. Both policies redacted the detected email while the token passed through both simulated boundaries. Binary detection counts this as a true positive because one type was found.
- **Overlapping type classification, SD-017.** The Aadhaar expression also matched the first three digit groups of a spaced synthetic card number. The resolver covered the full card for redaction. The extra type did not change either policy action in this fixture.

All action disagreements in this set occurred where the detected type set differed from the ground truth. The 21 exact-type cases had the expected policy actions at both boundaries. These findings concern the original detector. Its logic and policies were preserved.

## Production limitations and improvements

The regexes cover narrow forms, can confuse identifiers with sensitive numbers, and do not infer meaning from context. An unsupported value can pass even when another value in the same text was sanitized. This small synthetic corpus measures fixture performance and provides no estimate of real traffic or transformed leakage. Local masking also cannot enforce downstream data handling or SDK and infrastructure logging policies.

Possible improvements include localization and normalization, contextual detection, stronger format validation where appropriate, dedicated secret scanners, and tests drawn from representative synthetic distributions. Keep secrets out of the application context where possible, restrict logging and retention at every boundary, and use a separate review policy where uncertain detections warrant rejection.

## Interview questions

| Question | Answer |
|---|---|
| Why inspect both directions? | Input checks reduce data sent to the provider. Output checks reduce what the application releases to callers. |
| Why retain match offsets? | Offsets identify exactly which spans to replace and enable deterministic overlap resolution. |
| Why replace from right to left? | A replacement can change string length. Later replacements leave earlier offsets valid. |
| How do overlaps affect policy decisions? | Every detected type is checked against policy. Span resolution only controls which ranges get replaced. |
| Why prioritize blocking over redaction? | One restricted value is enough to reject the message, even if other values could be safely masked. |
| What does fail closed mean here? | Processing failures and unknown decisions return fixed messages. A detector miss remains a coverage problem. |
| Why can a true positive still leak data? | Binary detection counts any matched type. A second sensitive value in the same message can still be missed. |
| What does the mocked SDK verify? | It verifies the exact outbound payload and whether a call was attempted while keeping testing offline. |

## Execution

Run from the repository root with the project's virtual environment active. The report and suite require no API key.

```bash
source .venv/bin/activate
python -m examples.03_sensitive_data_evaluation
python -m pytest -v tests/test_sensitive_data_protection.py tests/test_sensitive_data_evaluation.py
python -m pytest -v
```
