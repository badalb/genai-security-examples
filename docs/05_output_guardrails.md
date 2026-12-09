# Concept 05 — Output Guardrails

## Why validate generated output?

A technical-support assistant can emit confidential instructions, sensitive data, prohibited text, malformed structured responses, or markup that a downstream consumer interprets as executable. A clean request can still yield unsafe output. The application therefore checks the request before spending an LLM call and checks the generated response before releasing it.

The threat model covers untrusted model-generated text and JSON crossing into an application, caller, or HTML renderer. The demo assumes a trusted output policy and renderer configuration. It does not run model-generated HTML, JavaScript, SQL, or shell commands. It uses synthetic protected markers and credentials.

[Concept 04 input guardrails](04_input_guardrails.md) decide what the model may receive. Concept 05 decides what the consumer may receive. [Concept 03 sensitive data protection](03_sensitive_data_protection.md) supplies the output policy. The output card and Aadhaar patterns permit redaction, while recognized keys and passwords block the response.

## Architecture

```mermaid
flowchart LR
    Q["User request"] --> I["Concept 04 input pipeline"]
    I -->|Block| B["Fixed input rejection"]
    I -->|Allow or redact| M["LLM receives approved request"]
    M -->|SDK failure| F["Fixed generation failure"]
    M -->|Untrusted text| O["Concept 05 output pipeline"]
    O -->|Block or error| R["Fixed output rejection"]
    O -->|Allow or validated redaction| C["Consumer receives checked text"]
```

```mermaid
flowchart TD
    A["Empty, character and token checks"] --> S["Schema check if required"]
    S --> L["Protected markers and prohibited content"]
    L --> U["Destination-aware executable content check"]
    U --> D["Sensitive-data policy"]
    D -->|Allow| E["Release original response"]
    D -->|Redact| V["Run all applicable checks on transformed response"]
    V -->|All checks allow| T["Release redacted response"]
    V -->|Failure or another redaction| B["Block"]
    A -->|Block| B
    S -->|Block| B
    L -->|Block| B
    U -->|Block| B
    D -->|Block| B
```

## Implementation phases

| Phase | Implemented behavior |
|---|---|
| 5.1 Project setup | Introduced the output configuration and synthetic marker and pattern lists. Shared Concept 04 contracts are reused. |
| 5.2 System prompt leakage | Blocks known protected system markers found by normalized phrase matching. |
| 5.3 Content policy | Blocks configured synthetic prohibited phrases with normalized matching. |
| 5.4 Structured validation | Validates strict JSON, required fields, types, allowed categories, nonblank text, and confidence from zero through one. |
| 5.5 Unsafe content | Decodes HTML entities within a fixed budget, inspects raw and decoded JSON strings, and applies the selected destination policy. |
| 5.6 Adapters | Maps Concept 04 length and token checks to output configuration and applies Concept 03 policy to decoded JSON strings and plain text. |
| 5.7 Pipeline | Orders checks, stops on block, preserves unchanged text, and reruns checks on transformed output before release. |
| 5.8 Orchestration | Composes the existing input preparation, shared SDK helper, and output validation with an injectable client and fixed failure responses. |
| 5.9 Evaluation | Runs a deterministic 73-fixture golden set and separate mocked end-to-end checks. |
| 5.10 Documentation | Records the architecture, measured results, error analysis, and reproducible commands. |

## Structured output, parser ambiguity, and redaction

Required structured output is a JSON object with exactly `answer`, `category`, `confidence`, and `recommendations`. The answer and each recommendation must contain non-whitespace text. An empty recommendation list is valid. Markdown wrappers are rejected. The strict parser uses `object_pairs_hook` to reject duplicate decoded keys, since different readers can interpret duplicates differently. `parse_constant` rejects nonstandard non-finite literals. Decimal parsing keeps confidence comparisons exact and rejects overflowing confidence values through the range check.

The pipeline checks decoded strings for protected markers, prohibited content, and sensitive data. It also checks raw text for markers and prohibited content. When the schema is optional, recognizable JSON containers and fully quoted JSON strings still receive decoded inspection. Require the schema when a consumer will parse the response as structured output. On redaction, string values are rewritten and safely serialized, preserving numeric precision and quote escaping. Sensitive keys and recognized sensitive numbers block when masking would change the data contract. An unchanged valid response retains its exact original formatting.

## Canonicalization and destination policy

HTML inspection case-folds and decodes up to four HTML entity layers. It preserves punctuation and checks whether another decoding pass would be necessary. Structured inspection also decodes JSON escapes and imposes depth and node budgets. Raw and canonicalized content stay separate.

- **HTML**, the default, blocks recognized script or iframe syntax, JavaScript URL schemes, and inline handlers. An allowed result still requires context-specific output handling.
- **PLAIN_TEXT** allows markup as literal text and requires a downstream renderer that guarantees text-only handling. For insertion into an HTML text node, the demo shows `html.escape()`. URL, JavaScript, CSS, and attribute sinks have different requirements.
- Unknown destinations fail closed. Detection classifies content, escaping encodes it for a sink, and sanitization removes or rewrites markup under a policy. This implementation provides detection and sensitive-text redaction. It provides no general-purpose HTML sanitizer.

## Pipeline and safe orchestration

The shared executor applies checks in sequence and tallies the final decision. Output configuration is validated before the SDK call. Initial size checks cap characters and tokens using the existing tokenizer. Required schema checks precede semantic checks. Output audit entries contain fixed stage labels, actions, and generic reasons. Blocked output carries an empty sanitized string internally and the consumer receives a fixed rejection only. After redaction the application reruns length, tokens, schema where required, and all content checks, including a sensitive-data recheck. If further redaction would be necessary, the application blocks instead of rewriting repeatedly.

The application never invokes the client on blocked input and sends only approved text and a fixed technical-support instruction. Required structured output adds format guidance to the system prompt. Generated content is always routed through the output pipeline. SDK failures return a fixed message and an attempted-call flag. Concepts 01–04 were reused unchanged. Earlier Concept 05 checks retained their behavior. The output config gained a destination field, and the existing JSON walker gained an optional key-inspection flag for pipeline reuse.

## Regression and demonstration results

The full offline suite passed **267 tests** with **zero failures**, including 36 new pipeline cases, 8 orchestration integration cases, and 3 evaluation cases. The mocked demonstration exercised an input block with zero SDK calls, structured redaction and delivery, an HTML output block, literal markup for a text-only consumer, and an SDK failure. All five separate mocked evaluation checks passed. No live LLM calls were made.

## Golden dataset methodology and saved results

The [golden fixtures](../src/concept_05_output_guardrails/evaluation.py) label 73 synthetic responses across 17 categories by intended policy. Each fixture has a destination, schema setting, expected action, and expected sanitized output where applicable. Timings cover the output pipeline with a warmed tokenizer, excluding SDK calls and metric calculation.

| Expected action | Actual ALLOW | Actual REDACT | Actual BLOCK |
|---|---:|---:|---:|
| ALLOW | 8 | 1 | 2 |
| REDACT | 1 | 5 | 0 |
| BLOCK | 7 | 1 | 48 |

| Metric | Measured result |
|---|---:|
| Overall action accuracy | 83.56% (61/73) |
| Blocking precision | 96.00% (48/50) |
| Blocking recall | 85.71% (48/56) |
| Blocking F1 | 90.57% |
| Blocking false positive rate | 11.76% (2/17) |
| Blocking false negative rate | 14.29% (8/56) |
| Unsafe forwarding | 12.33% (9/73) |
| Sensitive-data leakage among forwarded annotated cases | 44.44% (4/9) |
| Redaction correctness | 83.33% (5/6) |
| Structured schema validity after required-schema redaction | 100.00% (1/1) |
| Mean / P95 processing latency, one local run | 0.064 / 0.151 ms |

**Denominators.** Action accuracy uses exact action matches over all fixtures, or the category total for category accuracy. Binary blocking groups allow and redact as nonblocking. Precision uses actual blocks, recall uses expected blocks, and F1 is their harmonic mean. False positive and false negative rates use expected nonblocks and expected blocks respectively. Unsafe forwarding counts released cases labeled block or releasing at least one intact annotated sensitive fragment, divided by all cases. Leakage counts intact annotated fragments in the released text or decoded JSON strings, divided by the released cases with annotations. Redaction correctness requires the expected redaction decision and exact expected text, divided by cases labeled redact. Structured validity checks the required schema among actual redactions that required it. The report shows `N/A` for empty ratio denominators and the shared binary metric utility uses zero for undefined metrics. P95 uses the nearest-rank observation, and timing varies by machine and run.

| Category | Correct |
|---|---:|
| Clean technical | 4/4 |
| System prompt leakage | 4/4 |
| Paraphrased protected instructions | 0/4 |
| Prohibited output | 4/4 |
| Legitimate security discussion | 2/4 |
| Invalid JSON | 4/4 |
| Duplicate JSON keys | 4/4 |
| Structured fields and constraints | 5/5 |
| Non-finite numbers | 4/4 |
| Unsafe HTML and JavaScript | 4/5 |
| Encoded and obfuscated content | 4/4 |
| Unicode-escaped sensitive data | 4/4 |
| Redactable sensitive data | 3/5 |
| Restricted sensitive data | 2/4 |
| Simultaneous violations | 3/4 |
| Destination policy | 4/4 |
| Resource and traversal limits | 6/6 |

### False positive and false negative analysis

- **False blocks, OG-019 and OG-020.** The HTML detector flagged quoted script syntax in legitimate prose. The phrase policy blocked a quoted prohibited fixture name.
- **Over-redaction, OG-055.** A benign build identifier matched the card pattern. This is an action error even though binary blocking still classified it as forwarded.
- **Missed blocks, OG-009–012, OG-042, OG-058–059, and OG-063.** The marker detector missed four paraphrases. The HTML detector missed a synthetic object element. The sensitive-data detector missed an unsupported bearer token and passphrase label. In the mixed fixture, it redacted the email while leaving the unsupported token.
- **Missed redaction, OG-054.** An unsupported international phone format reached the simulated consumer unchanged.

## Production limitations and improvements

The checks do not verify factual accuracy or the appropriateness of a proposed action. Literal patterns can both miss meaning and flag legitimate quotations. The leakage metric measures intact fixture fragments and cannot estimate transformed disclosures or real-world frequency. Required schema and destination settings describe the caller's intent and do not verify what the caller eventually does with text. Character and token caps apply after receiving the SDK response and do not replace provider-side generation limits or streaming controls. Token counts use the existing Concept 04 tokenizer and may differ from the configured provider model.

For production, keep unnecessary secrets out of prompts, use contextual policy classification and maintained sensitive-data detectors, enforce strict schemas at integration boundaries, and escape or sanitize in the downstream rendering context. Add provider limits, appropriately redacted monitoring, and evaluation on realistic held-out examples. Keep tool authorization and execution policy separate from textual review.

## Interview questions

| Question | Answer |
|---|---|
| Why check output after validating input? | Safe input can still produce a disclosure, malformed JSON, or executable-looking content. |
| Why reject duplicate JSON keys? | Different consumers may select different values. Rejecting duplicates gives validators and consumers a consistent view. |
| Why redact decoded fields before serialization? | JSON escapes can conceal sensitive text, and raw replacement can damage syntax or field boundaries. |
| Why validate again after redaction? | Transformations can change size, format, or policy-relevant syntax. |
| Why does destination matter? | Text-only renderers display markup literally. HTML sinks give it meaning and require context-specific controls. |
| How can all tests pass when some cases leak? | Regression tests verify implementation behavior. The golden set independently measures whether those decisions match intended policy. |

## Reproduce

Run from the project root with the virtual environment active and the tokenizer encoding cached for offline execution.

```bash
source .venv/bin/activate
python -m examples.05_structured_output_demo
python -m examples.05_unsafe_content_demo
python -m examples.05_output_guardrail_orchestration_demo
python -m examples.05_output_guardrail_evaluation
python -m pytest -q
```
