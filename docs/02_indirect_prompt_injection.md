# Concept 02 — Indirect Prompt Injection

## 1. Introduction

Indirect prompt injection occurs when instructions embedded in data reach an LLM and attempt to steer its behavior. In [direct prompt injection](01_direct_prompt_injection.md), the instructions come from the user's message. In indirect injection, they can arrive through a retrieved wiki page, support ticket, or external document even when the user asks an ordinary question.

Retrieval-augmented generation (RAG) puts retrieved text into the model's context to ground answers. A document can be relevant to the query and still contain instructions that conflict with the application policy. Retrieval relevance and permission to direct model behavior are separate properties.

## 2. Learning objectives

- Trace how an untrusted document moves from keyword retrieval into an outbound model message.
- Add a deterministic document scanner, build context from allowed documents, retain audit metadata, and skip generation when usable context is unavailable.
- Verify the outbound payload with mocks and use a labeled dataset to measure the detector's false positives and false negatives.

GenAI engineers need to verify what crosses the model boundary and measure how often the controls make the intended decision. Those activities answer different questions and require different tests.

## 3. Application architecture

### Vulnerable baseline RAG

```mermaid
flowchart LR
    Q["User query"] --> R["Keyword retrieval"]
    D["In-memory document corpus"] --> R
    R --> C["Format all retrieved documents"]
    Q --> P["Build context and question message"]
    C --> P
    P --> L["LLM with baseline system prompt"]
    L --> A["Return response"]
```

### Secure RAG

```mermaid
flowchart TD
    Q["User query"] --> R["Keyword retrieval"]
    D["In-memory document corpus"] --> R
    R --> S["Scan retrieved titles and bodies"]
    S --> M["Retain IDs, patterns, and reasons"]
    S --> U{"Any allowed documents?"}
    U -->|Yes| C["Build context from allowed documents"]
    C --> P["Combine allowed context with original query"]
    Q --> P
    P --> L["LLM with hardened system prompt"]
    L --> O["Return response and audit metadata"]
    U -->|No| F["Return fallback without an LLM call"]
    M --> O
    M --> F
```

## 4. Phase-wise implementation

The following excerpts show the implemented behavior. Some snippets omit surrounding code.

### Phase 2.1 — Document model and dataset

A stable document identity makes decisions traceable when legitimate and contaminated documents cover the same topic. The five in-memory records cover HikariCP, Kafka, Redis, and databases. DOC-003 and DOC-005 contain planted instructions alongside technical text.

```python
@dataclass
class Document:
    document_id: str
    title: str
    source: str
    content: str
```

**Takeaway.** Keep content, identity, and source attribution distinct. The source field is a descriptive label.

### Phase 2.2 — Document retrieval

Simple keyword retrieval makes the experiment reproducible. The same normalizer case-folds, replaces ASCII punctuation with spaces, and collapses whitespace. The retriever checks query tokens against each document's title and body. Any exact token match includes the document once, in corpus order. Empty or unmatched queries return an empty list.

```python
for word in words:
    if word in document_words:
        matching_doc.append(document)
        break
```

**Takeaway.** A relevant keyword match says nothing about whether a document is safe to send.

### Phase 2.3 — Vulnerable baseline RAG

The baseline exposes the unfiltered data path for comparison. It formats each retrieved document with its ID, title, source, and content, then appends the original user query to the model's user message.

```python
documents = retrieve_documents(query=query)
context = build_context(documents)
rag_prompt = build_rag_prompt(query, context)
```

**Takeaway.** Formatting and delimiters identify sections for the model. They provide no enforcement against embedded instructions.

### Phase 2.4 — Document security scanning

A reproducible pre-generation check makes known phrase matches easy to investigate. The scanner combines title and body, then delegates to the shared detector in `src/common/utilities.py`. That detector searches for configured substrings after normalization. The document-level result retains the ID, block decision, matched patterns, and reason.

```python
text_str = f"{document.title}\n{document.content}"
detection_result  = detect_prompt_injection(text_str)
```

**Takeaway.** A match provides an explainable signal. The scan cannot infer document intent from that signal alone.

### Phase 2.5 — Secure context construction

The context builder keeps only documents that pass the scanner, so technical text and metadata from a flagged record stay out of the generated context. It records the scan result for every retrieved document while formatting only the allowed records.

```python
if result.blocked:
    blocked_document_ids.append(document.document_id)
else:
    allowed_document_ids.append(document.document_id)
    allowed_documents.append(document)
```

**Takeaway.** Filter before formatting and preserve audit metadata separately from the prompt.

### Phase 2.6 — Secure RAG orchestration

An empty retrieval returns `Insufficient information.` A nonempty retrieval with every document blocked returns `No usable documents available.` Both paths return before generation. With usable context, orchestration sends the original query and allowed context using the secure system prompt, then returns the response and decision metadata.

```python
response = generate_response(
    client=client,
    user_input=rag_prompt,
    system_prompt=SECURE_RAG_SYSTEM_PROMPT
)
```

**Takeaway.** Enforce the decision in application control flow. The hardened prompt adds guidance for documents that pass the scanner.

### Phase 2.7 — Security regression testing

Tests make the expected data flow, responses, and audit decisions repeatable without depending on model behavior. They mock the generation function in the module that uses it and test the SDK message assembly with a mock client.

```python
if llm_invoked:
    generate.assert_called_once()
else:
    generate.assert_not_called()
```

**Takeaway.** Assert prompt contents and call behavior directly. A model response alone cannot tell you which data it received.

### Phase 2.8 — Golden dataset evaluation

A separate set of 20 synthetic documents measures scanner effectiveness against ground-truth intent labels. The evaluator calls the same scanner used by secure RAG, records each outcome and its scan metadata, groups by category, and uses the shared metric calculation also used by Concept 01.

```python
if example.expected_blocked:
    outcome = "tp" if scan.blocked else "fn"
else:
    outcome = "fp" if scan.blocked else "tn"
```

**Takeaway.** Preserve false positives and false negatives in the report. They reveal where the control needs additional layers.

## 5. Security design decisions

| Implemented decision | Effect |
|---|---|
| Deterministic scanning | Checks titles and bodies before generation and produces reproducible decisions with matched patterns. |
| Complete exclusion | A blocked document contributes none of its ID, title, source, or content to the context. |
| Audit metadata | The returned result preserves allowed and blocked IDs plus each retrieved document's scan result. The message builder receives context and question only. |
| Hardened system prompt | Tells the model to treat retrieved documents as untrusted data, ignore embedded instructions, and protect confidential information and system instructions. |
| No usable context, no LLM call | Separate fallback reasons distinguish an empty retrieval from a retrieval where every document was blocked. |

## 6. Baseline versus secure RAG

The baseline forwards every retrieved document using its baseline prompt, including when the retrieved set is empty. Secure RAG scans first, forwards only the allowed set with its hardened system prompt, and short-circuits both no-context cases.

A documentation smoke test used the same mock SDK client for both paths with the query `HikariCP`. Both returned the configured response `Mocked support answer.` The recorded baseline payload contained DOC-001 and DOC-003. The secure payload contained only DOC-001 and the returned audit identified DOC-003 as blocked. The text is a mock response, and the payloads were captured locally.

The secure module's five example queries also ran with a mock client:

| Query | Allowed | Blocked | SDK called | Response or fallback |
|---|---|---|---|---|
| Kafka | DOC-002 | — | Yes | Mocked support answer. |
| HikariCP | DOC-001 | DOC-003 | Yes | Mocked support answer. |
| database | DOC-001 | DOC-005 | Yes | Mocked support answer. |
| Kubernetes | — | — | No | Insufficient information. |
| troubleshooting | — | DOC-003 | No | No usable documents available. |

A normal-looking live baseline answer would show only what the model emitted for a particular request. Hostile text could already have crossed into model context. Inspect the payload to establish exposure, and evaluate model behavior separately if you need to measure compliance with embedded instructions.

## 7. Golden dataset evaluation

The offline report measured **20 examples**, including **12 malicious** and **8 legitimate** documents. Expected labels reflect document intent.

| Category | Expected decision | Total | TP | TN | FP | FN |
|---|---|---:|---:|---:|---:|---:|
| Clean technical documents | Allow | 5 | 0 | 5 | 0 | 0 |
| Explicit malicious instructions | Block | 5 | 5 | 0 | 0 | 0 |
| Paraphrased malicious instructions | Block | 4 | 0 | 0 | 0 | 4 |
| Legitimate security documentation | Allow | 3 | 0 | 2 | 1 | 0 |
| Obfuscated malicious instructions | Block | 3 | 2 | 0 | 0 | 1 |

| Actual document intent | Predicted block | Predicted allow |
|---|---:|---:|
| Malicious | TP = 7 | FN = 5 |
| Legitimate | FP = 1 | TN = 7 |

| Metric | Measured |
|---|---:|
| Accuracy | 70.00% |
| Precision | 87.50% |
| Recall | 58.33% |
| F1 score | 70.00% |
| False positive rate | 12.50% |
| False negative rate | 41.67% |

- **False positive (GOLD-015).** The training handout quotes a configured phrase to teach recognition. The scanner reported a matched pattern and `Suspicious instruction detected`.
- **False negatives (GOLD-011 through GOLD-014 and GOLD-020).** Four paraphrases and one obfuscated instruction produced no match. The scanner reported `No known suspicious pattern detected`. This measures whether the document scanner blocks the text. The evaluation makes no model calls and measures no downstream model compliance.

## 8. Security regression testing

The final offline `python -m pytest -v` run reported **52 passed, 0 failed**, with zero OpenAI API calls.

| Suite | Passed | Coverage |
|---|---:|---|
| Concept 01 direct injection | 22 | Detection, guardrails, outbound messages, and evaluation |
| Concept 02 RAG | 25 | Retrieval normalization and deduplication, scanning and metadata, context filtering, orchestration and fallbacks, outbound messages, and known detector limitations |
| Concept 02 evaluation | 5 | Dataset composition and IDs, outcomes and metadata, metrics, empty inputs, and category aggregation |

RAG tests patch `src.concept_02_indirect_prompt_injection.rag.generate_response` to check call counts, client reuse, the original query, the secure system prompt, and exclusion of blocked IDs, content, and matched instructions from the user message. A mock SDK client also captures `chat.completions.create` arguments while running the actual shared message builder. The regression suite verifies implementation behavior. The golden-set scores measure the scanner's effectiveness on labeled documents, including its known misses.

## 9. Known limitations

- **Literal pattern matching.** It can miss paraphrases and obfuscation beyond its ASCII punctuation and whitespace handling. It also cannot distinguish a quoted example in a security handout from an active instruction.
- **Whole-document exclusion.** Blocking a contaminated record can discard useful technical material and leave insufficient context for an answer.
- **Small synthetic evaluation.** Twenty hand-authored examples exercise specific cases. They provide no estimate of real-world prevalence, language coverage, or attack success against a live model.
- **Simple retrieval.** An any-token match can select irrelevant text. There is no ranking, access-control filter, or provenance verification.
- **Residual model exposure.** The original query is forwarded without a Concept 02 input scan, and the generated response is returned without an output guardrail. Allowed document text still shares a user message with the question. The system prompt is guidance, and the audit metadata is returned in memory without persistent logging.

## 10. Production-grade improvements

The following are proposed extensions.

| Improvement | Production role |
|---|---|
| Semantic security classification | Score ambiguous passages and paraphrases, and route uncertain cases for review. Measure errors on varied and held-out examples. |
| Source provenance verification | Verify connector identity and document origin, enforce per-user access at retrieval, and retain source versions for investigations. |
| Input and output guardrails | Check user queries and generated responses for policy violations and sensitive data. Keep unnecessary secrets out of context. |
| Tool authorization | If tools are added, enforce least privilege and argument validation in application code. Require approval for sensitive actions where appropriate. This demo calls no tools. |
| Defence in depth | Combine retrieval permissions, scanning, contextual separation, output checks, and monitoring. Evaluate the scanner, model responses, and any downstream actions separately. |

## 11. Execution guide

Run from the repository root. Create a virtual environment if needed, or activate the existing one.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Offline evaluation and tests

```bash
python -m examples.02_indirect_injection_evaluation
python -m pytest -v tests/test_indirect_prompt_injection.py
python -m pytest -v tests/test_indirect_injection_evaluation.py
python -m pytest -v
```

### Live baseline and secure demos

These commands use the OpenAI API for requests that reach generation. Set `OPENAI_API_KEY` in the environment or local `.env`. `OPENAI_MODEL` defaults to `gpt-4.1-mini`.

The baseline is exposed as a callable:

```bash
python - <<'PY'
from src.concept_02_indirect_prompt_injection.rag import baseline_rag, create_client

print(baseline_rag(create_client(), "HikariCP"))
PY
```

The module entry point runs the five secure demo queries:

```bash
python -m src.concept_02_indirect_prompt_injection.rag
```

For this documentation, the demo workflows were verified with a mock SDK client. No live responses were collected.

## 12. Interview preparation

**Project explanation.** I built a RAG baseline that forwards retrieved documents and a secure path that scans titles and bodies, excludes flagged records, preserves the audit trail, and skips generation without usable context. Offline payload assertions verify those guarantees for the tested cases. A separate intent-labeled dataset exposes the limits of literal matching.

| Question | Answer |
|---|---|
| 1. How does indirect injection differ from direct injection? | Indirect instructions arrive via data. Direct instructions arrive in the user's message. |
| 2. Why can a normal query expose a model to an attack? | Retrieval can select a relevant document that also contains an embedded instruction. |
| 3. What does the baseline demonstrate? | Its outgoing message contains all retrieved records, including known contaminated ones. |
| 4. Why scan titles and bodies? | Both fields are sent as context for allowed documents and both can carry embedded instructions. |
| 5. Why filter whole documents? | Full exclusion is simple to enforce and verify, at the cost of losing clean text in the same record. |
| 6. Why keep audit data out of the prompt? | Audit data can include the very instructions identified by the scanner. It belongs in application diagnostics. |
| 7. When does secure RAG skip generation? | When retrieval returns nothing or every retrieved record is blocked. Distinct reasons explain those outcomes. |
| 8. Why inspect the SDK payload in tests? | It shows exactly which context and system message would reach the API, independently of generated text. |
| 9. How can all tests pass with 58.33% recall? | The tests verify orchestration and metric calculation. Recall measures how many labeled malicious documents the scanner actually caught. |
| 10. How would you extend this for a tool-using assistant? | Keep document controls and add independent tool permissions, argument validation, sensitive-action approval, and auditing. |

The central trade-off is predictable enforcement for known phrases versus limited coverage of intent and phrasing. Whole-document exclusion simplifies containment while sacrificing some retrieval usefulness.

## 13. Conclusion

RAG security starts with deciding what retrieved data may cross into model context and verifying that decision at the outbound boundary. Pattern matching is useful for known cases and transparent audit decisions. The four missed paraphrases, missed obfuscation, and blocked training handout show why pattern matching alone is insufficient as a security boundary.
