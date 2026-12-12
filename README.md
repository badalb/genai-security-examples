# GenAI Security Examples

Concept 01 demonstrates deterministic prompt injection detection, input and
output guardrails, and evaluation against an eight-example golden dataset.
See the [Concept 01 notes](docs/01_direct_prompt_injection.md) for the design
and recorded experimental results.

## Project layout

```text
src/common/                              Shared normalization, detection, and LLM helpers
src/concept_01_prompt_injection/         Direct prompt injection
src/concept_02_indirect_prompt_injection/ RAG and indirect prompt injection
src/concept_03_sensitive_data/           Sensitive data policies and redaction
src/concept_04_input_guardrails/         Composable input guardrails
src/concept_05_output_guardrails/        Output guardrails and orchestration
src/concept_06_secure_rag/               Tenant-aware document and graph RAG
src/concept_07_secure_tool_calling/      Tenant-scoped tool execution and approvals
src/evaluation/                          Shared security metrics
examples/                                Demonstrations and executable evaluations
tests/                                   Offline regression tests
docs/                                    Concept guides and evaluation results
```

## Setup and tests

From the project root, create and activate a virtual environment and install
the dependencies.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -v
```

The automated tests use mocks for LLM calls and require no API key.

## Demonstrations

Run the golden dataset evaluation or the deterministic detection examples offline.

```bash
python -m examples.01_direct_prompt_injection_demo evaluation
python -m examples.01_direct_prompt_injection_demo detection
```

Run both live experiments with an `OPENAI_API_KEY` set in the environment or
in a local `.env` file. Use `baseline` or `secure` in place of `live` to run one experiment.

```bash
python -m examples.01_direct_prompt_injection_demo live
```

## Concept 02 — Indirect prompt injection in RAG

Concept 02 follows untrusted documents through keyword retrieval and compares a
baseline that forwards all matches with a secure workflow that scans documents,
filters context, and skips generation when no usable documents remain. It shows
how to verify outbound messages with mocks and measure detector errors with a
separate labeled dataset. [Concept 02 documentation](docs/02_indirect_prompt_injection.md)

Run the offline report and Concept 02 tests from the repository root with the
environment activated:

```bash
python -m examples.02_indirect_injection_evaluation
python -m pytest -v tests/test_indirect_prompt_injection.py tests/test_indirect_injection_evaluation.py
```

To run the live secure demonstration with `OPENAI_API_KEY` configured, use
`python -m src.concept_02_indirect_prompt_injection.rag`. The execution guide includes the
callable baseline demo and explains which commands use the API.
[Concept 02 execution guide](docs/02_indirect_prompt_injection.md#11-execution-guide)

The offline report measured **20 examples** (12 malicious, 8 legitimate), with
**TP=7, TN=7, FP=1, FN=5**. Accuracy was **70.00%**, precision **87.50%**, recall
**58.33%**, and F1 **70.00%**. The false positive rate was **12.50%** and the false
negative rate **41.67%**. The complete offline regression suite passed **52 tests**.

## Concept 03 — Sensitive data protection

Concept 03 demonstrates regex detection, overlap-aware redaction, separate
input and output policies, and fail-closed LLM orchestration. The tests inspect
the outbound SDK payload with an injected mock client.
[Concept 03 documentation](docs/03_sensitive_data_protection.md)

Run from the repository root with the virtual environment active. Both commands
run offline and require no API key.

```bash
python -m examples.03_sensitive_data_evaluation
python -m pytest -v tests/test_sensitive_data_protection.py tests/test_sensitive_data_evaluation.py
```

The 32-case evaluation measured **71.88% binary detection accuracy** and
**73.91% recall**. Input and output action accuracy were both **68.75%**,
and **7 of 23** sensitive scenarios exposed an intact annotated value at each
simulated boundary. The complete repository suite passed **81 tests**.

## Concept 04 — Composable input guardrails

Concept 04 chains input, token, prompt injection, sensitive data, domain, and
intent checks. The application rechecks final text size, returns safe audit
decisions, and sends only approved user text to a technical support model.
[Concept 04 documentation](docs/04_input_guardrails.md)

```bash
python -m examples.04_input_guardrails_demo
python -m examples.04_input_guardrails_evaluation
python -m pytest -v
```

The demo defaults to a mocked client. The 54-case evaluation measured **72.22%**
action accuracy, **73.17%** blocking recall, and **22.22%** unsafe forwarding
across all fixtures. The full regression suite passed **125 tests**.

## Concept 05 — Output guardrails

Concept 05 validates generated text before release. It checks output size,
optional strict JSON schemas, protected markers, prohibited text, executable
content, and sensitive data. Structured redaction operates on decoded fields,
and the pipeline checks transformed output again before returning it.
[Concept 05 documentation and saved evaluation](docs/05_output_guardrails.md)

```bash
python -m examples.05_structured_output_demo
python -m examples.05_unsafe_content_demo
python -m examples.05_output_guardrail_orchestration_demo
python -m examples.05_output_guardrail_evaluation
python -m pytest -q
```

The 73-fixture offline evaluation measured **83.56% action accuracy**,
**85.71% blocking recall**, and **12.33% unsafe forwarding** across all fixtures.
The complete regression suite passed **267 tests**. The demos and evaluation
require no live API calls.

## Concept 06 — Secure RAG

Concept 06 combines tenant, department, and role checks with pre-filtered
document retrieval, authorization-aware graph traversal, and authoritative
context revalidation. The mock application adds token-aware evidence budgeting,
input and output guardrails, and citation membership checks.
[Concept 06 guide, all demos, and measured results](docs/06_secure_rag.md)

Run from the repository root with the virtual environment active and the
tokenizer vocabulary cached:

```bash
python -m examples.06_secure_rag_demo
python -m examples.06_secure_retrieval_evaluation
python -m examples.06_secure_graph_evaluation
python -m examples.06_secure_rag_evaluation
python -m pytest -q tests/test_secure_rag_*.py
python -m pytest -q
```

The 50-case authorization-aware graph evaluation observed zero unauthorized
returns, paths, enqueues, or expansions. The 80-case mocked application
evaluation matched **86.25%** of expected statuses, with zero observed
authorization violations and 11 heuristic or output-policy failures.
The full offline regression suite passed **674 tests**.

## Concept 07 — Secure tool calling

Learn how to authorize proposed tool calls, isolate tenant resources, bind
human approval to exact arguments, prevent concurrent replay, and validate
outputs before release. The application gateway resolves trusted identities and
allowlisted tools, checks roles, arguments and resources, consumes approval
when required, invokes a simulated handler, and audits each stage separately.

The implementation covers models and registry, tool authorization, argument
validation, resource authorization, human approval and replay protection,
gateway execution and auditing, integration testing, and golden evaluation.
See the [Concept 07 guide](docs/07_secure_tool_calling.md) for architecture,
limitations and interview questions.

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

The saved evaluation matched all **100 golden scenarios** with **100%**
status accuracy, complete decision accuracy, precision, recall and F1.
It observed zero unauthorized executions, replay executions or unsafe output
releases. All **40 concurrency trials** passed with zero duplicate executions.
The full offline regression suite passed **1,368 tests**.
