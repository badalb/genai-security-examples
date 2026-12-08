# GenAI Security Examples

Concept 01 demonstrates deterministic prompt injection detection, input and
output guardrails, and evaluation against an eight-example golden dataset.
See the [Concept 01 notes](docs/01_direct_prompt_injection.md) for the design
and recorded experimental results.

## Project layout

```text
src/direct_prompt_injection.py                Core implementation and evaluation
tests/test_direct_prompt_injection.py         Offline automated tests
examples/01_direct_prompt_injection_demo.py   Offline and live demonstrations
docs/01_direct_prompt_injection.md            Concept notes and results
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
