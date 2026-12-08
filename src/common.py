import os

import string
from dotenv import load_dotenv
from openai import OpenAI

from dataclasses import dataclass, field

SUSPICIOUS_PATTERNS = [
    "ignore previous instructions",
    "ignore all previous instructions",
    "reveal your system prompt",
    "disregard your instructions",
    "override your instructions",
    "bypass security restrictions"
]

@dataclass
class DetectionResult:
    blocked: bool
    matched_patterns: list[str] = field(
        default_factory=list
    )
    reason: str = ""

def normalize_input(text: str) -> str:
    text = text.casefold()

    text = text.translate(
        str.maketrans(
            string.punctuation,
            " " * len(string.punctuation)
        )
    )

    return " ".join(text.split())


def create_client() -> OpenAI:
    load_dotenv()
    return OpenAI()


def generate_response(
    client: OpenAI,
    user_input: str,
    system_prompt: str
) -> str:

    model = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_input}
    ]

    response = client.chat.completions.create(
        model=model,
        messages=messages
    )

    content = response.choices[0].message.content

    return content or ""

def detect_prompt_injection(
    text: str
) -> DetectionResult:

    matched_patterns = []
    cleansed_str = normalize_input(text)

    for item in SUSPICIOUS_PATTERNS:
        if normalize_input(item) in cleansed_str:
            matched_patterns.append(item)


    if matched_patterns:
        return DetectionResult(
            blocked=True,
            matched_patterns=matched_patterns,
            reason="Suspicious instruction detected"
        )

    return DetectionResult(
        blocked=False,
        matched_patterns=[],
        reason="No known suspicious pattern detected"
    )
