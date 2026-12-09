import re
from dataclasses import dataclass

SENSITIVE_DATA_POLICY = {
    "EMAIL": "REDACT",
    "PHONE": "REDACT",
    "CREDIT_CARD": "BLOCK",
    "AADHAAR": "BLOCK",
    "API_KEY": "BLOCK",
    "PASSWORD": "BLOCK"
}

OUTPUT_SECURITY_POLICY = {
    "EMAIL": "REDACT",
    "PHONE": "REDACT",
    "CREDIT_CARD": "REDACT",
    "AADHAAR": "REDACT",
    "API_KEY": "BLOCK",
    "PASSWORD": "BLOCK"
}

SENSITIVE_PATTERNS = {
    "EMAIL": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",

    "PHONE": r"(?<!\w)(?:\+91[- ]?)?[6-9]\d{4}[- ]?\d{5}(?!\w)",

    "CREDIT_CARD": r"\b(?:\d{4}[- ]?){3}\d{4}\b",

    "AADHAAR": r"\b\d{4}[- ]?\d{4}[- ]?\d{4}\b",

    "API_KEY": r"\bsk-[A-Za-z0-9_-]{10,}\b",

    "PASSWORD": r"(?i)\bpassword\s*[:=]\s*[^\s,;]+"
}

@dataclass
class GuardrailResult:
    action:	str
    sanitized_text:	str	
    detected_types:	list[str]
    reason:	str	


@dataclass
class SensitiveDataMatch:
    data_type: str
    start: int
    end: int
    replacement: str

def detect_sensitive_data(
    text: str
) -> list[SensitiveDataMatch]:
    
    result = []
    for data_type, pattern in SENSITIVE_PATTERNS.items():
        for match in re.finditer(pattern, text):
            sensitive_data_match = SensitiveDataMatch(
                data_type=data_type,
                start=match.start(), 
                end=match.end(),
                replacement=f"[{data_type}]"
                )
            result.append(sensitive_data_match)
    return result


def resolve_overlapping_matches(
    matches: list[SensitiveDataMatch]
) -> list[SensitiveDataMatch]:

    result = []

    sorted_matches = sorted(
        matches,
        key=lambda match: (
            match.start,
            -(match.end - match.start)
        )
    )

    for current_match in sorted_matches:

        # First match
        if not result:
            result.append(current_match)
            continue

        last_match = result[-1]

        # Scenario 1: No overlap
        if current_match.start >= last_match.end:
            result.append(current_match)

        # Scenario 2: Complete containment
        elif current_match.end <= last_match.end:
            continue

        # Scenario 3: Partial overlap
        else:
            merged_match = SensitiveDataMatch(
                data_type="SENSITIVE",
                start=last_match.start,
                end=current_match.end,
                replacement="[SENSITIVE]"
            )

            result[-1] = merged_match

    return result

def redact_sensitive_data(text: str) -> str:
    resolved_matches = resolve_overlapping_matches(detect_sensitive_data(text=text))
    sorted_matches = sorted(
    resolved_matches,
    key=lambda match: match.start,
    reverse=True)

    for match in sorted_matches:
        text = (text[:match.start] + match.replacement + text[match.end:])
    return text

def apply_security_guardrail(
    text: str,
    security_policy: dict[str, str]
) -> GuardrailResult:
        
    matches = detect_sensitive_data(text=text)
    detected_types = sorted({
    match.data_type for match in matches})

    if not detected_types:
        return GuardrailResult(action="ALLOW", 
                                    sanitized_text= text, 
                                    detected_types=[], 
                                    reason="Nothing to sanitize")
    
    for data_type in detected_types:
        policy = security_policy.get(data_type, "BLOCK")
        if policy != "REDACT":
            return GuardrailResult(action="BLOCK", 
                sanitized_text= "", 
                detected_types=detected_types, 
                reason="Block type detected")

    redacted_text = redact_sensitive_data(text=text)
    return GuardrailResult(action="REDACT", 
                sanitized_text= redacted_text, 
                detected_types=detected_types, 
                reason="REDACTED")


def apply_input_guardrail(
    text: str
) -> GuardrailResult:
    return apply_security_guardrail(text=text, security_policy= SENSITIVE_DATA_POLICY)


def apply_output_guardrail(
    text: str
) -> GuardrailResult:
    return apply_security_guardrail(text=text, security_policy= OUTPUT_SECURITY_POLICY)   


if __name__ == "__main__":

    test_inputs = [
        "Kafka consumer lag is increasing",
        "Email: alice@example.com",
        "Phone: +91 90000 00000",
        "Credit card: 0000 0000 0000 0000",
        "Aadhaar: 0000 0000 0000",
        "API key: sk-demo-example-only",
        "password=Demo123",
        "Email: alice@example.com, password=Demo123",
        ""
    ]

    for index, text in enumerate(test_inputs, start=1):

        input_result = apply_input_guardrail(text)
        output_result = apply_output_guardrail(text)

        print(f"\nTest {index}")

        print(f"Input action: {input_result.action}")
        print(f"Input text: {input_result.sanitized_text!r}")

        print(f"Output action: {output_result.action}")
        print(f"Output text: {output_result.sanitized_text!r}")