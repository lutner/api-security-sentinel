"""Validate the model's advisory classification and reject ambiguous JSON."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from benchmark.evaluator import Scenario

from .client import InvalidResponse, OllamaClient, parse_json
from .prompts import messages_for


class AdvisoryClassification(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    classification: Literal["secure", "vulnerable", "inconclusive"]
    category: Literal[
        "authentication", "jwt_validation", "authorization", "input_validation", "information_disclosure",
    ]
    explanation: Annotated[str, Field(min_length=1, max_length=600)]
    confidence: Annotated[float, Field(ge=0, le=1)]

    @field_validator("explanation")
    @classmethod
    def validate_explanation(cls, value: str) -> str:
        if not value.strip() or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise ValueError("explanation must contain valid text")
        return value


def classify(client: OllamaClient, scenario: Scenario) -> AdvisoryClassification:
    messages = messages_for(scenario.category, scenario.check, scenario.context, scenario.observation)
    output = parse_json(client.complete(messages, AdvisoryClassification.model_json_schema()))
    try:
        result = AdvisoryClassification.model_validate(output)
    except ValidationError as error:
        raise InvalidResponse("schema_validation") from error
    if result.category != scenario.category:
        raise InvalidResponse("category_mismatch")
    return result
