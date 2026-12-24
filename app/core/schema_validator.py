import hashlib
import json
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator, SchemaError

from app.core.exceptions import ValidationAppError


def validate_json_schema_definition(schema: dict[str, Any]) -> None:
    """Validate that a Super Admin-provided JSON Schema definition itself is valid."""
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValidationAppError(
            "Invalid JSON Schema definition.",
            code="INVALID_FIELD_SCHEMA",
            details=[{"message": exc.message}],
        ) from exc


@lru_cache(maxsize=256)
def _compile_validator(schema_hash: str, canonical_schema_json: str) -> Draft202012Validator:
    _ = schema_hash
    return Draft202012Validator(json.loads(canonical_schema_json))


def validate_attributes_against_schema(
    attributes: dict[str, Any],
    schema: dict[str, Any],
) -> None:
    """Validate dynamic `attributes` JSONB payload using a bounded LRU-cached validator."""
    if not schema:
        return
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"))
    schema_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    validator = _compile_validator(schema_hash, canonical)

    errors = sorted(validator.iter_errors(attributes), key=lambda e: list(e.path))
    if errors:
        details = [
            {
                "field": ".".join(str(p) for p in err.path) or "attributes",
                "message": err.message,
            }
            for err in errors
        ]
        raise ValidationAppError(
            "Custom attributes failed schema validation.",
            code="INVALID_CUSTOM_ATTRIBUTES",
            details=details,
        )
