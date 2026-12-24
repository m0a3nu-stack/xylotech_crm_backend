import uuid

import pytest

from app.core.exceptions import AuthenticationError, ValidationAppError
from app.core.logging import _redact_sensitive
from app.core.schema_validator import (
    validate_attributes_against_schema,
    validate_json_schema_definition,
)
from app.core.security import (
    create_access_token,
    decode_access_token,
    decrypt_secret,
    encrypt_secret,
    generate_access_id,
    generate_refresh_token,
    hash_password,
    parse_refresh_token_tenant_id,
    verify_password,
)


def test_argon2id_password_hashing() -> None:
    hashed = hash_password("SuperSecure#Pass123")
    assert hashed != "SuperSecure#Pass123"
    assert verify_password("SuperSecure#Pass123", hashed) is True
    assert verify_password("WrongPassword", hashed) is False


def test_jwt_audience_isolation() -> None:
    user_id = uuid.uuid4()
    tenant_id = uuid.uuid4()
    tenant_token = create_access_token(
        subject_id=user_id,
        audience="tenant",
        tenant_id=tenant_id,
    )

    decoded = decode_access_token(tenant_token, expected_audience="tenant")
    assert decoded["sub"] == str(user_id)
    assert decoded["tid"] == str(tenant_id)

    # Tenant JWT MUST be rejected by Super Admin audience check
    with pytest.raises(AuthenticationError):
        decode_access_token(tenant_token, expected_audience="super_admin")


def test_refresh_token_tenant_prefix() -> None:
    tid = uuid.uuid4()
    raw, digest = generate_refresh_token(tid)
    assert digest != raw
    assert parse_refresh_token_tenant_id(raw) == tid

    with pytest.raises(AuthenticationError):
        parse_refresh_token_tenant_id("malformed-token")


def test_field_encryption_roundtrip() -> None:
    secret = "whsec_live_1234567890"
    encrypted = encrypt_secret(secret)
    assert encrypted != secret
    assert decrypt_secret(encrypted) == secret


def test_access_id_generation_format() -> None:
    access_id = generate_access_id("PHM")
    parts = access_id.split("-")
    assert len(parts) == 3
    assert parts[0] == "PHM"
    assert len(parts[1]) == 4
    assert len(parts[2]) == 4


def test_dynamic_json_schema_validation() -> None:
    pharmacy_item_schema = {
        "type": "object",
        "properties": {
            "salt_composition": {"type": "string"},
            "requires_rx": {"type": "boolean"},
        },
        "required": ["salt_composition", "requires_rx"],
        "additionalProperties": False,
    }
    validate_json_schema_definition(pharmacy_item_schema)

    validate_attributes_against_schema(
        {"salt_composition": "Paracetamol 500mg", "requires_rx": False},
        pharmacy_item_schema,
    )

    with pytest.raises(ValidationAppError):
        validate_attributes_against_schema(
            {"salt_composition": "Paracetamol 500mg"},  # missing requires_rx
            pharmacy_item_schema,
        )


def test_log_redaction() -> None:
    event = {
        "event": "user_login",
        "email": "admin@org.com",
        "password": "secret-password",
        "authorization": "Bearer xyz",
        "refresh_token": "tok123",
    }
    redacted = _redact_sensitive(None, "info", event)
    assert redacted["email"] == "admin@org.com"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["authorization"] == "[REDACTED]"
    assert redacted["refresh_token"] == "[REDACTED]"
