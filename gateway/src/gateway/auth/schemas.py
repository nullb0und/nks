"""Bounded auth requests; secrets have masked repr and generic validation errors."""

import re
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator


class AuthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class EmailRequest(AuthRequest):
    email: EmailStr = Field(max_length=254)

    @field_validator("email")
    @classmethod
    def canonical_email(cls, value: str) -> str:
        # Product policy: a mailbox is case-insensitive, including its local part.
        return value.lower()


class PasswordRequest(EmailRequest):
    password: SecretStr = Field(min_length=1, max_length=128)


class RegisterRequest(PasswordRequest):
    invite_code: SecretStr = Field(default=SecretStr(""), max_length=256)


class LoginRequest(PasswordRequest):
    device_name: str | None = Field(default=None, min_length=1, max_length=100)


class TokenRequest(AuthRequest):
    token: SecretStr = Field(min_length=43, max_length=43)

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: SecretStr) -> SecretStr:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value.get_secret_value()):
            raise ValueError("Invalid token")
        return value


class RefreshRequest(AuthRequest):
    refresh_token: SecretStr = Field(min_length=43, max_length=43)

    @field_validator("refresh_token")
    @classmethod
    def validate_token(cls, value: SecretStr) -> SecretStr:
        return TokenRequest.validate_token(value)


class ResetConfirmRequest(TokenRequest):
    password: SecretStr = Field(min_length=12, max_length=128)


class TokenPair(BaseModel):
    access_token: str = Field(repr=False)
    refresh_token: str = Field(repr=False)
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int


class UserInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True, frozen=True)

    id: UUID
    email: str
    email_verified: bool
    status: Literal["active", "disabled"]
    created_at: datetime
