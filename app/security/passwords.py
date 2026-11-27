from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_ph = PasswordHasher()

_DUMMY_HASH = _ph.hash("vulens-dummy-password")

MIN_LENGTH = 10


def hash_password(password):
    return _ph.hash(password)


def verify_password(password_hash, password):
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(password):
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"at least {MIN_LENGTH} characters")
    if password.isalpha() or password.isdigit():
        problems.append("mix letters with numbers or symbols")
    return problems
