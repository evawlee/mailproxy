from dataclasses import dataclass
from typing import Dict, Optional
import hashlib


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CredentialRecord:
    account_id: str
    password_hash: str
    mfa_enrolled: bool
    role: str = "user"


class CredentialDB:
    def __init__(self) -> None:
        self._records: Dict[str, CredentialRecord] = {}

    def add(self, record: CredentialRecord) -> None:
        self._records[record.account_id] = record

    def get(self, account_id: str) -> Optional[CredentialRecord]:
        return self._records.get(account_id)
