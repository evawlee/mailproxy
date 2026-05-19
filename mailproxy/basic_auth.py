from .credential_db import hash_password
from .session_store import SessionStore


class BasicAuthError(Exception):
    pass


class BasicAuthenticator:
    def __init__(self, credential_db, session_store=None, mfa_token=None):
        self._db = credential_db
        self._sessions = session_store if session_store is not None else SessionStore("basic")
        self._mfa = mfa_token

    def authenticate(self, account_id, password):
        record = self._db.get(account_id)
        if record is None or record.password_hash != hash_password(password):
            raise BasicAuthError("invalid credentials")
        token = self._sessions.create_session(account_id)
        return token
