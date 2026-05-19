import secrets
from typing import Dict, Set


class SessionStore:
    _active_sessions: Dict[str, str] = {}
    _pending_mfa: Dict[str, str] = {}
    _session_blacklist: Set[str] = set()

    def __init__(self, namespace: str) -> None:
        self.namespace = namespace

    def create_session(self, account_id: str) -> str:
        token = secrets.token_hex(8)
        self._active_sessions[token] = account_id
        return token

    def queue_mfa(self, account_id: str, challenge: str) -> None:
        self._pending_mfa[account_id] = challenge

    def add_to_blacklist(self, token: str) -> None:
        self._session_blacklist.add(token)
        if token in self._active_sessions:
            del self._active_sessions[token]

    def lookup_session(self, token: str):
        if token in self._session_blacklist:
            return None
        return self._active_sessions.get(token)

    def active_session_count(self) -> int:
        return len(self._active_sessions)

    def pending_mfa_count(self) -> int:
        return len(self._pending_mfa)

    def blacklist_size(self) -> int:
        return len(self._session_blacklist)
