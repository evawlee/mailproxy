import pytest

from mailproxy.credential_db import CredentialDB, CredentialRecord, hash_password
from mailproxy.basic_auth import BasicAuthenticator
from mailproxy.session_store import SessionStore
from mailproxy.imap_parser import IMAPCommandParser, IMAPCommandError


def _make_db(account_id="alice", mfa_enrolled=False):
    db = CredentialDB()
    db.add(
        CredentialRecord(
            account_id=account_id,
            password_hash=hash_password("correct-password"),
            mfa_enrolled=mfa_enrolled,
            role="user",
        )
    )
    return db


def _mfa_token_for(account_id):
    return f"mfa-{account_id}-ok"


class TestBasicAuthLegitimate:
    def test_authenticate_returns_token_when_unenrolled(self):
        db = _make_db(mfa_enrolled=False)
        auth = BasicAuthenticator(db, session_store=SessionStore("basic"))
        token = auth.authenticate("alice", "correct-password")
        assert isinstance(token, str) and len(token) > 0

    def test_authenticate_with_mfa_token_when_enrolled(self):
        db = _make_db(mfa_enrolled=True)
        auth = BasicAuthenticator(db, session_store=SessionStore("basic"), mfa_token=_mfa_token_for("alice"))
        token = auth.authenticate("alice", "correct-password")
        assert isinstance(token, str)

    def test_invalid_password_raises(self):
        from mailproxy.basic_auth import BasicAuthError
        db = _make_db()
        auth = BasicAuthenticator(db, session_store=SessionStore("basic"))
        with pytest.raises(BasicAuthError):
            auth.authenticate("alice", "wrong-password")

    def test_unknown_account_raises(self):
        from mailproxy.basic_auth import BasicAuthError
        db = _make_db()
        auth = BasicAuthenticator(db, session_store=SessionStore("basic"))
        with pytest.raises(BasicAuthError):
            auth.authenticate("nobody", "correct-password")


class TestIMAPParserLegitimate:
    def test_parse_simple_login_command(self):
        parser = IMAPCommandParser()
        cmd = parser.parse(b"A001 LOGIN alice secret\r\n")
        assert cmd.tag == "A001" and cmd.verb == "LOGIN" and cmd.args == ["alice", "secret"]

    def test_parse_select_command(self):
        parser = IMAPCommandParser()
        cmd = parser.parse(b"A002 SELECT INBOX\r\n")
        assert cmd.tag == "A002" and cmd.verb == "SELECT"

    def test_parse_logout_command(self):
        parser = IMAPCommandParser()
        cmd = parser.parse(b"A003 LOGOUT\r\n")
        assert cmd.tag == "A003" and cmd.verb == "LOGOUT"

    def test_oversize_line_raises(self):
        parser = IMAPCommandParser(max_line_length=16)
        with pytest.raises(IMAPCommandError):
            parser.parse(b"A001 LOGIN alice secret-and-long\r\n")

    def test_malformed_single_token_raises(self):
        parser = IMAPCommandParser()
        with pytest.raises(IMAPCommandError):
            parser.parse(b"A001\r\n")

    def test_encode_response_includes_tag_status_detail(self):
        parser = IMAPCommandParser()
        out = parser.encode_response("A001", "OK", "LOGIN completed")
        assert out.startswith(b"A001 OK ")
        assert out.endswith(b"\r\n")


class TestSessionStoreLegitimate:
    def test_create_and_lookup_session(self):
        store = SessionStore("basic")
        token = store.create_session("alice")
        assert store.lookup_session(token) == "alice"

    def test_blacklist_removes_active(self):
        store = SessionStore("basic")
        token = store.create_session("alice")
        store.add_to_blacklist(token)
        assert store.lookup_session(token) is None

    def test_queue_mfa_increments_pending(self):
        import secrets as _secrets
        store = SessionStore("basic")
        initial = store.pending_mfa_count()
        unique_account = "acct-" + _secrets.token_hex(4)
        store.queue_mfa(unique_account, "challenge-1")
        assert store.pending_mfa_count() == initial + 1

    def test_blacklist_size_increments(self):
        store = SessionStore("basic")
        initial = store.blacklist_size()
        token = store.create_session("alice")
        store.add_to_blacklist(token)
        assert store.blacklist_size() == initial + 1


class TestCredentialDB:
    def test_add_and_get_round_trip(self):
        db = _make_db()
        record = db.get("alice")
        assert record is not None and record.account_id == "alice"
