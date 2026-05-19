class MFAError(Exception):
    pass


def require_mfa(record, mfa_token):
    if not record.mfa_enrolled:
        return
    if mfa_token is None:
        raise MFAError("mfa enrolled account requires mfa_token")
    expected = f"mfa-{record.account_id}-ok"
    if mfa_token != expected:
        raise MFAError("invalid mfa token")
