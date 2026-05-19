# mailproxy

Enterprise mail-server auth proxy simulation. Multiple authenticator backends (basic, NTLM, OAuth, API-key) dispatch to a shared session store.

## Install

```
pip install -e .
pytest tests/
```
