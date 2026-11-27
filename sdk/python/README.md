# Transitus Python client

Audience: users

The `transitus` package is the Python client for the local automation API of [Transitus](https://gitlab.wobig.tech/applications/transitus), a terminal and remote desktop client. Python scripts use it to list and create sessions, open connections, type into terminals and wait for output in a running Transitus

Transitus ships this package next to its bundled Python, so scripts started from the Scripts panel or `transitus-cli run-script` can `import transitus` without an install. Install it yourself only for another interpreter. It is not on PyPI

## Install

Python 3.11 or newer. From a checkout of the repository, build a wheel and install it

```bash
python -m pip wheel ./sdk/python --no-deps --wheel-dir dist
python -m pip install dist/transitus-*.whl
```

## Use

A program started on its own gets no token for the API. Run the script with `transitus-cli run-script`, which hands it a token limited to the scopes in the script's manifest

```python
# transitus:capabilities
# api = ["sessions:read"]

from transitus import Sessions

for session in Sessions.list():
	print(f"{session['name']}\t{session['id']}")
```

```bash
transitus-cli run-script list_sessions.py
```

The output is one line per saved session, name then id separated by a tab

## Next steps

- [Script API reference](../../docs/user/scripting-api.md): every call, with its parameters and results
- [Script examples and the Python client](../../docs/user/script-examples.md): how the client finds the endpoint and token, errors and more examples
- [Scripting](../../docs/user/scripting.md): running scripts, parameters and capabilities
