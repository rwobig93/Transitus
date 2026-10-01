# Script examples and the Python client

Audience: users who automate Transitus with Lua, JavaScript or Python scripts, and developers who work on the Python client package

The `examples/` folder holds worked scripts that bulk-create sessions from a CSV file, run a command on every session of a folder, and move sessions behind a jump host. It also holds the `transitus` Python package, the client Python scripts use to drive a running Transitus over its local API

Run an example from the Scripts panel by copying it into the scripts folder, or from a terminal or a scheduler with `transitus-cli run-script` ([command-line runs](cli-scheduling.md)). CI runs the Lua and JavaScript examples through `transitus-cli` and tests the Python client against a real local API server

## Quickstart: list your sessions from Python

Prerequisites: Python 3.11 or newer, and a running Transitus with the local API on (it is on by default)

1. Install the package from the repository root

   ```bash
   pip install ./examples/python
   ```

2. Put the API token in a file only you can read. The token is the one Transitus keeps in your OS keyring (service `transitus-local-api`, account `bearer-token`)

   ```bash
   install -m 600 /dev/null ~/.transitus-token
   ```

   Then paste the token into `~/.transitus-token`

3. Point the client at the file and run the example

   ```bash
   TRANSITUS_API_TOKEN_FILE=~/.transitus-token python examples/python/example_list_sessions.py
   ```

   Expected output is one line per saved session, name then id separated by a tab

   ```text
   core-sw1	0f6c1d2e-3b7a-4f0e-9c55-2b1d9e7a4c10
   ```

On Windows the token file is a normal file in your profile folder; the client does not check its permissions there, so keep it out of shared folders

## The Python client

```python
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    folder = transitus.folders.create(name="Lab")
    transitus.sessions.create(folder=folder["id"], name="edge1", protocol={"protocol": "Ssh", "host": "10.0.0.2", "port": 22, "auth_method": "Password"})
    print(transitus.sessions.list(folder=folder["id"]))
```

Every API function is `transitus.<namespace>.<function>(**params)` with keyword parameters, for example `transitus.tabs.wait_for(tab=1, pattern="$ ", timeout_ms=30000)`. A server error raises `RpcError` with `code` and `kind`. The names, parameters and result types come from the generated stubs in `examples/python/transitus/api.pyi`, so editors and type checkers know them

| Setting | Source |
| --- | --- |
| Endpoint | `connect(endpoint=...)`, then `TRANSITUS_API_ENDPOINT`, then your own endpoint: the pipe `\\.\pipe\transitus-api-<your SID>` on Windows, `$XDG_RUNTIME_DIR/transitus/api.sock` on Linux |
| Token | `connect(token=...)`, then the contents of the file named by `TRANSITUS_API_TOKEN_FILE` |

The token is a secret. It is never read from an environment variable, because other local users can see a process environment, and it never belongs in a script. A script run by Transitus (the Scripts panel or `transitus-cli`) needs no setup: the Python runner hands it a short-lived token that allows only the scopes its manifest lists, through an owner-only file named by `TRANSITUS_API_TOKEN_FILE`, and revokes the token when the run ends. On Linux the client refuses a token file that other users can read

The client only sends the token to a server run by you:

| System | Check before the token is sent |
| --- | --- |
| Linux | The socket directory is a real directory, owned by you, with no group or other access |
| Windows | The process serving the pipe runs as your user, compared by SID |

### Install, bundle and keep in sync

- Standalone: `pip install ./examples/python` from a checkout. There is no PyPI package
- Bundled: every package that ships the Python interpreter (`python-runtime/`) ships this package next to it as `python-client/transitus/`, and the Python runner puts it first on `sys.path`, so `import transitus` works without an install
- Stubs: `examples/python/transitus/api.pyi` is a copy of `crates/transitus-script/typings/api.pyi`. `scripts/regenerate-api.sh` refreshes both after an API change, and a client test fails when the copy is stale

Python scripts are not sandboxed the way Lua and JavaScript scripts are. A Python script can do anything your user can do: read and write files, run programs, open connections. The only limit on what it can do to Transitus is the scopes of its token, which the server checks. So its manifest may only list API scopes, for example `# api = ["sessions:read"]`; the `filesystem`, `exec`, `network` and `vault` grants of Lua and JavaScript are rejected, since nothing could enforce them

## Examples

| File | Language | What it does | Capability manifest | Runs in CI |
| --- | --- | --- | --- | --- |
| `examples/lua/bulk-create-from-csv.lua` | Lua | Creates a session per row of `data/hosts.csv` in a folder, skipping ones that exist | `filesystem = ["data"]` | Yes, through `transitus-cli` |
| `examples/lua/run-command-on-folder.lua` | Lua | Runs a command on every session of a folder, waits for the prompt with a timeout, writes the output to `output/<folder>.txt` | `filesystem = ["output"]` | No, manual only: it needs live SSH targets |
| `examples/js/update-jump-host.js` | JavaScript | Sets a jump host on the SSH sessions whose name contains a text; lists the changes unless `apply=true` | none | Yes, through `transitus-cli` |
| `examples/python/example_list_sessions.py` | Python | Prints the saved sessions | `api = ["sessions:read"]` | Yes, standalone against the test server |

Each manifest is the comment block at the top of the script, after the `transitus:capabilities` line. It requests only what that script uses: no example asks for `exec`, `network` or `vault`, and the filesystem grants are single folders next to the script

Arguments are passed to a script as `transitus.args`, for example `folder=Lab` (`--arg folder=Lab` with `transitus-cli`). Every `wait_for` call needs `timeout_ms`; a call without it is rejected

### Bulk-create sessions from a CSV file

The CSV has the header `name,host,port,profile`. `profile` is the name of an SSH algorithm profile and may be empty. The script creates the target folder when it is missing, reports bad rows with the offending line, and skips names that already exist, so a second run changes nothing

### Run a command on every session of a folder

The script connects each session that has no connected tab, waits for the prompt, sends the command followed by an `echo` of a marker, and waits for the marker so it reads the output of the command rather than the previous prompt. A session that fails is recorded in the report and the others continue. Use it on hosts you control: it types into live terminals

### Update the jump host in bulk

Run it without `apply=true` first to see which sessions would change, then with it to save. The jump host is stored in the SSH session's `proxy` field as `{ kind = "Session", value = <session id> }`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `NotRunningError` | No Transitus serves the endpoint | Start Transitus, and check the local API is not turned off in the settings or by the administrator policy |
| `UntrustedServerError` | The endpoint is not provably yours | Do not send the token there; on Linux check the owner and mode (0700) of `$XDG_RUNTIME_DIR/transitus` |
| `RpcError` with code -32001 | The token is wrong, expired or revoked; the connection is closed | Use the current token |
| `RpcError` with code -32002 | The token lacks the scope the call needs | Use a token with that scope |
| `TransitusError: no token` | Neither `token=` nor `TRANSITUS_API_TOKEN_FILE` is set | Set one of them |

## Development

Run the client tests, the same steps CI runs:

```bash
bash scripts/python-client-tests.sh
```

On a host without Python 3.11 or newer, run them in the CI Rust image with Docker:

```bash
bash scripts/python-client-tests.sh --docker
```

The script builds the `rpc_fixture` example of `transitus-script` (a real local API server over a throwaway store, [rpc_fixture.rs](../crates/transitus-script/examples/rpc_fixture.rs)), runs the tests in `examples/python/tests` against it, then installs the package into a throwaway virtual environment and runs them again against the installed copy. The CI jobs are in [script-examples.yml](../ci/script-examples.yml)

Run the Lua and JavaScript examples through `transitus-cli` against a throwaway data directory and check what they saved, the same steps CI runs:

```bash
bash scripts/script-examples-smoke.sh
```

Each check prints an `ok:` line; the last one is `ok: store ok`
