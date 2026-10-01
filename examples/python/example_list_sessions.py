"""Prints every saved session of a running Transitus instance.

Run through the Python runner, the endpoint and a scoped token come from the environment the runner sets up. Standalone, set
TRANSITUS_API_TOKEN_FILE to an owner-only file holding the API token (see docs/scripting-examples.md); the token never belongs in this file.
"""

# region Imports

# Local packages
from transitus import TransitusClient

# endregion


# region Functions


def main() -> None:
	with TransitusClient.connect() as transitus:
		for session in transitus.sessions.list():
			print(f"{session['name']}\t{session['id']}")


# endregion

if __name__ == "__main__":
	main()
