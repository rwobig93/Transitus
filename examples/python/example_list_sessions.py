# transitus:capabilities
# api = ["sessions:read"]
# transitus:parameters
# description = "Print every saved session of a running Transitus instance"

"""Prints every saved session of a running Transitus instance.

Run through the Python runner (the scripts panel or transitus-cli), which sets up the endpoint and a token limited to the scopes above.
Started on its own it gets no token; see docs/user/script-examples.md#the-python-client.
"""

# region Imports

# Local packages
from transitus import Sessions

# endregion


# region Functions


def main() -> None:
	for session in Sessions.list():
		print(f"{session['name']}\t{session['id']}")


# endregion

if __name__ == "__main__":
	main()
