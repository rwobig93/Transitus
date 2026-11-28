# transitus:capabilities
# api = ["sessions:read"]
# transitus:parameters
# description = "Show how a script handles a server error"

"""Shows how a script handles a server error: a missing session raises `NotFoundError`, and every server error is an `RpcError` with a `kind`.

Started on its own it gets no token; see docs/user/script-examples.md#the-python-client.
"""

# region Imports

# Local packages
from transitus import ErrorKind, NotFoundError, RpcError, Sessions

# endregion


# region Functions


def main() -> None:
	try:
		Sessions.get(id="00000000-0000-0000-0000-000000000000")
	except NotFoundError as error:
		print(f"no such session: {error.message}")
	except RpcError as error:
		if error.kind == ErrorKind.PERMISSION_DENIED:
			print("the token lacks the scope this call needs")
		else:
			raise


# endregion

if __name__ == "__main__":
	main()
