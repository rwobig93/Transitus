# transitus:capabilities
# api = ["tabs:exec"]
# transitus:parameters
# description = "Run uname -a on the tab the run is bound to and print the result"

"""Runs `uname -a` on the tab the run is bound to and prints the exit status and the output.

Start it from a terminal tab in the scripts panel, or pass `--tab` to transitus-cli run-script. Started on its own it gets no token;
see docs/user/script-examples.md#the-python-client.
"""

# region Imports

# Local packages
from transitus import Run, Tabs

# endregion


# region Functions


def main() -> None:
	tab = Run.info().get("tab")
	if tab is None:
		print("start this script from a terminal tab")
		return
	output = Tabs.run_command(tab=tab, command="uname -a", timeout_ms=30000)
	print(f"exit status: {output.get('exit_status')}")
	print(output["stdout"], end="")


# endregion

if __name__ == "__main__":
	main()
