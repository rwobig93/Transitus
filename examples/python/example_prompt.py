# transitus:capabilities
# api = ["ui:prompt"]
# transitus:parameters
# description = "Ask which checks to run and for a few settings, then print the answers"

"""Asks which checks to run and for a few settings, then prints the answers.

Run through the Python runner (the scripts panel or transitus-cli) it shows the questions as dialogs in the Transitus window; it is granted
nothing else. Where nobody can answer (a scheduled run) the checked options and the field defaults are used. Started on its own it gets no
token; see docs/user/script-examples.md#the-python-client.

The last line printed is `folder=<folder> dry_run=<True or False>`, or `cancelled` when a dialog was closed.
"""

# region Imports

# Local packages
from transitus import Field, FieldType, Option, Ui

# endregion


# region Functions


def main() -> None:
	checks = Ui.checklist(
		[Option("disk", "Disk space", checked=True), Option("load", "Load average", checked=True), Option("updates", "Pending updates")],
		title="Maintenance",
		message="Which checks should run?",
		min=1,
	)
	if not checks:
		print("cancelled")
		return
	print("checks: " + ", ".join(checks.values))

	settings = Ui.form(
		[Field("folder", FieldType.STRING, "Folder", default="Lab", required=True), Field("dry_run", FieldType.BOOLEAN, "Dry run", default=True)],
		title="Maintenance",
	)
	if not settings:
		print("cancelled")
		return
	print(f"folder={settings.values['folder']} dry_run={settings.values['dry_run']}")


# endregion

if __name__ == "__main__":
	main()
