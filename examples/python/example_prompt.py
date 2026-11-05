# transitus:capabilities
# api = ["ui:prompt"]

"""Asks which checks to run and for a few settings, then prints the answers.

Run through the Python runner (the scripts panel or transitus-cli) it shows the questions as dialogs in the Transitus window.
It is granted nothing but asking questions. Where nobody can answer (a scheduled run) the checked options and the field
defaults are used. Standalone, set TRANSITUS_API_TOKEN_FILE to an owner-only file holding the API token
(see docs/user/script-examples.md); the token never belongs in this file.

The last line printed is `folder=<folder> dry_run=<True or False>`, or `cancelled` when a dialog was closed.
"""

# region Imports

# Local packages
from transitus import TransitusClient

# endregion


# region Functions


def main() -> None:
	with TransitusClient.connect() as transitus:
		checks = transitus.ui.checklist(
			title="Maintenance",
			message="Which checks should run?",
			options=[
				{"value": "disk", "label": "Disk space", "checked": True},
				{"value": "load", "label": "Load average", "checked": True},
				{"value": "updates", "label": "Pending updates"},
			],
			min=1,
		)
		if not checks["submitted"]:
			print("cancelled")
			return
		print("checks: " + ", ".join(checks["values"]))

		settings = transitus.ui.form(
			title="Maintenance",
			fields=[
				{"name": "folder", "type": "string", "label": "Folder", "default": "Lab", "required": True},
				{"name": "dry_run", "type": "boolean", "label": "Dry run", "default": True},
			],
		)
		if not settings["submitted"]:
			print("cancelled")
			return
		values = settings["values"]
		print(f"folder={values['folder']} dry_run={values['dry_run']}")


# endregion

if __name__ == "__main__":
	main()
