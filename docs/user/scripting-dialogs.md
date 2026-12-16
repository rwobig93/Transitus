# Ask the user from a script

Audience: users

A script can ask a question in a dialog and use the answer. This page lists the `transitus.ui` calls, what each dialog looks like and how a script behaves when nobody can answer

## Ask the user

The `transitus.ui` calls ask the user a question and return the answer. They need the `ui:prompt` scope, which reaches nothing else

| Call | Takes | Returns |
| --- | --- | --- |
| `confirm` | `yes_label`, `no_label`, `danger` (Yes is destructive, No gets the focus), `default` (`true` or `false`) | `{ confirmed }`; No, Esc and closing the dialog are `false` |
| `select` | `options`: 1 to 200 `{ value, label, description, disabled }`, `default` (a value), `filter` (show a filter box) | `{ submitted: true, value }` or `{ submitted: false }` |
| `choose` | `buttons`: 2 to 6 `{ value, label, danger }`, `default` (a value) | `{ submitted: true, value }` or `{ submitted: false }` |
| `checklist` | `options`: 1 to 200 `{ value, label, description, checked, disabled }`, `min`, `max` | `{ submitted: true, values }` in option order, or `{ submitted: false }` |
| `input` | `label`, `default`, `placeholder`, `multiline`, `pattern` (a regex a non-empty answer must match), `max_length` (1 to 4096) | `{ submitted: true, value }` or `{ submitted: false }` |
| `form` | `fields`: 1 to 32 fields with `name`, `type` (`string`, `integer`, `number`, `boolean`, `choice`, `multichoice`, `secret`), `label`, `description`, `default`, `required`, `choices`, `min`, `max`, `pattern`, `max_length`, `multiline`; `submit_label`. A `secret` field takes only `label`, `description`, `required` and `max_length` (1 to 1024, default 256) | `{ submitted: true, values }` with one typed value per field that has one, or `{ submitted: false }`. The value of a `secret` field is a [secret handle](scripting-secrets.md#scrollback-and-secrets) |
| `secret` | `label`, `confirm` (ask twice and accept only the same text), `min_length` (default 1), `max_length` (1 to 1024, default 256) | `{ submitted: true, handle }` or `{ submitted: false }`; `handle` stands for what you typed, see [Scrollback and secrets](scripting-secrets.md#scrollback-and-secrets) |

Every call also takes `title` (at most 120 characters), `message` (at most 4000), `tab` (open the dialog in the window that shows this tab) and `timeout_ms` (1 to 86400000). All text is shown as plain text. Only `value` is required in an option or button; the dialog shows the value when `label` is missing, and values must be unique

- Closing a dialog without answering is not an error: the result says `submitted: false`, or `confirmed: false` for `confirm`
- A call with `timeout_ms` fails with `timeout` when nobody answers in time; without it the wait counts towards the run's one-hour limit like any other wait. Cancelling the run closes the dialog
- An invalid question fails with `invalid_request` before anything is shown: no options, a value used twice, a `default` that is not one of the enabled options, `min` above `max`, or `min` or `max` above the number of options
- When nobody can answer, Transitus does not show the dialog and uses the defaults instead: `default` for `confirm`, `select`, `choose` and `input`, the `checked` options for `checklist` and each field's `default` for `form`. Without one the call fails with `unavailable` and a message saying the run is unattended. A secret never has a default, so `secret` and a form with a required `secret` field always fail there
- A JavaScript script's `ui` calls run one at a time in the order it made them, even under `Promise.all`, and wait for the API calls it started before them

### What the dialogs look like

Each question is one modal dialog in one window: the window that shows the request's `tab`, or the window you used last when there is none or the tab is not open. The rest of that window is dimmed and cannot be used until you answer. If the window is not the one in use, Transitus asks the system to flag it

- The top of every dialog is a banner reading "Script <name> asks", with the name of the script that is running, or "A script asks" for a caller that has no name (a command-line tool or a Python client). The name comes from Transitus, never from the request, and no dialog of Transitus itself, such as the host key or vault dialogs, has this banner. A `title` or `message` that claims to be something else stays below it
- All text from the script is plain text. Control characters and text direction marks are removed, and nothing is interpreted as markup
- `confirm` has Yes and No; with `danger` Yes is red and No has the focus. `select` is a list you move through with the arrow keys, with a filter box when `filter` is set or there are more than 12 options, and OK. `choose` is a row of buttons and Cancel. `checklist` has a box per option, Select all and Select none, and a count that says how many are allowed; OK stays off until the count fits `min` and `max`. `input` and `form` check what you type against `pattern`, `max_length`, `min`, `max` and `required` as you type and keep OK off until every field is valid. `secret` and a form's `secret` fields are always masked, with no way to show what you typed, and say that the script cannot read it; with `confirm` OK stays off until both typings match
- Escape and Cancel answer `submitted: false` (No and Escape on `confirm` answer `confirmed: false`)
- Enter presses only the button that has the focus, and never accepts on its own, not even in a text field; use Tab to reach OK, or Left and Right between buttons. Choosing and accepting are ignored for the first 400 ms after a dialog appears, so a key you were pressing elsewhere cannot answer it
- While a dialog is open, keys do not reach the terminals behind it and timed button sends wait
- A run may have 4 dialogs open and Transitus 16 in all; a call beyond that fails with `unavailable`. Dialogs wait their turn and show how many are behind the one on screen

Lua:

```lua
-- transitus:capabilities
-- api = ["ui:prompt"]
local answer = transitus.ui.select{
  title = "Deploy",
  options = { { value = "lab", label = "Lab" }, { value = "prod", label = "Production" } },
  default = "lab",
}
if answer.submitted then print("deploying to " .. answer.value) end
```

JavaScript:

```js
// transitus:capabilities
// api = ["ui:prompt"]
const { confirmed } = await transitus.ui.confirm({ message: "Reboot core-sw1?", danger: true, default: false });
console.log(confirmed ? "rebooting" : "skipped");
```

Python:

```python
# transitus:capabilities
# api = ["ui:prompt"]
from transitus import Field, FieldType, Ui

answer = Ui.form([
    Field("folder", FieldType.STRING, "Folder", required=True),
    Field("dry_run", FieldType.BOOLEAN, "Dry run", default=True),
])
if answer:
    print(answer.values["folder"])
```

The `Ui` helpers are `confirm`, `ask`, `choose` (the `select` dialog), `checklist` and `form`. Each returns a result that is truthy when the user submitted it and has `outcome` set to `Outcome.SUBMITTED` or `Outcome.CANCELLED`, with `value` or `values` for the answer; closing a dialog is not an error. `Option` and `Field` build the entries. The helpers check the [dialog limits](scripting-api.md#dialog-limits) before the call, so a title over 120 characters raises `ValueError` first. The other calls, such as `Ui.secret(label=...)`, are raw: they take keyword parameters and return the dictionary of the table above. Over an explicit client the same calls are `client.ui.form(fields=[...])` and return that dictionary, see [the Python client](script-examples.md#advanced-explicit-client)

## Next steps

- [Script API reference](scripting-api.md): the other `transitus` calls
- [Script parameters](scripting.md#script-parameters): ask for values before a script starts
