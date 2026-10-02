# Highlighting

Audience: end users who want matching text in terminal output coloured, for example `down`, `error` or an IP address on network gear

A highlight profile is an ordered list of rules. Each rule is a regular expression plus the colors and style to give the text it matches. Highlighting is an overlay: it changes how text is drawn and never the text itself, so copying and selecting give you the original output

## Status

You can create, edit and test highlight profiles, and set one as the default. Applying the default profile to terminal sessions is not yet implemented, so live terminals do not highlight anything today. Use the editor's test box to build rules now

## Quickstart: build a rule set

1. Choose **Profiles** in the toolbar and open the **Highlight** tab
2. Choose **New profile** and enter a name
3. Choose **Add rule**. Enter the pattern `(?i)\b(down|failed)\b`, set the text color to `#ff5555` and tick **Bold**
4. Look at the test box under **Test the rules**. It starts with sample network output; matches are drawn in the colors you chose, with a count such as `2 matches in 2 lines`
5. Paste your own output into the box to try the rule on it
6. Choose **Save**

## Rules

| Field | Meaning |
| --- | --- |
| On | The rule is used only while ticked. Disabled rules are kept but never run |
| Regular expression | The pattern to find, in [Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax). Backreferences and look-around are not supported. `(?i)` makes it case-insensitive |
| Text and Background | `#rrggbb`, or empty to leave that color alone |
| Bold, Italic, Underline | Styles applied to the match |
| Up, Down, Remove | Reorder or delete the rule |

Rules are tried in list order. Where two rules match the same text, the earlier one wins, so put the specific rules above the general ones

A match never spans a line break: rules look at one line of output at a time

## Limits and warnings

| Limit | Value |
| --- | --- |
| Rules per profile | 256 |
| Pattern length | 4096 bytes |
| Lines in the test box | 200, each cut at 2048 bytes |

The editor warns when a profile reaches 80 percent of a limit, because every rule adds work for every line of output. A profile with a rule that does not compile cannot be saved: each bad rule is reported next to it, all at once, and the test box keeps working with the valid rules. A profile with more than 256 rules cannot be saved. The engine limits highlighting to a time budget of about 2 ms per frame, and lines it did not reach wait for the next frame, so heavy output stays responsive

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Rule 3: ..." under the list | The pattern is not valid | Fix the pattern named in the message |
| "A color is not valid: use #rrggbb, or leave it empty" | A color field is malformed | Correct it or clear it |
| "The rules cannot be combined" | The rules together are too large to compile | Remove or simplify rules |
| Nothing is highlighted in a session | Applying profiles to terminals is not implemented yet | See [Status](#status) |
