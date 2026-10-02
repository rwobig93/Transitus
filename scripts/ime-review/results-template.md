# IME review results - {{PLATFORM}}

Date: {{DATE}}
Environment: environment.txt in this folder
Trace: ime-trace.txt in this folder (one dump per Ctrl+Shift+F12; number the dumps in the "Trace dump" column)
Runbook: docs/dev/ime-review.md

Result is one of `pass`, `fail - <what happened>` or `not run - <why>`. Never record composed text here or in the notes; describe it ("2-character word") instead.

## Single pane

| Step | Expected | Result | Trace dump | Notes |
| --- | --- | --- | --- | --- |
| (a) Preedit position | Preedit drawn at the cursor cell; candidate window beside it, not over it | not run | | |
| (b) Commit | Committed text reaches the session once; trace shows `preedit` entries then `commit` | not run | | |
| (c) Cancel | Escape clears the preedit; nothing reaches the session; trace shows `preedit len=0` or `closed` | not run | | |
| (d1) Window focus out and back | Preedit cleared on focus out; typing and composing work after focus returns; no `reset-skip` | not run | | |
| (d2) Tab switch mid-composition | Nothing commits into the new tab; trace shows `focus-out abandoned` on the old tab, then `reset-armed` and one `reset-skip` on the new one, and any tail events as `dropped` | not run | | |
| (e) Scrolled view | Composing snaps a scrolled-back view to the live screen; preedit and candidate window at the real cursor | not run | | |

## Tiled panes

| Step | Expected | Result | Trace dump | Notes |
| --- | --- | --- | --- | --- |
| (a) Preedit position | Candidate window beside the preedit in the focused pane; `request` area inside that pane | not run | | |
| (b) Commit | As single pane | not run | | |
| (c) Cancel | As single pane | not run | | |
| (d1) Window focus out and back | As single pane | not run | | |
| (d3) Pane A to B by click mid-composition | Nothing commits into B; trace as (d2); B composes normally afterwards | not run | | |
| (d4) Pane A to B by keyboard mid-composition | As (d3), or the shortcut does not reach the app while composing (record which) | not run | | |
| (e) Scrolled view | As single pane, in a pane that does not start at the window origin | not run | | |
