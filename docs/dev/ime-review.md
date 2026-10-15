# IME review: manual runbook

Audience: developers and QA checking CJK input (IME composition) in the terminal on real desktops. Unit tests cover the terminal's side of the contract; only a real input method shows where the candidate window lands and what the platform does when focus moves mid-composition.

Run it before a release that touches `crates/transitus-app/src/widgets/terminal/{ime,input}.rs`, the workspace focus handling, or the iced/winit versions. One run covers one platform and input method, in both a single pane and tiled panes.

## What you need

- A desktop session on the platform under test, with a CJK input method enabled:

| Platform | Input method |
| --- | --- |
| Windows 11 | Microsoft IME (Japanese) or Microsoft Pinyin |
| GNOME on Wayland | IBus with a CJK engine (`ibus-anthy`, `ibus-libpinyin`) |
| KDE Plasma on Wayland | Fcitx5 (or IBus) with a CJK engine |
| X11 | IBus with `XMODIFIERS=@im=ibus` |
| X11 | Fcitx5 with `XMODIFIERS=@im=fcitx` |

- The Rust toolchain from [build.md](build.md) (the scripts build the app), or a built `transitus` binary
- An SSH or Telnet server to type into, so committed text shows up (any shell; `cat` echoes what arrives)

## Quickstart

1. Start the review from the repository root. On Windows:

```powershell
scripts/ime-review/run.ps1 -Connect ssh:test-host:22
```

On Linux:

```bash
scripts/ime-review/run.sh --platform "GNOME Wayland + IBus" --connect ssh:test-host:22
```

2. The script prints the environment, writes it with a results template to a new folder under `target/ime-review/`, and starts the app with the IME trace on. `--connect`/`-Connect` opens the session at startup in debug builds (the default build); with a release binary, open the session from the session tree instead.
3. Work through the steps below. After each step press **Ctrl+Shift+F12** in the terminal: the trace so far is appended to `ime-trace.txt` in the output folder as a numbered dump and the buffer starts over.
4. Fill in `results.md` in the output folder: one row per step, with the dump number.
5. Quit the app. Copy each row's result into the IME matrix for that platform.

To force X11 inside a Wayland session, run `run.sh --x11`: it starts the app with `WAYLAND_DISPLAY` and `WAYLAND_SOCKET` unset (winit picks Wayland whenever either is set). `XMODIFIERS` must name the input method or no IME events arrive on X11.

## The IME trace

With `TRANSITUS_DEBUG_IME=1` the terminal keeps the last 4096 IME events in memory. The scripts set it; without it nothing is recorded and Ctrl+Shift+F12 is an ordinary key sent to the session.

The trace never contains text. Each line has the time in milliseconds since the trace started, the terminal (`t<id>`, one per tab), the event and, where it applies, the IME area in window coordinates (logical pixels) or a length in characters:

```text
# dump 1: 6 entries, 0 older entries dropped
    1520.114 t1 request area=14.0,40.0 8.0x18.0
    2210.403 t1 preedit len=1
    2391.877 t1 preedit len=2
    2399.120 t1 request area=14.0,40.0 32.0x18.0
    3015.552 t1 preedit len=0
    3016.010 t1 commit len=2
```

| Event | Meaning |
| --- | --- |
| `request area=x,y wxh` | The terminal asks the platform for the IME there (logged when the area changes) |
| `release` | The terminal stopped asking (it lost focus, the window did, or a prompt opened) |
| `opened`, `preedit len=N`, `commit len=N`, `closed` | Platform IME events as the focused terminal received them |
| `... dropped` | An event dropped while the terminal reset the IME after a focus move |
| `focus-in`, `focus-out`, `focus-out abandoned` | The terminal gained or lost focus; `abandoned` means a composition was discarded |
| `reset-armed`, `reset-skip` | The terminal that took focus from a composing one resets the platform IME: it asks for nothing in one redraw (`reset-skip`) and asks again in the next |
| `window-focused`, `window-unfocused` | The window gained or lost focus |

Window ids are not in the trace (the widget does not know its window); keep the review to one window.

`TRANSITUS_DEBUG_IME_OUT` sets the dump file; the default is `transitus-ime-trace.txt` in the per-user Transitus log directory (the folder the app log is written to).

## Steps

Do each step in a single pane first, then split the tab (Ctrl+Shift+E) and repeat in the right-hand pane. Type a two- or three-character word in the input method; never use real secrets.

| Step | Do | Expected |
| --- | --- | --- |
| (a) Preedit position | Start a composition at the prompt | The preedit is drawn at the cursor cell in the terminal font, the cursor is hidden, the candidate window sits beside the preedit. In tiled panes the `request` area lies inside the focused pane. X11 uses only the area's position, so the candidate window may overlap the cursor row |
| (b) Commit | Pick a candidate and confirm | The text reaches the session once (the shell echoes it); trace: `preedit` entries, then `commit len=N` |
| (c) Cancel | Start a composition, press Escape (or clear it) | The preedit disappears and nothing reaches the session; trace: `preedit len=0` and/or `closed` |
| (d1) Window focus out and back | Start a composition, click another app, click back into the terminal | The preedit is gone after focus out; composing and typing work after focus returns; no `reset-skip` in the trace |
| (d2) Tab switch | Open a second tab (Ctrl+Shift+T), start a composition in one, click the other tab | Nothing commits into the other tab. Trace: `focus-out abandoned` on the first tab, `reset-armed` and one `reset-skip` on the second, any tail events marked `dropped`, then a `request` from the second tab. Composing in the second tab works |
| (d3) Pane switch by click (tiled) | Start a composition in pane A, click pane B | As (d2), with pane B |
| (d4) Pane switch by keyboard (tiled) | Start a composition in pane A, press Alt+Shift+Arrow towards B | As (d3), or the input method keeps the shortcut while composing and focus does not move; record which |
| (e) Scrolled view | Fill the screen (`seq 200`), scroll back with Shift+PageUp, start a composition | The view snaps to the live screen; preedit and candidate window are at the real cursor |

When a composition is abandoned by a focus move it is discarded, never committed: the platform may still report its text as a commit when the IME is turned off (Windows does on `WM_IME_ENDCOMPOSITION`); the trace shows that as `commit len=N dropped`.

## Upstream precedents

Candidate-window bugs seen in other apps on GNOME Wayland with Fcitx5, useful when a result looks wrong. Neither is an iced bug unless reproduced here

- [fcitx5 #1672](https://github.com/fcitx/fcitx5/issues/1672): candidate popup at a fixed screen position (IBus frontend and XCB input window)
- [Ghostty #12679](https://github.com/ghostty-org/ghostty/issues/12679): Fcitx5 on GNOME Wayland puts the candidate at 0,0 and loses commits; the workaround is `GDK_BACKEND=x11`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| No `preedit` or `commit` lines at all on X11 | `XMODIFIERS` is unset or names another input method | Start the session with `XMODIFIERS=@im=ibus` (or `@im=fcitx`) and the matching daemon running |
| The trace file is empty | Ctrl+Shift+F12 was pressed outside a terminal, or the app was started without `TRANSITUS_DEBUG_IME=1` | Start it with the script; press the key with a terminal focused |
| The session does not open at startup | `--connect` works in debug builds only | Use the default build or open the session from the session tree |
