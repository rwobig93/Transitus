# Highlighting

Audience: end users who want matching text in terminal output colored, for example `down`, `error` or an IP address on network gear

A highlight profile is an ordered list of rules. Each rule is a regular expression plus the colors and style to give the text it matches. Highlighting is an overlay: it changes how text is drawn and never the text itself, so copying and selecting give you the original output

## Status

You can create, edit and test highlight profiles. A terminal session (SSH, Telnet, Serial) highlights with the profile chosen in its **Highlight profile** row. While the row is inherited it uses the highlight profile set by the session's [protocol profile](profiles.md#protocol-profiles), which is the default profile of the protocol unless the session names another. That setting starts as **No profile**, so nothing is highlighted until you choose a profile. Nothing is highlighted either when the chosen profile has been deleted. Transitus also ships [built-in profiles](#built-in-profiles). They are read-only, and nothing is highlighted until you choose one in a session or in a protocol profile. A highlight profile you save, and a change of the highlight profile of a protocol profile, reach tabs that are already open at once

A rule that does not compile (for example a hand-edited file) is skipped and logged by its number, and the rest of the profile still applies. An RGB highlight color is exactly what you set: Transitus does not adjust its contrast against the terminal background, including under a high-contrast theme. A [palette or role color](#palette-and-role-colors) instead follows the tab's color profile and the high-contrast palettes. A selection is drawn over highlighted text

## Built-in profiles

Transitus ships 12 highlight profiles for common output. They are listed with "(built-in)" after the name. None is applied until you choose one: the highlight setting of every default profile starts as **No profile**, so a session that inherits it highlights nothing at first

| Profile | What it colors | Example line |
| --- | --- | --- |
| Common | Errors, warnings, success, level words, IP and MAC addresses, URLs, paths, timestamps | `2026-10-17T12:34:56Z ERROR service failed to reach https://api.example.com/v1/health (10.0.0.9:443)` |
| Linux servers | Kernel faults, authentication, systemd, sockets, disk usage | `Oct 17 12:34:56 web1 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2` |
| Windows / PowerShell | Logon failures, event ids, PowerShell errors, HRESULT, services, paths | `Get-Service : Cannot find any service with service name 'x'.` |
| Cisco IOS / NX-OS | Syslog severity tags, interface and routing states, error counters, config mode | `Vlan100 is administratively down, line protocol is down` |
| Juniper Junos | Commit results, config mode, `show \| compare`, message tags, alarms | `Neighbor: 192.0.2.1 AS 65001 State: Established` |
| Network gear (generic) | Cisco-style tags, MikroTik topics, half duplex | `Ethernet1 is up, line protocol is up (connected)` |
| Firewall / security | Attack words, denied and allowed verdicts, ASA ids, IDS fields, TLS problems | `%ASA-4-106023: Deny tcp src outside:203.0.113.9/55555 dst inside:10.0.0.1/22 by access-group "OUTSIDE_IN"` |
| Databases | PostgreSQL, MySQL, Oracle, MongoDB and Redis errors and replication state | `ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: YES)` |
| Docker / Kubernetes | Pod and node states, events, `docker ps` health | `web-5d8f7b9c6-abcde   0/1   CrashLoopBackOff   5 (30s ago)   10m` |
| Web servers | nginx and Apache levels, status classes, probes | `10.0.0.5 - - [17/Oct/2026:12:34:57 +0000] "POST /api/v1/items HTTP/1.1" 502 157 "-" "Mozilla/5.0"` |
| Serial console / embedded | Boot status, kernel faults, modem results | `Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)` |
| Application logs / stack traces | Panics, traces, exception names, exit codes | `Exception in thread "main" java.lang.NullPointerException: x` |

### Choose, set as default or duplicate

- To use one for a session, pick it in the session's **Highlight profile** row
- To use one for every session of a protocol that does not choose its own, choose **Profiles**, open the **Protocols** tab, choose **SSH**, **Telnet** or **Serial** in the **Protocol** list, select the profile marked `(default)` and set **Highlight profile** in the **Terminal** group of its **General** tab. Each of the three protocols has its own setting. The settings of the other protocols are not affected
- A built-in profile cannot be edited or deleted. **Duplicate** makes an editable copy named "<name> copy", which you can change and save like any profile
- Each rule of a built-in profile shows a short note saying what it matches

### Colors

Each rule uses one of 11 fixed colors. Severity never relies on color alone: each color has a cue (a filled chip, bold, underline or plain) so it can be told apart without it

| Role | Color | Cue | Meaning |
| --- | --- | --- | --- |
| crit | White on `#b3261e` | Chip and bold | Fatal, panic, critical |
| err | `#dc3d43` | Bold | Errors, link down, denied |
| warn | `#a96f00` | Underline | Warnings, transitional states, config mode |
| ok | `#14895a` | Plain | Up, success, allowed |
| info | `#3a78e0` | Plain | Notice, levels, methods |
| sec | `#d33f9c` | Bold | Authentication failures, attacks |
| addr | `#0a8794` | Plain | IP addresses |
| mac | `#a24fc2` | Plain | MAC addresses |
| id | `#7d68d4` | Plain | Interface names, units, ids |
| muted | `#7a8088` | Plain | Timestamps, debug |
| link | `#3a78e0` | Underline | URLs, paths |

### Limits of the built-in profiles

- The colors are fixed. They are not adjusted to your theme or color profile. They are tested to reach at least 4.0:1 contrast (3.5:1 for muted) on the four terminal backgrounds Transitus ships (dark, light and the two high-contrast ones). A color profile with a mid-tone background, such as Solarized dark, can fall below that: duplicate the built-in profile and recolor it
- Word boundaries are ASCII-only, so a keyword that touches a non-ASCII letter still matches
- Keywords are English
- Rules look at one terminal line at a time and highlight whole matches only
- Highlighting stays on in full-screen programs
- Colors are cosmetic and forgeable. A remote host can print `Accepted publickey` or `[  OK  ]` itself, so do not treat a color as a security signal
- Saving or deleting a highlight profile, or changing the highlight profile of a protocol profile, updates the rules of open tabs that use it at once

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
| Text and Background | `#rrggbb`, `ansi:N` for an ANSI palette color (0 to 15) or `role:success`, `role:warning`, `role:danger` or `role:info` (letter case and spaces do not matter), or empty to leave that color alone. See [palette and role colors](#palette-and-role-colors) |
| Group | A capture group number of the pattern, 1 or higher: only that group of each match gets the colors and style. Empty colors the whole match. See [capture groups](#capture-groups) |
| Bold, Italic, Underline, Blink | Styles applied to the match. Blink shows and hides the match like text a program marks as blinking; the test box does not blink |
| Up, Down, Remove | Reorder or delete the rule |

Rules are tried in list order. Where two rules match the same text, the earlier one wins, so put the specific rules above the general ones

A match never spans a line break: rules look at one line of output at a time

A rule with **Blink** ticked (or whose stored style includes `BLINK`, from a script or an imported profile) is shown and hidden like text a program marks as blinking, and follows the same switches: the **Blinking text** row of the session or its [protocol profile](profiles.md#protocol-profiles), and the system reduced-motion setting. See [Blinking text](sessions.md#blinking-text)

### Palette and role colors

A rule color can be one of three kinds:

| Kind | Stored as | Drawn with |
| --- | --- | --- |
| RGB | `{ r = 255, g = 85, b = 85 }` | Exactly that color |
| Palette | `{ palette = 9 }`, a number from 0 to 15 | That ANSI color of the tab's terminal palette |
| Role | `{ role = "danger" }`: `success`, `warning`, `danger` or `info` | The ANSI color of the role: green (2), yellow (3), red (1) and cyan (6) |

Palette and role colors are taken from the tab's terminal palette when the text is drawn, so they change with the session's color profile and with a high-contrast theme without editing the rule. A palette number above 15 is refused when the profile is saved, naming the rule. In the editor, type `ansi:9` or `role:danger` in the **Text** or **Background** field; the swatch and the test box show such a color with the standard xterm palette, and hovering the swatch says that it follows the color profile

A profile that uses only RGB colors and no [capture group](#capture-groups) is saved as `schema_version = 1`, which older Transitus builds read. A profile with any palette or role color, even in a disabled rule, is saved as `schema_version = 2`, which older builds cannot read: they log that the file is newer than they support and use its newest backup they can read, or leave the profile out of the list. Older builds also refuse it in an import. Do not edit such a profile in an older build, or the older copy replaces it

### Capture groups

A rule normally colors all of the text its pattern matches. A rule with a group colors only that capture group of each match: the pattern `(?i)error (\d+)` with group 1 colors the number in `ERROR 42` and leaves the word `ERROR` alone. Groups are numbered from 1 in the order their opening parentheses appear; `(?:...)` does not count. In a stored file or from a script the rule has `group = 1`; without it the whole match is colored. In the editor, type the number in the rule's **Group** field (hover it for a reminder) and leave it empty for the whole match; the test box then marks only the group

- A match whose group took no part (an optional group such as `(\d+)?` that matched nothing) colors nothing
- Every match on the line colors its own group, as for whole matches
- Overlaps between rules resolve as before, by list order, using the group's text
- Group 0 is refused (it means the whole match: leave the group out), and so is a group the pattern does not have, with a message such as `rule 2: group 3 does not exist, the pattern has 2 groups`. At most group 32 can be used

A profile with a group on any rule is saved as `schema_version = 2`, like a profile with a [palette or role color](#palette-and-role-colors), so older builds cannot read it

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
| "A color is not valid: use #rrggbb, ansi:0 to ansi:15 or role:success, role:warning, role:danger or role:info, or leave it empty" | A color field is malformed, for example `ansi:16` or an unknown role | Correct it or clear it |
| "A group is not valid: use a capture group number from 1, or leave it empty" | The Group field holds something other than a number from 1, such as `0` | Type a group number or clear the field |
| "Rule 2: group 3 does not exist, the pattern has 1 group" | The Group field names a group the pattern does not have | Count the opening parentheses of the capture groups, or add the group to the pattern |
| "The rules cannot be combined" | The rules together are too large to compile | Remove or simplify rules |
| Nothing is highlighted in a session | The session and its protocol profile set no highlight profile | Choose a profile in the session's **Highlight profile** row, or set one in the protocol's default profile |
| A rule never matches in a session | The rule did not compile and was skipped | Open the profile in the editor, where the rule shows its error |
| Save and Delete are missing on a profile | It is a built-in profile, which is read-only | Choose **Duplicate** and edit the copy |
| Colors are hard to read | The terminal color profile or theme has a mid-tone background | Duplicate the built-in profile and recolor it |
