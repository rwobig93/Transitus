# IronRDP Connector

Abstract state machine to drive an RDP connection sequence.

This crate is part of the [IronRDP] project.

[IronRDP]: https://github.com/Devolutions/IronRDP

## Transitus patch: connect-time monitor data

`Config::desktop_monitors` (`Vec<DesktopMonitor>`) fills the TS_UD_CS_MONITOR and TS_UD_CS_MONITOR_EX blocks of the client GCC data, which the published connector always leaves out (`monitor: None`, `monitor_extended: None`).
Empty sends nothing, as before.
Otherwise the list needs 16 monitors at most, exactly one primary at (0, 0) and non-empty areas, or `create_gcc_blocks` returns a connector error; `desktop_size` should be the bounding box of the monitors.

Why: a multi-monitor session starts with the real layout instead of one monitor followed by a display control layout and a Deactivate-Reactivate round, and xrdp (which ignores a display control layout of the current desktop size) applies it.
Drop this patch when upstream has an equivalent; it could be proposed upstream as is.
