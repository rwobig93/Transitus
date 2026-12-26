# Inventory sync conventions

Audience: users, developers

The inventory sync scripts keep a folder tree of saved sessions in step with the devices of a NetBox or Nautobot server. This page is the reference both scripts follow: their parameters, where the API token comes from, what a run may change and how it reports. The scripts are Python only; no Lua or JavaScript version ships. Each script is self-contained, so it can be copied into the scripts folder on its own

To get the scripts, store the token and run or schedule them, see [Sync sessions from NetBox or Nautobot](inventory-sync.md). For the Python client and the other examples see [Script examples and the Python client](script-examples.md). For script secrets and the Credentials window see [Scripting](scripting.md) and [Credential vault](vault.md)

## Parameters

The names are the same for both products. A script declares them in its `transitus:parameters` block ([Script parameters](cli-reference.md#script-parameters)), so `transitus-cli run-script --arg name=value` checks them before the script starts

| Parameter | Default | Meaning |
| --- | --- | --- |
| `url` | none, required | Base URL of the server, for example `https://netbox.example.net` |
| `auth_file` | empty | Path of a file that holds the API token. Wins over `auth_name` when set |
| `auth_name` | `netbox` or `nautobot` | Name of the vault script secret that holds the API token. The manifest `secrets` key must list it |
| `root` | empty | Name of a folder to put the tree under. Empty puts the tree at the top level |
| `sync_devices` | on | Keep a session for each device. Off deletes the sessions the script made for devices on the next run |
| `sync_vms` | on | Keep a session for each virtual machine. Off deletes the sessions the script made for virtual machines on the next run |
| `device_folder` | empty | Name of a folder to create below the role folder of each device. Empty puts devices directly in the role folder |
| `vm_folder` | empty | Name of a folder to create below the role folder of each virtual machine. Empty puts them directly in the role folder |
| `unknown_location_folder` | `Unknown` | Name of the folder for a device or virtual machine with no site or location. Empty puts it at the top of the tree |
| `include_tags` | empty | Comma-separated tags; a device or virtual machine needs at least one. Empty takes everything. |
| `exclude_tags` | empty | Comma-separated tags; a device or virtual machine with any of them is left out |
| `require_ip` | on | Leave out devices and virtual machines without a primary IP. A session one of them already has is kept as it is |
| `rack_info` | on | Keep the session description in step with the device's rack |
| `copy_tags` | on | Put the tags of the device or virtual machine on the session as `<source>:<tag name>` and keep them in step |
| `use_vault_field` | on | Assign a vault credential from a custom field of the device or virtual machine |
| `vault_field` | `transitus_vault_entry` | Key of that custom field, entered exactly as defined on the server - not its label. A dotted path such as `vault.entry` reads a nested value |
| `vault_labels` | empty | Comma-separated credential labels the server may name; `*` stands for any text. Empty allows every label |
| `keep_existing_logins` | off | Never replace the credential a session already has. A session without one still gets one |
| `insecure_http` | off | Send the API token over an `http://` URL that is not on this machine. The token then travels in clear text. Without it such a URL is refused |
| `protocol_rules` | empty | One rule per line, `PROTOCOL: keys => values`, that picks the protocol of each session from the fields of its device or virtual machine, see [Protocol rules](#protocol-rules). Empty leaves every protocol as it is |
| `max_delete_percent` | `100` | Deletion limit: refuse a run that would delete more than this percentage of the managed sessions, see [Deletion limit](#deletion-limit). `100` means no limit; `25` suits scheduled runs |
| `apply` | off | Off is a dry run that only reports. On saves the changes |

Runs before the `vm_folder` default became empty put virtual machines in `Servers`: the next run with `apply` on moves those sessions once and deletes the emptied `Servers` folders. Set `vm_folder=Servers` to keep that layout

A folder name is trimmed, and a name with a `/` is refused with exit code 2 because `/` separates the folders of a path

Neither `auth_file` nor `auth_name` contains a credential word, so `--arg auth_file=...` and `--arg auth_name=...` work. A parameter whose name contains `token`, `secret`, `credential`, `api_key` or `password` would be refused on the command line, which is why the token is never a parameter

## API token

The token comes from one of two places, in this order, and nowhere else. No environment variable is read and there is no secret parameter in the run dialog

1. `auth_file`, when it is not empty. The file is read once and one trailing newline is removed. An empty file is an error
2. The vault script secret `auth_name`, read with `secrets.get` (scope `secrets:read`). You store the value in the Credentials window; the script can read only the names its manifest lists in `secrets`

A failure to get the token ends the run with one line that names the source and exit code 2. The failures are: the file is missing, unreadable or empty; the secret is missing, is not listed in the manifest, the vault is locked or unavailable, or policy forbids reading it. The token never appears in the output

NetBox accepts two token formats, and the script picks the header from the token. A token that starts with `nbt_` (NetBox 4.5 and later, version 2) is sent as `Authorization: Bearer <token>`; any other token as `Authorization: Token <token>`. Nautobot always gets `Authorization: Token <token>`

## Manifest

A Python script cannot declare `network` or `filesystem`, so the manifest holds only API scopes and the secret name

| Script | Manifest |
| --- | --- |
| NetBox | `api = ["sessions:read", "sessions:write", "vault:list", "credentials:assign", "secrets:read"]` and `secrets = ["netbox"]` |
| Nautobot | `api = ["sessions:read", "sessions:write", "vault:list", "credentials:assign", "secrets:read"]` and `secrets = ["nautobot"]` |

`credentials:assign` lets a run save a session with a credential it looked up, or move a session that signs in with one to another host, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials). A copy of a script whose `api` line lacks it fails with `permission_denied` until the line is updated. Using another `auth_name` means editing the `secrets` line to list it

## Folder tree

Sessions are placed in this tree, with a `/` between the levels:

```text
[<root>/]<top location>/<sub locations...>/<role>/[<device or vm folder>/]<name>
```

| Product | Locations of the tree |
| --- | --- |
| Nautobot | The device's `location` and its chain of `parent` locations, whatever their location types. A virtual machine has no location of its own, so it takes the `location` of its cluster |
| NetBox | The `site`, then the device's `location` (when set) and its chain of parent locations. A virtual machine has a `site` but no `location` |

- `<role>` is the device or virtual machine role. An object without a role skips that level
- `<device or vm folder>` is `device_folder` for a device and `vm_folder` for a virtual machine, each skipped when empty. With the defaults both sit directly in the role folder, and a name set in either parameter creates a folder of that name below the role folder
- A device or virtual machine with no site and no location goes under one folder named by `unknown_location_folder` instead of the location levels, for example `Unknown/<role>/<name>`. With `unknown_location_folder` empty it goes at the top of the tree, below `<root>`

A folder in the tree is reused when a folder with that name already exists at that place, and created otherwise. Changing `device_folder` or `vm_folder` moves the sessions of the script, and the folders that this empties are deleted

## Ownership and safety

Every session a script creates carries two tags, where `<source>` is `netbox` or `nautobot` and `<id>` is the device id on the server. `<server>` is the host name and port of `url`, followed by its path when it has one, for example `netbox.example.net:443` or `example.net:8443/netbox`. The port is always written, also the default of the scheme; a `,` in the path is written as `%2C`:

- `inventory:<source>:<server>`
- `inventory:<source>:<server>:device:<id>`

The session of a virtual machine carries `inventory:<source>:<server>:vm:<id>` instead of the device tag, with the id of the virtual machine. A device and a virtual machine can have the same id; the two tags keep them apart. A URL too long for a tag of 256 characters is refused with exit code 2. A `url` with another host, port or path is another server: its run does not own the sessions the earlier one made and reports them as a `conflict`

A script changes only what it owns:

- Only a session that carries the device or virtual machine tag is updated, moved or deleted. Turning `sync_devices` or `sync_vms` off makes every session of that kind unwanted, so the next run deletes them and the folders they emptied. The other tags of a managed session are kept, except the copied device tags described in [Tags](#tags)
- A session without the device tag but with the same name in a folder of the tree is left alone and reported as a `conflict`. It is not adopted
- A device or virtual machine the server returns without a name, or without a primary IP while `require_ip` is on, keeps the session it has: it is not updated, moved or deleted, and reported as `skip <folder>/<name>: kept, <reason>`. One that `include_tags` or `exclude_tags` leaves out, or whose kind is turned off, stays deletable
- A folder is deleted only when this run emptied it and it has no subfolders
- Manual folders and manual sessions are therefore never changed

### Tags of earlier versions

Earlier versions wrote `<host>` alone, without the port, so two servers on one host shared their tags. Such a session is taken over only when the server still returns its device or virtual machine and both the name and the host of the session are those the run would give it. It then gets the new tags, loses the old ones and is listed as `update` with `ownership tag` (or as `move` when it is in another folder). Every other session with an old tag is left as it is, reported as `skip <folder>/<name>: tagged without port, not changed`, and never deleted, also when its device is gone. It holds its name like a session made by hand, so a device with the same name is a `conflict`. A device renamed since the last run of the earlier version gets a new session beside the old one. Delete or rename the old session yourself

### Deletion limit

With `max_delete_percent` below `100`, a run is refused as a whole when it would delete more than 5 sessions and more than that percentage of the managed sessions of this server, or when the server returns no device and no virtual machine while managed sessions exist. Deleted folders are not counted. A refused run prints the plan, changes nothing and ends with exit code 3 and the line `error: refused: this run would delete N of M managed sessions. ...`. A dry run prints the same as a warning and ends with exit code 0. A scheduled run is never asked: `transitus-cli` reports exit code 1 and `the script exited with code 3`

With a limit set, turning `sync_devices` or `sync_vms` off can need `--arg max_delete_percent=100` for that one run. A copy of an earlier version of a script ignores the parameter without an error, so copy the script again before you rely on it

The fields a run owns on a session it manages:

| Field | When |
| --- | --- |
| `name`, folder | Always |
| `protocol.host` | Always |
| `protocol.protocol`, `protocol.port` | When `protocol_rules` is not empty |
| The two tags above | Always |
| Tags that start with `<source>:` | When `copy_tags` is on |
| `description` | When `rack_info` is on |
| `protocol.credential` | When `vault_field` resolves to a vault entry |

Everything else (profiles, authentication method, and the protocol and port while `protocol_rules` is empty) is set when the session is created, as SSH on port 22, and kept on later runs

## Host

The host of a session is the primary IP of the device without its prefix length: `primary_ip` or `primary_ip4`, then `primary_ip6`. A device or virtual machine without one gets its name as host, which only happens when `require_ip` is off

## Description

With `rack_info` on, the description is the line

```text
Rack <rack> (<rack location or group>) U<position> <face>
```

built from the device and the racks list, for example `Rack R01 (Room 101) U7 front`. A device without a rack gets an empty description. With `rack_info` off the description is not touched

## Credential lookup

With `use_vault_field` on, the value of the custom field whose key is `vault_field` (the key as defined on the server, not its label) is looked up with `vault.find` (scope `vault:list`) as a credential label. A found entry becomes `protocol.credential`. The reasons `missing`, `ambiguous` and `unavailable`, and an empty or absent field, leave the credential as it is and are counted in the result. A dotted `vault_field` such as `vault.entry` is first tried as a literal key, then walked through nested mappings of the custom fields and then of the whole record (so `custom_fields.vault.entry` also works); lists are not indexed. A value of the form `{value, label}`, as Nautobot returns for a choice field, uses its `value`. The API does not check that a credential id exists

With `vault_labels` set, only a label that one of its entries matches is looked up. Another label leaves the credential as it is and is counted as `Credentials not allowed`. The match is of the whole label and regards case; `*` is the only wildcard

A session that signs in with another credential than the server names is given the named one. With `keep_existing_logins` on it keeps its own, also across a protocol switch, and the run prints `skip <folder>/<name>: credential kept, the server names "<label>"`

An entry's **Allowed scripts** list applies to these runs. A save Transitus refuses is made once more without the login when the session has none of its own to lose, and the session is skipped otherwise, see [When a login is refused](inventory-sync.md#when-a-login-is-refused). A locked vault therefore leaves a session with a saved login at its old address until a run with the vault unlocked. A VNC session gets a credential only when its security type checks the server (VeNCrypt over TLS or RA2, set on the VNC default profile for example); without such a type it is created without the login and the run ends with a warning

### What the server decides

Whoever can edit the inventory chooses the host and the credential of each managed session, and with it where a saved credential is sent. Give edit rights on the server with that in mind. `vault_labels` bounds which entries the server may name, and `keep_existing_logins` stops existing sessions from moving to another entry. Neither stops a host change: the host follows the server, and when the session keeps its saved credential the run says `the saved credential will be used on the new host`, counts it as `Credential sent to a new host` and ends with a warning. A copy of an earlier version of a script ignores both parameters without an error, so copy the script again before you rely on them

## Filters

`include_tags` and `exclude_tags` are matched in the script on the `tags` the server returns for each device. An entry matches a tag by name or slug, compared without regard to case. Nautobot tags have no slug, so only the name matches there

A device without a name is skipped and reported, whatever the filters say

## Tags

With `copy_tags` on, each tag of a device or virtual machine is put on its session as `<source>:<tag name>`, for example `netbox:Production` or `nautobot:lab`. The name is used, not the slug. Names are trimmed, a name that is empty or holds a comma or a control character is left out, and a tag longer than 256 characters is cut

The run owns the tags that start with `<source>:`: it adds the current ones and removes the ones the device or virtual machine no longer has. It never changes any other tag, so tags you add by hand and the two ownership tags stay. A tag you type yourself as `<source>:...` is removed on the next run unless the device or virtual machine has it. A session holds at most 32 tags; the ownership tags and your own tags come first and copied tags fill the rest in server order. With `copy_tags` off the copied tags are not added, removed or compared

## Protocol rules

With `protocol_rules` set, each session gets the protocol the rules choose for its device or virtual machine. Without rules the scripts create SSH sessions and never touch the protocol again

One rule per line, in the form

```text
PROTOCOL: keys => values
```

- `PROTOCOL` is `Ssh`, `Telnet`, `Rdp`, `Vnc`, `Sftp`, `Scp` or `Ftp`. `Serial` and `LocalShell` have no host and are refused
- `keys` and `values` are comma-separated lists of regular expressions. Use `|` for alternatives inside one entry, because a comma always separates entries. Blank lines and lines that start with `#` are ignored
- A rule matches when any key matches the name of a field of the device and any value matches the text in that field. Keys and values are matched against the whole name or value, in any case. Write `.*windows.*` to match a value that contains `windows`
- The first rule that matches wins. When rules are set and none matches, the session is SSH, so the rules describe the whole result

The key names are:

| Key | Field |
| --- | --- |
| `role` | The role name or slug |
| `platform` | The platform name or slug |
| `status` | The status value or label |
| `tag`, `tags` | The name or slug of any tag |
| `custom_fields.<key>` | A custom field, for example `custom_fields.os` |
| `device_type.model`, `cluster.name` | The model of the device type, the name of the cluster |
| any dotted path | Any other field of the row, for example `site.name` |

Comments and config contexts are not searched, nesting deeper than four levels is not read, and a field with no value matches nothing

The protocol of a managed session is set on every run, so a protocol changed by hand goes back to the one the rules give, like the host. A switch drops the settings of the old protocol, such as SSH algorithms or RDP display options, and keeps the name, folder, tags, host and credential. It updates the same session and never creates a second one. SSH sessions keep port 22; the other protocols get their default port. An invalid rule ends the run with exit code 2 before anything is created

Examples:

```text
Rdp: role,tag => windows,windows_server
Vnc: platform => esxi.*
Telnet: custom_fields\.os => ios
```

- The first sends devices whose role or a tag is exactly `windows` or `windows_server` to RDP
- The second sends devices whose platform name or slug starts with `esxi` to VNC
- The third sends devices whose custom field `os` is `ios` to Telnet. The key is a regular expression, so the dot is escaped

A value without `.*` must equal the whole text: `Rdp: tag => windows` does not match a device tagged `windows_server`

## Server API

Both scripts use the REST API with `GET /api/dcim/devices/`, `/api/dcim/locations/` and `/api/dcim/racks/`, and for NetBox also `/api/dcim/sites/`. With `sync_vms` on they also read `/api/virtualization/virtual-machines/`, and the Nautobot script `/api/virtualization/clusters/` for the location of each cluster. With `sync_devices` off the devices and racks are not read, and with `sync_vms` off the virtual machines and clusters are not

- Every list is read with `limit=200` and an `offset` the script computes. The script never follows the `next` link, because its scheme and host can be wrong behind a proxy
- Every device and virtual machine is read, those without a primary IP included, so that the script can keep their sessions
- NetBox custom fields are read as `custom_fields[<name>]`, Nautobot custom fields as `custom_fields[<key>]`
- Nautobot requests add `?depth=1` and pin no API version, so they work on Nautobot 2.x and 3.x. A choice field such as the rack face arrives as a string or as `{value, label}`, and the script accepts both

## Output

The script prints one line per change, starting with the action: `create`, `update`, `move`, `delete`, `conflict` or `skip`. It calls `run.set_progress` as the devices are planned, at most when the progress moved by 1% or a quarter of a second passed and always at the end, and a refused progress update never stops the sync. A large sync sends many requests; the Python client repeats one that the local API's rate limit refused, see [Show progress and a result](scripting-api.md#show-progress-and-a-result). It calls `run.set_result` with the counts

The lines of a plan show what would be written:

```text
create Berlin/Firewall/edge-fw2: host 10.0.0.9, credential "netops-ro"
update Berlin/Firewall/edge-fw1: host 10.0.0.1 -> 10.9.9.9, credential entry 1a2b3c4d -> "netops-ro", tags +netbox:lab -netbox:Production
move lab-sw1 -> Munich/Access Switch/lab-sw1: protocol Ssh -> Telnet, description "" -> "Rack R02 U1 rear"
```

An old credential shows its label when this run looked up the same entry, else `entry` and the first 8 characters of its id, and `none` when the session has none. Control and bidirectional characters in text of the server or the store are written as escapes such as `\x1b`, and each value and name is cut at 80 characters

The last line is

```text
done: <c> created, <u> updated, <d> deleted, <k> conflicts
```

Without `apply` it starts with `would` and reports what a run would do, with the same counts

The script exits with `0` after a run, `1` when the server cannot be read, `2` for a wrong parameter or token and `3` when the [deletion limit](#deletion-limit) refused the run

## Test fixtures

The scripts are tested without a server:

| Path | Holds |
| --- | --- |
| `crates/transitus-script/tests/fixtures/inventory/<product>/` | Canned JSON of the lists above, in the server's page format. It covers nested locations, three roles, a device without an IP (and one with only an IPv6 address), one without a name, devices without a rack, include and exclude tags, custom fields naming a label that is unique, one that is shared by two vault entries and one that does not exist, and an empty field. The virtual machines cover one with a site or cluster location, one without, one without an IP or role, and one that has the id of a device |
| `sdk/python/tests/inventory_server.py` | A stub server on 127.0.0.1 that serves those files with `limit` and `offset`, refuses a request whose `Authorization` header does not match the product's token, caps `limit` at a page size you set, points `next` at a wrong host, and records every request |

The stub accepts the tokens that `crates/transitus-script/examples/rpc_fixture.rs` serves as the `netbox` and `nautobot` script secrets: a `nbt_` token with `Bearer` for NetBox and a classic token with `Token` for Nautobot
