# SmartScreen, Mark of the Web and unsigned binaries

Audience: administrators

Transitus does not sign its Windows binaries. `transitus.exe`, `transitus-cli.exe` and the MSI carry no Authenticode signature, and there is no signing step in the build (`xtask package` and the release pipeline). The minisign signature on `release-manifest.json` is a different thing: Transitus's own updater checks it, Windows never does. This page is informational. It describes Windows behaviour and does not change what Transitus does

## What users see

| Situation | What Windows does |
| --- | --- |
| A file downloaded in a browser and run (MSI, zip contents, exe) | Microsoft Defender SmartScreen shows "Windows protected your PC". The user must choose "More info" and then "Run anyway" |
| The same on a managed machine where policy removes the bypass | The user cannot continue at all |
| Windows 11 with Smart App Control on | Unsigned files are blocked unless they have a positive reputation, whether or not they came from the internet |
| A file with no Mark of the Web (copied from an internal share, or pushed by your deployment tool) | No SmartScreen download warning. Other controls such as AppLocker or WDAC still apply |

SmartScreen weighs two things: the publisher (is the file signed, by whom) and the reputation of the file's hash. With no signature the publisher signal is empty, so only the hash counts. Reputation builds from how many users run that exact file, and it starts from zero for every new version, because nothing links an unsigned version to the one before it. Expect the warning on every release for a long time. Microsoft says plainly that a signed file can also warn until it earns reputation; no certificate removes that

Sources: [SmartScreen reputation for Windows app developers](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation)

## Mark of the Web

A browser stamps a downloaded file with a `Zone.Identifier` stream (the Mark of the Web, zone 3 for the internet). SmartScreen acts on that mark, and it exists only on NTFS volumes. `Unblock-File` removes it, which does what the "Unblock" check box in the file properties does. It removes the marker only and does not scan the file

```powershell
Unblock-File -Path .\transitus-<version>-windows-x86_64.msi
```

Transitus does the same for files it downloads from a server on Windows. The cached copy it makes to open or view a server file always gets the `Zone.Identifier` stream (`ZoneId=3`), so the opened file is treated as an internet download: SmartScreen applies, Office opens a document in Protected View and macros stay blocked. A file the user downloads into a folder gets the same stream while the **Mark downloads as from the internet** setting is on, which is the default (see the [settings](../user/settings.md) reference). The stream carries only the zone, no host or address. On a volume that is not NTFS the stream cannot be written and the file is left unmarked without an error

Do not treat unblocking as verification. Verify the package first ([deployment.md](deployment.md#choose-and-verify-a-package)), then unblock or distribute it

## Pre-approving Transitus in a managed fleet

Nothing in Transitus enrolls it with SmartScreen, AppLocker or WDAC. These are the options Windows gives you

- Distribute through your management tool (Intune, Configuration Manager, a Group Policy software install) so that users never run a downloaded file. Files delivered that way are not browser downloads and normally carry no mark
- Microsoft notes that enterprises may serve files from Trusted Intranet locations that SmartScreen does not review, and that administrators may submit files for review through the [Microsoft Security Intelligence portal](https://www.microsoft.com/en-us/wdsi/filesubmission). Each release is a new file, so a submission covers one version
- If you use AppLocker or WDAC, there is no publisher to trust, so allow by file hash (one rule per executable per release: `transitus.exe`, `transitus-cli.exe` and any executable in the bundled `python-runtime` folder your rule set covers) or by path. A path rule on a per-machine install under Program Files is reasonable. A path rule on a folder users can write to lets any user-placed program run, so avoid it. A per-user MSI install lives under the user's own profile, which is such a folder
- Do not advise users to switch SmartScreen off. A blanket exception costs more protection than one allowed application

Every update changes the file hashes, so hash rules need refreshing with each release. Include that in your release intake. Updates from inside the app change the hashes too ([updates](../user/updates.md)), unless you turn them off ([update check policy](update-check-policy.md))

## What the signatures you do get cover

| Signature | Covers | Checked by |
| --- | --- | --- |
| minisign on `release-manifest.json` | The version and the SHA-256 and size of every asset | You, by hand ([release process](../dev/release-process.md)). Transitus's updater, before it installs anything |
| `SHA256SUMS` | The package bytes you downloaded | You, with `sha256sum` or `Get-FileHash` |
| Authenticode | Nothing: not used | Windows, which is why SmartScreen warns |

Together the manifest signature and the checksums tell you that a package is the one the maintainer published. They do not give you a publisher identity that Windows understands, and an unsigned binary can never reach the reputation a signed one can inherit between versions. If your policy requires signed software, Transitus does not meet it
