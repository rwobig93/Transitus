"""The distributions the lanes run on and the containers they run in: the pinned image table of `scripts/builtin-scripts-e2e.sh`, the
package names per family and one throwaway container with its cleanup."""

# region Imports

# Python native packages
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

# Local packages
from transitus_sysadmin import CommandResult

from .exec_remote import Docker

# endregion

# region Globals

SCRIPT_PATH = Path(__file__).resolve().parents[3] / "scripts" / "builtin-scripts-e2e.sh"
LABEL = "transitus-e2e"
# Written by `LaneContext.defer`; the driver and scripts/builtin-scripts-e2e.sh run it before a container is removed.
CLEANUP_FILE = "/run/transitus-e2e-cleanup.sh"
INSTALL_TIMEOUT_S = 900
_TABLE_ENTRY = re.compile(r'^\s+"([a-z0-9-]+)=([^"]+)"\s*$')
PIN = re.compile(r"@sha256:[0-9a-f]{64}$")

# endregion


# region Classes


@dataclass(frozen=True)
class Distro:
	"""One image under test; `family` is the package-manager family (`rhel` dnf, `debian` apt, `suse` zypper)."""

	key: str
	family: str
	reference: str

	def packages(self, *logical: str) -> list[str]:
		"""The distribution's names of the given logical packages."""
		return [name for item in logical for name in Packages.NAMES[item][self.family]]

	def install_line(self, *logical: str) -> str:
		names = " ".join(self.packages(*logical))
		match self.family:
			case "rhel":
				return f"dnf install -y {names}"
			case "debian":
				return f"apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends {names}"
			case _:
				return f"zypper -n --gpg-auto-import-keys refresh && zypper -n install --no-recommends {names}"


class Packages:
	"""Logical package groups with each family's names. An empty list means the family needs nothing extra."""

	NAMES: ClassVar[dict[str, dict[str, list[str]]]] = {
		"core": {"rhel": ["openssl", "findutils", "util-linux"], "debian": ["openssl", "findutils", "util-linux"], "suse": ["openssl", "findutils", "util-linux"]},
		"net": {"rhel": ["iproute"], "debian": ["iproute2"], "suse": ["iproute2"]},
		"procps": {"rhel": ["procps-ng"], "debian": ["procps"], "suse": ["procps"]},
		"ssh": {"rhel": ["openssh-clients"], "debian": ["openssh-client"], "suse": ["openssh-clients"]},
		"lvm": {
			"rhel": ["lvm2", "xfsprogs", "e2fsprogs", "parted", "cloud-utils-growpart"],
			"debian": ["lvm2", "xfsprogs", "e2fsprogs", "parted", "cloud-guest-utils"],
			"suse": ["lvm2", "xfsprogs", "e2fsprogs", "parted", "growpart", "util-linux-systemd"],
		},
		"systemd": {"rhel": ["systemd"], "debian": ["systemd", "systemd-sysv"], "suse": ["systemd"]},
		"docker": {"rhel": [], "debian": ["docker.io", "iproute2", "procps", "busybox-static", "iptables", "ca-certificates"], "suse": []},
	}


class ImageTable:
	"""The `IMAGES` table of `scripts/builtin-scripts-e2e.sh`: one `"name=reference"` line per distribution. The shell script is the one
	place that lists the images."""

	FAMILIES: ClassVar[dict[str, str]] = {"rocky9": "rhel", "fedora": "rhel", "debian12": "debian", "ubuntu2404": "debian", "leap": "suse"}

	def __init__(self, entries: dict[str, str]) -> None:
		self.entries = entries

	@classmethod
	def read(cls, path: Path = SCRIPT_PATH) -> "ImageTable":
		text = path.read_text(encoding="utf-8")
		start = text.index("IMAGES=(")
		entries: dict[str, str] = {}
		for line in text[start:].splitlines()[1:]:
			if line.strip() == ")":
				break
			match = _TABLE_ENTRY.match(line)
			if match is None:
				raise ValueError(f"{path.name}: not an image table line: {line.strip()!r}")
			entries[match.group(1)] = match.group(2)
		return cls(entries)

	def distro(self, key: str) -> Distro:
		return Distro(key, self.FAMILIES[key], self.entries[key])

	def unpinned(self) -> list[str]:
		"""Entries whose reference does not end in `@sha256:<64 hex digits>`."""
		return [key for key, reference in self.entries.items() if PIN.search(reference) is None]


class Container:
	"""One throwaway container of a distro. It is labelled with the run id, so the shell wrapper can remove it when the driver is killed."""

	def __init__(self, docker: Docker, distro: Distro, run_id: str, lane: str, *, privileged: bool = False, volumes: Sequence[str] = (), systemd: bool = False) -> None:
		self.docker = docker
		self.distro = distro
		self.privileged = privileged or systemd
		self.volumes = tuple(volumes)
		self.systemd = systemd
		self.name = f"transitus-e2e-{distro.key}-{lane}-{secrets.token_hex(3)}"
		self.__run_id = run_id
		self.started = False

	def start(self) -> None:
		flags = (["--privileged"] if self.privileged else []) + [word for volume in self.volumes for word in ("-v", volume)]
		command = ["sleep", "infinity"]
		if self.systemd:
			# The images ship no systemd: the first process installs it and then becomes the init (`exec` keeps PID 1). /run and /tmp are
			# tmpfs mounts, as systemd expects.
			flags += ["--tmpfs", "/run", "--tmpfs", "/tmp"]
			command = ["sh", "-c", f"{self.distro.install_line('systemd')} && exec /sbin/init"]
		self.docker.run("run", "-d", "--label", f"{LABEL}={self.__run_id}", "--name", self.name, *flags, self.distro.reference, *command, check=True)
		self.started = True

	def wait_for_systemd(self, timeout_s: float = INSTALL_TIMEOUT_S) -> None:
		"""Waits until the init this container installed has finished booting (`running`, or `degraded` when a unit of the image failed)."""
		script = (
			f"for i in $(seq 1 {int(timeout_s // 2)}); do "
			'case "$(systemctl is-system-running 2>/dev/null)" in running|degraded) exit 0;; esac; sleep 2; done; '
			"systemctl is-system-running; exit 1"
		)
		self.sh(script, timeout_s=timeout_s + 30)

	def remove(self) -> None:
		"""Removes the container with its anonymous volumes."""
		if self.started:
			self.docker.run("rm", "-f", "-v", self.name)
			self.started = False

	def sh(self, script: str, *, timeout_s: float = 120, check: bool = True) -> CommandResult:
		"""Runs `sh -c script` as root; with `check`, a failure raises with the output."""
		result = self.docker.run("exec", self.name, "sh", "-c", script, timeout_s=timeout_s)
		if check and not result.ok:
			raise RuntimeError(f"in {self.name}: `{script[:120]}` failed (exit {result.exit_code}, timed out {result.timed_out}): {result.output.strip()[-600:]}")
		return result

	def install(self, *logical: str) -> None:
		line = self.distro.install_line(*logical)
		self.sh(line, timeout_s=INSTALL_TIMEOUT_S)


# endregion
