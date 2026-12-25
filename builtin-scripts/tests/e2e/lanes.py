"""The e2e lanes, one class each. `LANES` is the registry `run_lane.py` and `scripts/builtin-scripts-e2e.sh --list` agree on."""

# region Imports

# Python native packages
import re
import secrets
from typing import ClassVar

# Local packages
from transitus_sysadmin import ExitCode

from .containers import Container, Distro
from .exec_remote import ExecUi
from .lane_base import Lane, LaneContext

# endregion


# region Classes


class ReportText:
	"""Lines the reports of the scripts lead with."""

	# The severity headline: counts by severity (`1 critical, 2 warnings`) or the all-clear text.
	HEADLINE = re.compile(r"^(all clear, nothing to report|\d+ critical(, \d+ warnings?)?|\d+ warnings?)$", re.MULTILINE)

	@classmethod
	def has_headline(cls, output: str) -> bool:
		return cls.HEADLINE.search(output) is not None


class ReadonlyLane(Lane):
	"""Reports that need no systemd: they exit 0 and never run a mutating command."""

	name = "readonly"
	scripts = ("health-report", "updates", "firewall-status")
	packages = ("core", "net", "procps")

	# Every section of the health report except `services`, which asks systemd.
	SECTIONS = ("load", "memory", "disks", "network", "logs", "logins", "reboot", "time", "top_usage")
	HEADINGS = ("== Load and uptime ==", "== Memory ==", "== Disks and inodes ==", "== Network sockets ==", "== Biggest disk consumers ==")

	def run(self, ctx: LaneContext) -> None:
		report = ctx.run_script("health-report", [f"sections={','.join(self.SECTIONS)}"])
		ctx.expect_run(report, "health-report", outcome="nothing to do")
		ctx.expect(not report.mutated, "health-report ran a mutating command")
		ctx.expect(ReportText.has_headline(report.output), "health-report: no severity headline (`N critical, N warnings` or `all clear, nothing to report`)")
		for heading in self.HEADINGS:
			ctx.expect(heading in report.output, f"health-report: no `{heading}` section")
		ctx.expect(re.search(r"^Mem\s+\d", report.output, re.MULTILINE) is not None, "health-report: the memory table has no Mem row")
		updates = ctx.run_script("updates", ["mode=report"])
		ctx.expect(updates.code is ExitCode.OK, f"updates: exit code {updates.code.name}, expected OK")
		ctx.expect(not updates.mutated, "updates (report) ran a mutating command")
		ctx.expect("Outcome:" in updates.output, "updates: no summary")
		if ctx.available("firewall-status"):
			firewall = ctx.run_script("firewall-status")
			ctx.expect(firewall.code is ExitCode.OK, f"firewall-status: exit code {firewall.code.name}, expected OK")
			ctx.expect(not firewall.mutated, "firewall-status ran a mutating command")
			ctx.expect(ReportText.has_headline(firewall.output), "firewall-status: no severity headline")
			ctx.expect("Active firewall: none" in firewall.output, "firewall-status: a container has no firewall, but the report names one")


class CleanupLane(Lane):
	"""`20-disk-cleanup` deletes old files in the allowlisted roots only, cleans the package cache and leaves everything else."""

	name = "cleanup"
	scripts = ("disk-cleanup",)
	packages = ("core", "procps")

	CACHE_ROOTS: ClassVar[dict[str, str]] = {"rhel": "/var/cache/dnf /var/cache/libdnf5", "debian": "/var/cache/apt/archives", "suse": "/var/cache/zypp"}
	CLEAN_COMMANDS: ClassVar[dict[str, tuple[str, ...]]] = {"rhel": ("dnf clean all", "dnf5 clean all"), "debian": ("apt-get clean",), "suse": ("zypper -n clean --all",)}
	DELETED = ("/tmp/e2e-old.txt", "/var/tmp/e2e-old.txt", "/var/log/e2e-old.log.1.gz", "/var/log/e2e-older.log.old")
	KEPT = (
		"/tmp/e2e-fresh.txt",
		"/var/tmp/e2e-mid.txt",
		"/var/log/e2e-fresh.log.gz",
		"/var/log/e2e-active.log",
		"/srv/e2e/old.txt",
		"/root/e2e-old.txt",
		"/etc/e2e-old.conf",
		"/opt/e2e-old.txt",
	)

	def run(self, ctx: LaneContext) -> None:
		roots = self.CACHE_ROOTS[ctx.distro.family]
		# The files hold data: the script measures what it frees, and an empty file counts as nothing to do.
		ctx.sh(
			"mkdir -p /srv/e2e /opt /var/cache/apt/archives; "
			f"for f in {' '.join(self.DELETED + self.KEPT)}; do head -c 4096 /dev/zero > $f; done; "
			"touch -d '20 days ago' /tmp/e2e-old.txt /var/tmp/e2e-mid.txt /srv/e2e/old.txt /root/e2e-old.txt /etc/e2e-old.conf /opt/e2e-old.txt; "
			"touch -d '60 days ago' /var/tmp/e2e-old.txt /var/log/e2e-old.log.1.gz /var/log/e2e-older.log.old /var/log/e2e-active.log",
		)
		ctx.sh("head -c 262144 /dev/zero > /var/cache/apt/archives/e2e_1.0_all.deb")
		before = self.__cache_kib(ctx, roots)
		ctx.expect(before > 0, "the package cache is empty before the run; the lane has nothing to clean")
		ui = ExecUi(tick=frozenset({"temp", "package_caches", "rotated_logs"}))
		declined = ctx.run_script("disk-cleanup", [], ExecUi(accept=False, tick=ui.tick))
		ctx.expect_run(declined, "disk-cleanup (plan declined)", outcome="declined, nothing was changed", code=ExitCode.DECLINED)
		ctx.expect(not declined.mutated, "disk-cleanup ran a mutating command although the plan was declined")
		ctx.expect(all(ctx.exists(path) for path in self.DELETED), "disk-cleanup deleted a file although the plan was declined")
		run = ctx.run_script("disk-cleanup", [], ui)
		ctx.expect_run(run, "disk-cleanup", outcome="applied")
		for path in self.DELETED:
			ctx.expect(not ctx.exists(path), f"disk-cleanup: {path} is old and should be deleted")
		for path in self.KEPT:
			ctx.expect(ctx.exists(path), f"disk-cleanup: {path} should have been kept")
		ctx.expect(any(run.ran(text) for text in self.CLEAN_COMMANDS[ctx.distro.family]), f"disk-cleanup: none of {self.CLEAN_COMMANDS[ctx.distro.family]} was run")
		after = self.__cache_kib(ctx, roots)
		ctx.expect(after < before, f"disk-cleanup: the package cache did not shrink ({before} KiB before, {after} KiB after)")
		again = ctx.run_script("disk-cleanup", [], ExecUi(tick=frozenset({"temp", "rotated_logs"})))
		ctx.expect_run(again, "disk-cleanup (second run)", outcome="nothing to do")
		ctx.expect(not again.mutated, "disk-cleanup (second run) ran a mutating command")

	@staticmethod
	def __cache_kib(ctx: LaneContext, roots: str) -> int:
		out = ctx.sh(f"du -sk {roots} 2>/dev/null | awk '{{s+=$1}} END {{print s+0}}'")
		return int(out.strip() or 0)


class UsersLane(Lane):
	"""`12-users-list`, `13-user-ssh-keys` and `14-user-account`: a key is added once (second run changes nothing), removed again, and lock and unlock change `passwd -S`."""

	name = "users"
	scripts = ("users-list", "user-ssh-keys", "user-account")
	packages = ("core", "ssh")

	USER = "alice"
	NOLOGIN_USER = "e2e-nologin"

	def run(self, ctx: LaneContext) -> None:
		self.__planted_link(ctx)
		ctx.sh(f"useradd -m -s /bin/sh {self.USER} && echo '{self.USER}:E2e-pass-1' | chpasswd && ssh-keygen -q -t ed25519 -N '' -C e2e-key -f /tmp/e2e_key")
		key = ctx.sh("cat /tmp/e2e_key.pub").strip()
		home = f"/home/{self.USER}"
		add = ["action=add", f"user={self.USER}", f"public_key={key}"]
		first = ctx.run_script("user-ssh-keys", add)
		ctx.expect_run(first, "user-ssh-keys add", outcome="applied")
		ctx.expect(self.__mode(ctx, f"{home}/.ssh") == "700", "the .ssh folder is not mode 700")
		ctx.expect(self.__mode(ctx, f"{home}/.ssh/authorized_keys") == "600", "authorized_keys is not mode 600")
		ctx.expect(ctx.sh(f"stat -c %U:%G {home}/.ssh/authorized_keys").strip().startswith(f"{self.USER}:"), "authorized_keys is not owned by the user")
		ctx.expect(ctx.sh(f"grep -cxF '{key}' {home}/.ssh/authorized_keys").strip() == "1", "the key is not in authorized_keys exactly once")
		second = ctx.run_script("user-ssh-keys", add)
		ctx.expect_run(second, "user-ssh-keys add (second run)", outcome="nothing to do")
		ctx.expect(not second.mutated, "the second add ran a mutating command")
		listed = ctx.run_script("users-list", [])
		ctx.expect(listed.code is ExitCode.OK and self.USER in listed.output and "SHA256:" in listed.output, "list does not show the user with a key fingerprint")
		# Without `public_key` the key to remove is picked: the only key of the account is offered as a select.
		removed = ctx.run_script("user-ssh-keys", ["action=remove", f"user={self.USER}"], ExecUi(selects=["0"]))
		ctx.expect_run(removed, "user-ssh-keys remove", outcome="applied")
		ctx.expect(len(removed.ui.asked("select")) == 1, "user-ssh-keys remove: the key was not picked from a select dialog")
		ctx.expect(ctx.sh(f"grep -cxF '{key}' {home}/.ssh/authorized_keys || true").strip() == "0", "the key is still in authorized_keys")
		ctx.expect(self.__mode(ctx, f"{home}/.ssh/authorized_keys") == "600", "authorized_keys lost mode 600 on removal")
		ctx.expect(self.__status(ctx) == "P", f"the account is not usable before locking ({self.__status(ctx)})")
		missing = ctx.run_script("user-account", [f"user={self.USER}"])
		ctx.expect(missing.code is ExitCode.REFUSED and not missing.mutated, f"user-account without action: exit code {missing.code.name}, expected REFUSED and no change")
		ctx.expect("parameter `action` is required: pass one of lock, unlock, add_to_group" in missing.output, "user-account without action: the refusal does not name the choices")
		root = ctx.run_script("user-account", ["action=lock", "user=root"])
		ctx.expect(root.code is ExitCode.REFUSED and not root.mutated, f"user-account lock root: exit code {root.code.name}, expected REFUSED and no change")
		ctx.expect("refused: `root` is never locked by this script" in root.output, "user-account lock root: the refusal text is missing")
		locked = ctx.run_script("user-account", ["action=lock", f"user={self.USER}"])
		ctx.expect_run(locked, "user-account lock", outcome="applied")
		ctx.expect(self.__status(ctx) == "L", f"passwd -S does not show the account locked ({self.__status(ctx)})")
		unlocked = ctx.run_script("user-account", ["action=unlock", f"user={self.USER}"])
		ctx.expect_run(unlocked, "user-account unlock", outcome="applied")
		ctx.expect(self.__status(ctx) == "P", f"passwd -S does not show the account unlocked ({self.__status(ctx)})")

	def __planted_link(self, ctx: LaneContext) -> None:
		"""Keys of a user with a `nologin` shell, who planted a link where an older script wrote its temporary file."""
		user = self.NOLOGIN_USER
		ctx.sh(f"useradd -m -s \"$(command -v nologin)\" {user} && ssh-keygen -q -t ed25519 -N '' -C e2e-nologin -f /tmp/e2e_nologin && echo untouched > /etc/e2e-target")
		key = ctx.sh("cat /tmp/e2e_nologin.pub").strip()
		keys = f"/home/{user}/.ssh/authorized_keys"
		added = ctx.run_script("user-ssh-keys", ["action=add", f"user={user}", f"public_key={key}"])
		ctx.expect_run(added, "user-ssh-keys add (nologin)", outcome="applied")
		ctx.expect(ctx.sh(f"stat -c %U {keys}").strip() == user, "authorized_keys of the nologin user is not theirs")
		ctx.sh(f"ln -s /etc/e2e-target {keys}.transitus-new")
		removed = ctx.run_script("user-ssh-keys", ["action=remove", f"user={user}", f"public_key={key}"])
		ctx.expect_run(removed, "user-ssh-keys remove (planted link)", outcome="applied")
		ctx.expect(ctx.sh("cat /etc/e2e-target").strip() == "untouched", "the file behind the planted link was changed")
		ctx.expect(ctx.sh("stat -c %U /etc/e2e-target").strip() == "root", "the owner of the file behind the planted link changed")
		ctx.expect(ctx.sh(f"grep -cxF '{key}' {keys} || true").strip() == "0", "the key of the nologin user is still in authorized_keys")

	@staticmethod
	def __mode(ctx: LaneContext, path: str) -> str:
		return ctx.sh(f"stat -c %a {path}").strip()

	def __status(self, ctx: LaneContext) -> str:
		return ctx.sh(f"passwd -S {self.USER}").split()[1][:1]


class CertsLane(Lane):
	"""`34-cert-expiry`: a certificate that ends in 3 days is critical, one that ends in 400 days is fine."""

	name = "certs"
	scripts = ("cert-expiry",)
	packages = ("core",)

	def run(self, ctx: LaneContext) -> None:
		ctx.sh(
			"mkdir -p /etc/pki/e2e && cd /tmp && "
			"openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=e2e-soon.example.test -keyout /tmp/e2e-soon.key -out /etc/pki/e2e/soon.pem 2>/dev/null && "
			"openssl req -x509 -newkey rsa:2048 -nodes -days 400 -subj /CN=e2e-late.example.test -keyout /tmp/e2e-late.key -out /etc/pki/e2e/late.pem 2>/dev/null"
		)
		run = ctx.run_script("cert-expiry", ["dirs=/etc/pki/e2e"])
		ctx.expect(not run.mutated, "cert-expiry ran a mutating command")
		ctx.expect(run.code is ExitCode.OK, f"cert-expiry: exit code {run.code.name}, expected OK")
		ctx.expect("Certificates checked: 2 (expired 0, critical 1, warning 0, ok 1)" in run.output, "cert-expiry: expected one critical and one ok certificate")
		soon = re.search(r"^.*e2e-soon.*$", run.output, re.MULTILINE)
		ctx.expect(soon is not None and "critical" in soon.group(0).lower(), "cert-expiry: the 3-day certificate is not classed critical")
		ctx.expect(re.search(r"^1 critical$", run.output, re.MULTILINE) is not None, "cert-expiry: the report does not lead with the headline `1 critical`")
		clear = ctx.run_script("cert-expiry", ["dirs=/etc/pki/e2e", "warn_days=1", "critical_days=0"])
		ctx.expect(clear.code is ExitCode.OK and ReportText.has_headline(clear.output), "cert-expiry with narrow limits: no headline")
		ctx.expect("all clear, nothing to report" in clear.output, "cert-expiry with narrow limits: the 3-day certificate is still flagged")
		refused = ctx.run_script("cert-expiry", ["dirs=/etc/pki/e2e", "warn_days=3", "critical_days=9"])
		ctx.expect(refused.code is ExitCode.REFUSED and not refused.mutated, f"cert-expiry with warn_days below critical_days: exit code {refused.code.name}, expected REFUSED")
		ctx.expect("warn_days (3) must not be below critical_days (9)" in refused.output, "cert-expiry: the warn_days refusal text is missing")


class LoopVolume:
	"""A sparse file on a loop device with one partition, one physical volume, a volume group of that name and one logical volume holding a
	mounted filesystem. The loop device, the device-mapper volume and the mount belong to the host kernel, so `ctx.defer` removes them
	even when the lane fails."""

	MKFS: ClassVar[dict[str, str]] = {"ext4": "mkfs.ext4 -q", "xfs": "mkfs.xfs -q"}

	def __init__(self, ctx: LaneContext, fstype: str, size_gib: int = 4) -> None:
		self.ctx = ctx
		self.fstype = fstype
		self.size_gib = size_gib
		self.suffix = secrets.token_hex(3)
		self.vg = f"e2e{fstype}{self.suffix}"
		self.image = f"/var/tmp/e2e-{self.vg}.img"
		self.mount = f"/mnt/{self.vg}"
		self.loop = ""
		self.lv = f"/dev/{self.vg}/data"
		self.sentinel = f"{self.mount}/sentinel.bin"

	def build(self) -> None:
		ctx = self.ctx
		ctx.sh(f"truncate -s {self.size_gib}G {self.image}")
		self.loop = ctx.sh(f"losetup -f --show -P {self.image}").strip()
		ctx.defer(
			f"umount -l {self.mount} 2>/dev/null; vgchange -an {self.vg} 2>/dev/null; vgremove -ff -y {self.vg} 2>/dev/null; losetup -d {self.loop} 2>/dev/null; rm -f {self.image}"
		)
		ctx.sh(f"parted -s {self.loop} mklabel gpt mkpart primary 1MiB 100%")
		part = f"{self.loop}p1"
		# The container has no udev, so the partition node is made by hand from the numbers the kernel reports.
		ctx.sh(f"mknod {part} b $(sed 's/:/ /' /sys/class/block/{part.rsplit('/', 1)[1]}/dev)")
		ctx.sh(f"pvcreate -ff -y {part} && vgcreate {self.vg} {part} && lvcreate -y -n data -l 100%FREE {self.vg}")
		ctx.sh(f"{self.MKFS[self.fstype]} {self.lv} && mkdir -p {self.mount} && mount {self.lv} {self.mount}")
		ctx.sh(f"head -c 8388608 /dev/urandom > {self.sentinel} && sha256sum {self.sentinel} > {self.image}.sha")

	def grow_disk(self, gib: int) -> None:
		"""Enlarges the file and tells the loop device, as a hypervisor grows a disk."""
		self.ctx.sh(f"truncate -s +{gib}G {self.image} && losetup -c {self.loop}")

	def lv_bytes(self) -> int:
		return int(self.ctx.sh(f"lvs --noheadings --units b --nosuffix -o lv_size {self.lv} 2>/dev/null").strip())

	def fs_bytes(self) -> int:
		return int(self.ctx.sh(f"df -B1 --output=size {self.mount} | tail -n 1").strip())

	def sentinel_intact(self) -> bool:
		return self.ctx.container.sh(f"sha256sum -c {self.image}.sha", check=False).ok


class LvmLane(Lane):
	"""`01-lvm-expand` grows a partition, physical volume, logical volume and filesystem (ext4 and xfs) after a loop disk was enlarged;
	`02-lvm-add-disk` refuses a loop device, because only sd*, vd*, xvd* and nvme* disks are ever offered."""

	name = "lvm"
	scripts = ("lvm-expand", "lvm-add-disk")
	packages = ("core", "lvm")
	privileged = True
	default = False

	# The growpart of Leap cannot read a kernel version of four numbers, such as 6.18.33.2-microsoft-standard-WSL2 of Docker Desktop.
	FOUR_PART_KERNEL = re.compile(r"^\d+\.\d+\.\d+\.\d+")
	GROW_GIB = 2
	# Extent rounding, the partition table and the filesystem's own structures keep a little of the added space.
	SLACK = 128 * 1024**2

	def skip_reason(self, distro: Distro, host_kernel: str | None) -> str | None:
		if distro.key == "leap" and host_kernel and self.FOUR_PART_KERNEL.match(host_kernel):
			return f"growpart of leap cannot read the host kernel version {host_kernel}; run it on a native Linux Docker host"
		return None

	def prepare(self, container: Container) -> None:
		super().prepare(container)
		# No udev in a container: LVM creates its device nodes itself and does not wait for udev events or ask udev about devices (SUSE's
		# default would print a warning into every report); it also reads the devices it finds instead of the system devices file, which
		# holds no loop devices.
		container.sh(
			"sed -i -E 's/^([[:space:]]*)#?[[:space:]]*(udev_sync|udev_rules) = 1/\\1\\2 = 0/; "
			"s/^([[:space:]]*)#?[[:space:]]*use_devicesfile = 1/\\1use_devicesfile = 0/; "
			's/^([[:space:]]*)external_device_info_source = "udev"/\\1external_device_info_source = "none"/\' /etc/lvm/lvm.conf'
		)

	def run(self, ctx: LaneContext) -> None:
		for fstype in ("ext4", "xfs"):
			volume = LoopVolume(ctx, fstype)
			volume.build()
			self.__expand(ctx, volume)
		self.__add_disk_refuses(ctx, volume)

	def __expand(self, ctx: LaneContext, volume: LoopVolume) -> None:
		label = f"lvm-expand ({volume.fstype})"
		lv_before, fs_before = volume.lv_bytes(), volume.fs_bytes()
		volume.grow_disk(self.GROW_GIB)
		run = ctx.run_script("lvm-expand", [f"target={volume.mount}"])
		ctx.expect_run(run, label, outcome="applied")
		added = self.GROW_GIB * 1024**3 - self.SLACK
		ctx.expect(volume.lv_bytes() - lv_before >= added, f"{label}: the logical volume grew by {volume.lv_bytes() - lv_before} bytes, expected at least {added}")
		ctx.expect(volume.fs_bytes() - fs_before >= added, f"{label}: the filesystem grew by {volume.fs_bytes() - fs_before} bytes, expected at least {added}")
		ctx.expect(volume.sentinel_intact(), f"{label}: the data written before the grow changed")
		ctx.expect(ctx.sh(f"findmnt -no FSTYPE {volume.mount}").strip() == volume.fstype, f"{label}: the filesystem type changed")
		again = ctx.run_script("lvm-expand", [f"target={volume.mount}"])
		ctx.expect_run(again, f"{label} (second run)", outcome="nothing to do")
		ctx.expect(not again.mutated, f"{label} (second run) ran a mutating command")

	def __add_disk_refuses(self, ctx: LaneContext, volume: LoopVolume) -> None:
		spare = f"/var/tmp/e2e-spare-{volume.suffix}.img"
		ctx.sh(f"truncate -s 2G {spare}")
		loop = ctx.sh(f"losetup -f --show {spare}").strip()
		ctx.defer(f"losetup -d {loop} 2>/dev/null; rm -f {spare}")
		run = ctx.run_script("lvm-add-disk", [f"vg={volume.vg}", "lv=data"])
		ctx.expect_run(run, "lvm-add-disk", outcome="refused, nothing more was changed", code=ExitCode.REFUSED)
		ctx.expect(f"Not offered: {loop}: it is a loop device" in run.output, f"lvm-add-disk: {loop} was not reported as not offered")
		ctx.expect(not run.mutated, "lvm-add-disk ran a mutating command although it refused")


class DockerLane(Lane):
	"""`21-docker-cleanup` prunes stopped containers, dangling images, unused networks and (Docker 23 and newer) anonymous volumes of a real
	Docker daemon running inside the container, and keeps a running container, a labelled one and named volumes. The daemon is the
	distribution's own `docker.io`, so the host's Docker is never touched."""

	name = "docker"
	scripts = ("docker-cleanup",)
	packages = ("core", "docker")
	privileged = True
	volumes = ("/var/lib/docker",)
	default = False
	# Debian 12 ships Docker 20.10 (older than 23, so volumes are never offered); Ubuntu 24.04 ships a current one.
	distros = ("debian12", "ubuntu2404")

	AREAS = frozenset({"containers", "dangling_images", "networks", "volumes"})
	DAEMON_WAIT_S = 60

	def prepare(self, container: Container) -> None:
		super().prepare(container)
		container.sh("(dockerd > /var/log/dockerd.log 2>&1 &) ; true")
		container.sh(
			f"for i in $(seq 1 {self.DAEMON_WAIT_S}); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; tail -n 20 /var/log/dockerd.log; exit 1",
			timeout_s=self.DAEMON_WAIT_S + 30,
		)

	def run(self, ctx: LaneContext) -> None:
		ctx.sh(
			"mkdir -p /tmp/ctx && cp /bin/busybox /tmp/ctx/busybox && printf 'FROM scratch\\nCOPY busybox /busybox\\n' > /tmp/ctx/Dockerfile && docker build -q -t e2e/base /tmp/ctx && "
			"printf 'FROM scratch\\nCOPY busybox /busybox\\nCOPY Dockerfile /one\\n' > /tmp/ctx/Dockerfile && docker build -q -t e2e/tagged /tmp/ctx && "
			"printf 'FROM scratch\\nCOPY busybox /busybox\\nCOPY Dockerfile /two\\n' > /tmp/ctx/Dockerfile && docker build -q -t e2e/tagged /tmp/ctx && "
			"docker run -d --name e2e-running e2e/base /busybox sleep 3600 && docker run --name e2e-exited e2e/base /busybox true && "
			"docker create --name e2e-created e2e/base /busybox true && docker create --label transitus.keep=1 --name e2e-kept e2e/base /busybox true && "
			"docker network create e2e-unused && docker volume create e2e-named && docker run --name e2e-anonymous -v /e2e-anonymous e2e/base /busybox true && docker rm e2e-anonymous"
		)
		bad = ctx.run_script("docker-cleanup", ["until=0h"])
		ctx.expect(bad.code is ExitCode.REFUSED and not bad.mutated, f"docker-cleanup with until=0h: exit code {bad.code.name}, expected REFUSED (hours are a whole number)")
		dangling = self.__lines(ctx, "docker images -q --filter dangling=true")
		ctx.expect(len(dangling) == 1, f"the seeded state has {len(dangling)} dangling images, expected 1")
		volumes_before = self.__lines(ctx, "docker volume ls -q")
		anonymous = [name for name in volumes_before if name != "e2e-named"]
		modern = int(ctx.sh("docker version --format '{{.Server.Version}}'").split(".")[0]) >= 23
		run = ctx.run_script("docker-cleanup", ["until=0"], ExecUi(tick=self.AREAS))
		ctx.expect_run(run, "docker-cleanup", outcome="applied")
		containers = self.__lines(ctx, "docker ps -a --format '{{.Names}}'")
		ctx.expect(sorted(containers) == ["e2e-kept", "e2e-running"], f"docker-cleanup: containers left are {containers}, expected the running and the labelled one")
		ctx.expect(self.__lines(ctx, "docker images -q --filter dangling=true") == [], "docker-cleanup: a dangling image is left")
		images = self.__lines(ctx, "docker images --format '{{.Repository}}'")
		ctx.expect("e2e/base" in images and "e2e/tagged" in images, f"docker-cleanup: a tagged image was removed ({images})")
		ctx.expect("e2e-unused" not in self.__lines(ctx, "docker network ls --format '{{.Name}}'"), "docker-cleanup: the unused network is left")
		volumes = self.__lines(ctx, "docker volume ls -q")
		ctx.expect("e2e-named" in volumes, "docker-cleanup: a named volume was removed with the default volumes_scope")
		if modern:
			ctx.expect(not set(anonymous) & set(volumes), "docker-cleanup: the anonymous volume is left")
		else:
			ctx.expect("Unused volumes are hidden" in run.output and set(anonymous) <= set(volumes), "docker-cleanup: an old Docker must not prune volumes")
		ctx.expect(self.__lines(ctx, "docker inspect -f '{{.State.Running}}' e2e-running") == ["true"], "docker-cleanup: the running container stopped")
		# The labelled container is still listed as a candidate (the label only narrows the prune), so the second run is not a no-op.
		again = ctx.run_script("docker-cleanup", ["until=0"], ExecUi(tick=self.AREAS))
		ctx.expect(again.code is ExitCode.OK, f"docker-cleanup (second run): exit code {again.code.name}")
		ctx.expect(
			sorted(self.__lines(ctx, "docker ps -a --format '{{.Names}}'")) == ["e2e-kept", "e2e-running"],
			"docker-cleanup (second run): the labelled or the running container is gone",
		)

	@staticmethod
	def __lines(ctx: LaneContext, command: str) -> list[str]:
		return ctx.sh(command).split()


class UpdatesLane(Lane):
	"""`31-updates` in `apply` mode installs what the image has pending: the dry run and a declined plan change nothing, the confirmed plan
	installs, and the next run finds nothing in scope. It changes the packages of the container, so it is not a default lane."""

	name = "updates"
	scripts = ("updates",)
	packages = ("core", "procps")
	default = False

	PENDING = re.compile(r"(\d+) pending package updates")

	def run(self, ctx: LaneContext) -> None:
		report = ctx.run_script("updates", ["mode=report", "dry_run_only=true"])
		ctx.expect(report.code is ExitCode.OK and not report.mutated, f"updates (report): exit code {report.code.name}, expected OK without a change")
		found = self.PENDING.search(report.output)
		ctx.expect(found is not None, "updates (report): the output names no count of pending updates")
		pending = int(found.group(1)) if found else 0
		if "held back" in report.output:
			# Only `dist-upgrade` installs a held-back update and the script never runs it, so nothing is left for the apply to do.
			pending = 0
		if pending == 0:
			idle = ctx.run_script("updates", ["mode=apply"])
			ctx.expect_run(idle, "updates (apply, nothing pending)", outcome="nothing to do")
			ctx.expect(not idle.mutated, "updates (apply, nothing pending) ran a mutating command")
			return
		dry = ctx.run_script("updates", ["mode=apply", "dry_run_only=true"])
		ctx.expect_run(dry, "updates (dry run)", outcome="dry run only, nothing was changed")
		ctx.expect(not dry.mutated, "updates (dry run) ran a mutating command")
		declined = ctx.run_script("updates", ["mode=apply"], ExecUi(accept=False))
		ctx.expect_run(declined, "updates (plan declined)", outcome="declined, nothing was changed", code=ExitCode.DECLINED)
		ctx.expect(not declined.mutated, "updates ran a mutating command although the plan was declined")
		ui = ExecUi()
		applied = ctx.run_script("updates", ["mode=apply"], ui)
		ctx.expect_run(applied, "updates (apply)", outcome="applied")
		ctx.expect(applied.mutated, "updates (apply) ran no mutating command")
		ctx.expect(len(ui.asked("confirm")) == 1, f"updates (apply): the plan was confirmed {len(ui.asked('confirm'))} times, expected once")
		again = ctx.run_script("updates", ["mode=apply"])
		ctx.expect_run(again, "updates (second apply)", outcome="nothing to do")
		ctx.expect(not again.mutated, "updates (second apply) ran a mutating command")


class ServicesLane(Lane):
	"""`32-services` on a host that runs systemd as PID 1: the unit is picked and the action asked in dialogs, or `action` is given. A
	restart starts a new main process, a reload keeps it and runs the unit's `ExecReload`, a declined plan changes nothing and the SSH
	unit is never restarted."""

	name = "services"
	scripts = ("services",)
	systemd = True
	default = False
	distros = ("debian12", "ubuntu2404", "rocky9")

	UNIT = "e2e-demo.service"
	SSH_UNIT = "sshd.service"
	RELOADS = "/run/e2e-demo-reloads"

	def run(self, ctx: LaneContext) -> None:
		self.__units(ctx)
		unit = ["scope=running"]
		inspect = ctx.run_script("services", unit, ExecUi(selects=[self.UNIT, "inspect"]))
		ctx.expect_run(inspect, "services inspect (dialog)", outcome="nothing to do")
		ctx.expect(not inspect.mutated, "services inspect ran a mutating command")
		ctx.expect(f"== {self.UNIT}: active (running)" in inspect.output, "services inspect: the unit status is not shown")
		ctx.expect(len(inspect.ui.asked("select")) == 2, "services inspect: expected a unit pick and an action question")
		pid = self.__pid(ctx)
		declined = ctx.run_script("services", unit, ExecUi(selects=[self.UNIT, "restart"], accept=False))
		ctx.expect_run(declined, "services restart (plan declined)", outcome="declined, nothing was changed", code=ExitCode.DECLINED)
		ctx.expect(self.__pid(ctx) == pid, "services restart: the unit was restarted although the plan was declined")
		dry = ctx.run_script("services", [*unit, "action=restart", "dry_run_only=true"], ExecUi(selects=[self.UNIT]))
		ctx.expect_run(dry, "services restart (dry run)", outcome="dry run only, nothing was changed")
		ctx.expect(self.__pid(ctx) == pid, "services restart: the unit was restarted by a dry run")
		restart = ctx.run_script("services", unit, ExecUi(selects=[self.UNIT, "restart"]))
		ctx.expect_run(restart, "services restart (dialog)", outcome="applied")
		restarted = self.__pid(ctx)
		ctx.expect(restarted not in ("", "0", pid), f"services restart: the main process is {restarted}, was {pid}")
		ctx.expect(ctx.sh(f"systemctl is-active {self.UNIT}").strip() == "active", "services restart: the unit is not active afterwards")
		reload = ctx.run_script("services", [*unit, "action=reload"], ExecUi(selects=[self.UNIT]))
		ctx.expect_run(reload, "services reload (action given)", outcome="applied")
		ctx.expect(len(reload.ui.asked("select")) == 1, "services reload: `action` was given, so only the unit is picked")
		ctx.expect(self.__pid(ctx) == restarted, "services reload: the main process changed")
		ctx.expect(ctx.sh(f"wc -l < {self.RELOADS}").strip() == "1", "services reload: ExecReload did not run exactly once")
		ssh = ctx.run_script("services", [*unit, "action=restart"], ExecUi(selects=[self.SSH_UNIT]))
		ctx.expect(ssh.code is ExitCode.REFUSED and not ssh.mutated, f"services restart of the SSH unit: exit code {ssh.code.name}, expected REFUSED without a change")
		ctx.expect("is the SSH service: restarting it would cut this tab's own session" in ssh.output, "services restart of the SSH unit: the refusal text is missing")
		offered = ctx.run_script("services", unit, ExecUi(selects=[self.SSH_UNIT, "inspect"]))
		action = offered.ui.asked("select")[1]
		ctx.expect("restart" not in action.options and "reload" in action.options, "services: the SSH unit must not be offered a restart")

	def __units(self, ctx: LaneContext) -> None:
		body = f'[Service]\nExecStart=/bin/sleep infinity\nExecReload=/bin/sh -c "echo reloaded >> {self.RELOADS}"\n'
		ctx.sh(
			f"printf '{body}' > /etc/systemd/system/{self.UNIT} && printf '{body}' > /etc/systemd/system/{self.SSH_UNIT} && "
			f"systemctl daemon-reload && systemctl start {self.UNIT} {self.SSH_UNIT}"
		)

	def __pid(self, ctx: LaneContext) -> str:
		return ctx.sh(f"systemctl show -p MainPID --value {self.UNIT}").strip()


# endregion

LANES: dict[str, Lane] = {lane.name: lane for lane in (ReadonlyLane(), CleanupLane(), UsersLane(), CertsLane(), UpdatesLane(), ServicesLane(), LvmLane(), DockerLane())}
