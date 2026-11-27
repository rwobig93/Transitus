# Firewall status: which firewall is active (firewalld, ufw, nftables or iptables) with its rules, and the listening ports with the
# ones open to all addresses flagged. Read-only: the script never opens, closes or reloads anything.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt"]
# transitus:parameters
# description = "Read-only summary of the active firewall and the listening ports, flagging the ones exposed on all addresses"
# ask = "missing"
# result_window = "auto"
#
# [[parameter]]
# name = "show_ports"
# type = "boolean"
# label = "List the listening ports"
# description = "Adds the table of listening TCP and UDP ports, with the ones bound to all addresses flagged"
# default = true
#
# [[parameter]]
# name = "with_process"
# type = "boolean"
# label = "Show the process of each listening port (needs root)"
# description = "Needs sudo; if it is declined, root was not used; some output shows less (the ports are listed without process names)"
# default = false
"""Firewall status of the Linux host behind the open SSH tab: the active firewall (firewalld, ufw, nftables or iptables) with a summary of
its rules, and the listening TCP and UDP ports grouped by port, with the ports bound to all addresses flagged as exposed and the port of
this SSH session labelled. Nothing on the host is changed: every command only reads the firewall state and the sockets."""

# region Imports

# Python native packages
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum

# Local packages
from transitus_sysadmin import (
	Command,
	CommandResult,
	ParamSpec,
	ParamType,
	Plan,
	ResultStatus,
	RunReport,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	require_api,
	tail,
)
from transitus_sysadmin.command import NOT_FOUND
from transitus_sysadmin.sections import Finding, Probe, RootQuestion, RootText, Section, SectionReport, Severity

# endregion

# region Globals

SLUG = "firewall-status"
# Tools looked up with `command -v`; their presence decides which commands run and whether root is asked for.
PROBED_TOOLS = ("ufw", "nft", "iptables", "SuSEfirewall2")
# The ruleset of a busy host can be large: only the rule counts and the chain policies are summarised from it.
RULESET_BYTES = 1024 * 1024
MAX_LINES = 60
MAX_PORT_ROWS = 60
# Local addresses that mean "every address": the port is reachable from the network unless another firewall stops it.
WILDCARD_ADDRESSES = frozenset({"0.0.0.0", "::", "*"})
MAX_PORT_NUMBER = 65535
CHAIN_HEADER = re.compile(r"chain (\S+) \{")
TABLE_HEADER = re.compile(r"table (\S+ \S+) \{")
POLICY = re.compile(r"policy (accept|drop|reject|queue|continue);")
PROCESS = re.compile(r'\("([^"]+)",')

# endregion


# region Enums


class Exposure(Enum):
	"""Whether a listening socket is bound to every address (`exposed`) or to one address only."""

	EXPOSED = "exposed"
	ADDRESS = "one address"

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class Survey:
	"""What the probe found before the sections run: the tools present, whether firewalld runs, and whether root is used."""

	use_root: bool
	with_process: bool
	firewalld: bool
	present: frozenset[str]


@dataclass(frozen=True)
class Chain:
	"""One chain of a ruleset or of iptables: its table, name, policy (None for a chain without one) and rule count."""

	table: str
	name: str
	policy: str | None
	rules: int


@dataclass(frozen=True)
class Listener:
	"""One listening socket of `ss -tulnH`; `processes` is empty unless the run reads them."""

	proto: str
	port: int
	address: str
	processes: tuple[str, ...]

	@property
	def exposed(self) -> bool:
		return self.address.strip("[]") in WILDCARD_ADDRESSES


class FirewallReport(SectionReport):
	"""What one section found, as the base report plus whether its tool is active and a one-line detail for the summary."""

	def __init__(self, key: str, title: str) -> None:
		super().__init__(key, title)
		self.active = False
		self.detail = ""

	def lines(self, output: str) -> None:
		"""The first `MAX_LINES` non-empty lines of a command's output, as one block."""
		self.text("\n".join([line.rstrip() for line in output.splitlines() if line.strip()][:MAX_LINES]))


class FirewalldSection(Section[Survey, FirewallReport]):
	"""firewalld (RHEL family, SUSE 15 and later): the state, the active zones and the default zone's settings."""

	key = "firewalld"
	title = "firewalld"

	def collect(self, ctx: TaskContext, survey: Survey) -> FirewallReport:
		report = FirewallReport(self.key, self.title)
		if not survey.firewalld:
			return report
		report.active = True
		state = ctx.run(Command.argv("firewall-cmd", "--state", mutates=False))
		report.detail = f"state {state.output.strip() or 'unknown'}" if state.ok else "state unknown"
		zones = Probe.optional(ctx, report, Command.argv("firewall-cmd", "--get-active-zones", mutates=False), "the active zones")
		if zones is not None:
			report.lines(zones.output)
		listing = Probe.optional(ctx, report, Command.argv("firewall-cmd", "--list-all", mutates=False), "the rules of the default zone")
		if listing is not None:
			report.lines(listing.output)
		return report


class UfwSection(Section[Survey, FirewallReport]):
	"""ufw (Ubuntu, Debian): active or inactive, and the rules of an active firewall."""

	key = "ufw"
	title = "ufw"

	def collect(self, ctx: TaskContext, survey: Survey) -> FirewallReport:
		report = FirewallReport(self.key, self.title)
		if "ufw" not in survey.present:
			return report
		status = ctx.run(Command.argv("ufw", "status", mutates=False, needs_root=survey.use_root))
		if not status.ok or "Status:" not in status.output:
			report.note(f"the state of ufw is unknown: {tail(status.output, 2, 200, strip=True)}")
			report.detail = "state unknown"
			return report
		if re.search(r"^Status: inactive", status.output, re.MULTILINE):
			report.detail = "installed, inactive"
			report.note("ufw is installed but inactive")
			return report
		report.active = True
		verbose = Probe.optional(ctx, report, Command.argv("ufw", "status", "verbose", mutates=False, needs_root=survey.use_root), "the ufw rules")
		if verbose is None:
			report.detail = "active, rules unknown"
			return report
		rules = self.rule_count(verbose.output)
		report.detail = f"active, {counted(rules, 'rule')}"
		report.lines(verbose.output)
		return report

	@staticmethod
	def rule_count(output: str) -> int:
		"""The lines after the `--` separator of `ufw status verbose` (one per rule)."""
		lines = [line.strip() for line in output.splitlines()]
		separators = [index for index, line in enumerate(lines) if line.startswith("--")]
		if not separators:
			return 0
		return sum(1 for line in lines[separators[0] + 1 :] if line)


@dataclass(frozen=True)
class Ruleset:
	"""The tables and chains of `nft list ruleset`."""

	tables: int
	chains: tuple[Chain, ...]

	@property
	def rules(self) -> int:
		return sum(chain.rules for chain in self.chains)

	@classmethod
	def parse(cls, text: str) -> "Ruleset":
		tables = 0
		chains: list[Chain] = []
		table = ""
		chain: str | None = None
		policy: str | None = None
		rules = 0
		for raw in text.splitlines():
			line = raw.strip()
			header = TABLE_HEADER.fullmatch(line)
			if header is not None:
				tables += 1
				table = header.group(1)
				continue
			opened = CHAIN_HEADER.fullmatch(line)
			if opened is not None:
				chain, policy, rules = opened.group(1), None, 0
				continue
			if chain is None:
				continue
			if line == "}":
				chains.append(Chain(table, chain, policy, rules))
				chain = None
			elif line.startswith("type "):
				match = POLICY.search(line)
				policy = match.group(1) if match is not None else None
			elif line:
				rules += 1
		return cls(tables, tuple(chains))


class NftSection(Section[Survey, FirewallReport]):
	"""nftables (`nft list ruleset`): the tables, the chains with their policies and the rule counts."""

	key = "nftables"
	title = "nftables"

	def collect(self, ctx: TaskContext, survey: Survey) -> FirewallReport:
		report = FirewallReport(self.key, self.title)
		if "nft" not in survey.present:
			return report
		result = Probe.optional(
			ctx, report, Command.argv("nft", "list", "ruleset", mutates=False, needs_root=survey.use_root, max_output_bytes=RULESET_BYTES), "the nftables ruleset"
		)
		if result is None:
			report.detail = "ruleset unknown"
			return report
		ruleset = Ruleset.parse(result.output)
		if ruleset.tables == 0:
			report.detail = "installed, no tables loaded"
			report.note("nftables has no tables loaded")
			return report
		report.active = True
		report.detail = f"{counted(ruleset.tables, 'table')}, {counted(ruleset.rules, 'rule')}"
		if result.truncated:
			report.note("the ruleset was cut, so the counts are partial")
		table = Table(["Table", "Chain", "Policy", "Rules"])
		for chain in ruleset.chains:
			table.add(chain.table, chain.name, chain.policy or "-", chain.rules)
		report.table(table)
		return report


@dataclass(frozen=True)
class IptablesRules:
	"""The policies and the rule counts per chain of `iptables -S`; a user chain has a count and no policy."""

	policies: dict[str, str]
	counts: dict[str, int]

	@classmethod
	def parse(cls, text: str) -> "IptablesRules":
		policies: dict[str, str] = {}
		counts: dict[str, int] = {}
		for line in text.splitlines():
			parts = line.split()
			if len(parts) >= 3 and parts[0] == "-P":
				policies[parts[1]] = parts[2]
			elif len(parts) >= 2 and parts[0] == "-A":
				counts[parts[1]] = counts.get(parts[1], 0) + 1
		return cls(policies, counts)

	@property
	def rules(self) -> int:
		return sum(self.counts.values())

	def chain_names(self) -> list[str]:
		"""The chains with a policy first, then the others; each group sorted by name."""
		return sorted(set(self.policies) | set(self.counts), key=lambda name: (name not in self.policies, name))

	@property
	def changed(self) -> bool:
		"""Whether the table holds rules or a policy other than ACCEPT (an empty table with ACCEPT policies is not active)."""
		return self.rules > 0 or any(policy != "ACCEPT" for policy in self.policies.values())


class IptablesSection(Section[Survey, FirewallReport]):
	"""iptables and ip6tables (`-S`): the policies and the rule counts; active when a table holds rules or a policy other than ACCEPT."""

	key = "iptables"
	title = "iptables"

	def collect(self, ctx: TaskContext, survey: Survey) -> FirewallReport:
		report = FirewallReport(self.key, self.title)
		if "iptables" not in survey.present:
			return report
		v4 = Probe.optional(ctx, report, Command.argv("iptables", "-S", mutates=False, needs_root=survey.use_root), "the iptables rules")
		if v4 is None:
			report.detail = "rules unknown"
			return report
		families = [("IPv4", IptablesRules.parse(v4.output))]
		v6 = ctx.run(Command.argv("ip6tables", "-S", mutates=False, needs_root=survey.use_root))
		if v6.exit_code == NOT_FOUND:
			report.note("ip6tables is not installed, so IPv6 is not shown")
		elif v6.ok:
			families.append(("IPv6", IptablesRules.parse(v6.output)))
		else:
			report.note(f"the ip6tables rules failed (exit {v6.exit_code}): {tail(v6.output, 2, 200, strip=True)}")
		table = Table(["Family", "Chain", "Policy", "Rules"])
		for family, rules in families:
			for chain in rules.chain_names():
				table.add(family, chain, rules.policies.get(chain, "-"), rules.counts.get(chain, 0))
		report.table(table)
		active = any(rules.changed for _, rules in families)
		report.active = active
		report.detail = counted(sum(rules.rules for _, rules in families), "rule") if active else "no rules, all policies ACCEPT"
		return report


class PortsSection(Section[Survey, FirewallReport]):
	"""The listening TCP and UDP sockets grouped by port. The port of this SSH session is labelled from SSH_CONNECTION."""

	key = "ports"
	title = "Listening ports"
	SESSION = Command.sh("printf '%s' \"$SSH_CONNECTION\"", mutates=False)

	def collect(self, ctx: TaskContext, survey: Survey) -> FirewallReport:
		report = FirewallReport(self.key, self.title)
		session = self.session_port(ctx.run(self.SESSION))
		with_process = survey.with_process and survey.use_root
		if survey.with_process and not survey.use_root:
			report.note("the process names need root, which this run did not use")
		command = Command.argv("ss", "-tulpnH" if with_process else "-tulnH", mutates=False, needs_root=with_process)
		result = Probe.optional(ctx, report, command, "the listening sockets")
		if result is None:
			report.detail = "unknown"
			return report
		groups = self.group(self.parse(result.output))
		table = Table(["Proto", "Port", "Bound to", "Exposure", "Process", "Note"])
		for proto, port, listeners in groups[:MAX_PORT_ROWS]:
			exposure = Exposure.EXPOSED if any(listener.exposed for listener in listeners) else Exposure.ADDRESS
			addresses = ", ".join(dict.fromkeys(listener.address for listener in listeners))
			processes = ", ".join(dict.fromkeys(name for listener in listeners for name in listener.processes))
			label = "this session" if proto == "tcp" and port == session else ""
			table.add(proto, port, addresses, exposure, processes, label)
		report.table(table)
		if len(groups) > MAX_PORT_ROWS:
			report.note(f"{len(groups) - MAX_PORT_ROWS} more listening ports are not shown")
		exposed = sum(1 for _, _, listeners in groups if any(listener.exposed for listener in listeners))
		report.detail = f"{len(groups)} listening ports, {exposed} exposed"
		return report

	@staticmethod
	def session_port(result: CommandResult) -> int | None:
		"""The server port of this SSH connection: the fourth field of `SSH_CONNECTION`, when it is a port number."""
		fields = result.output.split() if result.ok else []
		if len(fields) < 4 or not fields[3].isdigit():
			return None
		port = int(fields[3])
		return port if 1 <= port <= MAX_PORT_NUMBER else None

	@staticmethod
	def parse(text: str) -> list[Listener]:
		"""One listener per line of `ss -tulnH` (or `-tulpnH`): protocol, port, bound address and process names."""
		listeners: list[Listener] = []
		for line in text.splitlines():
			parts = line.split(None, 6)
			if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
				continue
			address, _, port = parts[4].rpartition(":")
			if not port.isdigit() or not address:
				continue
			processes = tuple(dict.fromkeys(PROCESS.findall(parts[6]))) if len(parts) > 6 else ()
			listeners.append(Listener(parts[0], int(port), address, processes))
		return listeners

	@staticmethod
	def group(listeners: Sequence[Listener]) -> list[tuple[str, int, list[Listener]]]:
		"""(protocol, port, listeners) per port and protocol, sorted by port."""
		grouped: dict[tuple[str, int], list[Listener]] = {}
		for listener in listeners:
			grouped.setdefault((listener.proto, listener.port), []).append(listener)
		return [(proto, port, grouped[(proto, port)]) for proto, port in sorted(grouped, key=lambda key: (key[1], key[0]))]


class FirewallStatusTask(SysadminTask):
	"""Reads the firewalls and the sockets in order, prints each part as it completes, and names the active firewall in the summary."""

	slug = SLUG
	title = "Firewall status"
	mutating = False
	probe_needs_root = False

	def __init__(self, sections: Sequence[Section[Survey, FirewallReport]] | None = None) -> None:
		self.__sections: list[Section[Survey, FirewallReport]] = (
			list(sections) if sections is not None else [FirewalldSection(), UfwSection(), NftSection(), IptablesSection(), PortsSection()]
		)
		self.__reports: list[FirewallReport] = []
		self.__notes: list[str] = []
		# The firewalls whose rules were not read because root was not used; with no active firewall found they make it unknown, not absent.
		self.__unread: list[str] = []

	@property
	def findings(self) -> list[Finding]:
		return [finding for report in self.__reports for finding in report.findings]

	@property
	def all_findings(self) -> list[Finding]:
		"""The findings of the sections plus the one about the firewall itself when none was found active (or none could be read)."""
		findings = self.findings
		if not self.active:
			findings.append(
				Finding(Severity.WARN, "firewall", f"the active firewall is unknown: {', '.join(self.__unread)} could not be read without root")
				if self.__unread
				else Finding(Severity.WARN, "firewall", "no active firewall was found on this host")
			)
		return findings

	@property
	def active(self) -> list[str]:
		"""The active firewalls in the order they were checked; the first is the primary one."""
		return [report.title for report in self.__reports if report.active]

	def parameter_spec(self) -> list[ParamSpec]:
		return [ParamSpec("show_ports", ParamType.BOOLEAN, default="true"), ParamSpec("with_process", ParamType.BOOLEAN, default="false")]

	def probe(self, ctx: TaskContext) -> None:
		show_ports = ctx.params.flag("show_ports")
		with_process = show_ports and ctx.params.flag("with_process")
		present = frozenset(tool for tool in PROBED_TOOLS if ctx.run(Command.tool_probe(tool)).ok)
		firewalld = ctx.run(Command.argv("systemctl", "is-active", "firewalld", mutates=False)).ok
		if "SuSEfirewall2" in present:
			self.__notes.append("SuSEfirewall2 is installed: not supported, legacy (SUSE 12)")
			ctx.out(f"Note: {self.__notes[-1]}")
		asks = [
			name for name, wanted in (("ufw", "ufw" in present), ("nftables", "nft" in present), ("iptables", "iptables" in present), ("the process names", with_process)) if wanted
		]
		use_root = self.__decide_root(ctx, asks)
		self.__unread = [] if use_root else [name for name in asks if name != "the process names"]
		survey = Survey(use_root, with_process, firewalld, present)
		wanted = [section for section in self.__sections if show_ports or section.key != "ports"]
		for index, section in enumerate(wanted, start=1):
			ctx.progress(index / len(wanted), f"Checking {section.title} ({index} of {len(wanted)})")
			self.__reports.append(section.collect(ctx, survey))
		ctx.out(SectionReport.headline(self.all_findings))
		for report in self.__reports:
			if report.blocks:
				ctx.out(report.render())

	def build_plan(self, ctx: TaskContext) -> Plan:
		# Nothing to change: the status is the result and is reported in the summary.
		return Plan([])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		active = self.active
		unread = f"unknown without root ({', '.join(self.__unread)} not read)" if self.__unread else ""
		report.notes.append(
			f"Active firewall: {', '.join(name + ' (primary)' if index == 0 else name for index, name in enumerate(active))}"
			if active
			else f"Active firewall: {unread or 'none found'}"
		)
		report.notes += [f"{item.title}: {item.detail}" for item in self.__reports if item.detail]
		for note in self.__notes:
			report.result_note(note)
		findings = self.all_findings
		report.notes += [finding.line() for finding in findings] if findings else ["Findings: none, no warnings or failures"]
		report.add_row("Active firewall", ", ".join(active) if active else (unread or "none found"))
		warnings = sum(1 for finding in findings if finding.severity is Severity.WARN)
		failures = len(findings) - warnings
		report.add_summary(SectionReport.headline(findings))
		report.status_override = ResultStatus.ERROR if failures else ResultStatus.WARNING if warnings else ResultStatus.SUCCESS
		report.add_section("Findings", "\n".join(finding.line() for finding in findings) if findings else "none")
		for item in self.__reports:
			text = "\n".join(filter(None, [item.detail, *item.blocks]))
			if text:
				report.add_section(item.title, text, monospace=True)

	def __decide_root(self, ctx: TaskContext, names: list[str]) -> bool:
		"""Asks once before sudo is used for the commands that show more with root; declining runs them as the login user."""
		if not names:
			return False
		choice = RootQuestion(self.title, RootText.question("firewall status", names)).ask(ctx)
		if choice.note is not None:
			self.__notes.append(choice.note)
		return choice.use_root


# endregion


# region Functions


def counted(count: int, noun: str) -> str:
	"""`1 rule`, `2 rules`: the count with its noun in the singular or the plural."""
	return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(FirewallStatusTask()))


# endregion

if __name__ == "__main__":
	main()
