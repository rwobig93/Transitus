"""The driver of `scripts/builtin-scripts-e2e.sh`: for each distribution and lane it starts a labelled container, installs the lane's
prerequisites, runs the lane and removes the container. Run from `builtin-scripts/` with `python -m tests.e2e.run_lane`."""

# region Imports

# Python native packages
import argparse
import os
import sys
import time
import traceback
from collections.abc import Sequence
from dataclasses import dataclass, field

# Local packages
from .containers import Container, ImageTable
from .exec_remote import Docker
from .lane_base import Lane, LaneContext
from .lanes import LANES

# endregion

# region Globals

RUN_ID_ENV = "TRANSITUS_E2E_RUN_ID"

# endregion


# region Classes


@dataclass
class LaneResult:
	"""How one lane ended on one distribution: `ok`, `failed` or `pending` (a script of the lane does not exist yet)."""

	distro: str
	lane: str
	status: str
	seconds: float = 0.0
	failures: list[str] = field(default_factory=list)
	log: list[str] = field(default_factory=list)
	pending: list[str] = field(default_factory=list)

	def line(self) -> str:
		extra = f" (pending scripts: {', '.join(self.pending)})" if self.pending else ""
		return f"{self.status.upper():8} {self.distro:11} {self.lane:9} {self.seconds:6.1f} s{extra}"


class LaneDriver:
	"""Runs the chosen lanes on the chosen distributions, one container per pair, and prints the results."""

	def __init__(self, docker: Docker, images: ImageTable, run_id: str, *, keep: bool, verbose: bool) -> None:
		self.docker = docker
		self.images = images
		self.run_id = run_id
		self.keep = keep
		self.verbose = verbose

	def run(self, distros: Sequence[str], lanes: Sequence[str]) -> list[LaneResult]:
		results: list[LaneResult] = []
		host_kernel = self.host_kernel()
		for key in distros:
			for name in lanes:
				lane = LANES[name]
				if not lane.applies_to(self.images.distro(key)):
					print(f"SKIPPED  {key:11} {name:9} (the lane runs on {', '.join(lane.distros or ())} only)", flush=True)
					continue
				reason = lane.skip_reason(self.images.distro(key), host_kernel)
				if reason:
					print(f"SKIPPED  {key:11} {name:9} ({reason})", flush=True)
					continue
				result = self.__run_one(key, lane)
				results.append(result)
				print(result.line(), flush=True)
				if result.status == "failed" or self.verbose:
					self.__report(result)
		return results

	def host_kernel(self) -> str | None:
		"""The kernel version of the Docker host, or `None` when docker does not tell."""
		try:
			done = self.docker.run("info", "--format", "{{.KernelVersion}}", timeout_s=30)
		except OSError:
			return None
		return (done.output.strip() or None) if done.ok else None

	def __run_one(self, key: str, lane: Lane) -> LaneResult:
		pending = lane.pending()
		if pending and len(pending) == len(lane.scripts):
			return LaneResult(key, lane.name, "pending", pending=pending)
		began = time.monotonic()
		container = Container(self.docker, self.images.distro(key), self.run_id, lane.name, privileged=lane.privileged, volumes=lane.volumes, systemd=lane.systemd)
		result = LaneResult(key, lane.name, "ok", pending=pending)
		context: LaneContext | None = None
		try:
			container.start()
			lane.prepare(container)
			context = LaneContext(container, self.docker, container.distro, pending=pending)
			lane.run(context)
		except Exception:  # noqa: BLE001 - every kind of failure of a lane is a result, not a crash of the run
			result.failures.append("error: " + traceback.format_exc(limit=6).strip())
		finally:
			if context is not None:
				result.failures += context.failures
				result.log = context.log
			if not self.keep:
				self.__teardown(lane, container)
			else:
				print(f"kept container {container.name}", flush=True)
		result.seconds = time.monotonic() - began
		if result.failures:
			result.status = "failed"
		return result

	def __teardown(self, lane: Lane, container: Container) -> None:
		if container.started:
			lane.teardown(container)
		container.remove()

	@staticmethod
	def __report(result: LaneResult) -> None:
		for failure in result.failures:
			print(f"  - {failure}", flush=True)
		for entry in result.log:
			print(entry, flush=True)


# endregion


# region Functions


def main(argv: Sequence[str] | None = None) -> int:
	images = ImageTable.read()
	parser = argparse.ArgumentParser(description="Run the built-in script e2e lanes in Docker containers")
	parser.add_argument("--distro", action="append", choices=sorted(images.entries), help="distribution to run on (default: all)")
	parser.add_argument("--lane", action="append", choices=sorted(LANES), help="lane to run (default: every lane that does not need --privileged)")
	parser.add_argument("--keep", action="store_true", help="leave the containers in place")
	parser.add_argument("--verbose", action="store_true", help="print the run log of every lane")
	parser.add_argument("--run-id", default=os.environ.get(RUN_ID_ENV, str(os.getpid())), help="label value that marks this run's containers")
	options = parser.parse_args(argv)
	distros = options.distro or list(images.entries)
	lanes = options.lane or [name for name, lane in LANES.items() if lane.default]
	driver = LaneDriver(Docker(), images, options.run_id, keep=options.keep, verbose=options.verbose)
	results = driver.run(distros, lanes)
	print()
	for result in results:
		print(result.line())
	failed = [result for result in results if result.status == "failed"]
	print(f"{len(results) - len(failed)} of {len(results)} lanes passed")
	return 1 if failed else 0


# endregion

if __name__ == "__main__":
	sys.exit(main())
