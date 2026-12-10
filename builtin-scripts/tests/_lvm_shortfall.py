"""A command override for the LVM script tests: another consumer takes space from a volume group between a growing command and the `lvextend`
that is asked to use it, so the free space the plan predicted is no longer there."""

# region Imports

# Local packages
from transitus_sysadmin.testing import Answer, Invocation, SimulatedLvmHost

# endregion


# region Classes


class Shortfall:
	"""Plug it into a session as an override. After the command `after` ran (not its `--test` preview), the first `vgs` read adds a logical
	volume of `size` bytes to `vg`."""

	def __init__(self, sim: SimulatedLvmHost, vg: str, size: int, *, after: str) -> None:
		self.__sim = sim
		self.__vg = vg
		self.__size = size
		self.__after = after
		self.__armed = False
		self.taken = False

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if words and words[0] == self.__after and not {"--test", "-t"} & set(words):
			self.__armed = True
		elif words and words[0] == "vgs" and self.__armed and not self.taken:
			self.__sim.add_lv(self.__vg, "other", self.__size, fstype="", used=0)
			self.taken = True
		return None


# endregion
