"""Tests of the Windows pipe opening of the transitus client: the server must see the client at identification level."""

# region Imports

# Python native packages
import sys
import threading
import unittest
import uuid

# endregion

# region Globals

SECURITY_IDENTIFICATION_LEVEL = 1

# endregion

if sys.platform == "win32":
	import ctypes
	from ctypes import wintypes

	from transitus._transport import WindowsPipe

	class ImpersonationProbe:
		"""A one-shot pipe server that reports the impersonation level it is granted over the first client."""

		PIPE_ACCESS_DUPLEX = 0x00000003
		TOKEN_QUERY = 0x0008
		TOKEN_IMPERSONATION_LEVEL = 9

		def __init__(self) -> None:
			self.path = rf"\\.\pipe\transitus-test-{uuid.uuid4().hex}"
			self.level: int | None = None
			self.__kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
			self.__advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
			handle = wintypes.HANDLE
			self.__kernel32.CreateNamedPipeW.restype = handle
			self.__kernel32.GetCurrentThread.restype = handle
			self.__advapi32.ImpersonateNamedPipeClient.argtypes = [handle]
			self.__advapi32.OpenThreadToken.argtypes = [handle, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(handle)]
			self.__advapi32.GetTokenInformation.argtypes = [handle, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
			self.__kernel32.ConnectNamedPipe.argtypes = [handle, ctypes.c_void_p]
			self.__kernel32.ReadFile.argtypes = [handle, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
			self.__kernel32.WriteFile.argtypes = [handle, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
			self.__kernel32.CloseHandle.argtypes = [handle]
			self.__pipe = self.__kernel32.CreateNamedPipeW(self.path, self.PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, None)
			if not self.__pipe or self.__pipe == handle(-1).value:
				raise ctypes.WinError(ctypes.get_last_error())
			self.__thread = threading.Thread(target=self.__serve, daemon=True)
			self.__thread.start()

		def join(self) -> None:
			self.__thread.join(timeout=10)
			self.__kernel32.CloseHandle(self.__pipe)

		def __serve(self) -> None:
			kernel32, advapi32 = self.__kernel32, self.__advapi32
			kernel32.ConnectNamedPipe(self.__pipe, None)
			buffer = ctypes.create_string_buffer(64)
			count = wintypes.DWORD()
			kernel32.ReadFile(self.__pipe, buffer, 64, ctypes.byref(count), None)
			if advapi32.ImpersonateNamedPipeClient(self.__pipe):
				token = wintypes.HANDLE()
				if advapi32.OpenThreadToken(kernel32.GetCurrentThread(), self.TOKEN_QUERY, True, ctypes.byref(token)):
					level = wintypes.DWORD()
					size = wintypes.DWORD()
					if advapi32.GetTokenInformation(token, self.TOKEN_IMPERSONATION_LEVEL, ctypes.byref(level), 4, ctypes.byref(size)):
						self.level = level.value
					kernel32.CloseHandle(token)
				advapi32.RevertToSelf()
			reply = b"pong\n"
			kernel32.WriteFile(self.__pipe, reply, len(reply), ctypes.byref(count), None)

	@unittest.skipUnless(sys.platform == "win32", "the pipe opening is Windows-specific")
	class WindowsPipeTests(unittest.TestCase):
		def test_the_server_sees_the_client_at_identification_level_and_frames_round_trip(self) -> None:
			probe = ImpersonationProbe()

			pipe = WindowsPipe.open(probe.path)
			with pipe:
				pipe.write(b"ping\n")
				reply = pipe.read(5)
			probe.join()

			self.assertEqual(reply, b"pong\n")
			self.assertEqual(probe.level, SECURITY_IDENTIFICATION_LEVEL)


if __name__ == "__main__":
	unittest.main()
