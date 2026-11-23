# region Imports

# Python native packages
import ctypes
import os
import socket
import stat
import sys
import time
from ctypes import wintypes
from typing import BinaryIO, cast

# Local packages
from .errors import ConnectionClosedError, NotRunningError, TransitusError, UntrustedServerError

# endregion

# region Globals

# Largest response line accepted, as in the Rust client.
MAX_LINE_BYTES = 64 * 1024 * 1024

# endregion


# region Classes


class Channel:
	"""One newline-delimited connection to the local API; subclasses supply the raw byte I/O."""

	def __init__(self) -> None:
		self.__buffer = bytearray()

	def _recv(self, size: int) -> bytes:
		raise NotImplementedError

	def _send(self, data: bytes) -> None:
		raise NotImplementedError

	def close(self) -> None:
		raise NotImplementedError

	def send_line(self, line: bytes) -> None:
		self._send(line + b"\n")

	def read_line(self) -> bytes:
		scanned = 0
		while True:
			end = self.__buffer.find(b"\n", scanned)
			if end >= 0:
				line = bytes(self.__buffer[:end])
				del self.__buffer[: end + 1]
				return line
			if len(self.__buffer) > MAX_LINE_BYTES:
				raise TransitusError("the server sent a response that is too large")
			scanned = len(self.__buffer)
			chunk = self._recv(65536)
			if not chunk:
				raise ConnectionClosedError(
					"the server closed the connection, for example after rejecting the token or when Transitus exited; restart Transitus if needed and run the script again"
				)
			self.__buffer += chunk


if sys.platform != "win32":

	class UnixChannel(Channel):
		def __init__(self, path: str) -> None:
			super().__init__()
			check_private_dir(os.path.dirname(path))
			self.__socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			try:
				self.__socket.connect(path)
			except (FileNotFoundError, ConnectionRefusedError) as ex:
				self.__socket.close()
				raise NotRunningError(f"no Transitus instance serves the local API at {path}") from ex

		def _recv(self, size: int) -> bytes:
			return self.__socket.recv(size)

		def _send(self, data: bytes) -> None:
			self.__socket.sendall(data)

		def close(self) -> None:
			self.__socket.close()


if sys.platform == "win32":

	class WindowsChannel(Channel):
		def __init__(self, path: str) -> None:
			super().__init__()
			self.__file = self.__open(path)
			try:
				WindowsIdentity.check_pipe_server(self.__file, path)
			except BaseException:
				self.__file.close()
				raise

		@staticmethod
		def __open(path: str) -> BinaryIO:
			error_pipe_busy = 231
			for _ in range(50):
				try:
					return WindowsPipe.open(path)
				except OSError as ex:
					if getattr(ex, "winerror", None) == error_pipe_busy:
						time.sleep(0.02)
						continue
					if isinstance(ex, FileNotFoundError):
						raise NotRunningError(f"no Transitus instance serves the local API at {path}") from ex
					raise
			raise TransitusError(f"every instance of the pipe {path} is busy")

		def _recv(self, size: int) -> bytes:
			try:
				return self.__file.read(size) or b""
			except OSError as ex:
				error_broken_pipe = 109
				if getattr(ex, "winerror", None) == error_broken_pipe:
					return b""
				raise

		def _send(self, data: bytes) -> None:
			view = memoryview(data)
			while view:
				view = view[self.__file.write(view) :]

		def close(self) -> None:
			self.__file.close()

	class WindowsPipe:
		"""Opens a named pipe at identification level, so the server cannot impersonate this process."""

		GENERIC_READ = 0x80000000
		GENERIC_WRITE = 0x40000000
		OPEN_EXISTING = 3
		SECURITY_SQOS_PRESENT = 0x00100000
		SECURITY_IDENTIFICATION = 0x00010000

		@classmethod
		def open(cls, path: str) -> BinaryIO:
			"""Raises OSError (with `winerror`) when the pipe cannot be opened."""
			import msvcrt

			kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
			kernel32.CreateFileW.argtypes = [
				wintypes.LPCWSTR,
				wintypes.DWORD,
				wintypes.DWORD,
				ctypes.c_void_p,
				wintypes.DWORD,
				wintypes.DWORD,
				wintypes.HANDLE,
			]
			kernel32.CreateFileW.restype = wintypes.HANDLE
			kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
			handle = kernel32.CreateFileW(
				path,
				cls.GENERIC_READ | cls.GENERIC_WRITE,
				0,
				None,
				cls.OPEN_EXISTING,
				cls.SECURITY_SQOS_PRESENT | cls.SECURITY_IDENTIFICATION,
				None,
			)
			if handle is None or handle == wintypes.HANDLE(-1).value:
				raise ctypes.WinError(ctypes.get_last_error())
			try:
				descriptor = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
			except OSError:
				kernel32.CloseHandle(handle)
				raise
			return cast(BinaryIO, os.fdopen(descriptor, "r+b", buffering=0))

	class WindowsIdentity:
		"""The Win32 calls behind the same-user check of a pipe server, through ctypes."""

		TOKEN_QUERY = 0x0008
		TOKEN_USER = 1
		PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

		@classmethod
		def current_user_sid(cls) -> str:
			kernel32, _ = cls.__dlls()
			return cls.__process_sid(kernel32.GetCurrentProcess())

		@classmethod
		def check_pipe_server(cls, pipe: BinaryIO, path: str) -> None:
			"""Raises UntrustedServerError unless the process serving `pipe` runs as the current user."""
			import msvcrt

			kernel32, _ = cls.__dlls()
			pid = wintypes.DWORD()
			try:
				if not kernel32.GetNamedPipeServerProcessId(msvcrt.get_osfhandle(pipe.fileno()), ctypes.byref(pid)):
					raise OSError(ctypes.get_last_error(), "GetNamedPipeServerProcessId")
				process = kernel32.OpenProcess(cls.PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
				if not process:
					raise OSError(ctypes.get_last_error(), "OpenProcess")
				try:
					server_sid = cls.__process_sid(process)
				finally:
					kernel32.CloseHandle(process)
				trusted = server_sid == cls.current_user_sid()
			except OSError:
				trusted = False
			if not trusted:
				raise UntrustedServerError(
					f"the local API at {path} is not served by the current user, so no token was sent; make sure only your own Transitus instance owns that pipe"
				)

		@classmethod
		def __process_sid(cls, process: int) -> str:
			kernel32, advapi32 = cls.__dlls()
			token = wintypes.HANDLE()
			if not advapi32.OpenProcessToken(process, cls.TOKEN_QUERY, ctypes.byref(token)):
				raise OSError(ctypes.get_last_error(), "OpenProcessToken")
			try:
				size = wintypes.DWORD()
				advapi32.GetTokenInformation(token, cls.TOKEN_USER, None, 0, ctypes.byref(size))
				buffer = ctypes.create_string_buffer(size.value)
				if not advapi32.GetTokenInformation(token, cls.TOKEN_USER, buffer, size, ctypes.byref(size)):
					raise OSError(ctypes.get_last_error(), "GetTokenInformation")
				# TOKEN_USER starts with the pointer to the user's SID.
				sid = ctypes.c_void_p.from_buffer(buffer).value
				text = ctypes.c_void_p()
				if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
					raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW")
				try:
					return ctypes.wstring_at(cast(int, text.value))
				finally:
					kernel32.LocalFree(text)
			finally:
				kernel32.CloseHandle(token)

		@staticmethod
		def __dlls() -> tuple["ctypes.WinDLL", "ctypes.WinDLL"]:  # WinDLL exists on Windows only
			kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
			advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
			handle, dword, pointer = wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER
			kernel32.GetCurrentProcess.restype = handle
			kernel32.GetNamedPipeServerProcessId.argtypes = [handle, pointer(dword)]
			kernel32.OpenProcess.argtypes = [dword, wintypes.BOOL, dword]
			kernel32.OpenProcess.restype = handle
			kernel32.CloseHandle.argtypes = [handle]
			kernel32.LocalFree.argtypes = [ctypes.c_void_p]
			advapi32.OpenProcessToken.argtypes = [handle, dword, pointer(handle)]
			advapi32.GetTokenInformation.argtypes = [handle, ctypes.c_int, ctypes.c_void_p, dword, pointer(dword)]
			advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, pointer(ctypes.c_void_p)]
			return kernel32, advapi32


# endregion

# region Functions


if sys.platform != "win32":

	def check_private_dir(directory: str) -> None:
		"""Raises unless `directory` is a real directory of the current user that nobody else can enter, so nobody else can have put the socket there."""
		try:
			info = os.lstat(directory)
		except FileNotFoundError as ex:
			raise NotRunningError(f"no Transitus instance serves the local API (no directory {directory})") from ex
		if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
			raise UntrustedServerError(
				f"{directory} is not a private directory of the current user; the local API there is not trusted, so no token was sent; fix its owner and mode (0700) or point TRANSITUS_API_ENDPOINT at your own instance"
			)


def default_endpoint() -> str:
	"""The current user's endpoint: the pipe `\\\\.\\pipe\\transitus-api-<SID>` on Windows, `$XDG_RUNTIME_DIR/transitus/api.sock` elsewhere."""
	if sys.platform == "win32":
		return rf"\\.\pipe\transitus-api-{WindowsIdentity.current_user_sid()}"
	runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "")
	if not os.path.isabs(runtime_dir):
		raise TransitusError("XDG_RUNTIME_DIR is not set to an absolute path; the local API needs the per-user runtime directory and never falls back to /tmp")
	return os.path.join(runtime_dir, "transitus", "api.sock")


def open_channel(endpoint: str) -> Channel:
	if sys.platform == "win32":
		return WindowsChannel(endpoint)
	else:
		return UnixChannel(endpoint)


# endregion
