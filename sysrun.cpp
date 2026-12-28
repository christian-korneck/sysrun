// sysrun.cpp : Defines the entry point for the console application.
//

#include "stdafx.h"

#pragma comment(lib, "wtsapi32")
#pragma comment(lib, "userenv")

int Usage() {
	printf("Usage: sysrun [-u|--user <[domain\\]user>] [-t] [-i] <executable> [arguments]*\n");
	printf("  Runs <executable> as local SYSTEM, or as the given user with -u/--user.\n");
	printf("  -t   allocate a pseudo-terminal (ConPTY) and relay its output\n");
	printf("  -i   interactive: relay this console's input to the child\n");
	printf("  -ti  full interactive terminal (combine, like docker run -ti)\n");
	return 1;
}

BOOL IsSystemSid(PSID sid) {
	return ::IsWellKnownSid(sid, WinLocalSystemSid);
}

// resolve an account name ([domain\]user) to a SID; caller frees the result with free()

PSID LookupUserSid(PCWSTR name) {
	DWORD sidLen = 0, domLen = 0;
	SID_NAME_USE use;
	::LookupAccountName(nullptr, name, nullptr, &sidLen, nullptr, &domLen, &use);
	if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER)
		return nullptr;

	auto sid = static_cast<PSID>(::malloc(sidLen));
	auto domain = static_cast<PWSTR>(::malloc(domLen * sizeof(wchar_t)));
	BOOL ok = sid && domain && ::LookupAccountName(nullptr, name, sid, &sidLen, domain, &domLen, &use);
	::free(domain);
	if (!ok) {
		::free(sid);
		return nullptr;
	}
	return sid;
}

// find first process whose owner matches targetSid (null => local SYSTEM in session 0) with a usable token

HANDLE OpenMatchingProcessToken(PSID targetSid) {
	PWTS_PROCESS_INFO pInfo;
	DWORD count;
	if (!::WTSEnumerateProcesses(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count)) {
		printf("Error enumerating processes (are you running elevated?) (error=%d)\n", ::GetLastError());
		return nullptr;
	}

	HANDLE hToken{};
	for (DWORD i = 0; i < count && !hToken; i++) {
		if (!pInfo[i].pUserSid)
			continue;
		bool match = targetSid
			? (::EqualSid(pInfo[i].pUserSid, targetSid) == TRUE)
			: (pInfo[i].SessionId == 0 && IsSystemSid(pInfo[i].pUserSid));
		if (match) {
			auto hProcess = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pInfo[i].ProcessId);
			if (hProcess) {
				::OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_IMPERSONATE, &hToken);
				::CloseHandle(hProcess);
			}
		}
	}

	::WTSFreeMemory(pInfo);
	return hToken;
}

BOOL SetPrivilege(HANDLE hToken, PCTSTR lpszPrivilege, bool bEnablePrivilege) {
	TOKEN_PRIVILEGES tp;
	LUID luid;

	if (!::LookupPrivilegeValue(nullptr, lpszPrivilege, &luid))
		return FALSE;

	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	if (bEnablePrivilege)
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	else
		tp.Privileges[0].Attributes = 0;

	// Enable the privilege or disable all privileges.

	if (!::AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), nullptr, nullptr)) {
		return FALSE;
	}

	if (::GetLastError() == ERROR_NOT_ALL_ASSIGNED)
		return FALSE;

	return TRUE;
}

BOOL EnableDebugPrivilege(void) {
	HANDLE hToken;
	BOOL result;
	if (!::OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
		return FALSE;
	}
	result = SetPrivilege(hToken, SE_DEBUG_NAME, TRUE);
	::CloseHandle(hToken);
	return result;
}

// --- ConPTY terminal relay -------------------------------------------------

struct PumpCtx { HANDLE src; HANDLE dst; bool closeDst; };

// The child ConPTY's input pipe, shared by the input pump and the resize pump.
struct ConPtyInput {
	HANDLE src;			// our stdin
	HANDLE dst;			// the ConPTY's input; null once closed
	bool console;		// src is a console in win32-input-mode (else a pipe)
	SRWLOCK lock;		// guards dst and lastWrite
	ULONGLONG lastWrite;	// tick count of the last forwarded input
};

// relay bytes from src to dst until the source closes; an input pump sets
// closeDst so that end-of-input closes the child's stdin (propagates EOF)
static DWORD WINAPI PumpThread(LPVOID param) {
	PumpCtx* c = static_cast<PumpCtx*>(param);
	BYTE buf[4096];
	DWORD nr = 0, nw = 0;
	while (::ReadFile(c->src, buf, sizeof(buf), &nr, nullptr) && nr) {
		DWORD off = 0;
		while (off < nr && ::WriteFile(c->dst, buf + off, nr - off, &nw, nullptr) && nw)
			off += nw;
	}
	if (c->closeDst)
		::CloseHandle(c->dst);
	return 0;
}

// swallow Ctrl-C/Break so they reach the child instead of killing sysrun
static BOOL WINAPI CtrlHandler(DWORD) { return TRUE; }

// In win32-input-mode our console reports keys as ESC[vk;sc;char;down;state;repeat_.
// But VT sequences from the terminal itself (a Unix terminal's cursor keys over
// ssh, mouse reports, query replies) it passes on by wrapping each *character* as
// a key-down without a key: ESC[0;0;char;1;state;1_. Relayed like that, the child
// sees "^[", "[", "A" typed one by one instead of cursor-up -- so unwrap those to
// the original (ASCII) bytes, and copy everything else verbatim.
// Keeps between calls: in pending, what may be the start of a cut-off ESC[..._;
// in held, unwrapped bytes that must not be sent without what follows them.
static void UnwrapInput(std::string& pending, std::string& held, bool bufferFull, std::string& out) {
	size_t i = 0;
	const size_t n = pending.size();
	bool unwrapped = !held.empty();	// was the last thing appended an unwrapped character?
	out = held;
	held.clear();
	while (i < n) {
		if (pending[i] != '\x1b') {
			out += pending[i++];
			unwrapped = false;
			continue;
		}
		size_t end = i + 1;
		if (end < n && pending[end] == '[')
			for (++end; end < n && (::isdigit((unsigned char)pending[end]) || pending[end] == ';'); ++end);
		if (end == n && (bufferFull || end - i > 2))
			break;	// cut off: wait for the rest
		int len = 0;
		unsigned ch = 0, state = 0;
		if (end < n && pending[end] == '_' &&
			::sscanf_s(pending.c_str() + i, "\x1b[0;0;%u;1;%u;1_%n", &ch, &state, &len) == 2 && len && ch && ch < 0x80) {
			out += (char)ch;
			i += len;
			unwrapped = true;
		}
		else {
			out.append(pending, i, end - i);
			i = end;
			unwrapped = false;
		}
	}
	pending.erase(0, i);
	// The child's conhost takes a write that ends in ESC or ESC[ for a keypress of
	// its own, so keep that together with what follows. (This cannot hold back the
	// Escape key: that has a key code, so it is not unwrapped.)
	if (unwrapped) {
		size_t esc = out.rfind('\x1b');
		if (esc != std::string::npos && (esc + 1 == out.size() || (esc + 2 == out.size() && out[esc + 1] == '['))) {
			held.assign(out, esc, std::string::npos);
			out.erase(esc);
		}
	}
}

// relay our stdin to the child ConPTY; end-of-input closes the child's stdin
static DWORD WINAPI InputPump(LPVOID param) {
	ConPtyInput* c = static_cast<ConPtyInput*>(param);
	BYTE buf[4096];
	DWORD nr = 0, nw = 0;
	std::string pending, held, out;
	while (::ReadFile(c->src, buf, sizeof(buf), &nr, nullptr) && nr) {
		if (c->console) {
			pending.append(reinterpret_cast<char*>(buf), nr);
			UnwrapInput(pending, held, nr == sizeof(buf), out);
		}
		else
			out.assign(reinterpret_cast<char*>(buf), nr);
		::AcquireSRWLockExclusive(&c->lock);
		size_t off = 0;
		while (off < out.size() && ::WriteFile(c->dst, out.data() + off, (DWORD)(out.size() - off), &nw, nullptr) && nw)
			off += nw;
		c->lastWrite = ::GetTickCount64();
		::ReleaseSRWLockExclusive(&c->lock);
	}
	::AcquireSRWLockExclusive(&c->lock);
	::CloseHandle(c->dst);
	c->dst = nullptr;
	::ReleaseSRWLockExclusive(&c->lock);
	return 0;
}

// Send the child an empty key-up (win32-input-mode: no key, no character).
// Programs ignore it, but it wakes a blocked console read; see ResizePump.
// Returns false if input was forwarded just now, as we might then split an
// escape sequence that is still arriving: try again later.
static bool NudgeInput(ConPtyInput* c) {
	static const char keyUp[] = "\x1b[0;0;0;0;0;1_";
	bool idle;
	::AcquireSRWLockExclusive(&c->lock);
	idle = ::GetTickCount64() - c->lastWrite >= 50;
	if (idle && c->dst) {
		DWORD nw;
		::WriteFile(c->dst, keyUp, sizeof(keyUp) - 1, &nw, nullptr);
	}
	::ReleaseSRWLockExclusive(&c->lock);
	return idle;
}

// Keep the child ConPTY sized to our console window (polled, since in VT-input
// pass-through mode we do not receive WINDOW_BUFFER_SIZE records).
// Cygwin/MSYS2 programs (Git's vim) often miss a resize, even without sysrun,
// and only redraw on the next input event -- so follow each resize with one.
struct ResizeCtx { HPCON hPC; HANDLE stop; COORD size; ConPtyInput* input; };
static DWORD WINAPI ResizePump(LPVOID param) {
	ResizeCtx* c = static_cast<ResizeCtx*>(param);
	bool nudge = false;
	while (::WaitForSingleObject(c->stop, 150) == WAIT_TIMEOUT) {
		if (nudge && NudgeInput(c->input))
			nudge = false;
		CONSOLE_SCREEN_BUFFER_INFO csbi;
		if (::GetConsoleScreenBufferInfo(::GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
			SHORT w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
			SHORT h = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
			if (w > 0 && h > 0 && (w != c->size.X || h != c->size.Y)) {
				c->size = { w, h };
				::ResizePseudoConsole(c->hPC, c->size);
				nudge = true;
			}
		}
	}
	return 0;
}

// Create the pseudoconsole with its host process (conhost) running under the
// child's token rather than ours. conhost denies clients of a lower integrity
// level than its own WriteConsoleInput and screen-buffer reads, so an elevated
// conhost breaks a normal user's console apps: Cygwin/MSYS2 programs (Git's vim)
// retry the denied write forever and hang whenever input is pending at startup.
static HRESULT CreatePseudoConsoleForToken(HANDLE hToken, COORD size, HANDLE hInput, HANDLE hOutput, HPCON* phPC) {
	// exported by kernelbase, but not declared in the SDK headers
	typedef HRESULT(WINAPI* PFN_CreatePseudoConsoleAsUser)(HANDLE, COORD, HANDLE, HANDLE, DWORD, HPCON*);
	auto pfn = reinterpret_cast<PFN_CreatePseudoConsoleAsUser>(
		::GetProcAddress(::GetModuleHandle(L"kernelbase.dll"), "CreatePseudoConsoleAsUser"));
	if (pfn)
		return pfn(hToken, size, hInput, hOutput, 0, phPC);
	// older Windows: works, minus the console calls described above
	return ::CreatePseudoConsole(size, hInput, hOutput, 0, phPC);
}

// Run the child under a new pseudo-console (ConPTY): relay its terminal output
// to our stdout and, if interactive, our stdin to the child -- forwarding the
// byte stream unaltered (but see UnwrapInput) so keystrokes, mouse and the child's terminal-query
// replies all pass through unmangled. Waits for the child and returns its exit
// code.
static int RunChildConPty(HANDLE hPrimary, LPWSTR cmdLine, LPVOID env, DWORD baseFlags, LPCWSTR cwd, bool interactive) {
	HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
	if (!::CreatePipe(&inRead, &inWrite, nullptr, 0) || !::CreatePipe(&outRead, &outWrite, nullptr, 0)) {
		printf("CreatePipe failed (error=%d)\n", ::GetLastError());
		return 1;
	}

	COORD size = { 80, 30 };
	CONSOLE_SCREEN_BUFFER_INFO csbi;
	if (::GetConsoleScreenBufferInfo(::GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
		SHORT w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
		SHORT h = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
		if (w > 0) size.X = w;
		if (h > 0) size.Y = h;
	}

	HPCON hPC = nullptr;
	HRESULT hr = CreatePseudoConsoleForToken(hPrimary, size, inRead, outWrite, &hPC);
	// the ConPTY duplicates the ends it needs; drop our copies of them
	::CloseHandle(inRead); inRead = nullptr;
	::CloseHandle(outWrite); outWrite = nullptr;
	if (FAILED(hr)) {
		printf("CreatePseudoConsole failed (hr=0x%08lx)\n", (unsigned long)hr);
		::CloseHandle(inWrite); ::CloseHandle(outRead);
		return 1;
	}

	STARTUPINFOEXW six = {};
	six.StartupInfo.cb = sizeof(six);
	SIZE_T attrSize = 0;
	::InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
	six.lpAttributeList = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(::malloc(attrSize));
	if (!six.lpAttributeList ||
		!::InitializeProcThreadAttributeList(six.lpAttributeList, 1, 0, &attrSize) ||
		!::UpdateProcThreadAttribute(six.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, sizeof(hPC), nullptr, nullptr)) {
		printf("Pseudoconsole attribute setup failed (error=%d)\n", ::GetLastError());
		::ClosePseudoConsole(hPC);
		::CloseHandle(inWrite); ::CloseHandle(outRead);
		::free(six.lpAttributeList);
		return 1;
	}

	// Bring the terminal relay live before launching the child, so its startup
	// output and terminal queries are relayed right away.
	HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
	HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
	DWORD outModeOld = 0, inModeOld = 0;
	bool outModeSaved = false, inModeSaved = false;
	UINT oldOutCP = ::GetConsoleOutputCP();
	UINT oldInCP = ::GetConsoleCP();
	::SetConsoleOutputCP(CP_UTF8);
	::SetConsoleCP(CP_UTF8);
	if (::GetConsoleMode(hOut, &outModeOld)) {
		outModeSaved = true;
		::SetConsoleMode(hOut, outModeOld | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN);
	}
	// Is our stdin a real console (local conhost or an ssh -tt pty)? If so we put
	// it in VT-input mode and forward its bytes verbatim; otherwise (a bare pipe)
	// we forward raw bytes too.
	bool conInput = interactive && ::GetFileType(hIn) == FILE_TYPE_CHAR && ::GetConsoleMode(hIn, &inModeOld);
	if (conInput) {
		inModeSaved = true;
		// VT-input mode: our terminal hands us keystrokes, mouse, AND its replies
		// to the child's terminal queries as a single byte stream we forward
		// verbatim. Leave ENABLE_QUICK_EDIT_MODE alone: clearing it makes the
		// terminal report the mouse to us, which disables its own text selection.
		// A child that wants the mouse asks for it through its output stream.
		DWORD m = (inModeOld | ENABLE_VIRTUAL_TERMINAL_INPUT)
			& ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
		::SetConsoleMode(hIn, m);
		// ask our own terminal for win32-input-mode so keystrokes arrive as
		// win32-input sequences (query replies and mouse stay plain VT)
		DWORD wn; ::WriteFile(hOut, "\x1b[?9001h", 8, &wn, nullptr);
	}
	// let Ctrl-C/Break reach the child instead of killing sysrun
	::SetConsoleCtrlHandler(CtrlHandler, TRUE);

	PumpCtx outCtx = { outRead, hOut, false };
	HANDLE hOutThread = ::CreateThread(nullptr, 0, PumpThread, &outCtx, 0, nullptr);
	HANDLE hInThread = nullptr;
	ConPtyInput* input = new ConPtyInput{ hIn, inWrite, conInput, SRWLOCK_INIT, 0 };	// leaked: the input pump may outlive us
	if (interactive)
		hInThread = ::CreateThread(nullptr, 0, InputPump, input, 0, nullptr);	// owns inWrite, closes on EOF
	HANDLE hStop = ::CreateEvent(nullptr, TRUE, FALSE, nullptr);
	ResizeCtx rctx = { hPC, hStop, size, input };
	// needs only a console stdout (whose size it polls), not a relayed stdin
	HANDLE hResizeThread = outModeSaved ? ::CreateThread(nullptr, 0, ResizePump, &rctx, 0, nullptr) : nullptr;

	// relay is live; now launch the child into it
	PROCESS_INFORMATION pi = {};
	BOOL created = ::CreateProcessAsUser(hPrimary, nullptr, cmdLine, nullptr, nullptr, FALSE,
		baseFlags | EXTENDED_STARTUPINFO_PRESENT, env, cwd, &six.StartupInfo, &pi);
	DWORD exitCode = 1;
	if (!created) {
		printf("Failed to create process (error=%d)\n", ::GetLastError());
	}
	else {
		::WaitForSingleObject(pi.hProcess, INFINITE);
		::GetExitCodeProcess(pi.hProcess, &exitCode);
		::CloseHandle(pi.hThread);
		::CloseHandle(pi.hProcess);
	}

	// stop the resize poll before the pseudoconsole goes away
	if (hResizeThread) { ::SetEvent(hStop); ::WaitForSingleObject(hResizeThread, INFINITE); ::CloseHandle(hResizeThread); }
	::CloseHandle(hStop);
	// closing the pseudoconsole ends the output stream; drain then join
	::ClosePseudoConsole(hPC);
	if (hOutThread) { ::WaitForSingleObject(hOutThread, INFINITE); ::CloseHandle(hOutThread); }
	// the input pump may be blocked on a console read; it is abandoned and dies
	// at process exit (its context and inWrite are intentionally left open)
	if (hInThread) ::CloseHandle(hInThread);
	else ::CloseHandle(inWrite);
	::CloseHandle(outRead);
	::DeleteProcThreadAttributeList(six.lpAttributeList);
	::free(six.lpAttributeList);

	::SetConsoleCtrlHandler(CtrlHandler, FALSE);
	if (conInput) { DWORD wn; ::WriteFile(hOut, "\x1b[?9001l", 8, &wn, nullptr); }
	if (outModeSaved) ::SetConsoleMode(hOut, outModeOld);
	if (inModeSaved) ::SetConsoleMode(hIn, inModeOld);
	::SetConsoleOutputCP(oldOutCP);
	::SetConsoleCP(oldInCP);

	return (int)exitCode;
}

// Run the child with stdio wired to pipes we relay (interactive, but no TTY).
static int RunChildPipes(HANDLE hPrimary, LPWSTR cmdLine, LPVOID env, DWORD baseFlags, LPCWSTR cwd) {
	SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
	HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
	if (!::CreatePipe(&inRead, &inWrite, &sa, 0) || !::CreatePipe(&outRead, &outWrite, &sa, 0)) {
		printf("CreatePipe failed (error=%d)\n", ::GetLastError());
		return 1;
	}
	::SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
	::SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

	STARTUPINFO si = { sizeof(si) };
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput = inRead;
	si.hStdOutput = outWrite;
	si.hStdError = outWrite;
	si.lpDesktop = L"Winsta0\\default";

	PROCESS_INFORMATION pi = {};
	BOOL created = ::CreateProcessAsUser(hPrimary, nullptr, cmdLine, nullptr, nullptr, TRUE,
		baseFlags, env, cwd, &si, &pi);
	::CloseHandle(inRead);
	::CloseHandle(outWrite);
	if (!created) {
		printf("Failed to create process (error=%d)\n", ::GetLastError());
		::CloseHandle(inWrite); ::CloseHandle(outRead);
		return 1;
	}

	HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
	HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
	PumpCtx outCtx = { outRead, hOut, false };
	HANDLE hOutThread = ::CreateThread(nullptr, 0, PumpThread, &outCtx, 0, nullptr);
	PumpCtx* inCtx = new PumpCtx{ hIn, inWrite, true };	// owns inWrite; closes it on stdin EOF to end the child
	HANDLE hInThread = ::CreateThread(nullptr, 0, PumpThread, inCtx, 0, nullptr);

	::WaitForSingleObject(pi.hProcess, INFINITE);
	DWORD exitCode = 1;
	::GetExitCodeProcess(pi.hProcess, &exitCode);

	if (hOutThread) { ::WaitForSingleObject(hOutThread, INFINITE); ::CloseHandle(hOutThread); }
	if (hInThread) ::CloseHandle(hInThread);	// input pump abandoned; dies at process exit
	::CloseHandle(outRead);
	::CloseHandle(pi.hThread);
	::CloseHandle(pi.hProcess);

	return (int)exitCode;
}

int wmain(int argc, const wchar_t* argv[]) {
	int first = 1;
	PCWSTR userName = nullptr;
	bool wantTty = false, wantInteractive = false;
	while (first < argc && argv[first][0] == L'-' && argv[first][1] != L'\0') {
		PCWSTR a = argv[first];
		if (::wcscmp(a, L"-u") == 0 || ::wcscmp(a, L"--user") == 0) {
			if (first + 1 >= argc)	// need: -u <user> <executable>
				return Usage();
			userName = argv[first + 1];
			first += 2;
			continue;
		}
		// a cluster of short flags: -t, -i, -ti, -it
		bool known = true;
		for (const wchar_t* p = a + 1; *p && known; ++p) {
			if (*p == L't') wantTty = true;
			else if (*p == L'i') wantInteractive = true;
			else known = false;
		}
		if (!known)
			return Usage();
		first += 1;
	}

	if (first >= argc)
		return Usage();

	if (FALSE == EnableDebugPrivilege()) {
		printf("EnableDebugPrivilege failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	// a SYSTEM token supplies the privilege context for CreateProcessAsUser and,
	// once impersonated (below), lets us open another user's process token.
	auto hSystemToken = OpenMatchingProcessToken(nullptr);
	if (!hSystemToken) {
		printf("OpenMatchingProcessToken(SYSTEM) failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	// Impersonate SYSTEM on this thread BEFORE stealing the target user's token.
	// As plain admin we cannot open another user's token (access denied, which
	// surfaces as "No accessible process is running as ..."); as SYSTEM we can.
	HANDLE hDupToken = nullptr;
	::DuplicateTokenEx(hSystemToken, TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
		nullptr, SecurityImpersonation, TokenImpersonation, &hDupToken);
	if (!hDupToken) {
		printf("Failed to create impersonation token (are you running elevated?) (error=%d)\n", ::GetLastError());
		return 1;
	}

	BOOL impersonated = ::SetThreadToken(nullptr, hDupToken);
	assert(impersonated);
	if (!impersonated) {
		printf("SetThreadToken failed: Access denied (are you running elevated?)\n");
		return 1;
	}

	if (!SetPrivilege(hDupToken, SE_ASSIGNPRIMARYTOKEN_NAME, TRUE) ||
		!SetPrivilege(hDupToken, SE_DEBUG_NAME, TRUE) ||
		!SetPrivilege(hDupToken, SE_INCREASE_QUOTA_NAME, TRUE)) {
		printf("SetPrivilege failed: Insufficient privileges\n");
		return 1;
	}

	// the new process runs as SYSTEM, or as the requested user when -u is given;
	// the steal below now runs in the SYSTEM impersonation context established above
	HANDLE hPrimarySource = hSystemToken;
	if (userName) {
		PSID userSid = LookupUserSid(userName);
		if (!userSid) {
			printf("Could not resolve user '%ws' (error=%d)\n", userName, ::GetLastError());
			return 1;
		}
		hPrimarySource = OpenMatchingProcessToken(userSid);
		::free(userSid);
		if (!hPrimarySource) {
			printf("No accessible process is running as '%ws' (error=%d)\n", userName, ::GetLastError());
			return 1;
		}
	}

	HANDLE hPrimary = nullptr;
	::DuplicateTokenEx(hPrimarySource, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation, TokenPrimary, &hPrimary);
	::CloseHandle(hSystemToken);
	if (hPrimarySource != hSystemToken)
		::CloseHandle(hPrimarySource);

	if (hPrimary == nullptr) {
		printf("Failed to create token (are you running elevated?) (error=%d)\n", ::GetLastError());
		return 1;
	}

	using namespace std;

	wstring commandLine;
	for (int i = first; i < argc; i++)
		(commandLine += argv[i]) += L" ";

	STARTUPINFO si = { sizeof(si) };
	si.lpDesktop = L"Winsta0\\default";

	PROCESS_INFORMATION pi;

	HANDLE hCurrentToken;
	DWORD session = 0, len = sizeof(session);
	::OpenProcessToken(::GetCurrentProcess(), TOKEN_ALL_ACCESS, &hCurrentToken);
	::GetTokenInformation(hCurrentToken, TokenSessionId, &session, len, &len);
	::CloseHandle(hCurrentToken);

	BOOL ok = ::SetTokenInformation(hPrimary, TokenSessionId, &session, sizeof(session));

	// For -u, prepare the user's profile + environment (used by every I/O mode),
	// so HKCU / %APPDATA% resolve to that user. Torn down after the child exits.
	PROFILEINFO profile = { sizeof(profile) };
	LPVOID env = nullptr;
	PWSTR profileDir = nullptr;
	DWORD baseFlags = 0;
	if (userName) {
		// LoadUserProfile needs backup/restore to mount a hive; best-effort,
		// since a user who is already logged on has their hive mounted already.
		SetPrivilege(hDupToken, SE_RESTORE_NAME, TRUE);
		SetPrivilege(hDupToken, SE_BACKUP_NAME, TRUE);

		// LoadUserProfile's lpUserName is the bare account name (strip any domain)
		PCWSTR profileUserName = userName;
		if (const wchar_t* bs = ::wcsrchr(userName, L'\\'))
			profileUserName = bs + 1;

		profile.lpUserName = const_cast<PWSTR>(profileUserName);
		if (!::LoadUserProfile(hPrimary, &profile)) {
			printf("LoadUserProfile('%ws') failed (error=%d); continuing without a loaded profile\n", profileUserName, ::GetLastError());
			profile.hProfile = nullptr;
		}

		if (::CreateEnvironmentBlock(&env, hPrimary, FALSE))
			baseFlags |= CREATE_UNICODE_ENVIRONMENT;
		else {
			printf("CreateEnvironmentBlock failed (error=%d); using the caller's environment\n", ::GetLastError());
			env = nullptr;
		}

		// run from the user's profile directory, if we can determine it
		DWORD dirLen = 0;
		::GetUserProfileDirectory(hPrimary, nullptr, &dirLen);
		if (dirLen) {
			profileDir = static_cast<PWSTR>(::malloc(dirLen * sizeof(wchar_t)));
			if (profileDir && !::GetUserProfileDirectory(hPrimary, profileDir, &dirLen)) {
				::free(profileDir);
				profileDir = nullptr;
			}
		}
	}

	int exitCode = 0;
	if (wantTty) {
		// -t / -ti: give the child a pseudo-terminal and relay I/O
		exitCode = RunChildConPty(hPrimary, commandLine.data(), env, baseFlags, profileDir, wantInteractive);
	}
	else if (wantInteractive) {
		// -i without -t: wire stdio through pipes (no TTY)
		exitCode = RunChildPipes(hPrimary, commandLine.data(), env, baseFlags, profileDir);
	}
	else if (userName) {
		// -u, plain: launch, wait, and return the child's exit code
		DWORD ec = 1;
		if (!::CreateProcessAsUser(hPrimary, nullptr, commandLine.data(), nullptr, nullptr, FALSE, baseFlags, env, profileDir, &si, &pi)) {
			printf("Failed to create process (error=%d)\n", ::GetLastError());
		}
		else {
			printf("Process created: %d\n", pi.dwProcessId);
			::WaitForSingleObject(pi.hProcess, INFINITE);
			if (!::GetExitCodeProcess(pi.hProcess, &ec))
				ec = 1;
			printf("Process exited: %d\n", ec);
			::CloseHandle(pi.hProcess);
			::CloseHandle(pi.hThread);
		}
		exitCode = (int)ec;
	}
	else {
		// default: run as SYSTEM, fire-and-forget (behaviour unchanged)
		if (!::CreateProcessAsUser(hPrimary, nullptr, commandLine.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
			printf("Failed to create process (error=%d)\n", ::GetLastError());
		}
		else {
			printf("Process created: %d\n", pi.dwProcessId);
			::CloseHandle(pi.hProcess);
			::CloseHandle(pi.hThread);
		}
		exitCode = 0;
	}

	if (env)
		::DestroyEnvironmentBlock(env);
	if (profile.hProfile)
		::UnloadUserProfile(hPrimary, profile.hProfile);
	::free(profileDir);
	::CloseHandle(hPrimary);
	::CloseHandle(hDupToken);

	return exitCode;
}
