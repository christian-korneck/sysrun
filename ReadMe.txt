Run any executable as local SYSTEM or a named user (no service needed).

Usage: sysrun [-u|--user <[domain\]user>] [-t] [-i] <executable> [arguments]

Must run from an elevated process.

sysrun steals an access token from a running process and launches
<executable> with it. Without -u it uses a session-0 SYSTEM token and
returns immediately. With -u it impersonates SYSTEM (needed to open
another user's token), steals a token from a process owned by <user>,
loads that user's hive and environment block (so HKCU and %APPDATA% /
%USERPROFILE% / %TEMP% resolve to the target, not the caller), runs from
the user's profile dir, then waits and returns the child's exit code.

Terminal flags (compose with -u; both imply wait + return exit code):
  -t   allocate a pseudo-terminal (ConPTY) and relay its output to this
       console, so VT sequences and TUIs render correctly.
  -i   interactive: relay this console's input to the child.
  -ti  full interactive terminal (like docker run -ti). Use for shells
       and TUIs. Without -t, -i falls back to plain pipes (no TTY).

Notes:
  * -u needs <user> to own a running process (logged-on or a service
    account); otherwise it fails with "No accessible process ...".
  * Without -t, running a console program in a session with no
    interactive desktop (session 0 / SSH) can abort it with 0xC0000142
    (e.g. whoami.exe). -t (ConPTY) provides a console and avoids this.
