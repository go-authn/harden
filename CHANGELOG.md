# Changelog

## v0.4.2

- `CheckRedirect` judges the fields a transport dials (scheme and host of the
  `url.URL`), not its string form, and refuses a URL whose `String()` does not
  read back as the same scheme and host, or that carries an opaque part. Only
  refusals are added; a well-formed URL from `url.Parse` is unaffected, and the
  rare parsed URL whose `String()` does not parse again (an invalid escape in an
  IPv6 zone) is refused.
- New fuzz target `FuzzCheckRedirectDowngrade` for the https-to-http rule, and
  tests for the field rule. The fuzz oracle lost a loop that could not change
  its result.
- The `FuzzHTTPSOrLoopback` oracle no longer reports a password that is a word
  of the fixed error message (such as "host") as echoed: it checks the
  property with a sentinel password. Test-only; the library is unchanged.

## v0.4.1

- `CheckRedirect` compares schemes case-insensitively (RFC 3986 section 3.1)
  when it applies the https-to-http rule. `url.Parse` lower-cases a scheme, but
  a hand-built `url.URL` with a previous hop written `HTTPS` slipped past the
  downgrade check when the target was loopback http. A hop from `https` to
  `HTTPS` is now followed, as it is the same scheme.

## v0.4.0

Two behaviour changes in `redirect`, both refusals:

- `Loopback` accepts IP literals only. `localhost` and names under `.localhost`
  are refused: RFC 6761 section 6.3 only says an application MAY recognize them, and RFC 8252
  section 8.3 asks for `127.0.0.1` or `[::1]`. A caller that used
  `http://localhost:...` must use the IP literal.
- `CheckRedirect` refuses a redirect from https to http, loopback included.
  https to https and loopback http to loopback http are still followed.

## v0.3.0

- New package `memlock`, moved from go-theca/theca `internal/memlock` (theca#68)
  with no theca names: `Lock` and `Region` (page-counted mlock, and VirtualLock
  on Windows, which theca never had), `Locker`/`NewLocker`/`Syscalls` for tests,
  `DisableDumps` (RLIMIT_CORE, PR_SET_DUMPABLE on Linux, PT_DENY_ATTACH on
  macOS), and the typed `*UnsupportedError`.
- A refused lock is an error. The one tolerant call is named `LockBestEffort`.
  theca's mode policy (`--mlock auto|off|required`) stays in theca.

## v0.2.0

- `privfile.Write` on Windows makes its temporary file with a protected DACL
  holding one allow entry for the current account (FILE_ALL_ACCESS), set by
  CreateFile at creation, as go-authn/kinit v0.3.2 does; the rename keeps it.
  Before, the file inherited the folder's access list. The module now requires
  `golang.org/x/sys` (Windows builds only use it).

## v0.1.0

First release: the two security primitives that were copied across go-authn
repositories, in one dependency-free module.

- `redirect`: `CheckRedirect`, `HTTPSOrLoopback`, `Loopback` (from go-authn/oidc,
  compared with the copies in rp, awscred, saml and wireguard).
- `privfile`: `Write`, a 0600 temporary file in the target's directory, synced
  and renamed over it, in a directory only its owner can write.
