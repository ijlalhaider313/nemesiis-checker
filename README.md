# nemesiis-checker

A small checker for CVE-2026-142748 ("NemesIIS"), a pre-authentication code injection in IIS sites running classic ASP.NET on .NET Framework. It sends one crafted GET request per candidate and reports whether the server executed the injected code.

The tool only checks. The injected VB.NET writes two markers and nothing else: it starts no process and runs no commands.

**Test only systems you own or have written permission to test.**

## What it sends

Each request asks IIS to compile a stock page under `C:\Windows\WinSxS` as VB.NET, with a short block of VB.NET smuggled in through the URL path. If the server is vulnerable, the block runs when the page compiles and leaves two markers in the response:

- the body `NEMESIIS-RCE:<machine name>`
- the header `X-NemesIIS: <random value chosen by the tool>`

Either marker is a hit. The body marker is written in two halves, so a server that merely echoes the request URL cannot produce it.

## Requirements

- Python 3. No third-party packages. Developed and tested on Python 3.14.
- Network access to the IIS site.

## Quick start

```bash
python3 nemesiis_checker.py --target http://192.168.50.20
```

```bash
python3 nemesiis_checker.py -f targets.txt
```

## Usage

```
usage: nemesiis_checker.py [-h] [--target TARGET] [--file PATH]
                           [--winsxs WINSXS] [--all] [--proxy PROXY]
                           [--timeout TIMEOUT] [--insecure] [--dry-run]
                           [--verbose] [--json]
```

| Option | Meaning |
|---|---|
| `--target URL` | One site, such as `http://192.168.50.20` or `https://lab.local/app`. |
| `--file PATH`, `-f PATH` | A file of targets, checked one after another. |
| `--winsxs NAME` | The exact WinSxS directory name that holds `default.aspx`. Repeatable. Replaces the 21 built-in names. |
| `--all` | Try every built-in name even after the server rejects the request twice. |
| `--proxy HOST[:PORT]` | Send through an HTTP proxy such as Burp. Default port 8080. HTTPS targets use CONNECT. |
| `--timeout SECONDS` | Connect and socket timeout. Default 15. |
| `--insecure` | Skip TLS certificate verification, for a self-signed lab certificate. |
| `--dry-run` | Print the requests instead of sending them. |
| `--verbose` | Print each full response. |
| `--json` | Print one JSON object at the end. |

### Target file

One target per line. A line without a scheme is taken as `http://`. Lines starting with `#` are comments, blank lines are ignored, and a trailing slash is dropped.

```
# lab targets
192.168.50.20
192.168.50.21:8080
https://lab02.local/app
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | A marker came back. The host executed the injected code. |
| 1 | No marker came back. This does not prove the host is patched. |
| 2 | Bad input, or no target answered anything. Nothing was tested. |

With several targets the code is 0 when at least one host is vulnerable.

### Output

With one target, each attempt prints a line. With a file, each target prints one line and the run ends with a count and the list of vulnerable hosts. Example lines:

```
target=http://192.168.50.20 VULNERABLE (body, hostname 'WIN-IIS01', 1 request(s))
target=http://192.168.50.21 NOT CONFIRMED (2 request(s), last status HTTP/1.1 400 Bad Request)
target=http://192.168.50.22:8080 NO RESPONSE (2 attempt(s), last: [Errno 111] Connection refused)
target=http://lab03/ ERROR (the target URL must not have a query string or fragment)
```

With `--json`, the run prints the vulnerable hosts and the result of every attempt. This is real output from the test suite's mock server:

```json
{
 "vulnerable": [
  "http://127.0.0.1:42199"
 ],
 "targets": [
  {
   "target": "http://127.0.0.1:42199",
   "vulnerable": true,
   "summary": "VULNERABLE (body, hostname 'H', 1 request(s))",
   "results": [
    {
     "winsxs": "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
     "nonce": "5fcb1ecc",
     "status": "HTTP/1.1 200 OK",
     "code": "200",
     "seconds": 0.0,
     "vulnerable": true,
     "evidence": "body",
     "hostname": "H",
     "target": "http://127.0.0.1:42199"
    }
   ]
  }
 ]
}
```

## Reading a "no marker" result

- **`400` on two names in a row:** the patched build rejects the request itself. The run stops here unless `--all` is given.
- **`404` on every name:** the site does not use the legacy path handling the chain needs, or its WinSxS directory has a name the tool does not know. Pass the name with `--winsxs`.
- **`403`:** something in front of the server, such as a WAF, CDN or reverse proxy, refused the request. The server never answered, so the result says nothing about the patch level.
- **`500` after a delay long enough for a compilation:** the page compiled, but not as VB.NET. This happens on an application that sets `<compilation defaultLanguage="c#" />`.

## Limits

- **Not verified on a real IIS by this project.** The request and the list of WinSxS names are copied unchanged from the `dinosn` PoC, whose author reports them working on stock Windows Server 2016, 2019, 2022 and 2025. The tool's own tests use mock servers only.
- **The WinSxS name depends on the build.** A 64-bit application pool may need the `amd64` variant of the directory, which is not in the built-in list. Find it with `dir C:\Windows\WinSxS\*aspnet_webadmin*` on a machine with the same build.
- **Only classic ASP.NET is affected.** ASP.NET Core and .NET 5 or later are not.
- **Raw sockets are required.** HTTP client libraries normalise the path and break the request, so the tool does not use them.
- **Targets are checked one after another.** A host that does not answer costs two timeouts, so lower `--timeout` for a long list.

## Tests

The test suite starts mock HTTP servers on localhost and runs the tool against them. It covers vulnerable, patched and echo-only servers, chunked and gzip responses, closed and hanging connections, HTTP, HTTPS and both through a proxy, and the target file.

```bash
python3 tests/test_checker.py
```

## Credits

- Adam Kues of Searchlight Cyber, for the original research and the request shape: <https://www.slcyber.io/research/nemesiis-writeup>
- [`dinosn/CVE-2026-142748`](https://github.com/dinosn/CVE-2026-142748), for the request, the marker design and the list of WinSxS directories
- [Nuclei template](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-142748.yaml) by AssetNote, as a second reference
- Microsoft Security Response Center advisory: <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748>
