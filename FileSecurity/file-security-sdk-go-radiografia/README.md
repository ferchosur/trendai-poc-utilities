# File Security SDK X-ray (Go)

A small web app that answers a common question from security and platform teams:
**"When a user uploads a file and we scan it with the Trend Vision One File Security SDK, what exactly happens to that file on our application server?"**

You upload a file in the browser. The app scans it with the [File Security Go SDK](https://github.com/trendmicro/tm-v1-fs-golang-sdk) and shows a step-by-step "X-ray" of the request, with:

- a timeline of where the time goes on the server;
- a **byte map** of the parts of the file the cloud engine actually requested;
- memory (Go heap) during the request, and process CPU time;
- every disk operation, and whether the file touched the disk **before** the verdict;
- memory actually retained (Go live heap after GC) vs. allocated, so RAM sizing is not inflated by garbage;
- the gRPC dialogue with the service (`INIT` → `CMD_RETR`… → `CMD_QUIT`) and the SDK debug log;
- a Mermaid sequence diagram generated from that specific scan.

The SDK is **not modified**. The app wraps the SDK's public `AmaasClientReader` interface, through which every byte the SDK reads passes, and subscribes to the SDK's logging callback.

> Lab tool for demos and technical deep dives. Not production code: it handles one scan at a time and listens on localhost only.

## How the SDK handles a file (from the SDK source, v1.7.3)

```mermaid
sequenceDiagram
  autonumber
  participant U as Browser
  participant A as App server (SDK)
  participant V as File Security (cloud)
  U->>A: POST multipart (file)
  Note over A: file kept in RAM or written to a temp file (app's choice)
  Note over A: SDK reads the whole file once: SHA-1 + SHA-256
  A->>V: gRPC over TLS 443: INIT (name, size, hashes, PML flag)
  loop while the engine needs data
    V->>A: CMD_RETR (offset, length) list
    A->>V: RUN chunks (only those byte ranges)
  end
  V->>A: CMD_QUIT + verdict (JSON)
  A->>A: store if clean / discard if malicious
```

- The SDK **never executes, opens, parses or decompresses** the file. It reads bytes for two reasons only: hashing, and sending the ranges the engine asks for. Unpacking and analysis run in the Trend cloud engine.
- The **engine decides** how much of the file it needs. The app server does not choose.
- The hashes travel in `INIT`, so a file whose hash the service already knows can be answered with **zero bytes transferred**.

## Measured results

Measured 2026-12-10/11 from a laptop in LATAM to region `us-east-1`, SDK v1.7.3, PML on. Each file was new to the service (unique hash) unless noted.

| File | Mode | Engine requested | `CMD_RETR` bursts | Total time | Verdict |
|---|---|---|---|---|---|
| Text, 10 KB | memoria | 100% | 1 | 2.1 s | clean |
| Random data, 1 MiB | memoria | 100% (32 × 32 KiB) | 32 | 16 s | clean |
| Random data, 40 MiB | disco | **0.23%** (first 32 KiB, last 32 KiB, next 32 KiB) | 3 | 3.0 s | clean |
| Random data, 40 MiB | estandar | 0.23% | 3 | 2.8 s | clean |
| Random data, 300 MiB | each of the 4 modes | **0.03–0.08%** (96–256 KiB) | 3–8 | 3–11 s | clean |
| **Real Windows executable (PE), 15 MiB** | memoria | **100%** | 129 | **88 s** | clean |
| **Real ZIP, 34.5 MiB, 11,477 entries** | memoria | **100%** | 18 | **207 s** | clean |
| EICAR, 68 B | memoria | 100% | 1 | 1.2 s | malicious (`Eicar_test_file`) |
| ZIP with EICAR inside, 315 B | memoria | 100% | 1 | 1.0 s | malicious (`Eicar_test_file`) |
| Any file scanned before (same hash) | any | **0%** | 0 | 0.4–0.5 s | cached verdict |

Takeaways:
- **Transfer depends on the file type, not on size.** The engine always starts with the first and last 32 KiB (file type identification), then follows the structure of formats it can analyze. Unrecognized data (300 MiB random) was resolved with < 0.1%; a real executable and a real archive were read **completely**. In a separate test, a real 1 GiB MP4 was also requested in full. Do not promise "only a few bytes leave the server".
- **Local cost is reading the file once.** The SDK reads 100% of the file for SHA-1/SHA-256 (about 1 s for 300 MiB). Total process CPU per scan, including receiving the upload and TLS: 0.3–0.8 s for small files, 1.8–7 s for 300 MiB depending on the mode.
- **Latency is mostly round trips, and real content needs many.** Each `CMD_RETR` burst is one round trip (~0.7 s from LATAM to `us-east-1`): the 15 MiB executable took 88 s, almost all of it network wait. The archive took 207 s while the server spent 9 s of CPU: the time is the engine unpacking 11,477 entries. Run the app in, or close to, the File Security region, and size scan timeouts for real formats, not for random test data.

## Where the file lives while it is scanned (the four modes)

Measured RAM is the Go **live heap** after GC (memory actually retained), for a 300 MiB upload.

| Mode | How the app receives the upload | On disk before the verdict? | RAM retained (300 MiB file) |
|---|---|---|---|
| `memoria` | `MultipartReader` streamed into a `[]byte` pre-sized with `Content-Length` → `InitBufferReader` | **No** | **+300 MiB (1×)**; without pre-sizing, `bytes.Buffer` doubling reached +768 MiB (2.5×) |
| `disco` | streamed to a temp file → `InitFileReader` | **Yes**, until the verdict | **+1 MiB** (the SDK reads ranges from the file) |
| `estandar` | Go's default `r.FormFile` (`ParseMultipartForm`, 32 MB) | **Yes, if > 32 MB**: `net/http` spools it to `os.TempDir()` by itself | +300 MiB (after `io.ReadAll` for `ScanBuffer`) |
| `inseguro` | anti-pattern: saved first in `webroot/` (served at `/webroot/`) with the original name, scanned afterwards | **Yes, and published** | ~0 |

`estandar` mode shows a common pitfall. With the default Go upload handling, a large malicious file **is written to the server's temp directory before anyone scans it**, and it is copied into RAM as well. Other frameworks behave similarly (check your framework's multipart settings).

Sizing rule of thumb from these numbers: scanning from a buffer needs about **1× the file size of RAM per concurrent scan**; scanning from a file needs almost no RAM but puts the unscanned file on disk. CPU is dominated by reading the file once.

### The `inseguro` mode (what not to do)

It saves the file first, straight into a folder the web server publishes, keeping the user's name and extension, and scans it afterwards (clean → stays published, malicious → deleted). To prove the exposure with data, the app downloads its own file over HTTP **during** the scan and records the result. Measured:

| Upload | Downloadable before the verdict? | Exposure window | Outcome |
|---|---|---|---|
| `informe.txt` (clean) | yes, `200` | permanent | stays published |
| `shell.php` (clean test content) | yes, `200`, served as `text/plain` | permanent | on a server that runs PHP, that same request would execute it |
| ZIP with EICAR inside | yes, `200` | **605 ms** | File Security flagged it, but it had already been downloadable; the host's real-time anti-malware did not act on the compressed file |
| `eicar.com` | no, `403` | — | the host's real-time anti-malware blocked any access as soon as it was written; recorded as `bloqueado-host` |
| 300 MiB clean file | yes, `200` | 4.2 s until verdict | stays published |
| same name uploaded twice | — | — | the second upload **overwrote** the first |

The lab still applies `filepath.Base` to the name so it cannot be abused for path traversal on your machine; a real app that trusts the raw filename would also be exposed to that.

## Security notes on "memory attacks"

- Bytes in a buffer are inert. A malicious file becomes dangerous when something **interprets** it: an image or thumbnail library, an archive extractor, an Office or PDF parser, or an `exec`. In this flow, nothing on the app server does that before the verdict.
- Scan **before** any processing or storage (quarantine pattern), and only then hand the file to parsers.
- Prefer the `memoria` mode, or a file reader on a non-executable, access-restricted temp path, and cap upload size (`http.MaxBytesReader`).
- **If the file must touch disk before the verdict**, a file at rest does not infect anything by itself; it becomes dangerous when something executes or interprets it. Keep it outside any web root, with a random name without extension, `0600` permissions, on a `noexec` mount, delete it after the verdict, and process nothing until the verdict is clean.
- **The host is a separate layer.** File Security protects the application flow; protection against something executing on the server itself comes from a workload/endpoint agent with real-time anti-malware (in the Trend portfolio, Server & Workload Protection). The `inseguro` mode shows both layers: the host agent blocked plain EICAR on write, and File Security caught the archived one.
- Transport is gRPC over TLS 1.2+ on port 443 with certificate verification. The endpoint is visible in each scan page.

## Run it

Requirements: Go 1.27.3+ (the SDK's minimum; `go` downloads the toolchain automatically), and a Vision One API key with the **Run file scan via SDK** permission.

```bash
cp .env.example .env        # set V1_API_KEY and V1_REGION
go run .                    # or: go build -o fss-radiografia . && ./fss-radiografia
# open http://127.0.0.1:8091
```

Flags: `-env <file>` (default `.env`) and `-addr <host:port>` (default `127.0.0.1:8091`).

In the UI you can generate test files **in the browser** (EICAR, clean text, random 1 MiB / 50 MiB), so nothing has to be written to your disk, where a local antivirus would remove it. `scripts/large-file-test.sh` repeats the large-file measurements (300 MiB in the four modes, a real executable and a real archive) with unique content per run.

JSON API: `GET /api/scans` and `GET /api/scans/{id}`, the full trace including every byte range.

Every scan costs File Security credits (0.01 credit per SDK scan at the time of writing).

## Files

| File | Purpose |
|---|---|
| `main.go` | HTTP server, upload modes, scan, store/discard |
| `insecure.go` | `inseguro` mode: publish-then-scan anti-pattern and the exposure probe |
| `scripts/large-file-test.sh` | large-file measurements |
| `trace.go` | instrumentation: reader wrapper, SDK log callback, memory sampler, coverage |
| `cpu_*.go` | process CPU time (Windows / Unix) |
| `views.go`, `templates/` | X-ray page, byte map, timeline, Mermaid diagram |

Runtime folders, all git-ignored: `uploads/` (clean files), `tmp-uploads/` (`disco` mode), `webroot/` (`inseguro` mode), `traces/` (JSON per scan).
