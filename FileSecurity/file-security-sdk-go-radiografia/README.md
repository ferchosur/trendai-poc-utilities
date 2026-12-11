# File Security SDK X-ray (Go)

A small web app that answers a common question from security and platform teams:
**"When a user uploads a file and we scan it with the Trend Vision One File Security SDK, what exactly happens to that file on our application server?"**

You upload a file in the browser. The app scans it with the [File Security Go SDK](https://github.com/trendmicro/tm-v1-fs-golang-sdk) and shows a step-by-step "X-ray" of the request, with:

- a timeline of where the time goes on the server;
- a **byte map** of the parts of the file the cloud engine actually requested;
- memory (Go heap) during the request, and process CPU time;
- every disk operation, and whether the file touched the disk **before** the verdict;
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

Measured 2026-12-10 from a laptop in LATAM to region `us-east-1`, SDK v1.7.3, PML on. Each file was new to the service (unique hash) unless noted.

| File | Mode | Engine requested | `CMD_RETR` bursts | Total time | Verdict |
|---|---|---|---|---|---|
| Text, 10 KB | memoria | 100% | 1 | 2.1 s | clean |
| Random data, 1 MiB | memoria | 100% (32 × 32 KiB) | 32 | 16 s | clean |
| Random data, 40 MiB | disco | **0.23%** (first 32 KiB, last 32 KiB, next 32 KiB) | 3 | 3.0 s | clean |
| Random data, 40 MiB | estandar | 0.23% | 3 | 2.8 s | clean |
| EICAR, 68 B | memoria | 100% | 1 | 1.2 s | malicious (`Eicar_test_file`) |
| ZIP with EICAR inside, 315 B | memoria | 100% | 1 | 1.0 s | malicious (`Eicar_test_file`) |
| Any file scanned before (same hash) | any | **0%** | 0 | 0.4–0.5 s | cached verdict |

Takeaways:
- **Transfer depends on the file and the engine, not on size alone.** A large random blob needed 96 KiB; a 1 MiB one was read completely. In a separate test, a real 1 GiB MP4 was requested in full. Do not promise "only a few bytes leave the server".
- **Local cost is mostly hashing.** The SDK reads 100% of the file once for SHA-1/SHA-256, so CPU and disk/RAM read scale with file size. Process CPU was about 0.3–0.8 s per scan, including TLS setup.
- **Latency is mostly round trips.** Each `CMD_RETR` burst is one network round trip to the region. Run the app close to the File Security region.

## Where the file lives while it is scanned (the three modes)

| Mode | How the app receives the upload | On disk before the verdict? | RAM |
|---|---|---|---|
| `memoria` | `MultipartReader` streamed into a `[]byte` → `InitBufferReader` | **No** | about the file size |
| `disco` | streamed to a temp file → `InitFileReader` | **Yes**, until the verdict | small (SDK reads ranges from the file) |
| `estandar` | Go's default `r.FormFile` (`ParseMultipartForm`, 32 MB) | **Yes, if > 32 MB**: `net/http` spools it to `os.TempDir()` by itself | measured +181 MiB for a 40 MiB file after `io.ReadAll` |

`estandar` mode shows a common pitfall. With the default Go upload handling, a large malicious file **is written to the server's temp directory before anyone scans it**, and it is copied into RAM as well.

## Security notes on "memory attacks"

- Bytes in a buffer are inert. A malicious file becomes dangerous when something **interprets** it: an image or thumbnail library, an archive extractor, an Office or PDF parser, or an `exec`. In this flow, nothing on the app server does that before the verdict.
- Scan **before** any processing or storage (quarantine pattern), and only then hand the file to parsers.
- Prefer the `memoria` mode, or a file reader on a non-executable, access-restricted temp path, and cap upload size (`http.MaxBytesReader`).
- Transport is gRPC over TLS 1.2+ on port 443 with certificate verification. The endpoint is visible in each scan page.

## Run it

Requirements: Go 1.27.3+ (the SDK's minimum; `go` downloads the toolchain automatically), and a Vision One API key with the **Run file scan via SDK** permission.

```bash
cp .env.example .env        # set V1_API_KEY and V1_REGION
go run .                    # or: go build -o fss-radiografia . && ./fss-radiografia
# open http://127.0.0.1:8091
```

Flags: `-env <file>` (default `.env`) and `-addr <host:port>` (default `127.0.0.1:8091`).

In the UI you can generate test files **in the browser** (EICAR, clean text, random 1 MiB / 50 MiB), so nothing has to be written to your disk, where a local antivirus would remove it.

JSON API: `GET /api/scans` and `GET /api/scans/{id}`, the full trace including every byte range.

Every scan costs File Security credits (0.01 credit per SDK scan at the time of writing).

## Files

| File | Purpose |
|---|---|
| `main.go` | HTTP server, the three upload modes, scan, store/discard |
| `trace.go` | instrumentation: reader wrapper, SDK log callback, memory sampler, coverage |
| `cpu_*.go` | process CPU time (Windows / Unix) |
| `views.go`, `templates/` | X-ray page, byte map, timeline, Mermaid diagram |

Runtime folders, all git-ignored: `uploads/` (clean files), `tmp-uploads/` (`disco` mode), `traces/` (JSON per scan).
