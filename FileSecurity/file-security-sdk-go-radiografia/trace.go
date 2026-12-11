package main

// Instrumentation for the lab: records what the server process does with an uploaded file.
// The SDK is not patched: we wrap its public AmaasClientReader interface (every byte the
// SDK reads goes through ReadBytes) and subscribe to its debug log callback (gRPC protocol steps).

import (
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"sort"
	"strconv"
	"sync"
	"time"

	amaasclient "github.com/trendmicro/tm-v1-fs-golang-sdk"
)

type Event struct {
	T      float64        `json:"t"` // ms since request start
	Name   string         `json:"name"`
	Detail map[string]any `json:"detail,omitempty"`
}

type Read struct {
	T      float64 `json:"t"`
	Phase  string  `json:"phase"` // "hash" (local SHA-1/SHA-256) or "scan" (range requested by the cloud engine)
	Burst  int     `json:"burst"`
	Offset int64   `json:"offset"`
	Length int32   `json:"length"`
	Got    int     `json:"got"`
}

type MemSample struct {
	T         float64 `json:"t"`
	HeapAlloc uint64  `json:"heapAlloc"`
	Live      uint64  `json:"live"` // heap retained after the last GC: what the process really needs
	Sys       uint64  `json:"sys"`
}

type DiskOp struct {
	T    float64 `json:"t"`
	Op   string  `json:"op"`
	Path string  `json:"path"`
	Note string  `json:"note,omitempty"`
}

type Coverage struct {
	UniqueBytes int64   `json:"uniqueBytes"`
	SentBytes   int64   `json:"sentBytes"`
	Pct         float64 `json:"pct"`
}

type Trace struct {
	ID          string      `json:"id"`
	Mode        string      `json:"mode"`
	PML         bool        `json:"pml"`
	FileName    string      `json:"fileName"`
	Size        int64       `json:"size"`
	Region      string      `json:"region"`
	SDKVersion  string      `json:"sdkVersion"`
	GoVersion   string      `json:"goVersion"`
	StartedAt   time.Time   `json:"startedAt"`
	TotalMs     float64     `json:"totalMs"`
	CPUms       float64     `json:"cpuMs"`
	Events      []Event     `json:"events"`
	Reads       []Read      `json:"reads"`
	SDKLog      []Event     `json:"sdkLog"`
	Disk        []DiskOp    `json:"disk"`
	Endpoint    string      `json:"endpoint"`
	EndpointIPs []string    `json:"endpointIPs"`
	MemBaseline uint64      `json:"memBaselineHeap"`
	MemPeak     uint64      `json:"memPeakHeap"`
	SysPeak     uint64      `json:"memPeakSys"`
	LiveBase    uint64      `json:"memLiveBaseline"`
	LivePeak    uint64      `json:"memLivePeak"`
	Mem         []MemSample `json:"mem"`
	HashBytes   int64       `json:"hashBytes"`
	Bursts      int         `json:"bursts"`
	Coverage    Coverage    `json:"coverage"`
	Verdict     string      `json:"verdict"`
	Malware     []string    `json:"malware"`
	Response    any         `json:"response"`
	Error       string      `json:"error,omitempty"`
	Exposure    *Exposure   `json:"exposure,omitempty"`

	mu       sync.Mutex
	t0       time.Time
	cpu0     time.Duration
	phase    string
	lastRead time.Time
	stop     chan struct{}
}

var (
	activeMu sync.Mutex
	active   *Trace // single-user lab: one trace at a time
)

func init() {
	// Each new client re-reads TM_AM_LOG_LEVEL in setupComm(), overriding SetLoggingLevel,
	// so the env var is what actually turns on the protocol debug messages.
	os.Setenv("TM_AM_LOG_LEVEL", strconv.Itoa(int(amaasclient.LogLevelDebug)))
	amaasclient.SetLoggingLevel(amaasclient.LogLevelDebug)
	amaasclient.ConfigLoggingCallback(func(level amaasclient.LogLevel, levelStr string, format string, a ...any) {
		activeMu.Lock()
		tr := active
		activeMu.Unlock()
		if tr == nil {
			return
		}
		msg := fmt.Sprintf(format, a...)
		tr.mu.Lock()
		defer tr.mu.Unlock()
		// The SDK logs MSG_ID_DEBUG_RETR right before reading each range the engine asks for:
		// from that moment on, reads belong to the scan phase, not to the local hashing.
		if format == amaasclient.MSG("MSG_ID_DEBUG_RETR") && tr.phase != "scan" {
			tr.phase = "scan"
			tr.Events = append(tr.Events, Event{T: tr.ms(), Name: "grpc.first_retr", Detail: map[string]any{"msg": "el motor en la nube empieza a pedir rangos (CMD_RETR)"}})
		}
		if len(tr.SDKLog) < 400 {
			tr.SDKLog = append(tr.SDKLog, Event{T: tr.ms(), Name: levelStr, Detail: map[string]any{"msg": msg}})
		}
	})
}

func (t *Trace) ms() float64 { return float64(time.Since(t.t0).Microseconds()) / 1000 }

func startTrace(t *Trace) *Trace {
	t.t0, t.StartedAt, t.phase, t.cpu0 = time.Now(), time.Now(), "hash", processCPU()
	t.GoVersion = runtime.Version()
	t.stop = make(chan struct{})
	runtime.GC() // clean baseline so garbage from the previous request is not counted
	t.MemBaseline, t.LiveBase = heapNow().HeapAlloc, liveHeap()
	t.sample()
	go func() {
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-tk.C:
				t.sample()
			case <-t.stop:
				return
			}
		}
	}()
	activeMu.Lock()
	active = t
	activeMu.Unlock()
	return t
}

func heapNow() runtime.MemStats { var m runtime.MemStats; runtime.ReadMemStats(&m); return m }

func liveHeap() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	if s[0].Value.Kind() == metrics.KindUint64 {
		return s[0].Value.Uint64()
	}
	return 0
}

func (t *Trace) sample() {
	m, live := heapNow(), liveHeap()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Mem = append(t.Mem, MemSample{T: t.ms(), HeapAlloc: m.HeapAlloc, Sys: m.Sys, Live: live})
	if live > t.LivePeak {
		t.LivePeak = live
	}
	if m.HeapAlloc > t.MemPeak {
		t.MemPeak = m.HeapAlloc
	}
	if m.Sys > t.SysPeak {
		t.SysPeak = m.Sys
	}
}

func (t *Trace) Mark(name string, detail map[string]any) {
	t.mu.Lock()
	t.Events = append(t.Events, Event{T: t.ms(), Name: name, Detail: detail})
	t.mu.Unlock()
	t.sample()
}

func (t *Trace) AddDisk(op, path, note string) {
	t.mu.Lock()
	t.Disk = append(t.Disk, DiskOp{T: t.ms(), Op: op, Path: path, Note: note})
	t.mu.Unlock()
}

func (t *Trace) end() {
	activeMu.Lock()
	active = nil
	activeMu.Unlock()
	close(t.stop)
	t.sample()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.TotalMs = t.ms()
	t.CPUms = float64((processCPU() - t.cpu0).Microseconds()) / 1000
	t.Coverage = coverage(t.Reads, t.Size)
	if n := len(t.Mem); n > 240 { // downsample for the chart
		step, out := n/240+1, []MemSample{}
		for i, s := range t.Mem {
			if i%step == 0 || i == n-1 {
				out = append(out, s)
			}
		}
		t.Mem = out
	}
}

func coverage(reads []Read, size int64) Coverage {
	type iv struct{ a, b int64 }
	var ivs []iv
	var sent int64
	for _, r := range reads {
		if r.Phase != "scan" || r.Got == 0 {
			continue
		}
		ivs = append(ivs, iv{r.Offset, r.Offset + int64(r.Got)})
		sent += int64(r.Got)
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].a < ivs[j].a })
	var uniq, cs, ce int64 = 0, -1, -1
	for _, v := range ivs {
		if v.a > ce {
			if ce > cs {
				uniq += ce - cs
			}
			cs, ce = v.a, v.b
		} else if v.b > ce {
			ce = v.b
		}
	}
	if ce > cs {
		uniq += ce - cs
	}
	c := Coverage{UniqueBytes: uniq, SentBytes: sent}
	if size > 0 {
		c.Pct = float64(int(10000*float64(uniq)/float64(size))) / 100
	}
	return c
}

// tracingReader wraps the SDK's own buffer/file reader and records every ReadBytes call.
type tracingReader struct {
	inner amaasclient.AmaasClientReader
	tr    *Trace
}

func (r *tracingReader) Identifier() string       { return r.inner.Identifier() }
func (r *tracingReader) DataSize() (int64, error) { return r.inner.DataSize() }
func (r *tracingReader) ReadBytes(off int64, n int32) ([]byte, error) {
	b, err := r.inner.ReadBytes(off, n)
	t := r.tr
	t.mu.Lock()
	now := time.Now()
	if t.phase == "hash" {
		t.HashBytes += int64(len(b))
	} else if t.Bursts == 0 || now.Sub(t.lastRead) > 2*time.Millisecond {
		t.Bursts++ // a new burst = a new CMD_RETR round trip from the cloud engine
	}
	t.lastRead = now
	if len(t.Reads) < 5000 {
		t.Reads = append(t.Reads, Read{T: t.ms(), Phase: t.phase, Burst: t.Bursts, Offset: off, Length: n, Got: len(b)})
	}
	t.mu.Unlock()
	return b, err
}
