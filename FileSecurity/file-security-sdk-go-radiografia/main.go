// fss-radiografia: "X-ray of an upload". A small web app that scans uploaded files with the
// Trend Vision One File Security Go SDK and shows, step by step, what happens to the file
// inside the application server: memory, disk, CPU, network and the gRPC dialogue with the
// cloud scanning engine.
//
// Modes:
//
//	memoria  - multipart part streamed into a []byte, scanned from RAM (SDK buffer reader)
//	disco    - multipart part streamed to a temp file, scanned from disk (SDK file reader)
//	estandar - r.FormFile (net/http default): files > 32 MB are spooled to a temp file by Go itself
//	inseguro - anti-pattern: saved first into a published webroot with the original name, scanned afterwards
package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	amaasclient "github.com/trendmicro/tm-v1-fs-golang-sdk"
)

const maxUpload = 512 << 20 // 512 MiB

var (
	scansMu sync.Mutex
	scans   = map[string]*Trace{}
	dirs    = struct{ tmp, accepted, traces string }{"tmp-uploads", "uploads", "traces"}
	scanMu  sync.Mutex // one scan at a time keeps measurements clean
)

func main() {
	envFile := flag.String("env", ".env", "file with V1_API_KEY and V1_REGION (KEY=value lines)")
	addr := flag.String("addr", "127.0.0.1:8091", "listen address")
	flag.Parse()
	if err := loadEnv(*envFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("env: %v", err)
	}
	if os.Getenv("V1_API_KEY") == "" || os.Getenv("V1_REGION") == "" {
		log.Fatal("V1_API_KEY and V1_REGION are required (use -env or environment variables)")
	}
	listenAddr = *addr
	for _, d := range []string{dirs.tmp, dirs.accepted, dirs.traces, webrootDir} {
		must(os.MkdirAll(d, 0o750))
	}
	loadTraces()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", home)
	mux.HandleFunc("POST /upload", upload)
	mux.HandleFunc("GET /scan/{id}", scanPage)
	mux.HandleFunc("GET /api/scans", apiList)
	mux.HandleFunc("GET /api/scans/{id}", apiGet)
	// Published folder for the "inseguro" mode (simulates a web server document root).
	mux.Handle("GET /webroot/", http.StripPrefix("/webroot/", http.FileServer(http.Dir(webrootDir))))
	log.Printf("lab listening on http://%s  pid=%d  region=%s  sdk=%s", *addr, os.Getpid(), os.Getenv("V1_REGION"), sdkVersion())
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func upload(w http.ResponseWriter, r *http.Request) {
	scanMu.Lock()
	defer scanMu.Unlock()
	mode := r.URL.Query().Get("mode")
	if mode != "disco" && mode != "estandar" && mode != "inseguro" {
		mode = "memoria"
	}
	t := startTrace(&Trace{ID: newID(), Mode: mode, PML: r.URL.Query().Get("pml") != "0", Region: os.Getenv("V1_REGION"), SDKVersion: sdkVersion()})
	t.Mark("http.request.start", map[string]any{"contentLength": r.ContentLength})
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)

	reader, cleanup, err := receive(r, t)
	if err == nil {
		err = scan(reader, t)
	}
	if err != nil {
		t.Error, t.Verdict = err.Error(), "error"
		if t.Exposure != nil && t.Exposure.RemovedByHost {
			t.Verdict = "bloqueado-host"
		}
		t.Mark("error", map[string]any{"message": err.Error()})
	}
	finish(t, reader, cleanup)
	http.Redirect(w, r, "/scan/"+t.ID, http.StatusSeeOther)
}

// receive gets the uploaded file according to the mode and returns an SDK reader over it.
func receive(r *http.Request, t *Trace) (amaasclient.AmaasClientReader, func(), error) {
	noop := func() {}
	if t.Mode == "estandar" {
		f, h, err := r.FormFile("file") // ParseMultipartForm(32 MB): bigger parts go to os.TempDir()
		if err != nil {
			return nil, noop, err
		}
		cleanup := func() {
			f.Close()
			r.MultipartForm.RemoveAll()
			if osf, ok := f.(*os.File); ok {
				t.AddDisk("remove (net/http)", osf.Name(), "MultipartForm.RemoveAll() borra el temporal")
			}
		}
		t.FileName, t.Size = safeName(h.Filename), h.Size
		where := "RAM ([]byte dentro de multipart.FileHeader)"
		if osf, ok := f.(*os.File); ok {
			where = "disco: net/http lo escribió en " + osf.Name()
			t.AddDisk("create+write (net/http)", osf.Name(), "archivo > 32 MB: Go lo vuelca a un temporal ANTES del escaneo")
		}
		t.Mark("http.request.received", map[string]any{"size": t.Size, "where": where})
		data, err := io.ReadAll(f)
		if err != nil {
			return nil, cleanup, err
		}
		t.Mark("app.copied_to_ram", map[string]any{"bytes": len(data), "note": "la app copia el archivo a un []byte para ScanBuffer"})
		br, err := amaasclient.InitBufferReader(data, t.FileName)
		return wrap(br, err, t, cleanup)
	}

	mr, err := r.MultipartReader()
	if err != nil {
		return nil, noop, err
	}
	var part *multipart.Part
	for {
		if part, err = mr.NextPart(); err != nil {
			return nil, noop, fmt.Errorf("no file part: %w", err)
		}
		if part.FormName() == "file" {
			break
		}
	}
	t.FileName = safeName(part.FileName())
	if t.Mode == "inseguro" {
		return receiveInsecure(part, t)
	}

	if t.Mode == "memoria" {
		var buf bytes.Buffer
		// Reserve the upload size once (Content-Length is a close upper bound) so the buffer
		// does not grow by doubling: RAM ≈ 1× the file instead of up to ~2.5×.
		if cl := r.ContentLength; cl > 0 && cl <= maxUpload {
			buf.Grow(int(cl))
		}
		n, err := io.Copy(&buf, part)
		if err != nil {
			return nil, noop, err
		}
		t.Size = n
		t.Mark("http.request.received", map[string]any{"size": n, "where": "RAM ([]byte en el heap de Go, nunca toca disco)"})
		br, err := amaasclient.InitBufferReader(buf.Bytes(), t.FileName)
		return wrap(br, err, t, noop)
	}

	// disco
	tmp, err := os.CreateTemp(dirs.tmp, "upload-*")
	if err != nil {
		return nil, noop, err
	}
	t.AddDisk("create", tmp.Name(), "temporal de la app, aún sin escanear")
	n, err := io.Copy(tmp, part)
	tmp.Close()
	removeTmp := func() {
		if _, e := os.Stat(tmp.Name()); e == nil {
			os.Remove(tmp.Name())
			t.AddDisk("remove", tmp.Name(), "temporal eliminado")
		}
	}
	if err != nil {
		return nil, removeTmp, err
	}
	t.Size = n
	t.AddDisk("write", tmp.Name(), fmt.Sprintf("%d bytes escritos ANTES del veredicto", n))
	t.Mark("http.request.received", map[string]any{"size": n, "where": "disco: " + tmp.Name()})
	fr, err := amaasclient.InitFileReader(tmp.Name())
	cleanup := func() {
		if fr != nil {
			fr.Close()
		}
		removeTmp()
	}
	return wrap(fr, err, t, cleanup)
}

func wrap[R amaasclient.AmaasClientReader](inner R, err error, t *Trace, cleanup func()) (amaasclient.AmaasClientReader, func(), error) {
	if err != nil {
		return nil, cleanup, err
	}
	return &tracingReader{inner: inner, tr: t}, cleanup, nil
}

func scan(reader amaasclient.AmaasClientReader, t *Trace) error {
	client, err := amaasclient.NewClientWithOptions(os.Getenv("V1_API_KEY"), os.Getenv("V1_REGION"), amaasclient.WithPML(t.PML))
	if err != nil {
		return fmt.Errorf("creating SDK client: %w", err)
	}
	defer func() { client.Destroy(); t.Mark("sdk.client.destroyed", nil) }()
	if conn := client.GetConnection(); conn != nil {
		t.Endpoint = conn.Target()
		if host, _, err := net.SplitHostPort(strings.TrimPrefix(t.Endpoint, "dns:///")); err == nil {
			t.EndpointIPs, _ = net.LookupHost(host)
		}
	}
	t.Mark("sdk.client.created", map[string]any{"endpoint": t.Endpoint})
	t.Mark("sdk.hash.start", map[string]any{"note": "el SDK lee el archivo completo para SHA-1 y SHA-256"})
	resp, err := client.ScanReader(reader, nil)
	t.Mark("grpc.quit", map[string]any{"note": "CMD_QUIT: el motor devolvió el veredicto"})
	if err != nil {
		return err
	}
	var parsed struct {
		ScanResult    int `json:"scanResult"`
		FoundMalwares []struct {
			MalwareName string `json:"malwareName"`
		} `json:"foundMalwares"`
	}
	t.Response = json.RawMessage(resp)
	if err := json.Unmarshal([]byte(resp), &parsed); err != nil {
		return fmt.Errorf("unexpected SDK response: %w", err)
	}
	for _, m := range parsed.FoundMalwares {
		t.Malware = append(t.Malware, m.MalwareName)
	}
	t.Verdict = "limpio"
	if parsed.ScanResult != 0 || len(parsed.FoundMalwares) > 0 {
		t.Verdict = "malicioso"
	}
	t.Mark("app.decision", map[string]any{"verdict": t.Verdict, "malware": t.Malware})
	return nil
}

// finish stores clean files and drops the rest. The trace is closed and persisted.
func finish(t *Trace, reader amaasclient.AmaasClientReader, cleanup func()) {
	if t.Mode == "inseguro" {
		t.Mark("app.after_verdict", map[string]any{"note": "en modo inseguro el archivo ya estaba en su destino final; limpio → se queda publicado, malicioso → se borra"})
	} else if t.Verdict == "limpio" && reader != nil {
		dest := filepath.Join(dirs.accepted, t.ID+"-"+t.FileName)
		if err := copyFromReader(reader, dest); err == nil {
			t.AddDisk("create+write", dest, "archivo limpio guardado DESPUÉS del veredicto")
			t.Mark("app.stored", map[string]any{"dest": dest})
		} else {
			t.Mark("error", map[string]any{"message": err.Error()})
		}
	} else {
		t.Mark("app.discarded", map[string]any{"reason": t.Verdict, "note": "no se guarda; el buffer queda para el GC"})
	}
	cleanup()
	t.Mark("http.response", nil)
	t.end()
	scansMu.Lock()
	scans[t.ID] = t
	scansMu.Unlock()
	if b, err := json.MarshalIndent(t, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dirs.traces, t.ID+".json"), b, 0o640)
	}
	log.Printf(`{"event":"scan","id":%q,"mode":%q,"size":%d,"verdict":%q,"totalMs":%.1f,"bursts":%d,"coveragePct":%.2f,"hashBytes":%d}`,
		t.ID, t.Mode, t.Size, t.Verdict, t.TotalMs, t.Bursts, t.Coverage.Pct, t.HashBytes)
}

func copyFromReader(r amaasclient.AmaasClientReader, dest string) error {
	tr := r.(*tracingReader).inner // read without polluting the trace
	size, err := tr.DataSize()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	for off := int64(0); off < size; off += 1 << 20 {
		n := int32(min(1<<20, size-off))
		b, err := tr.ReadBytes(off, n)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if _, err := f.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func home(w http.ResponseWriter, _ *http.Request) {
	scansMu.Lock()
	list := make([]*Trace, 0, len(scans))
	for _, t := range scans {
		list = append(list, t)
	}
	scansMu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	render(w, "home", map[string]any{"Scans": list, "Region": os.Getenv("V1_REGION"), "SDK": sdkVersion()})
}

func scanPage(w http.ResponseWriter, r *http.Request) {
	scansMu.Lock()
	t := scans[r.PathValue("id")]
	scansMu.Unlock()
	if t == nil {
		http.NotFound(w, r)
		return
	}
	render(w, "scan", buildView(t))
}

func apiList(w http.ResponseWriter, _ *http.Request) {
	scansMu.Lock()
	defer scansMu.Unlock()
	out := []map[string]any{}
	for _, t := range scans {
		out = append(out, map[string]any{"id": t.ID, "mode": t.Mode, "fileName": t.FileName, "size": t.Size, "verdict": t.Verdict, "totalMs": t.TotalMs, "bursts": t.Bursts, "coverage": t.Coverage})
	}
	writeJSON(w, out)
}

func apiGet(w http.ResponseWriter, r *http.Request) {
	scansMu.Lock()
	t := scans[r.PathValue("id")]
	scansMu.Unlock()
	if t == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, t)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func loadTraces() {
	files, _ := filepath.Glob(filepath.Join(dirs.traces, "*.json"))
	for _, f := range files {
		var t Trace
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &t) == nil {
			scans[t.ID] = &t
		}
	}
}

// loadEnv reads KEY=value lines (quotes optional) without overriding existing variables.
func loadEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		k, v = strings.TrimSpace(strings.TrimPrefix(k, "export ")), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set {
			os.Setenv(k, v)
		}
	}
	return sc.Err()
}

var unsafeChars = regexp.MustCompile(`[^\w.\-]+`)

func safeName(n string) string {
	n = unsafeChars.ReplaceAllString(filepath.Base(n), "_")
	if len(n) > 120 {
		n = n[:120]
	}
	if n == "" || n == "." {
		n = "archivo"
	}
	return n
}

func newID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return time.Now().Format("20060102-150405.000")[:19] + "-" + hex.EncodeToString(b)
}

func sdkVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/trendmicro/tm-v1-fs-golang-sdk" {
				return d.Version
			}
		}
	}
	return "unknown"
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
