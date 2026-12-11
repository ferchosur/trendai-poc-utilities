package main

// "inseguro" mode: a deliberately bad but common upload design, kept as a contrast case.
//   - the file is saved FIRST, straight into its final place inside a folder the web server publishes (webroot/)
//   - it keeps the user's original name and extension, and overwrites any file with the same name
//   - it is scanned only afterwards; if malicious it is deleted, if clean it stays published
// To prove the exposure window with data, the app itself requests the file over HTTP while the
// scan is still running, and records whether it was reachable. It also checks whether the host's
// own anti-malware removed the file from disk (the "second layer").
//
// Safety: filepath.Base is still applied, so the lab cannot be used for path traversal; the README
// explains that a real insecure app that trusts the raw filename would also be exposed to that.

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	amaasclient "github.com/trendmicro/tm-v1-fs-golang-sdk"
)

type Exposure struct {
	URL            string  `json:"url"`
	Status         int     `json:"status"`
	ContentType    string  `json:"contentType"`
	Bytes          int64   `json:"bytes"`
	ProbedAtMs     float64 `json:"probedAtMs"`
	WrittenAtMs    float64 `json:"writtenAtMs"`
	RemovedAtMs    float64 `json:"removedAtMs"`
	WindowMs       float64 `json:"windowMs"` // time the file was on disk and published before/without verdict
	Permanent      bool    `json:"permanent"`
	RemovedByHost  bool    `json:"removedByHost"`
	HostNote       string  `json:"hostNote,omitempty"`
	OriginalName   string  `json:"originalName"`
	FileMode       string  `json:"fileMode"`
	OverwroteExist bool    `json:"overwroteExisting"`
}

const webrootDir = "webroot"

var listenAddr string

func receiveInsecure(part *multipart.Part, t *Trace) (amaasclient.AmaasClientReader, func(), error) {
	noop := func() {}
	orig := filepath.Base(part.FileName()) // a truly naive app would use part.FileName() as-is
	if orig == "." || orig == string(filepath.Separator) || orig == "" {
		orig = "archivo"
	}
	dst := filepath.Join(webrootDir, orig)
	exp := &Exposure{OriginalName: part.FileName(), URL: fmt.Sprintf("http://%s/webroot/%s", listenAddr, url.PathEscape(orig))}
	t.Exposure = exp
	if _, err := os.Stat(dst); err == nil {
		exp.OverwroteExist = true
	}

	f, err := os.Create(dst) // 0666 before umask, truncates any existing file with that name
	if err != nil {
		return nil, noop, err
	}
	t.AddDisk("create", dst, "destino FINAL dentro del webroot, con el nombre y la extensión originales, SIN escanear")
	n, copyErr := io.Copy(f, part)
	f.Close()
	t.Size = n
	exp.WrittenAtMs = t.ms()
	if copyErr != nil {
		// On Windows the real-time anti-malware can block the write itself (ERROR_VIRUS_INFECTED).
		exp.RemovedByHost, exp.HostNote = true, "la escritura falló: "+copyErr.Error()
		t.AddDisk("write FALLÓ", dst, copyErr.Error())
		return nil, noop, fmt.Errorf("write to webroot failed (possibly blocked by host anti-malware): %w", copyErr)
	}
	t.AddDisk("write", dst, fmt.Sprintf("%d bytes publicados ANTES del veredicto", n))
	if st, err := os.Stat(dst); err == nil {
		exp.FileMode = st.Mode().String()
	}
	t.Mark("http.request.received", map[string]any{"size": n, "where": "disco, PUBLICADO en " + exp.URL})

	// Exposure probe: anyone who knows/guesses the name can fetch it right now, before the verdict.
	probe(t, exp)

	// The host's anti-malware may have removed the file by now.
	if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
		exp.RemovedByHost, exp.HostNote = true, "el archivo desapareció del disco antes del escaneo: lo eliminó el antimalware del host"
		exp.RemovedAtMs = t.ms()
		exp.WindowMs = exp.RemovedAtMs - exp.WrittenAtMs
		t.AddDisk("removed by host", dst, exp.HostNote)
		t.Mark("host.antimalware", map[string]any{"note": exp.HostNote})
		return nil, noop, errors.New("file removed by the host anti-malware before the SDK scan")
	}

	fr, err := amaasclient.InitFileReader(dst)
	if errors.Is(err, os.ErrPermission) {
		// Seen with EICAR on Windows: the file exists but real-time anti-malware denies any access to it.
		exp.RemovedByHost, exp.HostNote = true, "el antimalware del host bloqueó todo acceso al archivo ("+err.Error()+"): ni el servidor web ni el SDK pudieron leerlo"
		t.Mark("host.antimalware", map[string]any{"note": exp.HostNote})
	}
	cleanup := func() {
		if fr != nil {
			fr.Close()
		}
		if t.Verdict == "limpio" {
			exp.Permanent = true
			exp.WindowMs = t.ms() - exp.WrittenAtMs
			t.AddDisk("keep", dst, "limpio: queda publicado (ya lo estaba desde antes del veredicto)")
			return
		}
		if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
			exp.RemovedByHost = true
			if exp.HostNote == "" {
				exp.HostNote = "el antimalware del host eliminó el archivo durante el escaneo"
			}
		} else {
			os.Remove(dst)
			t.AddDisk("remove", dst, "borrado DESPUÉS del veredicto "+t.Verdict)
		}
		exp.RemovedAtMs = t.ms()
		exp.WindowMs = exp.RemovedAtMs - exp.WrittenAtMs
	}
	return wrap(fr, err, t, cleanup)
}

func probe(t *Trace, exp *Exposure) {
	c := http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(exp.URL)
	exp.ProbedAtMs = t.ms()
	if err != nil {
		t.Mark("exposure.probe", map[string]any{"url": exp.URL, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	exp.Bytes, _ = io.Copy(io.Discard, resp.Body)
	exp.Status, exp.ContentType = resp.StatusCode, resp.Header.Get("Content-Type")
	if exp.Status == http.StatusForbidden {
		exp.HostNote = "el servidor web recibió 403 al leer el archivo: el antimalware del host lo tiene bloqueado"
	}
	t.Mark("exposure.probe", map[string]any{"url": exp.URL, "status": exp.Status, "contentType": exp.ContentType, "bytes": exp.Bytes,
		"note": "descarga del archivo por HTTP mientras el escaneo aún no empieza"})
}
