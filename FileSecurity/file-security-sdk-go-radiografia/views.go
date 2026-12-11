package main

import (
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
)

//go:embed templates/*.html
var tplFS embed.FS

var tpl = template.Must(template.New("").Funcs(template.FuncMap{
	"bytes": human,
	"pct":   func(f float64) string { return fmt.Sprintf("%.1f%%", f) },
	"ms":    func(f float64) string { return fmt.Sprintf("%.1f ms", f) },
}).ParseFS(tplFS, "templates/*.html"))

func render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tpl.ExecuteTemplate(w, name+".html", data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func human(n any) string {
	var v float64
	switch x := n.(type) {
	case int64:
		v = float64(x)
	case uint64:
		v = float64(x)
	case int:
		v = float64(x)
	case float64:
		v = x
	}
	units := []string{"B", "KiB", "MiB", "GiB"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", v)
	}
	return fmt.Sprintf("%.2f %s", v, units[i])
}

type Bar struct {
	Label, Note, Color string
	Left, Width        float64
	Ms                 float64
}

type Seg struct {
	Left, Width float64
	Color, Tip  string
}

type BurstRow struct {
	N, Ranges  int
	Bytes      int64
	T          float64
	FirstRange string
}

type View struct {
	*Trace
	Phases     []Bar
	ByteMap    []Seg
	BurstRows  []BurstRow
	MemPoints  string
	LivePoints string
	LiveDelta  uint64
	MemMaxMB   float64
	Mermaid    string
	HeapDelta  uint64
	Findings   []string
	ScanReads  int
}

var burstColors = []string{"#d71920", "#ff9500", "#2563eb", "#16a34a", "#9333ea", "#0891b2", "#ca8a04", "#db2777"}

func eventT(t *Trace, name string) (float64, bool) {
	for _, e := range t.Events {
		if e.Name == name {
			return e.T, true
		}
	}
	return 0, false
}

func buildView(t *Trace) View {
	v := View{Trace: t}
	total := t.TotalMs
	if total <= 0 {
		total = 1
	}
	recv, _ := eventT(t, "http.request.received")
	hashStart, okH := eventT(t, "sdk.hash.start")
	firstRetr, okR := eventT(t, "grpc.first_retr")
	quit, okQ := eventT(t, "grpc.quit")
	add := func(label, note, color string, a, b float64) {
		if b < a {
			return
		}
		v.Phases = append(v.Phases, Bar{Label: label, Note: note, Color: color, Left: 100 * a / total, Width: max(0.4, 100*(b-a)/total), Ms: b - a})
	}
	add("1. Recepción HTTP", "el archivo llega al servidor ("+t.Mode+")", "#64748b", 0, recv)
	if okH {
		add("2. Cliente SDK + conexión", "gRPC/TLS hacia "+t.Endpoint, "#0891b2", recv, hashStart)
		end := quit
		if okR {
			end = firstRetr
		}
		add("3. Hash local + INIT", "SHA-1 + SHA-256 sobre el archivo completo (CPU del servidor) y envío de INIT", "#ca8a04", hashStart, end)
	}
	if okR && okQ {
		add("4. Escaneo en la nube", "el motor pide rangos (CMD_RETR) y el SDK los envía", "#d71920", firstRetr, quit)
	}
	if okQ {
		add("5. Decisión", "guardar si está limpio / descartar", "#16a34a", quit, total)
	}

	// Byte map + bursts
	bursts := map[int]*BurstRow{}
	for _, r := range t.Reads {
		if r.Phase != "scan" {
			continue
		}
		v.ScanReads++
		if t.Size > 0 {
			v.ByteMap = append(v.ByteMap, Seg{
				Left: 100 * float64(r.Offset) / float64(t.Size), Width: max(0.25, 100*float64(r.Got)/float64(t.Size)),
				Color: burstColors[(r.Burst-1+len(burstColors))%len(burstColors)],
				Tip:   fmt.Sprintf("ráfaga %d · offset %d · %d bytes", r.Burst, r.Offset, r.Got),
			})
		}
		b := bursts[r.Burst]
		if b == nil {
			b = &BurstRow{N: r.Burst, T: r.T, FirstRange: fmt.Sprintf("offset %d, %d B", r.Offset, r.Length)}
			bursts[r.Burst] = b
		}
		b.Ranges++
		b.Bytes += int64(r.Got)
	}
	for i := 1; i <= t.Bursts; i++ {
		if b := bursts[i]; b != nil {
			v.BurstRows = append(v.BurstRows, *b)
		}
	}

	// Memory chart (heap MB over time)
	var maxMB float64
	for _, s := range t.Mem {
		maxMB = max(maxMB, float64(s.HeapAlloc)/(1<<20))
	}
	maxMB = max(maxMB*1.1, 1)
	pts, lpts := make([]string, 0, len(t.Mem)), make([]string, 0, len(t.Mem))
	for _, s := range t.Mem {
		pts = append(pts, fmt.Sprintf("%.1f,%.1f", 600*s.T/total, 160-160*(float64(s.HeapAlloc)/(1<<20))/maxMB))
		lpts = append(lpts, fmt.Sprintf("%.1f,%.1f", 600*s.T/total, 160-160*(float64(s.Live)/(1<<20))/maxMB))
	}
	v.LivePoints = strings.Join(lpts, " ")
	if t.LivePeak > t.LiveBase {
		v.LiveDelta = t.LivePeak - t.LiveBase
	}
	v.MemPoints, v.MemMaxMB = strings.Join(pts, " "), maxMB
	if t.MemPeak > t.MemBaseline {
		v.HeapDelta = t.MemPeak - t.MemBaseline
	}

	v.Mermaid = mermaid(t, v.BurstRows)
	v.Findings = findings(t, v)
	return v
}

func mermaid(t *Trace, bursts []BurstRow) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("sequenceDiagram")
	w("  autonumber")
	w("  participant U as Navegador")
	w("  participant A as App Go (servidor)")
	if t.Mode == "inseguro" {
		w("  participant D as webroot (publicado)")
		w("  participant X as Cualquiera con la URL")
	} else if t.Mode != "memoria" {
		w("  participant D as Disco del servidor")
	}
	w("  participant V as File Security (nube)")
	w("  U->>A: POST multipart %s (%s)", t.FileName, human(t.Size))
	switch t.Mode {
	case "memoria":
		w("  Note over A: []byte en RAM, no toca disco")
	case "disco":
		w("  A->>D: escribe temporal (sin escanear)")
	case "inseguro":
		w("  A->>D: guarda %s con nombre original (SIN escanear)", t.FileName)
		if e := t.Exposure; e != nil && e.Status > 0 {
			w("  X->>D: GET /webroot/%s", t.FileName)
			w("  D-->>X: %d %s (%s) ANTES del veredicto", e.Status, e.ContentType, human(e.Bytes))
		}
		if e := t.Exposure; e != nil && e.RemovedByHost {
			w("  Note over D: antimalware del host elimina el archivo")
		}
	case "estandar":
		if len(t.Disk) > 0 {
			w("  A->>D: net/http vuelca a temporal (>32 MB)")
		} else {
			w("  Note over A: net/http lo deja en RAM (<=32 MB)")
		}
	}
	w("  Note over A: SDK lee todo para SHA-1/SHA-256 (%s)", human(t.HashBytes))
	w("  A->>V: gRPC/TLS INIT (nombre, tamaño, hashes, PML=%t)", t.PML)
	shown := min(len(bursts), 6)
	for _, br := range bursts[:shown] {
		w("  V->>A: CMD_RETR #%d (%d rangos)", br.N, br.Ranges)
		w("  A->>V: RUN chunks %s", human(br.Bytes))
	}
	if len(bursts) > shown {
		w("  Note over A,V: ... %d ráfagas más", len(bursts)-shown)
	}
	verdict := t.Verdict
	if len(t.Malware) > 0 {
		verdict += ": " + strings.Join(t.Malware, ", ")
	}
	w("  V->>A: CMD_QUIT veredicto (%s)", verdict)
	if t.Mode == "inseguro" {
		if t.Verdict == "limpio" {
			w("  Note over D: limpio: sigue publicado")
		} else {
			w("  A->>D: borra (tarde: ya estuvo expuesto)")
		}
	} else if t.Verdict == "limpio" {
		w("  A->>A: guarda en uploads/")
	} else {
		w("  A->>A: descarta (no se guarda)")
	}
	w("  A-->>U: 303 → resultado")
	return b.String()
}

func findings(t *Trace, v View) []string {
	f := []string{}
	if t.Size > 0 {
		f = append(f, fmt.Sprintf("El motor en la nube pidió %s únicos de %s (%.1f%% del archivo) en %d ráfaga(s) de CMD_RETR.", human(t.Coverage.UniqueBytes), human(t.Size), t.Coverage.Pct, t.Bursts))
	}
	if t.HashBytes > 0 {
		f = append(f, fmt.Sprintf("Antes de contactar al motor, el SDK leyó %s localmente para calcular SHA-1 y SHA-256: ese es el costo de CPU principal en el servidor.", human(t.HashBytes)))
	}
	writes := 0
	for _, d := range t.Disk {
		if strings.Contains(d.Note, "ANTES") {
			writes++
		}
	}
	if writes > 0 {
		f = append(f, "El archivo se escribió en disco ANTES del veredicto: si estaba infectado, existió en el filesystem del servidor durante el escaneo.")
	} else {
		f = append(f, "El archivo no tocó el disco antes del veredicto.")
	}
	if e := t.Exposure; e != nil {
		if e.Status == 200 {
			f = append(f, fmt.Sprintf("EXPUESTO: a los %.0f ms, antes de cualquier veredicto, el archivo se descargó por HTTP desde %s (%d, %s, %s). En un servidor que ejecuta scripts (PHP, JSP, ASPX), esa misma petición lo habría ejecutado.", e.ProbedAtMs, e.URL, e.Status, e.ContentType, human(e.Bytes)))
		}
		if e.Permanent {
			f = append(f, fmt.Sprintf("El archivo sigue publicado con su nombre original (permisos %s). Estuvo accesible %.0f ms antes de que existiera un veredicto.", e.FileMode, e.WindowMs))
		} else if e.WindowMs > 0 {
			f = append(f, fmt.Sprintf("Ventana de exposición: %.0f ms entre la escritura en el webroot y su eliminación.", e.WindowMs))
		}
		if e.RemovedByHost {
			f = append(f, "Segunda capa: el antimalware del host actuó sobre el archivo ("+e.HostNote+"). Sin esa capa, el diseño inseguro deja el archivo malicioso en disco y publicado durante la ventana.")
		}
		if e.OverwroteExist {
			f = append(f, "Sobrescribió un archivo existente con el mismo nombre: con nombres originales, un usuario puede reemplazar archivos de otros.")
		}
		f = append(f, "Con el nombre original sin sanitizar, un nombre como ../../ruta/archivo podría escribir fuera del webroot (path traversal). El lab aplica filepath.Base para no permitirlo en tu equipo.")
	}
	f = append(f, "Ningún componente de la app ejecutó, abrió ni descomprimió el archivo: el SDK solo trata bytes (hash y envío de rangos). El análisis ocurre en el motor de Trend.")
	f = append(f, fmt.Sprintf("RAM retenida (heap vivo tras GC): +%s sobre la línea base; pico de heap asignado incluyendo basura: +%s; CPU del proceso: %.1f ms.", human(v.LiveDelta), human(v.HeapDelta), t.CPUms))
	return f
}
