#!/usr/bin/env bash
# Large-file test (nothing infected) against the lab at 127.0.0.1:8091.
# Every file gets unique content (new hash) so File Security does not answer from its hash cache.
# Usage: bash scripts/large-file-test.sh <work-dir>   (SIZE_MIB=300 by default; SOLO_ALEATORIO=1 skips the EXE and ZIP)
set -euo pipefail
W=${1:?carpeta de trabajo}; mkdir -p "$W"
URL=http://127.0.0.1:8091/upload
SIZE_MIB=${SIZE_MIB:-300}
GR=$(go env GOROOT)

gen_random() { python -I -c "
import os,sys
with open(sys.argv[1],'wb') as f:
    for _ in range(int(sys.argv[2])): f.write(os.urandom(1<<20))" "$1" "$2"; }

up() { # modo archivo
  curl -s -o /dev/null -w "$1 $(basename "$2") http=%{http_code} subida=%{time_total}s\n" \
    --max-time 1800 -F "file=@$2" "$URL?mode=$1"
}

echo "== 1. ${SIZE_MIB} MiB aleatorio, contenido distinto en cada modo"
for m in memoria disco estandar inseguro; do
  f="$W/grande-$m.bin"; gen_random "$f" "$SIZE_MIB"; up "$m" "$f"; rm -f "$f"
done

if [ -n "${SOLO_ALEATORIO:-}" ]; then echo "(SOLO_ALEATORIO: se omiten EXE y ZIP)"; else
echo "== 2. EXE real (go.exe + 16 bytes aleatorios al final para cambiar el hash)"
cp "$GR/bin/go.exe" "$W/herramienta.exe"; python -I -c "import os,sys; open(sys.argv[1],'ab').write(os.urandom(16))" "$W/herramienta.exe"
up memoria "$W/herramienta.exe"

echo "== 3. ZIP real con miles de archivos (código fuente de Go) + un archivo único"
python -I -c "
import os,sys,zipfile
src,dst=sys.argv[1],sys.argv[2]
with zipfile.ZipFile(dst,'w',zipfile.ZIP_DEFLATED) as z:
    z.writestr('unico.txt', os.urandom(16).hex())
    for root,_,files in os.walk(src):
        for n in files:
            p=os.path.join(root,n); z.write(p, os.path.relpath(p,src))
print('zip', os.path.getsize(dst), 'bytes,', len(zipfile.ZipFile(dst).namelist()), 'entradas')" "$GR/src" "$W/codigo-fuente.zip"
up memoria "$W/codigo-fuente.zip"
fi

echo "== Resumen"
curl -s 127.0.0.1:8091/api/scans | python -I -c "
import json,sys
for s in sorted(json.load(sys.stdin), key=lambda x: x['id'])[-6:]:
    print(f\"{s['mode']:9} {s['fileName'][:28]:28} {s['size']/2**20:8.1f} MiB  {s['verdict']:9} {s['totalMs']/1000:7.1f} s  ráfagas {s['bursts']:4}  pedido {s['coverage']['pct']:6.2f} %\")"
