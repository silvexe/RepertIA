#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - mosaico dei video.

(3.0.7) Per ogni video un'immagine con 16 fotogrammi presi a intervalli regolari (al centro di sedici tratti uguali
della durata), ciascuno con il suo istante scritto sotto: serve a capire che cosa c'è in un filmato senza riprodurlo.
È un'elaborazione di RepertIA (ffmpeg per i fotogrammi, Pillow per comporli), non un dato del reperto: i fotogrammi
sono ridotti a 320 punti di larghezza e ricompressi in JPEG. Fra un fotogramma e l'altro può esserci di tutto: il
mosaico non sostituisce la visione del video quando serve.

Le immagini stanno nel caso, in estratti/mosaici/<chiave>.jpg, con la stessa chiave usata dalle anteprime; le prepara
l'analisi aggiuntiva «mosaico» per tutti i video, oppure l'anteprima al momento per il video aperto.
"""
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from forense_lingua import tr

N_FOTO = 16
COLONNE = 4
LARGHEZZA = 320
MAX_VIDEO = 8 << 30            # oltre, il video non si copia per il mosaico
VIDEO_EXT = {".mp4", ".m4v", ".mov", ".3gp", ".3g2", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg", ".flv", ".mts",
             ".m2ts", ".ts", ".vob", ".ogv", ".asf"}
_LOCK = threading.Lock()


def ffmpeg():
    return shutil.which("ffmpeg")


def chiave(src, part=None, inode=None, name=None):
    """Chiave del file, uguale a quella delle anteprime (forense_gui_anteprime.file_ident)."""
    sk = lambda s: re.sub(r"[^\w.\-]+", "_", str(s))[:120]
    if src == "x":
        return f"x_{int(inode)}"
    if src == "carving":
        return "c_" + sk(name)
    return f"p{part}_i{sk(inode)}"


def percorso(case, key):
    return case.root / "estratti" / "mosaici" / (key + ".jpg")


def istante(s):
    s = int(s)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"


def durata(f, ff=None):
    """Durata in secondi secondo ffmpeg, None se non la dichiara."""
    ff = ff or ffmpeg()
    try:
        r = subprocess.run([ff, "-hide_banner", "-nostdin", "-protocol_whitelist", "file,crypto,data", "-i", str(f)], capture_output=True, timeout=60,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(rb"Duration: (\d+):(\d\d):(\d\d(?:\.\d+)?)", r.stderr)
    if not m:
        return None
    d = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    return d if d > 0 else None


def crea(f, out, ff=None, n=N_FOTO):
    """Scrive il mosaico di `f` in `out`. Restituisce {"fotogrammi": k, "durata": secondi | None} o None se dal video
    non esce nessun fotogramma."""
    ff = ff or ffmpeg()
    if not ff:
        return None
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        return None
    dur = durata(f, ff)
    tempi = [dur * (i + 0.5) / n for i in range(n)] if dur else [0.0]
    td = Path(tempfile.mkdtemp(prefix="mosaico_"))
    try:
        foto = []
        for i, t in enumerate(tempi):
            p = td / f"{i:02d}.jpg"
            try:
                subprocess.run([ff, "-v", "quiet", "-nostdin", "-protocol_whitelist", "file,crypto,data", "-ss", f"{t:.3f}", "-i", str(f), "-frames:v", "1",
                                "-vf", f"scale={LARGHEZZA}:-2", "-q:v", "4", "-y", str(p)], capture_output=True,
                               timeout=90, stdin=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if p.exists() and p.stat().st_size:
                try:
                    with Image.open(p) as im:
                        foto.append((t, im.convert("RGB")))
                except Exception:
                    pass
        if not foto:
            return None
        try:
            font = ImageFont.load_default(size=14)
        except TypeError:
            font = ImageFont.load_default()
        w = LARGHEZZA
        h = min(max(im.height for _t, im in foto), LARGHEZZA * 2)
        fascia, m = 20, 4
        col = min(COLONNE, len(foto))
        righe = (len(foto) + col - 1) // col
        tela = Image.new("RGB", (m + col * (w + m), m + righe * (h + fascia + m)), (28, 28, 30))
        dr = ImageDraw.Draw(tela)
        for k, (t, im) in enumerate(foto):
            x, y = m + (k % col) * (w + m), m + (k // col) * (h + fascia + m)
            if im.size != (w, h):
                im = im.resize((w, min(im.height, h))) if im.width != w else im.crop((0, 0, w, min(im.height, h)))
            tela.paste(im, (x, y + (h - im.height) // 2))
            dr.text((x + 4, y + h + 2), istante(t) if dur else "0:00:00", fill=(235, 235, 235), font=font)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(out.name + ".parziale")
        tela.save(tmp, "JPEG", quality=82)
        if out.exists():
            os.chmod(out, 0o644)
        os.replace(tmp, out)
        os.chmod(out, 0o444)
        return {"fotogrammi": len(foto), "durata": round(dur, 1) if dur else None}
    finally:
        shutil.rmtree(td, ignore_errors=True)


def per_file(case, key, f):
    """Mosaico del file già disponibile in `f` (anteprima): lo crea se manca. Percorso o None."""
    out = percorso(case, key)
    if out.exists():
        return out
    with _LOCK:
        if not out.exists() and not crea(f, out):
            return None
    return out


def run(case, con):
    """Analisi aggiuntiva: il mosaico di ogni video del caso (file della copia, estratti, recuperati col carving)."""
    import forense_agent as fa
    import forense_estesa as fe
    ff = ffmpeg()
    if not ff:
        print(tr("ffmpeg non trovato: mosaici non preparati (reinstalla RepertIA o 'Aggiorna strumenti')."), flush=True)
        return None
    try:
        import PIL  # noqa: F401
    except ImportError:
        print(tr("Manca Pillow: mosaici non preparati."), flush=True)
        return None
    ctx = fe.Ctx(case, con, "Mosaico dei video")
    todo = []
    for part, inode, deleted, path in fe.fs_rows(con, "1=1"):
        if Path(path).suffix.lower() in VIDEO_EXT and ":" not in Path(path).name:
            todo.append((chiave("fs", part, inode), part, inode, path, None))
    if fa.table_exists(con, "xitems"):
        for xid, rel, path, name in con.execute("SELECT id, relpath, path, name FROM xitems WHERE relpath IS NOT NULL"):
            if Path(name or "").suffix.lower() in VIDEO_EXT:
                todo.append((chiave("x", inode=xid), None, None, path, rel))
    if fa.table_exists(con, "carved"):
        for name, rel in con.execute("SELECT name, relpath FROM carved"):
            if Path(name).suffix.lower() in VIDEO_EXT:
                todo.append((chiave("carving", name=name), None, None, name, rel))
    print(tr("Mosaico dei video: {v1} video...").format(v1=len(todo)), flush=True)
    ok = gia = 0
    for k, (key, part, inode, path, rel) in enumerate(todo, 1):
        out = percorso(case, key)
        if out.exists():
            gia += 1
        elif rel:
            fp = case.root / rel
            ok += bool(fp.exists() and crea(fp, out, ff))
        else:
            f = ctx.tmp / f"v_{k}{Path(path).suffix.lower()[:6]}"
            try:
                if fe.copy_fs_file(case, part, inode, f, MAX_VIDEO):
                    ok += bool(crea(f, out, ff))
            except Exception:
                pass
            finally:
                fe.togli(f)
        fa.avanz(fatti=k, totale=len(todo))
        if k % 20 == 0:
            ctx.say(tr("{k} di {v1} video · {ok} mosaici").format(k=k, v1=len(todo), ok=ok + gia))
    ctx.close()
    print(tr("Mosaico dei video: {ok} mosaici su {v1} video (gli altri non si leggono o sono troppo grandi)").format(
        ok=ok + gia, v1=len(todo)), flush=True)
    return {"video": len(todo), "fatti": ok + gia, "fotogrammi": N_FOTO, "ts": fe.now()}
