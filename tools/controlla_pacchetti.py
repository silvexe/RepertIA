#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA (3.0): controlla i pacchetti costruiti prima di pubblicarli, sui file finali e non sulla cartella di lavoro.

Uso: python3 tools/controlla_pacchetti.py <cartella dei pacchetti> [--versione 3.0.0] [--no-avvio] [--parole <file>]

Per ogni pacchetto: permessi di esecuzione, link simbolici, versione, file necessari, sorgenti uguali a src/, niente file
di sistema o percorsi personali. Inoltre: Setup uguale allo zip Windows, guida, archivio di collaudo, SHA256SUMS. Sul Mac
estrae lo zip e avvia il programma da `avvia.command`, come fa l'app: il collaudo da riga di comando non passa da lì.
Non sostituisce il collaudo né la prova a mano (doppio clic sull'app, Setup su Windows). Esce con 1 se qualcosa non va.

(3.0.1) Tracce di chi costruisce: ogni file di ogni pacchetto (anche i programmi compilati e i metadati delle librerie) e
ogni allegato vengono letti alla ricerca del nome dell'utente di questo computer, delle parole di `--parole` (un file fuori
dal repository, una per riga: nomi propri; «utente:<nome>» per i nomi utente dei computer, cercati solo nei percorsi), della cartella del progetto e delle prove: se ci sono, il controllo
non passa. Le cartelle temporanee di costruzione senza nomi (claude-<n>, scratchpad) si segnalano soltanto. I nomi da
cercare non stanno in questo file pubblico."""
import argparse
import gzip
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

RADICE = Path(__file__).resolve().parent.parent
SRC = RADICE / "src"
ESEGUIBILI_MAC = ["RepertIA/Aggiorna strumenti.command", "RepertIA/Collaudo RepertIA.command",
                  "RepertIA/Avvia RepertIA portatile.command",
                  "RepertIA/RepertIA.app/Contents/MacOS/RepertIA", "RepertIA/RepertIA.app/Contents/Resources/avvia.command",
                  "RepertIA/RepertIA.app/Contents/Resources/python/bin/python3.12",
                  "RepertIA/RepertIA.app/Contents/Resources/strumenti/7zip/7zz",
                  "RepertIA/RepertIA.app/Contents/Resources/strumenti/ffmpeg/bin/ffmpeg",
                  "RepertIA/RepertIA.app/Contents/Resources/strumenti/whisper/bin/whisper-cli"]
# (3.0.8) strumenti forensi dentro i pacchetti Mac e Linux, come su Windows
STRUMENTI_ML = ["exiftool/exiftool", "testdisk/photorec", "poppler/bin/pdftotext", "poppler/bin/pdftoppm",
                "poppler/bin/pdfinfo", "tesseract/bin/tesseract"]
ESEGUIBILI_MAC += ["RepertIA/RepertIA.app/Contents/Resources/strumenti/" + x for x in STRUMENTI_ML]
# (3.0.8, passo B) Sleuth Kit e bulk_extractor dentro i pacchetti Mac e Linux (compilati con build/ricette/compila_tsk_be.sh)
STRUMENTI_B = ["sleuthkit/bin/fls", "sleuthkit/bin/img_cat", "sleuthkit/bin/icat", "sleuthkit/bin/mmls", "bulk_extractor/bulk_extractor"]
ESEGUIBILI_MAC += ["RepertIA/RepertIA.app/Contents/Resources/strumenti/" + x for x in STRUMENTI_B]
ESEGUIBILI_LINUX = ["RepertIA/RepertIA.sh", "RepertIA/RepertIA-portatile.sh", "RepertIA/installa.sh", "RepertIA/collaudo.sh", "RepertIA/aggiorna-strumenti.sh",
                    "RepertIA/strumenti/7zip/7zz", "RepertIA/strumenti/ffmpeg/bin/ffmpeg"]
ESEGUIBILI_LINUX += ["RepertIA/strumenti/" + x for x in STRUMENTI_ML + STRUMENTI_B]
PYTHON_LINUX = ["bin/python3", "bin/python3.12"]          # (3.0.8) dentro RepertIA/python/
LIBRERIE_LINUX = ["plaso/", "pytsk3", "pyewf", "PIL/", "dissect/evidence/"]
NECESSARI_WIN = ["RepertIA/RepertIA.bat", "RepertIA/RepertIA portatile.bat", "RepertIA/Collaudo.bat", "RepertIA/python/python.exe", "RepertIA/strumenti/7zip/7z.exe",
                 "RepertIA/strumenti/exiftool/exiftool.exe", "RepertIA/strumenti/sleuthkit/bin/fls.exe"]
DOCUMENTI = ["LICENSE", "THIRD_PARTY_LICENSES.md", "VALIDAZIONE.md", "AI_ACT.md", "LEGGIMI.txt", "README_EN.txt"]
PERSONALE = re.compile(rb"/Users/(?!<|\$|nome|utente|USER|mario)[A-Za-z0-9._-]+/")
ERRORI = []
# (3.0.1) tracce del computer su cui si costruisce. PERSONALI (non si pubblica): nome dell'utente di questo computer e parole
# di --parole (anche dentro «-Users-<nome>-», come le cartelle temporanee le scrivono), cartella del progetto, prove locali.
# ANONIME (solo segnalate): cartelle temporanee di costruzione senza nomi (claude-<n>, scratchpad)
ANONIME = re.compile(rb"claude-\d+[/\\-]|[/\\]scratchpad[/\\]")
PERSONALI = None


def imposta_tracce(parole):
    """Tracce personali: nome dell'utente di questo computer, parole riservate (file fuori dal repository), cartella del
    progetto e delle prove; ogni nome anche nella forma «-Users-<nome>-» delle cartelle temporanee."""
    global PERSONALI
    utenti, parole_l = {Path.home().name}, set()
    if parole and parole.exists():
        for x in parole.read_text(encoding="utf-8").splitlines():
            x = x.strip()
            if not x or x.startswith("#"):
                continue
            if x.lower().startswith("utente:"):      # nome utente di un computer: cercato solo come percorso
                utenti.add(x.split(":", 1)[1].strip())
            else:
                parole_l.add(x)
    alt = [rb"repertia_prove", re.escape(RADICE.parent.name.encode()), re.escape(RADICE.parent.name.replace(" ", "-").encode())]
    alt += [rb"(?:Users|home)(?:[/-]|\\{1,2})" + re.escape(n.encode()) + rb"(?![A-Za-z0-9_])" for n in utenti | parole_l if len(n) >= 3]
    alt += [rb"(?<![A-Za-z0-9_])" + re.escape(n.encode()) + rb"(?![A-Za-z0-9_])" for n in parole_l if len(n) >= 4]
    PERSONALI = re.compile(b"|".join(alt), re.I)


def tracce(nomi, leggi, nome):
    """(3.0.1) Ogni file del pacchetto, binari compresi: nessun dato di chi l'ha costruito; le cartelle temporanee anonime
    si segnalano soltanto."""
    pers, anon = {}, {}
    for n in sorted(nomi):
        try:
            b = leggi(n) or b""
        except (KeyError, OSError):
            continue
        for rx, dove in ((PERSONALI, pers), (ANONIME, anon)):
            for m in rx.finditer(b):
                dove.setdefault(n, set()).add(m.group(0).decode("utf-8", "replace"))
    elenco = lambda d: "; ".join(f"{k} [{', '.join(sorted(v)[:3])}]" for k, v in list(d.items())[:6]) + (f" … e altri {len(d) - 6}" if len(d) > 6 else "")
    esito(f"nessun dato personale di chi costruisce in {len(nomi)} file ({nome})", not pers, elenco(pers))
    solo_anon = {k: v for k, v in anon.items() if k not in pers}
    if solo_anon:
        print(f"  --   cartelle temporanee di costruzione senza nomi ({nome}): " + elenco(solo_anon))


def esito(nome, ok, dettaglio=""):
    print(("  ok   " if ok else "  NO   ") + nome + (f" - {dettaglio}" if dettaglio and not ok else ""))
    if not ok:
        ERRORI.append(nome)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def attesi_src():
    """File di src/ che devono stare nei pacchetti: percorso relativo → impronta."""
    out = {}
    for f in SRC.rglob("*"):
        if not f.is_file() or "__pycache__" in f.parts or f.name.startswith("._") or f.name == ".DS_Store":
            continue
        if f.suffix == ".command" and f.parent == SRC:
            continue
        out[f.relative_to(SRC).as_posix()] = sha(f.read_bytes())
    return out


def comuni(nomi, leggi, base, versione, prefisso):
    """Controlli uguali per tutti i pacchetti. `nomi` = percorsi nell'archivio, `leggi` = contenuto di un percorso."""
    sporchi = [n for n in nomi if "/._" in n or n.endswith("/.DS_Store") or (f"/{base}/" in n and "__pycache__" in n)]
    esito("niente file di sistema né cache nei sorgenti", not sporchi, ", ".join(sporchi[:3]))
    att = attesi_src()
    diversi = [k for k, v in att.items() if f"{base}/{k}" not in nomi or sha(leggi(f"{base}/{k}")) != v]
    esito(f"file del programma uguali a src/ ({len(att)})", not diversi, ", ".join(diversi[:5]))
    for parte in ("mappa/maplibre-gl.mjs", "mappa/fonts/Noto Sans Regular/0-255.pbf", "guida/guida.html", "lingua_en.json"):
        esito(f"presente {parte}", f"{base}/{parte}" in nomi)
    m = re.search(rb'^APP_VERSION = "([^"]+)"', leggi(f"{base}/forense_agent.py"), re.M)
    esito(f"versione {versione} nel programma", bool(m) and m.group(1).decode() == versione)
    for d in DOCUMENTI:
        esito(f"presente {d}", f"{prefisso}{d}" in nomi)
    testi = [f"{prefisso}{d}" for d in DOCUMENTI if f"{prefisso}{d}" in nomi] + [f"{base}/README.md", f"{base}/guida/guida.html"]
    pers = [n for n in testi if PERSONALE.search(leggi(n))]
    esito("nessun percorso personale in documenti e guida", not pers, ", ".join(pers))
    tracce(nomi, leggi, prefisso.rstrip("/") or base)
    prima = leggi(f"{prefisso}LEGGIMI.txt").lstrip(b"\xef\xbb\xbf").split(b"\n", 1)[0].decode("utf-8", "replace")
    esito(f"versione {versione} nel LEGGIMI", versione in prima, prima)


def mac(p, versione, avvio):
    print(f"\n{p.name}")
    if not p.exists():
        return esito("presente", False)
    z = zipfile.ZipFile(p)
    info = {i.filename: i for i in z.infolist()}
    res = "RepertIA/RepertIA.app/Contents/Resources"
    for n in ESEGUIBILI_MAC:
        esito(f"eseguibile {n.rsplit('/', 1)[-1]}", n in info and bool((info[n].external_attr >> 16) & 0o111), n)
    link = [i for i in info.values() if stat.S_ISLNK(i.external_attr >> 16)]
    esito("link simbolici conservati", len(link) >= 5, str(len(link)))
    comuni(set(info), z.read, f"{res}/RepertIA", versione, "RepertIA/")
    esito(f"versione {versione} in Info.plist", f"<string>{versione}</string>".encode() in z.read("RepertIA/RepertIA.app/Contents/Info.plist"))
    if not avvio:
        return None
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        return print("  --   avvio non provato: serve un Mac Apple Silicon")
    with tempfile.TemporaryDirectory() as t:
        subprocess.run(["unzip", "-q", str(p), "-d", t], check=True)      # unzip conserva permessi e link
        cmd = Path(t) / res / "avvia.command"
        log = Path(t) / "avvio.log"
        env = dict(os.environ, FORENSE_NO_BROWSER="1", FORENSE_CASI=str(Path(t) / "casi"), PYTHONUNBUFFERED="1",
                   FORENSE_IMPOSTAZIONI=str(Path(t) / "imp.json"), PYTHONDONTWRITEBYTECODE="1")
        with open(log, "wb") as o:
            pr = subprocess.Popen([str(cmd)], env=env, stdout=o, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            url = None
            for _ in range(60):
                m = re.search(r"http://127\.0\.0\.1:\d+", log.read_text(errors="replace"))
                if m:
                    url = m.group(0)
                    break
                time.sleep(1)
            esito("avvio dallo zip estratto, con avvia.command", bool(url), log.read_text(errors="replace")[-300:])
            if url:
                for rotta in ("/", "/guida/guida.html", "/mappa/maplibre-gl.mjs"):
                    try:
                        cod = urllib.request.urlopen(url + rotta, timeout=10).status
                    except OSError as e:
                        cod = e
                    esito(f"risponde {rotta}", cod == 200, str(cod))
        finally:
            pr.terminate()
            pr.wait(timeout=20)
    return None


def windows(zp, setup, versione):
    print(f"\n{zp.name}")
    if not zp.exists():
        return esito("presente", False)
    z = zipfile.ZipFile(zp)
    nomi = set(z.namelist())
    for n in NECESSARI_WIN:
        esito(f"presente {n.rsplit('/', 1)[-1]}", n in nomi, n)
    comuni(nomi, z.read, "RepertIA/RepertIA", versione, "RepertIA/")
    print(f"\n{setup.name}")
    if not setup.exists():
        return esito("presente", False)
    with tempfile.TemporaryDirectory() as t:
        r = subprocess.run([sys.executable, str(RADICE / "build/windows/nsis_x.py"), str(setup), t], capture_output=True, text=True)
        esito("si estrae", r.returncode == 0, r.stderr[-200:])
        base = Path(t)
        dentro = {f.relative_to(base).as_posix() for f in base.rglob("*") if f.is_file()}
        zipf = {n[len("RepertIA/"):] for n in nomi if not n.endswith("/")}
        esito(f"stessi file dello zip ({len(zipf)})", dentro == zipf, f"{len(dentro ^ zipf)} diversi")
        div = [n for n in dentro & zipf if sha((base / n).read_bytes()) != sha(z.read("RepertIA/" + n))]
        esito("stesso contenuto dello zip", not div, ", ".join(div[:3]))
    return None


def linux(p, versione):
    print(f"\n{p.name}")
    if not p.exists():
        return esito("presente", False)
    # (3.0.8) l'archivio si scompatta una volta in un file temporaneo: letto file per file da compresso, con python/
    # dentro (migliaia di file), ogni lettura ripartiva dall'inizio
    with tempfile.TemporaryDirectory() as tmp:
        piano = Path(tmp) / "pacchetto.tar"
        with gzip.open(p, "rb") as g, open(piano, "wb") as o:
            shutil.copyfileobj(g, o, 1 << 22)
        _linux_dentro(piano, versione)
    return None


def _linux_dentro(piano, versione):
    with tarfile.open(piano) as t:
        membri = {m.name: m for m in t.getmembers()}
        for n in ESEGUIBILI_LINUX:
            esito(f"eseguibile {n.rsplit('/', 1)[-1]}", n in membri and bool(membri[n].mode & 0o111), n)
        # (3.0.8) Python e librerie per Intel/AMD dentro il pacchetto: file veri (la cartella si copia anche su exFAT),
        # librerie pronte e uguali all'elenco requirements-linux.txt dello stesso pacchetto
        py = "RepertIA/python/"
        for n in PYTHON_LINUX:
            m = membri.get(py + n)
            esito(f"Python incluso: eseguibile {n.rsplit('/', 1)[-1]}", bool(m) and m.isfile() and bool(m.mode & 0o111), py + n)
        sp = py + "lib/python3.12/site-packages/"
        for mod in LIBRERIE_LINUX:
            esito(f"Python incluso: libreria {mod}", any(n.startswith(sp + mod) for n in membri), sp + mod)
        coll_s = [n for n, m in membri.items() if (m.issym() or m.islnk())
                  and n.startswith(tuple("RepertIA/strumenti/" + x.split("/")[0] + "/" for x in STRUMENTI_ML + STRUMENTI_B))]
        esito("strumenti inclusi: nessun collegamento simbolico", not coll_s, ", ".join(coll_s[:3]))
        # (3.0.8, passo B) Sleuth Kit e bulk_extractor: programmi per Intel/AMD collegati in modo statico (nessun interprete
        # dinamico: partono senza chiedere librerie al computer)
        non_statici = []
        for n, m in membri.items():
            if m.isfile() and (n.startswith("RepertIA/strumenti/sleuthkit/bin/") or n == "RepertIA/strumenti/bulk_extractor/bulk_extractor"):
                testa = t.extractfile(m).read(4096)
                if testa[:4] != b"\x7fELF" or testa[18:20] != b"\x3e\x00" or b"ld-linux" in testa or not m.mode & 0o111:
                    non_statici.append(n)
        esito("Sleuth Kit e bulk_extractor: programmi statici per Intel/AMD", not non_statici, ", ".join(non_statici[:3]))
        lib = [n for n, m in membri.items() if m.isfile() and "/strumenti/poppler/lib/" in n or "/strumenti/tesseract/lib/" in n]
        esito("strumenti inclusi: librerie di Poppler e Tesseract presenti", len(lib) > 40, str(len(lib)))
        coll = [n for n, m in membri.items() if n.startswith(py) and (m.issym() or m.islnk())]
        esito("Python incluso: nessun collegamento simbolico", not coll, ", ".join(coll[:3]))
        esito("Python incluso: segno python/.incluso", py + ".incluso" in membri)
        if any(n.startswith(sp + "yara_python.libs/libcrypto") for n in membri):      # libcrypto di OpenSSL 1.1.1
            esito("Python incluso: testo della licenza di OpenSSL", any(n.startswith(sp + "yara_python-") and n.endswith("/licenses/LICENSE.openssl.txt") for n in membri))
        req, segno = membri.get("RepertIA/requirements-linux.txt"), membri.get(py + ".requisiti_repertia")
        esito("Python incluso: librerie dell'elenco requirements-linux.txt",
              bool(req and segno) and t.extractfile(segno).read().decode().strip() == sha(t.extractfile(req).read()))
        comuni({n for n, m in membri.items() if m.isfile()}, lambda n: t.extractfile(n).read(), "RepertIA/RepertIA", versione, "RepertIA/")
    return None


def varie(cart, versione):
    print("\nAltri allegati")
    g = cart / f"RepertIA-guida-{versione}.html"
    esito("guida uguale a src/guida", g.exists() and g.read_bytes() == (SRC / "guida/guida.html").read_bytes())
    c = cart / "RepertIA-collaudo.zip"
    if c.exists():
        z = zipfile.ZipFile(c)
        for f in sorted((RADICE / "collaudo").glob("atteso*.json")):
            esito(f"collaudo: {f.name} uguale al repository", z.read(f"RepertIA-collaudo/{f.name}") == f.read_bytes())
        esito("collaudo: licenza AGPL", "RepertIA-collaudo/LICENZE/AGPL-3.0.txt" in z.namelist())
        esito("collaudo: niente registri diagnostici", not [n for n in z.namelist() if "diagnostica" in n])
    else:
        esito("presente RepertIA-collaudo.zip", False)
    s = cart / "SHA256SUMS.txt"
    if not s.exists():
        return esito("presente SHA256SUMS.txt", False)
    righe = [x.split(None, 1) for x in s.read_text().splitlines() if x.strip()]
    elenco = {n.strip() for _h, n in righe}
    div = [n.strip() for h, n in righe if not (cart / n.strip()).exists() or sha((cart / n.strip()).read_bytes()) != h]
    esito(f"SHA256SUMS corrisponde ai file ({len(righe)})", not div, ", ".join(div))
    fuori = [f.name for f in cart.iterdir() if f.is_file() and f.suffix in (".zip", ".exe", ".gz", ".tar", ".xz", ".html") and f.name not in elenco]
    esito("ogni allegato è in SHA256SUMS", not fuori, ", ".join(fuori))
    esito("rapporti con percorsi personali fuori da SHA256SUMS", not [n for n in elenco if n.startswith("collaudo_")])
    sciolti = [n for n in sorted(elenco) if (cart / n).exists() and not n.endswith((".zip", ".gz")) or n == "RepertIA-collaudo.zip"]
    tracce(sciolti, lambda n: (cart / n).read_bytes(), "allegati: guida, video, Setup, sorgenti, collaudo")
    if c.exists():
        tracce([i.filename for i in zipfile.ZipFile(c).infolist() if not i.is_dir()], zipfile.ZipFile(c).read, "RepertIA-collaudo.zip, contenuto")
    firma(s)
    return None


def firma(s):
    """(3.0.1) Firma minisign di SHA256SUMS con la chiave pubblicata in SECURITY.md. Si firma dopo la costruzione:
    se manca la firma lo si segnala soltanto; se c'è deve essere valida."""
    m = s.with_name(s.name + ".minisig")
    if not m.exists():
        print("  --   SHA256SUMS non ancora firmato (firma.sh, poi caricare SHA256SUMS.txt.minisig)")
        return
    chiave = re.search(r"^(RW[A-Za-z0-9+/]{54})$", (RADICE / "SECURITY.md").read_text(encoding="utf-8"), re.M)
    if not chiave:
        return esito("firma: chiave pubblica in SECURITY.md", False)
    try:
        r = subprocess.run(["minisign", "-V", "-q", "-P", chiave.group(1), "-m", str(s)], capture_output=True, text=True)
    except FileNotFoundError:
        return esito("firma: minisign installato", False, "brew install minisign")
    esito("firma di SHA256SUMS valida (chiave di SECURITY.md)", r.returncode == 0, (r.stderr or r.stdout).strip())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("cartella", type=Path)
    ap.add_argument("--versione")
    ap.add_argument("--no-avvio", action="store_true", help="non avviare il programma dallo zip Mac")
    ap.add_argument("--parole", type=Path, help="file con nomi da non pubblicare, uno per riga (fuori dal repository)")
    a = ap.parse_args()
    imposta_tracce(a.parole)
    versione = a.versione or re.search(r'^APP_VERSION = "([^"]+)"', (SRC / "forense_agent.py").read_text(encoding="utf-8"), re.M).group(1)
    c = a.cartella
    mac(c / f"RepertIA-{versione}-Mac.zip", versione, not a.no_avvio)
    windows(c / f"RepertIA-{versione}-Windows.zip", c / f"RepertIA-{versione}-Setup.exe", versione)
    linux(c / f"RepertIA-{versione}-Linux.tar.gz", versione)
    varie(c, versione)
    print(f"\n{'Tutto a posto.' if not ERRORI else str(len(ERRORI)) + ' controlli NON superati:'}")
    for e in ERRORI:
        print("  - " + e)
    print("Restano a mano: doppio clic sull'app dallo zip scaricato, Setup e collaudo su Windows, collaudo su Linux.")
    return 1 if ERRORI else 0


if __name__ == "__main__":
    sys.exit(main())
