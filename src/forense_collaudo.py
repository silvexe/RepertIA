#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - collaudo con immagini di riferimento (By silvexe).

Prepara un caso per ogni immagine della cartella di collaudo e confronta i risultati con i valori
attesi scritti in `atteso.json`, ricavati con strumenti indipendenti (hash dei file originali messi
nelle immagini, ewfinfo, icat di Sleuth Kit per APFS). Scrive `collaudo_<data>.md` con l'esito di
ogni controllo e l'ambiente (versione, impronta del programma e versioni degli strumenti): è la
documentazione da allegare per dimostrare che RepertIA, su quel computer, dà i risultati attesi.

Uso:  python3 forense_collaudo.py <cartella di collaudo> [cartella dei risultati] [--lingua it|en]
Con --lingua i casi di prova si preparano in quella lingua (predefinita: quella delle impostazioni).
"""
import bz2
import datetime as dt
import glob
import gzip
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import struct
import sys
import tempfile
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import forense_agent as fa  # noqa: E402
import forense_lingua as lg  # noqa: E402
from forense_lingua import tr, N_  # noqa: E402


def atteso_tradotto(testo):
    """Il testo atteso (in italiano in atteso.json) nella lingua dei casi di prova: se coincide con un modello del
    dizionario («Rete Wi-Fi: {ssid}» → «Rete Wi-Fi: CasaRossi») si traduce il modello e si rimettono i valori."""
    if lg.lingua() == lg.PREDEFINITA:
        return testo
    d = lg.dizionario(lg.lingua())
    if testo in d:
        return d[testo]
    migliore = None             # il modello più specifico: quello con più testo fisso
    for k, v in d.items():
        parti = re.split(r"\{(\w+)\}", k)
        if len(parti) < 3 or re.search(r"\{[^}]*[:!][^}]*\}", k):
            continue
        rx = "".join(re.escape(x) if i % 2 == 0 else f"(?P<{x}>.+?)" for i, x in enumerate(parti))
        try:
            m = re.fullmatch(rx, testo)
            fisso = sum(len(x) for x in parti[::2])
            if m and (migliore is None or fisso > migliore[0]):
                migliore = (fisso, v.format(**m.groupdict()))
        except (re.error, KeyError, IndexError, ValueError):
            continue
    return migliore[1] if migliore else testo


def sha_of(case, part, inode):
    h = hashlib.sha256()
    for chunk in fa.icat_stream(case, part, inode):
        h.update(chunk)
    return h.hexdigest()


def md5_of(case, part, inode):
    h = hashlib.md5()
    for chunk in fa.icat_stream(case, part, inode):
        h.update(chunk)
    return h.hexdigest()


def norm(p):
    return p.replace("\\", "/").strip("/").lower()


SKIP_EXT = (".json", ".md", ".txt", ".zip", ".bz2", ".gz", ".log", ".pdf", ".html", ".csv")


def prepare_public(base):
    """Estrae gli zip/bz2/gz scaricati (nella cartella di collaudo o in pubbliche/) in _estratte/."""
    out = base / "_estratte"
    for arc in sorted(set(base.glob("*.zip")) | set(base.glob("pubbliche/*")) | set(base.glob("*.bz2")) | set(base.glob("*.gz"))
                      | set(base.glob("nist/*.bz2"))):       # (3.0.2) immagini NIST CFTT DFR (.dd.bz2)
        if not arc.is_file():
            continue
        dest = out / arc.name
        if dest.exists():
            continue
        try:
            if zipfile.is_zipfile(arc):
                with zipfile.ZipFile(arc) as z:
                    for m in z.infolist():
                        if m.is_dir() or ".." in m.filename:
                            continue
                        tgt = dest / Path(m.filename).name
                        tgt.parent.mkdir(parents=True, exist_ok=True)
                        with z.open(m) as src, open(tgt, "wb") as dst:
                            shutil.copyfileobj(src, dst, 8 << 20)
            elif arc.suffix in (".bz2", ".gz"):
                dest.mkdir(parents=True, exist_ok=True)
                op = bz2.open if arc.suffix == ".bz2" else gzip.open
                with op(arc, "rb") as src, open(dest / arc.stem, "wb") as dst:
                    shutil.copyfileobj(src, dst, 8 << 20)
        except Exception as e:
            print(tr("  non riesco a estrarre {name}: {e}").format(name=arc.name, e=e), flush=True)
    # (3.0.2) immagini NIST CFReDS così come pubblicate (7z): estratte con il 7-Zip del programma
    for arc in sorted(base.glob("nist/*.7z")):
        dest = out / arc.name
        if dest.exists():
            continue
        import forense_estesa as fx
        exe = fx.seven_zip()
        if not exe:
            print(tr("  non riesco a estrarre {name}: {e}").format(name=arc.name, e=tr("7-Zip non trovato")), flush=True)
            continue
        tmp = out / (arc.name + ".parziale")
        shutil.rmtree(tmp, ignore_errors=True)
        cp = subprocess.run([exe, "x", "-y", f"-o{tmp}", "-bso0", "-bsp0", str(arc)], capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=3600)
        if cp.returncode == 0:
            tmp.rename(dest)
        else:
            print(tr("  non riesco a estrarre {name}: {e}").format(name=arc.name, e=fa.dec(cp.stderr)[-300:]), flush=True)


class Finder:
    """Trova un'immagine per nome o per MD5 pubblicato (così non conta come si chiama il file scaricato)."""
    def __init__(self, base):
        self.base = base
        self.cache_f = base / "_estratte" / "_md5.json"
        try:
            self.cache = json.loads(self.cache_f.read_text())
        except (OSError, ValueError):
            self.cache = {}

    def files(self):
        for p in sorted(self.base.rglob("*")):
            if p.is_file() and not p.name.startswith(("_", ".")) and p.suffix.lower() not in SKIP_EXT \
                    and p.stat().st_size <= (4 << 30):
                yield p

    def md5(self, p):
        st = p.stat()
        k = f"{p}|{st.st_size}|{int(st.st_mtime)}"
        if k not in self.cache:
            h = hashlib.md5()
            with open(p, "rb") as f:
                while c := f.read(8 << 20):
                    h.update(c)
            self.cache[k] = h.hexdigest()
            try:
                self.cache_f.parent.mkdir(exist_ok=True)
                self.cache_f.write_text(json.dumps(self.cache))
            except OSError:
                pass
        return self.cache[k]

    def find(self, t):
        if t.get("immagine"):
            p = self.base / t["immagine"]
            if p.exists():
                return p
        want = (t.get("md5_immagine") or "").lower()
        if want:
            for p in self.files():
                if self.md5(p) == want:
                    return p
        return None


def find(con, path):
    return con.execute("SELECT part, inode, deleted FROM files WHERE lower(path)=? ORDER BY deleted LIMIT 1",
                       (path.lower(),)).fetchone()


def run_test(t, img, out):
    case_dir = out / t["nome"]
    if case_dir.exists():
        fa.rmtree_force(case_dir)          # copie derivate in sola lettura: su Windows rmtree non le toglie
    env = dict(os.environ, **{k: str(v) for k, v in (t.get("ambiente") or {}).items()})
    env.pop("FORENSE_DA_GUI", None)
    mob = t.get("tipo") in ("smartphone", "logica")
    prog = ["forense_mobile.py", "prepara"] if mob else ["forense_agent.py", "prepara"]
    cmd = [sys.executable, str(HERE / prog[0]), prog[1], "--image", str(img), "--case", str(case_dir),
           "--lingua", lg.lingua(), *(["--logica"] if t.get("tipo") == "logica" else []), *t.get("opzioni", [])]
    if t.get("portachiavi"):            # (2.20) portachiavi finto accanto all'estrazione di prova
        cmd += ["--keychain", str(Path(str(img)[:-len(t["immagine"])]) / t["portachiavi"])]
    for sd in t.get("sysdiagnose") or []:   # (2.20) sysdiagnose di prova accanto all'estrazione
        cmd += ["--sysdiagnose", str(Path(str(img)[:-len(t["immagine"])]) / sd)]
    t0 = dt.datetime.now()
    cp = subprocess.run(cmd, capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
    res = []

    def check(nome, ok, dettaglio="", misura=False, interno=False):
        # interno: controllo del programma (es. pulsanti dell'interfaccia), non un valore pubblicato da terzi
        res.append({"controllo": nome, "ok": bool(ok), "dettaglio": dettaglio, "misura": bool(misura), "interno": bool(interno)})

    if cp.returncode != 0 and not t.get("puo_fallire"):
        check(tr("preparazione del caso"), False, (cp.stdout + cp.stderr)[-1500:])
        return res, cp
    check(tr("preparazione del caso"), True, f"{(dt.datetime.now() - t0).total_seconds():.0f} s")
    if t.get("ambiente", {}).get("REPERTIA_APFS_SECRETS"):
        os.environ["REPERTIA_APFS_SECRETS"] = t["ambiente"]["REPERTIA_APFS_SECRETS"]
    case = fa.load_case(case_dir)
    m = case.meta
    con = fa.sqlite3.connect(case.db_path)
    a = t.get("atteso", {})
    hd = m.get("hash_dati") or {}
    if "hash_esito" in a:
        check(tr("hash dei dati: esito"), hd.get("esito") == a["hash_esito"],
              tr("atteso {hash_esito}, ottenuto {v1} ({v2})").format(hash_esito=a['hash_esito'], v1=hd.get('esito'), v2=fa.hash_dati_testo(hd)))
    if "hash_esito" in a and m.get("sha256"):
        # (3.0.4) «Verifica hash» deve arrivare in fondo e registrare l'esito: nella 3.0.2 e 3.0.3 si fermava con un errore
        try:
            import contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                ok_v = fa.verify_hash(case)
            ult = (case.meta.get("verifiche") or [{}])[-1]
            check(tr("verifica hash: completata e registrata nel caso"), bool(ok_v) == (a["hash_esito"] != "diverso") and ult.get("file") is True and ult.get("dati") == a["hash_esito"] and bool(ult.get("registro")),
                  tr("file uguali: {f}; dati acquisiti: {d}; registro: {r}").format(f=ult.get("file"), d=ult.get("dati"), r=ult.get("registro")), interno=True)
        except Exception as e:
            check(tr("verifica hash: completata e registrata nel caso"), False, f"{type(e).__name__}: {e}", interno=True)
    for alg in ("md5", "sha1", "sha256"):
        if f"hash_{alg}" in a:
            got = (hd.get("calcolati") or {}).get(alg)
            check(tr("hash dei dati: {v1}").format(v1=alg.upper()), got == a[f"hash_{alg}"], tr("atteso {v1}, ottenuto {got}").format(v1=a[f'hash_{alg}'], got=got))
    parts = [p for p in m.get("partitions", []) if p.get("readable")]
    if "partizioni_leggibili" in a:
        check(tr("partizioni leggibili"), len(parts) == a["partizioni_leggibili"],
              tr("attese {partizioni_leggibili}, trovate {v1} ({v2})").format(partizioni_leggibili=a['partizioni_leggibili'], v1=len(parts), v2=', '.join(str(p.get('fs')) for p in parts)))
    if "file_system" in a:
        fs = sorted({str(p.get("fs")) for p in parts})
        check(tr("tipo di file system"), a["file_system"] in " ".join(fs), tr("atteso {file_system}, trovato {fs}").format(file_system=a['file_system'], fs=fs))
    for path, want in (a.get("file_sha256") or {}).items():
        r = find(con, path)
        if not r:
            check(f"file {path}", False, tr("non trovato nell'elenco dei file"))
            continue
        got = sha_of(case, r[0], r[1])
        check(tr("SHA-256 di {path}").format(path=path), got == want, tr("atteso {want}, letto {got}").format(want=want, got=got))
    for path in a.get("file_cancellati", []):
        r = find(con, path)
        # (3.0.2) 2 = cancellato con l'inode riassegnato a un altro file (es. ext4 di prova: f1.jpg, inode ora della cartella etc)
        check(tr("{path} riconosciuto come cancellato").format(path=path), bool(r) and r[2] in (1, 2, 3),
              (tr("presente e segnato cancellato, inode riassegnato a un altro file") if r[2] == 2 else
               tr("presente e segnato cancellato")) if r and r[2]
              else (tr("presente ma non segnato cancellato") if r else tr("non trovato")))
    if "fuso" in a:
        fz = (m.get("fuso_dispositivo") or {})
        check(tr("fuso del dispositivo rilevato"), fz.get("tz") == a["fuso"] and fz.get("stato") in ("rilevato", "confermato"),
              tr("atteso {fuso}, ottenuto {v1} ({v2})").format(fuso=a['fuso'], v1=fz.get('tz'), v2=fz.get('stato')))
    if a.get("artefatti_titoli") or a.get("artefatti_min"):
        try:
            rows = con.execute("SELECT cat, title, detail FROM artifacts").fetchall()
        except fa.sqlite3.Error:
            rows = []
        for sub in a.get("artefatti_titoli", []):
            alt = {sub.lower(), atteso_tradotto(sub).lower()}
            hit = [r for r in rows if any(x in (r[1] + " " + r[2]).lower() for x in alt)]
            check(tr("artefatto «{sub}»").format(sub=sub), bool(hit), tr("trovato in {v1}").format(v1=hit[0][0]) if hit else tr("non trovato"))
        for cat, n in (a.get("artefatti_min") or {}).items():
            got = sum(1 for r in rows if r[0] == cat)
            check(tr("artefatti «{cat}» almeno {n}").format(cat=cat, n=n), got >= n, f"trovati {got}")
    if "volumi_cifrati_min" in a:
        v = m.get("volumi_cifrati") or []
        check(tr("volumi cifrati segnalati (almeno {volumi_cifrati_min})").format(volumi_cifrati_min=a['volumi_cifrati_min']), len(v) >= a["volumi_cifrati_min"],
              ", ".join(str(x.get("tipo") or x.get("kind") or x) for x in v)[:300] or "nessuno")
    # ---- controlli sulle immagini pubbliche (valori pubblicati da terzi)
    files = None

    def all_files():
        nonlocal files
        if files is None:
            files = con.execute("SELECT part, inode, deleted, type, path FROM files").fetchall()
        return files
    md5c = {}

    def md5f(part, inode):
        k = (part, str(inode))
        if k not in md5c:
            try:
                md5c[k] = md5_of(case, part, inode)
            except Exception:
                md5c[k] = None
        return md5c[k]
    for path, want in (a.get("file_md5") or {}).items():
        it = want if isinstance(want, dict) else {"md5": want}
        r = con.execute("SELECT part, inode, deleted FROM files WHERE lower(path)=? ORDER BY deleted LIMIT 1",
                        (norm(path),)).fetchone()
        got = md5f(r[0], r[1]) if r else None
        check(tr("MD5 di {path}").format(path=path), got == it["md5"], (tr("atteso {md5}, letto {got}").format(md5=it['md5'], got=got) if r else tr("non trovato nell'elenco dei file"))
              + (f" — {it['nota']}" if it.get("nota") else ""), it.get("misura"))
    for it in a.get("cancellati_md5", []):
        cands = [f for f in all_files() if f[2] == 1 and (str(f[3]).startswith("r") or str(f[3]).endswith("r"))]
        name = norm(it["nome"]).rsplit("/", 1)[-1]
        cands.sort(key=lambda f: (f[4].lower().rsplit("/", 1)[-1][1:] != name[1:], f[4]))
        hit = next((f for f in cands if md5f(f[0], f[1]) == it["md5"]), None)
        if hit:
            det = tr("recuperato come «{v1}» (inode {v2}), MD5 uguale").format(v1=hit[4], v2=hit[1])
        else:
            same = [f for f in cands if f[4].lower().rsplit("/", 1)[-1][1:] == name[1:]]
            det = (tr("trovato come cancellato ma con contenuto diverso: ") + ", ".join(
                f"«{f[4]}» MD5 {md5f(f[0], f[1])}" for f in same[:3])) if same else tr("non trovato tra i file cancellati")
        check(tr("file cancellato {nome} recuperato integro").format(nome=it['nome']), hit is not None,
              det + (f" — {it['nota']}" if it.get("nota") else ""), it.get("misura"))
    if a.get("estratti_md5"):
        try:
            xs = con.execute("SELECT path, md5 FROM xitems").fetchall()
        except fa.sqlite3.Error:
            xs = []
        for it in a["estratti_md5"]:
            hit = next((x for x in xs if (x[1] or "").lower() == it["md5"]), None)
            check(tr("{nome} estratto dall'archivio").format(nome=it['nome']), hit is not None,
                  (tr("estratto come «{v1}»").format(v1=hit[0]) if hit else tr("non estratto")) + (f" — {it['nota']}" if it.get("nota") else ""),
                  it.get("misura"))
    for it in a.get("ora_dispositivo", []):
        zone = (m.get("fuso_dispositivo") or {}).get("tz") or "Europe/Rome"
        r = con.execute("SELECT ts FROM events WHERE origin='tsk' AND kind=? AND lower(path) LIKE ? ORDER BY ts LIMIT 1",
                        (it.get("evento", "B"), "%" + norm(it["path"]))).fetchone()
        got = None
        if r:
            from zoneinfo import ZoneInfo
            got = dt.datetime.fromisoformat(r[0][:19]).replace(tzinfo=dt.timezone.utc).astimezone(ZoneInfo(zone)) \
                .strftime("%Y-%m-%d %H:%M")
        check(tr("ora di {path} ({v1}) nel fuso del dispositivo").format(path=it['path'], v1=it.get('evento', 'B')), got == it["atteso"],
              tr("attesa {atteso}, mostrata {got} ({zone}; in UTC {v1})").format(atteso=it['atteso'], got=got, zone=zone, v1=r[0] if r else '-'), it.get("misura"))
    if a.get("carving_md5"):
        cv = []
        try:
            for name, relpath, off in con.execute("SELECT name, relpath, img_offset FROM carved"):
                f = case.root / relpath if relpath else None
                if f and f.exists():
                    cv.append((name, hashlib.md5(f.read_bytes()).hexdigest(), off))
        except fa.sqlite3.Error:
            pass
        on_disk = [f for f in (case.root / "carving").glob("photorec_p*/recup.*/*") if f.name != "report.xml"]
        check(tr("carving: tutti i file trovati da PhotoRec sono nel caso"), len(cv) == len(on_disk) and len(cv) > 0,
              tr("{v1} nel caso, {v2} nelle cartelle di PhotoRec").format(v1=len(cv), v2=len(on_disk)))
        for it in a["carving_md5"]:
            hit = next((c for c in cv if c[1] == it["md5"]), None)
            off_ok = hit is not None and ("settore" not in it or hit[2] == it["settore"] * 512)
            check(tr("carving: {nome} recuperato identico").format(nome=it['nome']) + (tr(" all'offset pubblicato") if "settore" in it else ""), off_ok,
                  (tr("come {v1}, offset {v2}").format(v1=hit[0], v2=hit[2]) + (tr(" (pubblicato: settore {settore} = {v1})").format(settore=it['settore'], v1=it['settore'] * 512)
                                                         if "settore" in it else "") if hit else
                   tr("non recuperato identico ({v1} file recuperati in tutto)").format(v1=len(cv)))
                  + (f" — {it['nota']}" if it.get("nota") else ""), it.get("misura", True))
    if t.get("tipo") == "smartphone":
        controlli_smartphone(t, img, case, con, a, check)
    elif t.get("tipo") == "logica":
        controlli_logica_nist(t, img, case, con, a, check)
    elif t.get("tipo") == "dfr":
        controlli_dfr(t, img, case, con, a, check)
    elif fa.table_exists(con, "meta"):         # (3.0.1) memorie di massa: foto, video e audio riconosciuti dal contenuto
        controlli_media(case, con, check)
        controlli_media_dftt8(t, con, check)
    if t.get("tipo") == "smartphone" or (fa.table_exists(con, "artifacts") and
                                         con.execute("SELECT 1 FROM artifacts WHERE src_path IS NOT NULL AND inode IS NOT NULL LIMIT 1").fetchone()):
        controlli_pulsanti(case, con, check)
    try:
        controlli_relazione(case, con, check)
    except Exception as e:
        check(tr("report illustrato"), False, f"{type(e).__name__}: {e}", interno=True)
    if a.get("manomissione_registro"):          # (2.20.1, AI Act) su un caso dei dischi, prima del controllo del registro
        controlli_reperti_ia(case, check)
    av = fa.audit_verifica(case)
    check(tr("registro: catena integra"), av.get("ok") is True, fa.audit_testo(av))
    controlli_verifica_registro(case, check, bool(a.get("manomissione_registro")))
    if a.get("manomissione_registro"):
        tmp = Path(tempfile.mkdtemp()) / "audit_log.jsonl"
        lines = case.log_path.read_bytes().splitlines(keepends=True)
        if len(lines) >= 3:
            lines[1] = lines[1].replace(b'"ts": "', b'"ts": "X', 1)
            tmp.write_bytes(b"".join(lines))
            bad = fa.audit_verifica(tmp)
            check(tr("registro: una riga modificata viene scoperta"), bad.get("ok") is False, fa.audit_testo(bad))
        shutil.rmtree(tmp.parent, ignore_errors=True)
    try:
        av0 = fa.audit_verifica(case)
        rp = fa.write_report(case)
        txt = rp.read_text(encoding="utf-8")
        mob = fa.is_mobile(case)
        need = [tr("## Hash confrontato con quello dell'acquisizione") if mob else tr("## Hash dei dati acquisiti"),
                tr("## Registro delle operazioni"), tr("## Ambiente di analisi")]
        check(tr("report con le sezioni di integrità"), all(n in txt for n in need), "")
        # (2.20) numero di voci e hash finale del registro nel report = quelli del registro prima della riga «report»
        ok = (tr("- Voci nel registro al momento del report: {v1}").format(v1=av0.get("righe")) in txt
              and (av0.get("ultimo_hash") or "-") in txt)
        check(tr("report: numero di voci e hash finale del registro"), ok,
              tr("{n} voci, {h}").format(n=av0.get("righe"), h=(av0.get("ultimo_hash") or "")[:16]), interno=True)
        controlli_report_strumenti(case, txt, check)
    except Exception as e:
        check("report", False, f"{type(e).__name__}: {e}")
    con.close()
    return res, cp


def controlli_relazione(case, con, check):
    """(3.0.1) Report illustrato, su una copia temporanea del caso: HTML, PDF e Word creati; una chat dei Preferiti con tutti
    i suoi messaggi in fumetti e gli allegati (foto visibili, originali copiati identici); un elemento tolto non compare;
    «tutte le foto» mostra ogni foto riconosciuta dal contenuto; impronte.csv giusto per ogni file; nessuno script nelle
    pagine; evento nel registro."""
    import forense_gui as G
    import forense_relazione as frl
    import xml.dom.minidom as _md
    mob = fa.is_mobile(case)
    chat = None
    if fa.table_exists(con, "chat_threads") and fa.table_exists(con, "artifacts"):   # sorgente logica: niente artefatti
        chat = con.execute("SELECT a.id, t.id, (SELECT COUNT(*) FROM chat_messages m WHERE m.thread = t.id) FROM artifacts a JOIN chat_threads t "
                           "ON t.id = json_extract(a.data, '$.chat_thread') WHERE a.cat='messaggi' AND json_valid(a.data) AND EXISTS "
                           "(SELECT 1 FROM chat_attachments x JOIN chat_messages m ON m.id = x.msg WHERE m.thread = t.id AND x.inode IS NOT NULL "
                           "AND x.inode != 'None' AND lower(x.name) GLOB '*.[jJ][pP]*[gG]') ORDER BY t.n_msg DESC LIMIT 1").fetchone()
    foto = con.execute("SELECT part, inode, path FROM media_file WHERE tipo='foto' ORDER BY path LIMIT 1").fetchone() \
        if fa.table_exists(con, "media_file") else None
    n_foto = con.execute("SELECT COUNT(*) FROM media_file WHERE tipo='foto'").fetchone()[0] if foto else 0
    if not chat and not foto:
        return
    with tempfile.TemporaryDirectory() as d:
        copia = Path(d) / case.root.name
        shutil.copytree(case.root, copia, ignore=shutil.ignore_patterns("cache", "export"))
        c = fa.Case(copia)
        G.search_db(c).close()
        if chat:
            G.bm_add(c, {"cat": "Collaudo report", "item": {"source": "art", "id": chat[0]}})
        if foto:
            G.bm_add(c, {"cat": "Collaudo report", "item": {"source": "fs", "part": foto[0], "inode": foto[1], "path": foto[2], "name": Path(foto[2]).name}})
        altro = con.execute("SELECT id FROM artifacts WHERE cat != 'messaggi' ORDER BY id LIMIT 1").fetchone() \
            if fa.table_exists(con, "artifacts") else None
        if altro:
            G.bm_add(c, {"cat": "Collaudo report", "item": {"source": "art", "id": altro[0]}})
        cat = next(x for x in G.bm_categories(c) if x["name"] == "Collaudo report")
        els = frl.elementi_categoria(c, cat["cid"])
        tolto = None
        if altro:
            cx = G.search_db(c)
            try:
                r0 = cx.execute("SELECT id FROM bm WHERE cid=? AND source='art' AND inode=?", (cat["cid"], str(altro[0]))).fetchone()
            finally:
                cx.close()
            tolto = next((x for x in els if r0 and x["id"] == r0[0]), None)
        o = {"formati": ["html", "pdf", "docx"], "sezioni": ["caso", "reperti"], "tz": "utc",
             "preferiti": {str(cat["cid"]): {"on": 1, "esclusi": [tolto["id"]] if tolto else []}},
             "tutto": (["foto"] if foto and n_foto <= 400 else [])
             + [f"art:{x[0]}" for x in (con.execute("SELECT cat FROM artifacts WHERE cat NOT IN ('messaggi', 'leapp') GROUP BY cat "
                                                    "HAVING COUNT(*) <= 2000 ORDER BY COUNT(*) LIMIT 1")
                                        if fa.table_exists(con, "artifacts") else [])]}       # sorgente logica: niente artefatti
        r = frl.crea(c, o, lambda *_: None)
        out = Path(r["path"])
        pagine = [out / "report.html"] + sorted((out / "pagine").glob("*.html"))
        tutto_html = "\n".join(p.read_text(encoding="utf-8") for p in pagine)
        check(tr("report illustrato: HTML, PDF e Word creati nella cartella del report"),
              all((out / n).exists() for n in ("report.html", "report.pdf", "report.docx")) and (out / "report.pdf").read_bytes()[:5] == b"%PDF-",
              r["rel"], interno=True)
        imp = {}
        for riga in (out / "impronte.csv").read_text(encoding="utf-8").splitlines()[1:]:
            f, _b, h = riga.rsplit(";", 2)
            imp[f] = h
        tutti = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file() and p.name != "impronte.csv")
        sbagliati = [f for f in tutti if imp.get(f) != fa.sha256_file(out / f)]
        check(tr("report illustrato: impronte.csv con lo SHA-256 giusto di ogni file del report"), not sbagliati and set(imp) == set(tutti),
              tr("{n} file, diversi o mancanti: {d}").format(n=len(tutti), d=", ".join(sbagliati[:3]) or "0"), interno=True)
        check(tr("report illustrato: nessuno script nelle pagine (il contenuto delle prove è solo testo e immagini)"),
              "<script" not in tutto_html.lower() and 'http-equiv="Content-Security-Policy"' in tutto_html, "", interno=True)
        if chat:
            n_bolle = len(re.findall(r'<div class="b (?:in|out|sys)', tutto_html))
            cx = fa.db_ro(c)
            try:
                att = cx.execute("SELECT x.name, x.part, x.inode FROM chat_attachments x JOIN chat_messages m ON m.id = x.msg WHERE m.thread=? "
                                 "AND x.inode IS NOT NULL AND x.inode != 'None' AND lower(x.name) GLOB '*.[jJ][pP]*[gG]' LIMIT 1", (chat[1],)).fetchone()
            finally:
                cx.close()
            copiato = next((f for f in (out / "file").iterdir() if f.name.endswith("_" + re.sub(r"[^\w.\-]+", "_", att[0]))), None) if att else None
            if mob:
                import forense_mobile as fm
                h = hashlib.sha256()
                for b in fm.stream(c, int(att[1]), str(att[2])):
                    h.update(b)
                atteso = h.hexdigest()
            else:
                atteso = None
            check(tr("report illustrato: la chat dei Preferiti ha tutti i suoi messaggi in fumetti"), n_bolle >= chat[2],
                  tr("{a} fumetti, {b} messaggi nella chat").format(a=n_bolle, b=chat[2]), interno=True)
            check(tr("report illustrato: la foto allegata alla chat si vede (anteprima) e l'originale copiato è identico"),
                  copiato is not None and (atteso is None or fa.sha256_file(copiato) == atteso)
                  and re.search(r'<div class="a"><a href="\.\./[^"]+" target="_blank"><img src="\.\./anteprime/', tutto_html) is not None,
                  copiato.name if copiato else tr("non copiato"), interno=True)
        if tolto:
            titolo_t = G.art_campi(c, {"id": altro[0]})[0]
            pag = "\n".join(p.read_text(encoding="utf-8") for p in (out / "pagine").glob(f"*_bm{cat['cid']}*.html"))
            check(tr("report illustrato: un elemento tolto dalla categoria non compare"),
                  bool(pag) and not re.search(r"<h3>\d+ \S+ \d+ – " + re.escape(html.escape(str(titolo_t))) + "</h3>", pag), str(titolo_t)[:60], interno=True)
        sezioni_ok, n_tot = True, 0
        for stem in sorted({re.sub(r"_\d+$", "", p.stem) for p in (out / "pagine").glob("*.html")}):
            testo = "\n".join(p.read_text(encoding="utf-8") for p in sorted((out / "pagine").glob(stem + "*.html"),
                                                                            key=lambda x: int(re.search(r"_(\d+)$", x.stem).group(1)) if re.search(r"_(\d+)$", x.stem) else 1)
                              if re.sub(r"_\d+$", "", p.stem) == stem)
            coppie = [(int(x), int(y)) for t in re.findall(r'<div class="num">(\d+)<small>\S+ (\d+)</small>|<h3>(?:💬 |✉️ )?(\d+) \S+ (\d+) – |<tr><td>(\d+) \S+ (\d+)</td>', testo)
                      for x, y in [tuple(v for v in t if v)]]
            n_tot += len(coppie)
            sezioni_ok = sezioni_ok and [x for x, _ in coppie] == list(range(1, len(coppie) + 1)) and all(y == len(coppie) for _, y in coppie)
        check(tr("report illustrato: in ogni sezione le evidenze sono numerate «1 di N», «2 di N»… con N il totale della sezione"),
              n_tot > 0 and sezioni_ok, tr("{n} evidenze numerate").format(n=n_tot), interno=True)
        if foto and "foto" in o["tutto"]:
            pf = "\n".join(p.read_text(encoding="utf-8") for p in (out / "pagine").glob("*_foto*.html"))
            n_el, n_altro = pf.count('<div class="el'), pf.count('<div class="th">📦')
            n_altro += 0 if f"<b>🖼 {html.escape(Path(foto[2]).name)}</b>" in pf else 1
            check(tr("report illustrato: «tutte le foto» mostra ogni foto riconosciuta dal contenuto, anche senza estensione"),
                  n_el >= n_foto and not n_altro, tr("{a} schede, {b} foto nel caso, {c} non mostrate come foto").format(a=n_el, b=n_foto, c=n_altro),
                  interno=True)
        with zipfile.ZipFile(out / "report.docx") as dx:      # chiuso subito: su Windows un file aperto non si cancella
            _md.parseString(dx.read("word/document.xml"))
            media = any(n.startswith("word/media/") for n in dx.namelist())
        pdf = (out / "report.pdf").read_bytes()
        check(tr("report illustrato: il Word è valido e il PDF contiene le immagini"),
              media and pdf.count(b"/Subtype /Image") >= 1, "", interno=True)
        reg = [json.loads(x) for x in (c.root / "audit_log.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        ev = [x for x in reg if x.get("event") == "report_illustrato"]
        check(tr("report illustrato: registrato nel registro del caso con l'impronta di impronte.csv"),
              bool(ev) and ev[-1]["data"].get("impronte_sha256") == fa.sha256_file(out / "impronte.csv"), "", interno=True)


def controlli_preferiti_chat(case, con, check):
    """(2.21) Scheda di una chat nei Preferiti: l'anteprima porta alla conversazione, la cronologia è in ordine di data, il report
    e l'esportazione contengono la chat, il periodo limita i messaggi. Su una copia temporanea: il caso del collaudo non cambia."""
    import forense_gui as G
    if not fa.table_exists(con, "chat_threads"):
        return
    r = con.execute("SELECT a.id, json_extract(a.data, '$.chat_thread') FROM artifacts a JOIN chat_threads t ON t.id = json_extract(a.data, '$.chat_thread') "
                    "WHERE a.cat='messaggi' AND json_valid(a.data) ORDER BY t.n_msg DESC LIMIT 1").fetchone()
    if not r:
        return
    aid, tid = r
    with tempfile.TemporaryDirectory() as d:
        copia = Path(d) / case.root.name
        shutil.copytree(case.root, copia, ignore=shutil.ignore_patterns("cache", "export", "leapp"))
        c = fa.Case(copia)
        G.search_db(c).close()
        G.bm_add(c, {"cat": "Collaudo", "item": {"source": "art", "id": aid}})
        v = G.art_view(c, {"id": aid})
        check(tr("Preferiti: la scheda di una chat porta alla conversazione («Apri chat»)"), v.get("chat") == tid, str(v.get("chat")), interno=True)
        tl = fa.bookmarks_timeline(c)
        check(tr("Preferiti: la cronologia indica la chat con il suo periodo"), len(tl) == 1 and tl[0]["chat"] == tid and tl[0]["evento"] == tr("conversazione") and bool(tl[0]["ts"]),
              json.dumps(tl[0] if tl else None, ensure_ascii=False, default=str)[:160], interno=True)
        # (3.0.4) strumenti dell'agente: conteggi e filtri dei preferiti, ricerche salvate dall'analista
        sx = G.search_db(c)
        sx.execute("DELETE FROM hits")              # copia temporanea: le ricerche già presenti non servono
        sx.execute("DELETE FROM searches")
        sx.execute("INSERT INTO searches(sid, title, created, params, total, elapsed, note) VALUES (1, 'Parole: bonifico', '2024-01-02T10:00:00+00:00', ?, 2, 0.1, '{}')",
                   (json.dumps({"mode": "kw", "terms": "bonifico", "where": ["name", "doc"]}),))
        sx.executemany("INSERT INTO hits(sid, source, part, inode, path, name, deleted, size, mtime, wheres, terms, detail) VALUES (1,'fs',0,?,?,?,0,10,'2024-01-01T00:00:00','nome','bonifico',?)",
                       [("11", "docs/bonifico_gennaio.pdf", "bonifico_gennaio.pdf", "pagina 1"), ("12", "docs/altro.txt", "altro.txt", "riga con bonifico")])
        sx.commit()
        sx.close()
        ts = fa.make_tools(c)
        testa = lambda n, s, k: tr("Preferiti: {t} in tutto, {n} con questi filtri ({s} senza data). Per categoria: {c}.").format(t=1, n=n, s=s, c=k)
        lb = ts["list_bookmarks"]
        check(tr("agente: preferiti con conteggi per categoria e filtri (categoria, testo, periodo)"),
              testa(1, 0, "Collaudo 1") in lb() and testa(1, 0, "Collaudo 1") in lb(category="colla") and testa(0, 0, tr("nessuna")) in lb(contains="zz-assente-zz")
              and testa(0, 0, tr("nessuna")) in lb(start="2999-01-01") and testa(1, 0, "Collaudo 1") in lb(start="1990-01-01", end="2999-01-01")
              and testa(0, 0, tr("nessuna")) in lb(category="altra"), lb()[:160], interno=True)
        ss = ts.get("saved_searches")
        check(tr("agente: ricerche salvate dall'analista e loro risultati"),
              bool(ss) and '"termini": "bonifico"' in ss() and '"risultati": 2' in ss() and ss(1).count('"path"') == 2
              and ss(1, contains="gennaio").count('"path"') == 1 and tr("Ricerca {n} non trovata.").format(n=9) == ss(9), (ss() if ss else "")[:160], interno=True)
        md = fa.write_report(c).read_text(encoding="utf-8")
        check(tr("Preferiti: il report contiene cronologia e testo della chat"), tr("### Cronologia dei preferiti") in md and tr("### Chat nei Preferiti") in md, "", interno=True)
        cx = fa.db_ro(c)
        n_tot = cx.execute("SELECT COUNT(*) FROM chat_messages WHERE thread=?", (tid,)).fetchone()[0]
        giorno = (cx.execute("SELECT MIN(ts) FROM chat_messages WHERE thread=?", (tid,)).fetchone()[0] or "")[:10]
        n_giorno = cx.execute("SELECT COUNT(*) FROM chat_messages WHERE thread=? AND substr(ts,1,10)=?", (tid, giorno)).fetchone()[0]
        cx.close()
        q = {"cid": G.bm_categories(c)[0]["cid"]}
        res = G.export_selection(c, {"kind": "hits", "all": True, "query": {"kind": "hits", **q}, "chat_da": giorno, "chat_a": giorno}, lambda *_: None)
        fh = list((Path(res["path"]) / "chat").glob("chat_*.csv"))
        righe = sum(1 for x in fh[0].read_text(encoding="utf-8-sig").splitlines() if x and not x.startswith("#")) - 1 if fh else -1
        check(tr("Preferiti: esportazione della chat limitata a un periodo, nel manifest"),
              righe >= n_giorno > 0 and (n_tot == n_giorno or n_giorno <= righe < n_tot + 200) and "[chat]" in (Path(res["path"]) / "manifest.csv").read_text(encoding="utf-8-sig"),
              f"{n_giorno}/{n_tot}", interno=True)
        # (3.0.6) una sottocartella per tipo di evidenza e LEGGIMI.txt che le descrive
        ex = Path(res["path"])
        import csv as _csv
        with open(ex / "manifest.csv", encoding="utf-8-sig", newline="") as fh:
            cime = {Path(x[6]).parts[0] for x in list(_csv.reader(fh, delimiter=";"))[1:] if len(x) > 6 and x[6]}
        leggimi = (ex / tr("LEGGIMI.txt")).read_text(encoding="utf-8-sig") if (ex / tr("LEGGIMI.txt")).is_file() else ""
        check(tr("esportazione della selezione: file in sottocartelle per tipo (file, carving, estratti, chat, posta) "
                 "descritte in LEGGIMI.txt"),
              bool(cime) and cime <= {"file", "carving", "estratti", "chat", "posta"} and all(f"- {x}/ (" in leggimi for x in cime),
              f"{sorted(cime)} {leggimi[:200]}", interno=True)
        p0 = c.meta.get("evidence")
        c.meta["evidence"] = c.meta["image"] = "/percorso/di/un/altro/computer/copia.dd"
        c.save()
        sb = Path(d) / "falso.dd"
        sb.write_bytes(b"non e la copia")
        c.meta["sha256"] = {"copia.dd": "0" * 64}
        c.save()
        try:
            fa.collega_copia(c, str(sb))
            rifiutata = False
        except ValueError:
            rifiutata = True
        c.meta["sha256"] = {"copia.dd": fa.sha256_file(sb)}
        c.save()
        r2 = fa.collega_copia(c, str(sb))
        reg = (c.root / "audit_log.jsonl").read_text(encoding="utf-8")
        check(tr("Collega copia forense: rifiuta uno SHA-256 diverso, accetta quello giusto, resta nel registro"),
              rifiutata and r2.get("sha256") == "uguale" and "copia_collegata" in reg and fa.load_case(c.root).meta["evidence"] == str(sb.resolve()),
              str(p0 is not None), interno=True)


def controlli_diagnostica(check):
    """(2.21) Il log diagnostico non deve contenere percorsi, nomi tra virgolette, numeri, email; resta il dato tecnico."""
    import forense_diagnostica as fd
    with tempfile.TemporaryDirectory() as d:
        vecchio = fd.FILE
        fd.FILE = Path(d) / "diagnostica.log"
        try:
            try:
                raise ValueError("File '/Users/mario.rossi/Casi/foto al mare.jpg' di +39 333 1234567 mario@esempio.it C:\\Users\\Anna\\casa mia.E01")
            except ValueError as e:
                fd.errore("POST /api/prova", e)
            fd.errore_processo("indice", 1, ["Traceback (most recent call last):", '  File "/Users/mario.rossi/x/forense_agent.py", line 12, in run',
                                             "foto al mare.jpg", "KeyError: 'segreto'"])
            t = fd.testo("collaudo")
        finally:
            fd.FILE = vecchio
    vietati = ("mario", "rossi", "foto", "mare", "333", "1234567", "Anna", "casa mia", "segreto")
    check(tr("Log diagnostici: nessun percorso, nome o numero; restano tipo di errore e riga del programma"),
          not any(x in t for x in vietati) and "ValueError" in t and "KeyError" in t and "forense_agent.py:12" in t,
          ", ".join(x for x in vietati if x in t) or tr("nessun dato sensibile"), interno=True)


def controlli_database(check):
    """(3.0) Gestore dei database: solo letture, originale intatto, query e CSV nel registro, -wal letto dalla copia."""
    import shutil as _sh
    import sqlite3 as _sq
    import forense_database as fdb

    class Caso:
        def __init__(self, r):
            self.root, self.export_dir, self.voci = Path(r), Path(r) / "export", []

        def log(self, azione, dati):
            self.voci.append((azione, dati))

    with tempfile.TemporaryDirectory() as d:
        orig = Path(d) / "orig" / "prova.db"
        orig.parent.mkdir()
        c = _sq.connect(str(orig))
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, testo TEXT)")
        c.execute("INSERT INTO t VALUES (1,'uno')")
        c.commit()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("INSERT INTO t VALUES (2,'nel wal')")
        c.commit()
        lav = Path(d) / "lav"
        lav.mkdir()
        for suf in ("", "-wal"):
            _sh.copy(str(orig) + suf, str(lav / ("prova.db" + suf)))
        c.close()
        prima = fdb._sha(orig)
        caso = Caso(d)
        (Path(d) / "export").mkdir()

        class G:
            @staticmethod
            def file_ident(_case, _b):
                return {"source": "x", "path": "/prova.db", "name": "prova.db", "part": None, "inode": None, "id": 1}

            @staticmethod
            def unique(p):
                return p

            @staticmethod
            def safe_part(s):
                return s

            @staticmethod
            def stamp_now():
                return "prova"

        orig_copia = fdb._copia_lavoro
        tmp = Path(d) / (fdb.PREFISSO + "prova")

        def copia(_g, _c, _i):
            tmp.mkdir()
            for suf in ("", "-wal"):
                _sh.copy(lav / ("prova.db" + suf), tmp / ("prova.db" + suf))
            return tmp, tmp / "prova.db"

        fdb._copia_lavoro = copia
        try:
            a = fdb.apri(G, caso, {})
        finally:
            fdb._copia_lavoro = orig_copia
        vietate = ["INSERT INTO t VALUES (3,'x')", "UPDATE t SET testo='x'", "DELETE FROM t", "DROP TABLE t",
                   "CREATE TABLE z(a)", "ATTACH '" + str(Path(d) / "z.db") + "' AS z", "VACUUM",
                   "PRAGMA journal_mode=DELETE", "PRAGMA query_only=OFF", "SELECT load_extension('x')",
                   "SELECT 1; DROP TABLE t", "PRAGMA writable_schema=ON"]
        rifiutate = 0
        passate = []
        for q in vietate:
            try:
                fdb.query(caso, {"id": a["id"], "sql": q, "scritta": True})
                passate.append(q)
            except ValueError:
                rifiutate += 1
        r = fdb.query(caso, {"id": a["id"], "sql": "SELECT id, testo FROM t ORDER BY id", "scritta": True})
        valori = [x[1][1] for x in r["righe"]]
        check(tr("Gestore database: scritture, ATTACH, estensioni e PRAGMA di modifica rifiutati; le letture funzionano"),
              rifiutate == len(vietate) and bool(r["colonne"]), f"{rifiutate}/{len(vietate)} " + "; ".join(passate), interno=True)
        check(tr("Gestore database: righe del file -wal lette dalla copia di lavoro"),
              valori == ["uno", "nel wal"] and "prova.db-wal" in a["accanto"], ", ".join(valori), interno=True)
        e = fdb.esporta_csv(G, caso, {"id": a["id"], "sql": "SELECT * FROM t"})
        azioni = [v[0] for v in caso.voci]
        testo_csv = (Path(d) / e["path"]).read_text(encoding="utf-8-sig")
        fdb.chiudi(caso, {"id": a["id"]})
        check(tr("Gestore database: l'originale non cambia, la query e il CSV sono nel registro"),
              fdb._sha(orig) == prima and "db_apri" in azioni and "db_query" in azioni and "db_csv" in azioni
              and e["righe"] == 2 and "nel wal" in testo_csv and not tmp.exists(), ", ".join(sorted(set(azioni))), interno=True)
        tn = Path(d) / "_non_sqlite"
        tn.mkdir()
        (tn / "thumbcache_idx.db").write_bytes(b"IMMM" + bytes(60))
        fdb._copia_lavoro = lambda *_: (tn, tn / "thumbcache_idx.db")
        ns = fdb.apri(G, caso, {})
        check(tr("Gestore database: un file che non è SQLite dà un avviso con il formato, senza errore né copie rimaste"),
              ns.get("non_sqlite") is True and "thumbcache" in ns["formato"] and not tn.exists(), str(ns.get("formato")), interno=True)
        import forense_lingua as lgv
        with lgv.usa("en"):
            v_en = lgv.valore("estrazione di uno smartphone iOS 15")
        with lgv.usa("it"):
            v_it = lgv.valore("extraction of a smartphone iOS 15")
        check(tr("Lingua: i testi salvati nel caso si mostrano nella lingua dell'interfaccia, i dati restano invariati"),
              v_en == "extraction of a smartphone iOS 15" and v_it == "estrazione di uno smartphone iOS 15"
              and lgv.valore("undefined") == "undefined", f"{v_en} | {v_it}", interno=True)
        fdb._copia_lavoro = copia
        try:
            t_ok = fdb.interroga(G, caso, {}, "SELECT testo FROM t")
            t_no = fdb.interroga(G, caso, {}, "DELETE FROM t")
        finally:
            fdb._copia_lavoro = orig_copia
        check(tr("Gestore database: l'agente legge in sola lettura, le sue query sono nel registro e la copia viene chiusa"),
              "nel wal" in t_ok and "SHA-256" in t_no + t_ok and "DELETE" not in t_no and not tmp.exists()
              and sum(1 for v in caso.voci if v[0] == "db_query" and v[1].get("origine") == "agente") == 2,
              t_no[:80], interno=True)


def controlli_mappa(check):
    """(3.0) Punti della mappa da una base costruita; KML separato dalle evidenze; esportazioni nel registro."""
    import sqlite3 as _sq
    import forense_mappe as fmp

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)

        class Caso:
            root, export_dir, voci = d, d / "export", []
            meta = {"tipo_caso": "smartphone"}
            db_path = d / "caso.sqlite"

            def log(self, azione, dati):
                self.voci.append((azione, dati))

        caso = Caso()
        con = _sq.connect(str(caso.db_path))
        con.execute("CREATE TABLE meta(source TEXT, part INTEGER, inode TEXT, deleted INTEGER, path TEXT, make TEXT, model TEXT, taken TEXT, lat REAL, lon REAL, author TEXT, data TEXT)")
        con.executemany("INSERT INTO meta VALUES ('fs',1,?,0,?,'','',?,?,?,'','')", [("5", "a.jpg", "2024:01:02 10:00:00", 41.9, 12.5), ("6", "b.jpg", "x", 0, 0), ("7", "c.jpg", "", 200, 12)])
        con.execute("CREATE TABLE artifacts(id INTEGER PRIMARY KEY, cat TEXT, ts TEXT, title TEXT, detail TEXT, user TEXT, src_path TEXT, part INTEGER, inode TEXT, data TEXT, grp TEXT, sub TEXT)")
        con.execute("INSERT INTO artifacts(cat,ts,data,sub) VALUES ('leapp','2024-02-03 09:00:00',?,'Viaggi')", (json.dumps({"campi": {"Origin Latitude": "45.46", "Origin Longitude": "9.19", "Destination Latitude": "40.85", "Destination Longitude": "14.27", "Note": "x"}}),))
        con.commit()
        con.close()
        vecchia = fa.db_ro
        fa.db_ro = lambda _c: _sq.connect(str(caso.db_path))
        try:
            r = fmp.punti(caso)
            nomi = {x["nome"]: x["punti"] for x in r["categorie"]}
            check(tr("Mappa: punti da metadati e artefatti, coppie di campi, punti a 0,0 esclusi"),
                  len(r["punti"]) == 3 and r["esclusi"] == {"zero": 1, "fuori_scala": 1} and nomi.get("Viaggi (Origin)") == 1
                  and nomi.get("Viaggi (Destination)") == 1 and r["punti"][0][4] == "2024-01-02 10:00:00", str(nomi)[:90], interno=True)

            class G:
                unique = staticmethod(lambda p: p)
                stamp_now = staticmethod(lambda: "prova")

            k = d / "traccia.kml"
            k.write_text('<?xml version="1.0"?><kml xmlns="http://www.opengis.net/kml/2.2"><Placemark><name>A</name><LineString><coordinates>12,41 13,42</coordinates></LineString></Placemark></kml>', encoding="utf-8")
            liv = fmp.importa_kml(caso, str(k))
            cattivo = d / "c.kml"
            cattivo.write_text('<!DOCTYPE x [<!ENTITY a "b">]><kml/>', encoding="utf-8")
            rif = False
            try:
                fmp.importa_kml(caso, str(cattivo))
            except ValueError:
                rif = True
            e1 = fmp.esporta(G, caso, {"formato": "kml", "categorie": list(nomi)})
            e2 = fmp.esporta(G, caso, {"formato": "gpx", "categorie": ["Viaggi (Origin)"], "da": "2024-02-01"})
            az = {v[0] for v in caso.voci}
            kml = (d / "export/mappa/punti_prova.kml").read_text(encoding="utf-8")
            gpx = (d / "export/mappa/punti_prova.gpx").read_text(encoding="utf-8")
            check(tr("Mappa: KML importato come livello separato, DOCTYPE rifiutato, esportazione KML e GPX nel registro"),
                  liv["kml"][0]["elementi"] == 1 and rif and {"mappa_kml", "mappa_esporta"} <= az and kml.count("<Placemark>") == 3
                  and gpx.count("<wpt ") == 1 and len(fmp.punti(caso)["punti"]) == 3, f"{e1['message'][:24]} {e2['message'][:24]}", interno=True)
            pt = fmp.punti(caso)["punti"]
            fmp.preferito(caso, {"k": fmp.chiave(pt[0]), "on": True})
            fmp.preferito(caso, {"k": fmp.chiave(pt[1]), "on": True})
            pr = fmp.preferito(caso, {"k": fmp.chiave(pt[1]), "on": False})["preferiti"]
            G.stamp_now = staticmethod(lambda: "preferiti")        # le esportazioni sono in sola lettura: un nome nuovo
            fmp.esporta(G, caso, {"formato": "kml", "categorie": list(nomi), "solo_preferiti": True})
            falso = False
            try:
                fmp.preferito(caso, {"k": "a|999|1|2|", "on": True})
            except ValueError:
                falso = True
            kml = (d / "export/mappa/punti_preferiti.kml").read_text(encoding="utf-8")
            check(tr("Mappa: punti preferiti salvati nel caso e nel registro, esportazione dei soli preferiti, punto inesistente rifiutato"),
                  pr == [fmp.chiave(pt[0])] and fmp.punti(caso)["preferiti"] == pr and kml.count("<Placemark>") == 1 and falso
                  and sum(1 for v in caso.voci if v[0] == "mappa_preferito") == 3, str(pr)[:60], interno=True)
        finally:
            fa.db_ro = vecchia


def controlli_mappa_font(check):
    """(3.0) Scritte delle mappe: font nel programma, percorso locale, nessun indirizzo esterno nello stile."""
    d = Path(__file__).resolve().parent
    n = [len(list((d / "mappa" / "fonts" / f"Noto Sans {x}").glob("*-*.pbf"))) for x in ("Regular", "Medium", "Italic")]
    h = (d / "forense_gui.html").read_text(encoding="utf-8")
    check(tr("Mappa: font delle scritte inclusi, con licenza, e letti in locale"),
          n == [256, 256, 256] and (d / "mappa" / "fonts" / "OFL.txt").is_file() and 'glyphs: "/mappa/fonts/{fontstack}/{range}.pbf"' in h, str(n), interno=True)


def controlli_mappe_rete(check):
    """(3.0) Estrazione da un archivio PMTiles costruito, servito in locale; blocco della rete con un caso aperto."""
    import gzip
    import http.server
    import struct
    import threading
    import forense_gui as G
    import forense_mappe_scarica as fms

    ids_ok = [fms.zxy_id(0, 0, 0), fms.zxy_id(1, 0, 0), fms.zxy_id(1, 0, 1), fms.zxy_id(1, 1, 1), fms.zxy_id(1, 1, 0)] == [0, 1, 2, 3, 4]
    tess = {fms.zxy_id(2, x, y): bytes([x, y]) * 50 for x in range(4) for y in range(4)}
    tess[0] = b"zero"
    corpo, voci = b"", []
    for t in sorted(tess):
        voci.append((t, 1, len(corpo), len(tess[t])))
        corpo += tess[t]
    rad = fms._dir_scrivi(voci)
    meta = gzip.compress(b"{}", mtime=0)
    fonte = (b"PMTiles\x03" + struct.pack("<QQQQQQQQQQQ", 127, len(rad), 127 + len(rad), len(meta), 0, 0, 127 + len(rad) + len(meta), len(corpo), len(voci), len(voci), len(voci))
             + bytes([1, 2, 2, 1, 0, 2]) + struct.pack("<iiii", 0, 0, 0, 0) + bytes([0]) + struct.pack("<ii", 0, 0) + rad + meta + corpo)
    guasto = [False]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            a, b = self.headers["Range"].split("=")[1].split("-")
            a, b = int(a), min(int(b), len(fonte) - 1)
            if guasto[0] and a >= 127 + len(rad) + len(meta):
                self.send_error(500)
                return
            self.send_response(206)
            self.send_header("Content-Length", str(b - a + 1))
            self.end_headers()
            self.wfile.write(fonte[a:b + 1])

        def log_message(self, *_a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    vecchia = fms.BASE
    fms.BASE = f"http://127.0.0.1:{srv.server_port}/"
    with tempfile.TemporaryDirectory() as d:
        dest = Path(d) / "m.pmtiles"
        try:
            info = fms.scarica("Prova", [[-170, 1, -1, 80]], 2, "x", dest, lambda _p: None)     # quadrante nord-ovest
            b = dest.read_bytes()
            ro, rl = struct.unpack("<QQ", b[8:24])
            do = struct.unpack("<Q", b[56:64])[0]
            lette = {}
            for t, r, o, ln in fms._dir_leggi(gzip.decompress(b[ro:ro + rl])):
                for k in range(r):
                    lette[t + k] = b[do + o:do + o + ln]
            attese = {t: tess[t] for t in fms.tessere([[-170, 1, -1, 80]], 2) if t in tess}
            guasto[0] = True
            dest2 = Path(d) / "n.pmtiles"
            caduta = False
            attese_get = fms._get
            fms._get = lambda u, i=None, f=None, tentativi=1, esatto=True: attese_get(u, i, f, 1, esatto)
            try:
                fms.scarica("Prova", [[-170, 1, -1, 80]], 2, "x", dest2, lambda _p: None)
            except OSError:
                caduta = True
            finally:
                fms._get = attese_get
            nessuno = not dest2.exists() and not Path(str(dest2) + ".parziale").exists()
        finally:
            fms.BASE = vecchia
            srv.shutdown()
    check(tr("Mappe: estrazione uguale alla sorgente, numeri Hilbert corretti, nessun file a metà se la rete cade"),
          ids_ok and lette == attese and len(attese) >= 3 and caduta and nessuno and bool(info["sha256"]), f"{len(lette)}/{len(attese)}", interno=True)
    caso, prep = G.SES.case, G.PREP.running
    try:
        G.SES.case = object()
        a = False
        try:
            G.senza_caso()
        except ValueError:
            a = True
        G.SES.case = None
        G.senza_caso()
        passa = True
    finally:
        G.SES.case = caso
    check(tr("Rete: con un caso aperto o in preparazione mappe e modelli non si scaricano"), a and passa, f"{a} {passa}", interno=True)


def controlli_aggiornamenti(check):
    """(3.0.1) Avviso di nuove versioni con un finto GitHub locale: versione nuova (anche di sicurezza), uguale, in prova,
    bozza, risposta guasta o troppo grande, rete assente; collegamenti solo verso github.com; scelta «mai»; nessuna
    richiesta con un caso aperto. Le impostazioni vanno in un file temporaneo, mai in quelle dell'analista."""
    import http.server
    import threading
    import forense_aggiornamenti as fag
    import forense_gui as G

    risposte, richieste = {}, []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            richieste.append(self.path)
            corpo = risposte.get("corpo", b"")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

        def log_message(self, *_a):
            pass

    def rel(tag, **x):
        return json.dumps({"tag_name": tag, "draft": False, "prerelease": False, "published_at": "2026-12-01T10:00:00Z",
                           "html_url": f"https://github.com/{fag.REPO}/releases/tag/{tag}", "body": "Novità", **x}).encode()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url0, env0, imp0 = fag.URL, os.environ.get("REPERTIA_AGGIORNAMENTI_URL"), fa.SETTINGS_PATH
    caso, tmp = G.SES.case, Path(tempfile.mkdtemp())
    fag.URL = os.environ["REPERTIA_AGGIORNAMENTI_URL"] = f"http://127.0.0.1:{srv.server_port}/latest"
    fa.SETTINGS_PATH = tmp / "impostazioni.json"
    G.SES.case = None
    esiti = {}
    try:
        cur = fag.versione(fa.APP_VERSION)
        piu = "v%d.%d.%d" % (cur[0], cur[1], cur[2] + 1)
        prove = {"nuova": rel(piu, body="[sicurezza] corregge <script>x</script>", html_url="https://evil.example/x",
                              assets=[{"name": "SHA256SUMS.txt", "browser_download_url": "http://127.0.0.1:9/s"}]),
                 "uguale": rel("v" + fa.APP_VERSION), "vecchia": rel("v1.0.0"), "prova": rel(piu, prerelease=True),
                 "bozza": rel(piu, draft=True), "guasta": b"{non json", "tag": rel("ultima"),
                 "grande": b"{" + b" " * (fag.MAX_JSON + 10) + b"}"}
        for k, corpo in prove.items():
            risposte["corpo"] = corpo
            esiti[k] = fag.controlla(fa.APP_VERSION)
        n = esiti["nuova"]
        ok_nuova = (n["esito"] == "nuova" and n["sicurezza"] and n["url"] == fag.PAGINA and "sha256" not in n
                    and n["note"].startswith("[sicurezza]"))
        ok_altre = (esiti["uguale"]["esito"] == esiti["vecchia"]["esito"] == "aggiornato"
                    and all(esiti[k]["esito"] == "errore" for k in ("prova", "bozza", "guasta", "tag", "grande")))
        check(tr("Aggiornamenti: versione nuova riconosciuta (anche di sicurezza), uguale o vecchia no, scartate prove, bozze e "
                 "risposte guaste; collegamenti solo verso github.com"), ok_nuova and ok_altre,
              ", ".join(f"{k}={v['esito']}" for k, v in esiti.items()), interno=True)
        adesso = dt.datetime.now(dt.timezone.utc)
        ieri = (adesso - dt.timedelta(hours=25)).isoformat()
        ora = (adesso - dt.timedelta(hours=1)).isoformat()
        tempi = (not fag.da_controllare_all_avvio({"modo": "mano"}) and fag.da_controllare_all_avvio({"modo": "avvio"})
                 and fag.da_controllare_all_avvio({"modo": "avvio", "ultimo": {"controllato_il": ieri}})
                 and not fag.da_controllare_all_avvio({"modo": "avvio", "ultimo": {"controllato_il": ora}})
                 and fag.da_mostrare({"modo": "mano", "ultimo": n})
                 and not fag.da_mostrare({"modo": "mano", "ultimo": n, "saltata": n["versione"]})
                 and not fag.da_mostrare({"modo": "mai", "ultimo": n})
                 and not fag.da_mostrare({"modo": "mano", "ultimo": n, "rimanda_fino": (adesso + dt.timedelta(hours=3)).isoformat()}))
        check(tr("Aggiornamenti: controllo automatico al massimo una volta al giorno; avviso nascosto se saltato, rimandato o con «Mai»"),
              tempi, str(tempi), interno=True)
        # (dopo la 3.0.2) dopo l'aggiornamento: l'esito salvato «c'è la versione X» con X ormai installata non fa più comparire l'avviso
        vecchio = {**n, "versione": fa.APP_VERSION, "attuale": "1.0.0", "pacchetto": "x", "sha256": "0" * 64}
        dopo = fag.stato({"aggiornamenti": {"modo": "mano", "ultimo": vecchio}}, fa.APP_VERSION)
        ancora = fag.stato({"aggiornamenti": {"modo": "mano", "ultimo": n}}, fa.APP_VERSION)
        ok_dopo = (not fag.da_mostrare(dopo) and dopo["ultimo"]["esito"] == "aggiornato" and dopo["ultimo"]["attuale"] == fa.APP_VERSION
                   and "sha256" not in dopo["ultimo"] and fag.da_mostrare(ancora) and ancora["ultimo"]["esito"] == "nuova"
                   and fag.da_controllare_all_avvio({"modo": "avvio", "ultimo": {"controllato_il": ora, "attuale": "1.0.0"}},
                                                    versione_app=fa.APP_VERSION)
                   and not fag.da_controllare_all_avvio({"modo": "avvio", "ultimo": {"controllato_il": ora, "attuale": fa.APP_VERSION}},
                                                        versione_app=fa.APP_VERSION))
        check(tr("Aggiornamenti: dopo l'aggiornamento l'avviso della versione ormai installata non compare più"), ok_dopo,
              str(dopo["ultimo"].get("esito")), interno=True)
        risposte["corpo"] = prove["nuova"]
        G.aggiornamenti_post({"azione": "modo", "modo": "avvio"})
        st1 = G.aggiornamenti_post({"azione": "controlla", "auto": True})
        prima = len(richieste)
        st2 = G.aggiornamenti_post({"azione": "controlla", "auto": True})          # stesso giorno: nessuna richiesta
        G.aggiornamenti_post({"azione": "modo", "modo": "mai"})
        mai = False
        try:
            G.aggiornamenti_post({"azione": "controlla"})
        except ValueError:
            mai = True
        G.aggiornamenti_post({"azione": "modo", "modo": "mano"})
        G.SES.case = object()
        bloccato = False
        try:
            G.aggiornamenti_post({"azione": "controlla"})
        except ValueError:
            bloccato = True
        G.SES.case = None
        salvate = json.loads(fa.SETTINGS_PATH.read_text()).get("aggiornamenti", {})
        ok_srv = (st1["mostra"] and st1["ultimo"]["esito"] == "nuova" and len(richieste) == prima and st2["mostra"]
                  and mai and bloccato and len(richieste) == prima and salvate.get("modo") == "mano")
        check(tr("Aggiornamenti: scelta salvata, nessuna richiesta con «Mai» o con un caso aperto"), ok_srv,
              tr("{n} richieste, «Mai» rifiutato: {m}, caso aperto rifiutato: {c}").format(n=len(richieste), m=mai, c=bloccato), interno=True)
        srv.shutdown()
        e = fag.controlla(fa.APP_VERSION)
        check(tr("Aggiornamenti: senza rete un messaggio, nessun errore"), e["esito"] == "errore" and bool(e.get("motivo")),
              e.get("motivo", ""), interno=True)
    finally:
        fag.URL, fa.SETTINGS_PATH, G.SES.case = url0, imp0, caso
        if env0 is None:
            os.environ.pop("REPERTIA_AGGIORNAMENTI_URL", None)
        else:
            os.environ["REPERTIA_AGGIORNAMENTI_URL"] = env0
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_droni(check):
    """(3.0) Lettori dei voli su testi costruiti: valori veri, file estranei ignorati, ordine incerto segnalato."""
    import forense_droni as fdr
    srt = ("1\n00:00:00,000 --> 00:00:00,033\n2024-05-01 12:00:00.100\n[latitude: 41.890210] [longitude: 12.492310] [rel_alt: 10.0 abs_alt: 60.5]\n\n"
           "2\n00:00:00,033 --> 00:00:00,066\n2024-05-01 12:00:01.100\n[latitude: 41.890310] [longitude: 12.492410] [rel_alt: 11.0 abs_alt: 61.5]\n")
    a = fdr.leggi_srt(srt)
    b = fdr.leggi_srt("1\n00:00:00,000 --> 00:00:01,000\nGPS(41.89,12.49,60)\n")
    incerto = fdr.INCERTI[0]
    c1, f1 = fdr.leggi_csv("latitude,longitude,altitude(m),datetime(utc)\n45.4642,9.19,120,2024-06-01 10:00:00\n0,0,1,x\n")
    c2, f2 = fdr.leggi_csv("datetime(utc),latitude,longitude,altitude(feet),height_above_takeoff(feet)\n2024-06-01 10:00:00,45.4,9.1,100,10\n")
    no, _f = fdr.leggi_csv("nome,citta\nanna,roma\n")
    v = fdr._volo("x", "p", "srt", "RepertIA", a)
    check(tr("Droni: SRT e CSV letti con i valori giusti, CSV estranei ignorati, DJI tramite ALEAPP se presente"),
          a == [[12.49231, 41.89021, 60.5, "2024-05-01 12:00:00"], [12.49241, 41.89031, 61.5, "2024-05-01 12:00:01"]]
          and b == [[12.49, 41.89, 60.0, ""]] and incerto and c1 == [[9.19, 45.4642, 120.0, "2024-06-01 10:00:00"]]
          and f1 == "csv" and f2 == "csv_airdata" and c2[0][2] == 30.48 and no is None and v["lunghezza_m"] == 14 and v["quota_max"] == 61.5,
          f"{a[:1]} {c1[:1]}"[:90], interno=True)
    # (3.0) registri binari costruiti secondo i formati pubblici: valori veri, tipo di record ignoto, versione ignota, file estranei
    testa = b"SN1".ljust(18, b"\0") + b"BAT".ljust(32, b"\0") + b"Roma".ljust(64, b"\0") + bytes([3]) + struct.pack("<fIfI", 1000.0, 60, 50.0, 0) + struct.pack("<Qi", 1700000000000, 60) + struct.pack("<ffHHH", 41.5, 12.5, 0, 0, 2) + b"f\0"
    rec = b"".join(bytes([0]) + struct.pack("<Ifff", 1000 * i, 41.5 + i / 1000, 12.5, 10.0).ljust(268, b"\0") for i in range(3))
    au = fdr.leggi_binario("autel_x", b"AUTEL_FR" + struct.pack("<IH", 3, len(testa)) + testa + rec)
    au_rotto = fdr.leggi_autel(b"AUTEL_FR" + struct.pack("<IH", 3, len(testa)) + testa + rec + b"\x63")
    au_ign = fdr.leggi_binario("autel_y", b"AUTEL_FR" + struct.pack("<IH", 9, 0) + bytes(200))

    def mav1(msg, pay, extra):
        c = bytes([len(pay), 0, 1, 1, msg]) + pay
        return struct.pack(">Q", 1700000000000000) + b"\xfe" + c + struct.pack("<H", fdr._x25(c, extra))
    gpi = struct.pack("<Iiiii", 0, 419000000, 125000000, 50000, 0).ljust(28, b"\0")
    tl = fdr.leggi_binario("a.tlog", mav1(33, gpi, 104) + mav1(33, gpi, 1))     # il secondo ha il CRC sbagliato
    fmt = b"\xa3\x95\x80\x80\x59FMT\0BBnNZ".ljust(25, b"\0") + b"Type,Length,Name,Format,Columns".ljust(64, b"\0")
    fg = b"\xa3\x95\x80\x82\x1aGPS\0BLLe".ljust(25, b"\0") + b"Status,Lat,Lng,Alt".ljust(64, b"\0")
    df = fdr.leggi_binario("1.BIN", fmt + fg + b"\xa3\x95\x82" + bytes([3]) + struct.pack("<iii", 419000000, 125000000, 5000) + bytes(10))
    ul = b"ULog\x01\x12\x35\x01" + bytes(8)
    def um(t, c):
        return struct.pack("<HB", len(c), ord(t)) + c
    ul += um("F", b"vehicle_gps_position:uint64_t timestamp;uint64_t time_utc_usec;int32_t lat;int32_t lon;int32_t alt;uint8_t fix_type;") + um("A", b"\0" + struct.pack("<H", 1) + b"vehicle_gps_position")
    ul += um("D", struct.pack("<HQQiiiB", 1, 1, 1700000000000000, 419000000, 125000000, 5000, 3)) + um("D", struct.pack("<HQQiiiB", 1, 2, 0, 419000000, 125000000, 5000, 0))
    ug = fdr.leggi_binario("a.ulg", ul)
    check(tr("Droni: registri Autel, ULog, tlog e DataFlash letti con i valori giusti; CRC errato, assenza di fix e versione ignota non danno punti"),
          [au["punti"][0][:3], len(au["punti"]), au["punti"][0][3], au["riepilogo"]["Location"]] == [[12.5, 41.5, 10.0], 3, "2023-11-14 22:13:20", "Roma"]
          and au_rotto[3] and len(au_rotto[0]) == 3 and au_ign["stato"] == "versione_ignota" and not au_ign["punti"]
          and tl["punti"] == [[12.5, 41.9, 50.0, "2023-11-14 22:13:20"]] and df["punti"] == [[12.5, 41.9, 50.0, ""]]
          and ug["punti"] == [[12.5, 41.9, 5.0, "2023-11-14 22:13:20"]] and fdr.leggi_binario("x.bin", b"MZ" + bytes(99)) is None,
          f"{au['punti'][:1]} {tl['punti']} {df['punti']} {ug['punti']}"[:120], interno=True)


def controlli_sorgente_logica(check):
    """(3.0.2) Sorgente logica: zip, tar.gz, 7z, RAR 4, RAR 5 e AD1 preparati come casi; contenuto, date (UTC) e loro
    fonte uguali a quelli noti; hash registrati nell'AD1 verificati; GPX come livelli della mappa; chat WhatsApp lette da
    una consegna con e senza la struttura del telefono; 7z, rar e AD1 rifiutati come estrazioni di telefoni."""
    import base64
    import contextlib
    import io
    import tarfile
    import types
    import forense_estesa as fx
    import forense_mobile as fm
    import forense_mobile_gui as fmg
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_logica_"))

    def prepara(img, no_hash=True, logica=True, chat=False):
        a = types.SimpleNamespace(case=str(tmp / "casi" / img.name), image=str(img), no_hash=no_hash, no_indice=True,
                                  hash_file=False, chat=chat, leapp=False, drone=False, logica=logica,
                                  decomprimi=img.name.endswith(".tar.gz"), info=None, lingua=None, fuso="Europe/Rome",
                                  keychain=None, sysdiagnose=None, wa_backup=False, trascrizione=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fm.cmd_prepara(a)
        case = fa.Case(a.case)
        m = fm.mx(case)
        rows = {r[0]: r[1:] for r in m.execute("SELECT path, id, mtime, datesrc FROM mobile_files WHERE isdir=0")}
        m.close()
        return case, rows

    def leggi(case, rows, path):
        r = rows.get(path)
        return (b"".join(fm.stream(case, fm.part_key(0), r[0])), r[1], r[2]) if r else (None, None, None)

    try:
        src = tmp / "src" / "docs"
        (src / "sotto").mkdir(parents=True)
        (src / "contratto.txt").write_bytes(b"contratto Rossi 2024\n")
        (src / "sotto" / "nota.txt").write_bytes(b"nota segreta\n")
        for p in (src / "contratto.txt", src / "sotto" / "nota.txt"):
            os.utime(p, (1704205800, 1704205800))                      # 2024-01-02 14:30:00 UTC
        arch = {}
        z = arch["zip"] = tmp / "prova.zip"
        with zipfile.ZipFile(z, "w") as zf:                             # solo data DOS: ora locale (15:30 a Roma)
            for rel in ("docs/contratto.txt", "docs/sotto/nota.txt"):
                zf.writestr(zipfile.ZipInfo(rel, (2024, 1, 2, 15, 30, 0)), (tmp / "src" / rel).read_bytes())
            zf.writestr("posizioni/giro.gpx", GPX_PROVA)
        with tarfile.open(tmp / "prova.tar.gz", "w:gz") as tf:
            tf.add(src, arcname="docs")
        arch["tar.gz"] = tmp / "prova.tar.gz"
        exe = fx.seven_zip()
        if exe:
            subprocess.run([exe, "a", "-bso0", "-bsp0", str(tmp / "prova.7z"), str(src)], capture_output=True, timeout=120,
                           stdin=subprocess.DEVNULL)
            arch["7z"] = tmp / "prova.7z"
        esiti, attesi, lv = [], [], None
        for fmt, f in arch.items():
            case, rows = prepara(f)
            if fmt == "zip":
                import forense_mappe as fmp
                lv = [(k.get("nome"), k.get("elementi"), k.get("dalla_sorgente"), k.get("percorso")) for k in fmp.livelli(case)["kml"]]
            esiti.append((fmt, leggi(case, rows, "docs/contratto.txt"), leggi(case, rows, "docs/sotto/nota.txt")[0]))
            attesi.append((fmt, (b"contratto Rossi 2024\n", "2024-01-02T14:30:00",
                                 {"zip": "dos", "tar.gz": "utc", "7z": "archivio"}[fmt]), b"nota segreta\n"))
        check(tr("Sorgente logica: zip, tar.gz e 7z con lo stesso contenuto e la stessa data UTC (zip DOS convertito col fuso)"),
              bool(exe) and esiti == attesi, str(esiti if esiti != attesi else len(esiti))[:160] if exe else tr("7-Zip non trovato"),
              interno=True)
        import forense_mappe as fmp
        import forense_mobile_chat as fmc
        g = fmp._gpx(GPX_PROVA.encode())
        try:
            fmp._gpx(b'<!DOCTYPE x [<!ENTITY a "b">]><gpx/>')
            dtd = False
        except ValueError:
            dtd = True
        geo = [(f["geometry"]["type"], f["geometry"]["coordinates"]) for f in g["features"]]
        check(tr("Sorgente logica: KML/GPX contenuti diventano livelli della mappa (punti e tracce giusti, DOCTYPE rifiutato)"),
              lv == [("giro.gpx", 2, True, "posizioni/giro.gpx")] and dtd and
              geo == [("Point", [12.4964, 41.9028]), ("LineString", [[12.49, 41.9], [12.5, 41.91], [12.51, 41.92]])],
              f"{lv} {geo}"[:160], interno=True)
        import sqlite3
        mm = sqlite3.connect(":memory:")
        fm.ensure_schema(mm)
        for i, pth in enumerate(("consegna/WhatsApp/msgstore.db", "consegna/WhatsApp/wa.db", "iphone/sms.db", "note/appunti.db"), 1):
            mm.execute(fm.INSERT_MF, (i, 7, pth, 0, 1, 0, None, None, None, None, "utc", "zip", 0, 1, 0, None))
        sì, no = fmc.trova_db(mm, 7, logica=True)[0], fmc.trova_db(mm, 7)[0]
        check(tr("Sorgente logica: database di telefoni riconosciuti dal nome anche fuori dalla struttura del telefono"),
              sorted(sì) == ["imessage", "wa_contacts_android", "whatsapp_android"] and not no, f"{sorted(sì)} {sorted(no)}",
              interno=True)
        # chat lette davvero da una consegna senza la struttura del telefono (e, a confronto, con la struttura)
        wadb = tmp / "wadb"
        wadb.mkdir()
        db = sqlite3.connect(str(wadb / "msgstore.db"))
        db.executescript("""
            CREATE TABLE jid(_id INTEGER PRIMARY KEY, user TEXT, server TEXT, raw_string TEXT);
            CREATE TABLE chat(_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
            CREATE TABLE message(_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, key_id TEXT,
                sender_jid_row_id INTEGER, status INTEGER, timestamp INTEGER, received_timestamp INTEGER,
                message_type INTEGER, text_data TEXT, starred INTEGER);
            INSERT INTO jid VALUES (1, '390000000009', 's.whatsapp.net', '390000000009@s.whatsapp.net');
            INSERT INTO chat VALUES (1, 1, NULL);
            INSERT INTO message VALUES (1, 1, 0, 'L1', NULL, 0, 1704205800000, 1704205801000, 0, 'ciao dalla consegna', 0);
            INSERT INTO message VALUES (2, 1, 1, 'L2', NULL, 13, 1704205860000, 1704205861000, 0, 'ricevuto', 0);""")
        db.commit()
        db.close()
        db = sqlite3.connect(str(wadb / "wa.db"))
        db.executescript("""CREATE TABLE wa_contacts(_id INTEGER PRIMARY KEY, jid TEXT, display_name TEXT, wa_name TEXT, number TEXT);
            INSERT INTO wa_contacts VALUES (1, '390000000009@s.whatsapp.net', 'Anna Verdi', 'Anna', '+39 000 000 0009');""")
        db.commit()
        db.close()
        chat_esiti = []
        for nome, cart in (("consegna_wa.zip", "consegna/WhatsApp_Database"),
                           ("struttura_wa.zip", "data/data/com.whatsapp/databases")):
            with zipfile.ZipFile(tmp / nome, "w") as zf:
                for f in ("msgstore.db", "wa.db"):
                    zf.write(wadb / f, f"{cart}/{f}")
            cw, _rw = prepara(tmp / nome, chat=True)
            tel = cw.meta.get("logica_telefono") or {}
            cc = sqlite3.connect(str(cw.root / "caso.sqlite"))
            try:
                thr = cc.execute("SELECT app, title, n_msg, src_path FROM chat_threads").fetchall()
                txt = [r[0] for r in cc.execute("SELECT text FROM chat_messages ORDER BY ts")]
            finally:
                cc.close()
            chat_esiti.append((tel.get("piattaforma"), sorted(tel.get("database") or {}), tel.get("struttura_telefono"),
                               thr, txt))
        att = [("android", ["wa_contacts_android", "whatsapp_android"], s,
                [("whatsapp", "Anna Verdi", 2, f"{c}/msgstore.db")], ["ciao dalla consegna", "ricevuto"])
               for s, c in ((False, "consegna/WhatsApp_Database"), (True, "data/data/com.whatsapp/databases"))]
        check(tr("Sorgente logica: chat WhatsApp e rubrica lette da una consegna anche senza la struttura del telefono "
                 "(piattaforma riconosciuta, struttura dichiarata)"), chat_esiti == att, str(chat_esiti)[:160], interno=True)
        (tmp / "r4.rar").write_bytes(base64.b64decode("".join(LOGICA_RAR4)))
        (tmp / "r5.rar").write_bytes(base64.b64decode("".join(LOGICA_RAR5)))
        c4, r4 = prepara(tmp / "r4.rar")
        c5, r5 = prepara(tmp / "r5.rar")
        a4, a5 = leggi(c4, r4, "testdir/test.txt"), leggi(c5, r5, "helloworld.txt")
        check(tr("Sorgente logica: RAR 4 (date in ora locale, convertite e dichiarate) e RAR 5 (UTC) letti con contenuto e date giusti"),
              a4 == (b"test text document\r\n", "2011-06-26T12:59:07", "locale") and
              a5 == (b"hello libarchive test suite!\n", "2018-09-26T04:43:42", "archivio"), f"{a4} {a5}"[:160], interno=True)
        (tmp / "prova.ad1").write_bytes(base64.b64decode("".join(LOGICA_AD1)))
        try:
            import dissect.evidence.ad1  # noqa: F401
            ok_ad1 = True
        except ImportError:
            ok_ad1 = False
        if ok_ad1:
            ca, ra = prepara(tmp / "prova.ad1", no_hash=False)
            v = ca.meta.get("verifica_ad1") or {}
            d1 = leggi(ca, ra, "E:/AD1_test/doc1.txt")
            got = (d1, len(ra), v.get("controllati"), v.get("uguali"), len(v.get("diversi") or []))
            check(tr("Sorgente logica: AD1 letto (contenuto e data registrata) e hash MD5/SHA-1 di FTK verificati su tutti i file"),
                  got == ((b"Inhoud document 1", "2017-03-31T18:02:49", "ad1"), 2, 2, 2, 0), str(got)[:160], interno=True)
        else:
            check(tr("Sorgente logica: AD1 letto (contenuto e data registrata) e hash MD5/SHA-1 di FTK verificati su tutti i file"),
                  False, tr("componente dissect.evidence non incluso"), interno=True)
        import lzma
        cd = []
        for nome, dati in (("cd_udf.iso", LOGICA_UDF), ("cd_iso.iso", LOGICA_ISO)):
            (tmp / nome).write_bytes(lzma.decompress(base64.b64decode("".join(dati))))
            if exe:
                cc, rc = prepara(tmp / nome)
                cd.append((fm.cd_dvd(tmp / nome), leggi(cc, rc, "prezzi.txt"), leggi(cc, rc, "cartella/nota.txt")[0]))
        check(tr("Sorgente logica: immagini di CD/DVD in UDF (non letto da Sleuth Kit) e ISO 9660 estratte con 7-Zip, "
                 "con contenuto e date UTC giusti"),
              bool(exe) and cd == [(t, (b"prezzi\n", "2024-03-15T09:30:00", "disco"), b"progetto segreto\n") for t in ("udf", "iso9660")],
              str(cd)[:160] if exe else tr("7-Zip non trovato"), interno=True)
        rif = []
        for f in [tmp / "r5.rar", tmp / "prova.ad1", tmp / "cd_udf.iso"] + ([arch["7z"]] if "7z" in arch else []):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    fm.cmd_prepara(types.SimpleNamespace(case=str(tmp / "tel" / f.name), image=str(f), logica=False,
                                                         lingua=None))
                rif.append(False)
            except SystemExit:
                rif.append(not fmg.check(str(f))["ok"] and fmg.check(str(f), logica=True)["ok"])
        check(tr("Sorgente logica: 7z, rar, AD1 e immagini di CD/DVD rifiutati come estrazioni di telefoni, accettati come sorgente logica"),
              rif and all(rif), str(rif), interno=True)
    except Exception as e:
        check(tr("Sorgente logica: preparazione dei casi di prova"), False, f"{type(e).__name__}: {e}"[:160], interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_chat_esportate(check):
    """(3.0.6) Chat esportate da WhatsApp («Esporta chat»), con esportazioni inventate (nomi e testi finti): formati
    iPhone (italiano, inglese USA) e Android (italiano, inglese USA a 12 ore); messaggi, allegati, chi ha esportato,
    gruppo; orari senza fuso o adeguati al fuso dell'analisi (ore doppie e inesistenti del cambio dell'ora, mezzanotte
    a 12 ore, giorno/mese e mese/giorno); lettura automatica nella sorgente logica, zip dentro il caso, esportazione
    aggiunta da fuori del caso con l'impronta ricontrollata; categoria «chat_esportate»; rinvio dalla scheda Smartphone."""
    import contextlib
    import io
    import sqlite3
    import types
    import forense_mobile as fm
    import forense_mobile_chat as fmc
    import forense_mobile_gui as fmg
    import forense_mobile_waexport as fwe
    L, S = "‎", " "                    # segno di direzione di WhatsApp; spazio stretto prima di AM/PM
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_waexp_"))
    foto = {n: b"\xff\xd8\xff\xe0" + n.encode() + b"\xff\xd9" for n in
            ("00000005-PHOTO-2026-03-13-10-02-00.jpg", "IMG-20260713-WA0001.jpg", "IMG-20260313-WA0002.jpg")}
    # iPhone, italiano, chat a due: chi ha esportato dalla riga «Hai eliminato questo messaggio»
    e1 = "\n".join([
        f"[13/03/26, 09:59:30] Anna Verdi: {L}I messaggi e le chiamate sono crittografati end-to-end. Solo le persone "
        "in questa chat possono leggerli, ascoltarli o condividerli.",
        "[13/03/26, 10:00:44] Anna Verdi: Ciao Marco, ci vediamo domani?",
        "[13/03/26, 10:01:05] Marco Neri: Sì, alle 9", "porto io i documenti",
        f"{L}[13/03/26, 10:02:00] Marco Neri: {L}<allegato: 00000005-PHOTO-2026-03-13-10-02-00.jpg>",
        f"{L}[13/03/26, 10:03:00] Anna Verdi: {L}immagine omessa",
        f"[13/03/26, 10:04:00] Marco Neri: {L}Hai eliminato questo messaggio.",
        f"[13/03/26, 10:05:00] Anna Verdi: A domani {L}<Questo messaggio è stato modificato>",
        f"{L}[13/03/26, 10:06:00] Marco Neri: Posizione: https://maps.google.com/?q=41.9028,12.4964",
        f"{L}[13/03/26, 10:07:00] Anna Verdi: {L}Chiamata. 2 min"]) + "\n"
    # Android, italiano, chat a due: chi ha esportato dal nome del file (l'altro interlocutore); avviso del 2024
    e2 = "\n".join([
        "16/01/24, 10:00 - I messaggi e le chiamate sono crittografati end-to-end. Nessuno al di fuori di questa chat, "
        "nemmeno WhatsApp, può leggerli o ascoltarli. Tocca per saperne di più.",
        "13/07/26, 10:00 - Anna Verdi: Buongiorno",
        "13/07/26, 10:01 - Marco Neri: IMG-20260713-WA0001.jpg (file allegato)",
        "13/07/26, 10:02 - Marco Neri: <Media omessi>",
        "13/07/26, 10:03 - Anna Verdi: Questo messaggio è stato eliminato",
        "13/07/26, 10:04 - Anna Verdi:"]) + "\n"
    # Android, inglese USA a 12 ore, gruppo: mese/giorno, 12:30 AM = 00:30 (a Roma il giorno prima in UTC)
    e3_righe = [
        f'3/13/26, 9:00{S}AM - Marco Neri created group "Gruppo Prova"',
        f"3/13/26, 9:01{S}AM - Marco Neri added Anna Verdi and Luca Bianchi",
        f"3/13/26, 2:05{S}PM - Luca Bianchi: Hello everyone",
        f"3/13/26, 2:06{S}PM - Anna Verdi: IMG-20260313-WA0002.jpg (file attached)", "holiday photo",
        f"3/13/26, 2:07{S}PM - Marco Neri: You deleted this message",
        f"3/13/26, 12:30{S}AM - Luca Bianchi: late"]
    e3 = "\n".join(e3_righe) + "\n"
    try:
        # ---------------------------------------------------------------- orari (nessuna conversione senza fuso)
        o = lambda c, tz, ordine="gma": fwe.orario(c, ordine, tz)
        c1 = ("19", "11", "26", "08", "00", "44", None)
        got = [o(c1, None), o(c1, "Europe/Rome")[0], o(c1, "UTC")[0], o(c1, "America/New_York")[0],
               o(("29", "03", "26", "02", "30", None, None), "Europe/Rome"),
               o(("25", "10", "26", "02", "30", None, None), "Europe/Rome"),
               o(("3", "13", "26", "12", "30", None, "A"), None, "mga")[1], o(("3", "13", "26", "12", "30", None, "P"), None, "mga")[1],
               o(("2026", "03", "13", "10", "00", None, None), None, "agm")[1]]
        att = [("2026-11-19T08:00:44 locale", "2026-11-19T08:00:44", None), "2026-11-19T07:00:44", "2026-11-19T08:00:44",
               "2026-11-19T13:00:44", ("2026-03-29T01:30:00", "2026-03-29T02:30:00", "inesistente"),
               ("2026-10-25T00:30:00", "2026-10-25T02:30:00", "doppia"),
               "2026-03-13T00:30:00", "2026-03-13T12:30:00", "2026-03-13T10:00:00"]
        check(tr("Chat esportate da WhatsApp: ora del telefono senza fuso lasciata com'è; adeguata a Europe/Rome, UTC e "
                 "New York; ore inesistenti e doppie del cambio dell'ora segnate; 12 AM/PM e ordine della data giusti"),
              got == att, str([(g, a) for g, a in zip(got, att) if g != a])[:300], interno=True)
        # ---------------------------------------------------------------- lettura dei testi
        a1, a2, a3 = fwe.analizza(e1, None, "Anna Verdi"), fwe.analizza(e2, None, "Anna Verdi"), fwe.analizza(e3, None, "Gruppo Prova")
        us = fwe.analizza(f"[3/13/26, 2:05:09{S}PM] Anna Verdi: hello\n{L}[3/13/26, 2:06:00{S}PM] Marco Neri: {L}image omitted\n",
                          None, "Anna Verdi")
        amb = fwe.analizza("[01/02/26, 10:00:00] Anna Verdi: ciao\n[03/02/26, 11:00:00] Marco Neri: ok\n", None, None)
        senza_io = fwe.analizza("\n".join(r for r in e3_righe if "deleted" not in r) + "\n", None, "Gruppo Prova")
        k = lambda a: [m["kind"] for m in a["messaggi"]]
        got = [(a["formato"], a["ordine"], a["ordine_dedotto"], a["io"], a["gruppo"], sorted(a["mittenti"]), k(a))
               for a in (a1, a2, a3)]
        got += [(us["ordine"], us["messaggi"][0]["locale"], us["messaggi"][1]["kind"], us["messaggi"][1]["tipo"]),
                (amb["ordine"], amb["ordine_dedotto"]), (senza_io["io"], senza_io["gruppo"]),
                (a1["messaggi"][2]["text"], a1["messaggi"][6]["text"], a1["messaggi"][6]["modificato"],
                 a1["messaggi"][7]["lat"], a1["messaggi"][7]["lon"], a1["messaggi"][8]["durata_s"], a3["messaggi"][3]["text"])]
        att = [("ios", "gma", True, "Marco Neri", False, ["Anna Verdi", "Marco Neri"],
                ["sistema", "testo", "testo", "allegato", "allegato", "eliminato", "testo", "posizione", "chiamata"]),
               ("android", "gma", True, "Marco Neri", False, ["Anna Verdi", "Marco Neri"],
                ["sistema", "testo", "allegato", "allegato", "eliminato", "non gestito"]),
               ("android", "mga", True, "Marco Neri", True, ["Anna Verdi", "Luca Bianchi", "Marco Neri"],
                ["sistema", "sistema", "testo", "allegato", "eliminato", "testo"]),
               ("mga", "2026-03-13T14:05:09", "allegato", tr("immagine")), ("gma", False), (None, True),
               ("Sì, alle 9\nporto io i documenti", "A domani", True, 41.9028, 12.4964, 120, "holiday photo")]
        check(tr("Chat esportate da WhatsApp: formati iPhone e Android in italiano e inglese letti (messaggi, allegati, "
                 "posizione, chiamata, modificati, eliminati, avvisi, gruppo, chi ha esportato)"),
              got == att, str([(g, a) for g, a in zip(got, att) if g != a])[:300], interno=True)

        # ---------------------------------------------------------------- caso: sorgente logica con due esportazioni
        dentro = tmp / "zip_interno.zip"
        with zipfile.ZipFile(dentro, "w") as zf:
            zf.writestr("Chat WhatsApp con Anna Verdi.txt", e2)
            zf.writestr("IMG-20260713-WA0001.jpg", foto["IMG-20260713-WA0001.jpg"])
        consegna = tmp / "consegna.zip"
        with zipfile.ZipFile(consegna, "w") as zf:
            zf.writestr("WhatsApp Chat - Anna Verdi/_chat.txt", e1)
            zf.writestr("WhatsApp Chat - Anna Verdi/00000005-PHOTO-2026-03-13-10-02-00.jpg",
                        foto["00000005-PHOTO-2026-03-13-10-02-00.jpg"])
            zf.write(dentro, "Chat WhatsApp con Anna Verdi.zip")
        fuori = tmp / "pendrive" / "WhatsApp Chat with Gruppo Prova"
        fuori.mkdir(parents=True)
        (fuori / "WhatsApp Chat with Gruppo Prova.txt").write_text(e3, encoding="utf-8")
        (fuori / "IMG-20260313-WA0002.jpg").write_bytes(foto["IMG-20260313-WA0002.jpg"])
        a = types.SimpleNamespace(case=str(tmp / "casi" / "consegna"), image=str(consegna), no_hash=True, no_indice=True,
                                  hash_file=False, chat=True, leapp=False, drone=False, logica=True, decomprimi=False,
                                  info=None, lingua=None, fuso="Europe/Rome", keychain=None, sysdiagnose=None,
                                  wa_backup=False, trascrizione=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fm.cmd_prepara(a)
        case = fa.Case(a.case)

        def stato():
            con = sqlite3.connect(str(case.db_path))
            try:
                th = con.execute("SELECT id, title, local, participants, is_group, n_msg, first_ts, last_ts FROM chat_threads "
                                 "WHERE app=? ORDER BY first_ts", (fwe.APP,)).fetchall()
                out = []
                for t in th:
                    ms = con.execute("SELECT direction, ts, extra FROM chat_messages WHERE thread=? ORDER BY src_row", (t[0],)).fetchall()
                    al = con.execute("SELECT a.name, a.metodo, a.lat IS NOT NULL, a.inode FROM chat_attachments a JOIN chat_messages m "
                                     "ON m.id = a.msg WHERE m.thread=? ORDER BY a.id", (t[0],)).fetchall()
                    cats = sorted({r[0] for r in con.execute("SELECT cat FROM artifacts WHERE json_extract(data, '$.chat_thread')=?",
                                                             (t[0],))})
                    det = " ".join(r[0] or "" for r in con.execute("SELECT detail FROM artifacts WHERE json_extract(data, "
                                                                   "'$.chat_thread')=?", (t[0],)))
                    estr = [(r[0] == fa.sha256_file(case.root / r[1]), (case.root / r[1]).read_bytes()) for i in al if i[1] == "estratto"
                            for r in con.execute("SELECT sha256, relpath FROM xitems WHERE id=?", (int(i[3]),))]
                    out.append({"t": (t[1], t[2], json.loads(t[3] or "[]"), t[4], t[5], t[6], t[7]),
                                "versi": [m[0] for m in ms], "ts": [m[1] for m in ms],
                                "extra": [json.loads(m[2] or "{}") for m in ms],
                                "allegati": [i[:3] for i in al], "cat": cats, "det": det, "estratti": estr})
                return out
            finally:
                con.close()

        # lettura automatica alla preparazione: solo il testo non in zip, orari dell'ora del telefono, domanda in sospeso
        ch = case.meta.get("chat") or {}
        s0 = stato()
        got = ([x["t"] for x in s0], s0[0]["versi"] if s0 else None, s0[0]["allegati"] if s0 else None,
               ch.get("esportazioni_da_decidere"), any("Chat WhatsApp con Anna Verdi.zip" in v for v in ch.get("avvisi") or []),
               (case.meta.get("logica_telefono") or {}).get("esportazioni_whatsapp"))
        att = ([("Anna Verdi", "Marco Neri", ["Anna Verdi"], 0, 9, "2026-03-13T10:00:44 locale", "2026-03-13T10:07:00 locale")],
               ["sys", "in", "out", "out", "in", "out", "in", "out", "in"],
               [("00000005-PHOTO-2026-03-13-10-02-00.jpg", "percorso", 0), (tr("immagine"), None, 0), (tr("posizione"), None, 1)],
               True, True, 1)
        check(tr("Chat esportate da WhatsApp: lette alla preparazione della sorgente logica con l'ora del telefono senza fuso "
                 "(chi ha esportato come «questo dispositivo», allegato trovato, zip interno segnalato, domanda sugli orari in sospeso)"),
              got == att, str(got)[:300], interno=True)

        # analisi aggiuntiva: zip nel caso ed esportazione da fuori del caso, orari adeguati al fuso dell'analisi
        voce = fwe.registra_esterna(case, str(fuori), None)
        case = fa.Case(a.case)

        def scelte_da(case):
            out = []
            for c in fmg.waexport_cerca(case, {}, anteprime=False)["trovate"]:
                out.append({**({k: c[k] for k in ("sha256", "nome", "origine", "byte", "ts") if k in c}), "tipo": c["tipo"],
                            "part": c["part"], "inode": c["inode"], "path": c["path"], "cancellato": c.get("cancellato"), "io": None})
            return out

        def rifai(tz):
            c = fa.Case(a.case)
            con = sqlite3.connect(str(c.db_path))
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    return c, fmc.run_esportazioni(c, con, scelte_da(c), tz)
            finally:
                con.close()

        anteprime = sorted((x.get("tipo"), x.get("formato"), x.get("io"), x.get("gruppo"), x.get("messaggi"))
                           for x in fmg.waexport_cerca(case, {}, anteprime=True)["trovate"])
        case, out = rifai("Europe/Rome")
        s1 = stato()
        got = (anteprime, [x["t"] for x in s1], [x["versi"] for x in s1], [x["allegati"] for x in s1],
               [x["estratti"] for x in s1], [x["cat"] for x in s1], out.get("esportazioni_da_decidere"),
               s1[1]["extra"][1] if len(s1) > 1 else None, "2024-01-16 09:00:00 UTC" in (s1[2]["det"] if len(s1) > 2 else ""),
               voce.get("sha256") == fa.sha256_file(fuori / "WhatsApp Chat with Gruppo Prova.txt"))
        att = (sorted([("testo", "ios", "Marco Neri", False, 9), ("zip", "android", "Marco Neri", False, 6),
                       ("esterna", "android", "Marco Neri", True, 6)]),
               [("Gruppo Prova", "Marco Neri", ["Anna Verdi", "Luca Bianchi"], 1, 6, "2026-03-12T23:30:00", "2026-03-13T13:07:00"),
                ("Anna Verdi", "Marco Neri", ["Anna Verdi"], 0, 9, "2026-03-13T09:00:44", "2026-03-13T09:07:00"),
                ("Anna Verdi", "Marco Neri", ["Anna Verdi"], 0, 6, "2026-07-13T08:00:00", "2026-07-13T08:04:00")],
               [["sys", "sys", "in", "in", "out", "in"], ["sys", "in", "out", "out", "in", "out", "in", "out", "in"],
                ["sys", "in", "out", "out", "in", "in"]],
               [[("IMG-20260313-WA0002.jpg", "estratto", 0)],
                [("00000005-PHOTO-2026-03-13-10-02-00.jpg", "percorso", 0), (tr("immagine"), None, 0), (tr("posizione"), None, 1)],
                [("IMG-20260713-WA0001.jpg", "estratto", 0), (tr("media"), None, 0)]],
               [[(True, foto["IMG-20260313-WA0002.jpg"])], [], [(True, foto["IMG-20260713-WA0001.jpg"])]],
               [["chat_esportate"]] * 3, False,
               {"tipo": None, "riga": 2, "ora_locale": "2026-03-13T10:00:44", "fuso": "Europe/Rome",
                "esportazione": "_chat.txt"}, True, True)
        if got[7]:
            got[7].pop("tipo", None)
            att[7].pop("tipo", None)
        check(tr("Chat esportate da WhatsApp: analisi aggiuntiva con zip nel caso ed esportazione da fuori del caso, orari "
                 "adeguati a Europe/Rome (ora legale e solare, mezzanotte nel giorno prima in UTC), periodo senza l'avviso "
                 "di WhatsApp, allegati copiati con impronta, categoria «chat esportate»"),
              got == att, str([(i, g, t) for i, (g, t) in enumerate(zip(got, att)) if g != t])[:400], interno=True)

        # «Lascia l'ora del telefono senza fuso»; poi l'esportazione esterna cambiata non si legge più
        case, out = rifai(None)
        s2 = stato()
        (fuori / "WhatsApp Chat with Gruppo Prova.txt").write_text(e3 + f"3/13/26, 3:00{S}PM - Anna Verdi: aggiunta\n",
                                                                   encoding="utf-8")
        case, out3 = rifai("Europe/Rome")
        s3 = stato()
        got = ([x["t"][5] for x in s2], [("fuso" in e) for x in s2 for e in x["extra"]].count(True), len(s3),
               any(fuori.name in v and "SHA-256" in v for v in out3.get("avvisi") or []))
        att = (["2026-03-13T00:30:00 locale", "2026-03-13T10:00:44 locale", "2026-07-13T10:00:00 locale"], 0, 2, True)
        check(tr("Chat esportate da WhatsApp: senza adeguamento gli orari restano l'ora del telefono senza fuso; "
                 "un'esportazione esterna cambiata dopo la registrazione (SHA-256 diverso) non viene letta"),
              got == att, str(got)[:300], interno=True)

        # scheda Smartphone: un'esportazione si apre come sorgente logica
        diretta = tmp / "WhatsApp Chat - Anna Verdi.zip"
        with zipfile.ZipFile(diretta, "w") as zf:
            zf.writestr("_chat.txt", e1)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fm.cmd_prepara(types.SimpleNamespace(case=str(tmp / "tel" / "x"), image=str(diretta), logica=False, lingua=None))
            rinvio = False
        except SystemExit:
            rinvio = True
        check(tr("Chat esportate da WhatsApp: uno zip di «Esporta chat» aperto come smartphone viene rinviato alla sorgente logica"),
              fwe.e_esportazione(diretta) and not fwe.e_esportazione(consegna) and rinvio, f"{rinvio}", interno=True)
    except Exception as e:
        import traceback
        check(tr("Chat esportate da WhatsApp: preparazione delle prove"), False,
              f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}", interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_posta_eml(check):
    """(3.0.6) Una mail come file .eml, con mail inventate: EML, EMLX e mbox (anche due messaggi con le stesse
    intestazioni) danno i byte originali; PST/OST (con e senza intestazioni di trasporto) e MSG una ricostruzione
    dichiarata, con le intestazioni originali riga per riga, testo, HTML, allegati con i byte identici e le avvertenze
    (allegato non estratto); il .msg originale accanto; «Esporta file» della tabella Posta con il manifest."""
    import contextlib
    import email.policy
    import mailbox
    import sqlite3
    import types
    import forense_estesa as fe
    import forense_gui as G
    import forense_mobile as fm
    import forense_posta_eml as fpe
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_eml_"))
    pdf = b"%PDF-1.4\n% allegato di prova\n%%EOF\n"
    eml = (b"From: Anna Verdi <anna.verdi@esempio.it>\r\nTo: Marco Neri <marco.neri@esempio.it>\r\n"
           b"Subject: =?utf-8?q?Contratto_firmato_=E2=80=93_versione_2?=\r\nDate: Tue, 02 Jan 2024 15:30:00 +0100\r\n"
           b"Message-ID: <prova-1@esempio.it>\r\nMIME-Version: 1.0\r\n"
           b"Content-Type: multipart/mixed; boundary=\"XYZ\"\r\n\r\n--XYZ\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
           b"In allegato il contratto.\r\n--XYZ\r\nContent-Type: application/pdf; name=\"contratto.pdf\"\r\n"
           b"Content-Disposition: attachment; filename=\"contratto.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
           + __import__("base64").encodebytes(pdf).replace(b"\n", b"\r\n") + b"--XYZ--\r\n")
    voce = lambda corpo: ("From: Luca Bianchi <luca@esempio.it>\nTo: Anna Verdi <anna.verdi@esempio.it>\n"
                          "Subject: Promemoria\nDate: Wed, 03 Jan 2024 09:00:00 +0000\n\n" + corpo + "\n")
    mbox_txt = ("From luca@esempio.it Wed Jan  3 09:00:00 2024\n" + voce("primo messaggio uguale")
                + "\nFrom luca@esempio.it Wed Jan  3 09:00:00 2024\n" + voce("secondo messaggio uguale")
                + "\nFrom anna@esempio.it Thu Jan  4 10:00:00 2024\nFrom: Anna Verdi <anna.verdi@esempio.it>\n"
                  "Subject: Risposta\nDate: Thu, 04 Jan 2024 10:00:00 +0000\n\nterzo\n")
    apple = b"From: Marco Neri <marco.neri@esempio.it>\nSubject: Da Apple Mail\nDate: Fri, 05 Jan 2024 08:00:00 +0000\n\nciao\n"
    emlx = str(len(apple)).encode() + b"\n" + apple + b'<?xml version="1.0"?><plist version="1.0"><dict/></plist>\n'
    try:
        z = tmp / "posta.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("Posta/contratto.eml", eml)
            zf.writestr("Posta/casella.mbox", mbox_txt)
            zf.writestr("Posta/apple.emlx", emlx)
        a = types.SimpleNamespace(case=str(tmp / "caso"), image=str(z), no_hash=True, no_indice=True, hash_file=False,
                                  chat=False, leapp=False, drone=False, logica=True, decomprimi=False, info=None, lingua=None,
                                  fuso="UTC", keychain=None, sysdiagnose=None, wa_backup=False, trascrizione=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fm.cmd_prepara(a)
            case = fa.Case(a.case)
            con = sqlite3.connect(str(case.db_path))
            fe.ensure_schema(con)
            fe.run_archivi(case, con)
            con.commit()
        (tmp / "casella.mbox").write_bytes(mbox_txt.encode("utf-8"))      # senza CRLF di Windows, come nello zip
        box = mailbox.mbox(str(tmp / "casella.mbox"), create=False)
        attesi_mbox = [box.get_bytes(k) for k in box.iterkeys()]
        box.close()
        righe = con.execute("SELECT id, fmt, subject FROM mail ORDER BY id").fetchall()
        got = sorted((f, fpe.mail_eml(case, con, i)["originale"], fpe.mail_eml(case, con, i)["dati"]) for i, f, _s in righe)
        att = sorted([("EML", True, eml), ("EMLX", True, apple)] + [("mbox", True, x) for x in attesi_mbox])
        check(tr("posta in .eml: EML, EMLX e mbox esportati con i byte originali (anche due messaggi con le stesse intestazioni)"),
              got == att, str([(g[0], g[1], len(g[2])) for g in got])[:300], interno=True)

        # PST/OST e MSG: righe come le scrive forense_posta.add_message, con un allegato estratto e uno no
        trasporto = ("Received: from mx.esempio.it (mx.esempio.it [192.0.2.1])\r\n\tby posta.esempio.it with ESMTPS;\r\n"
                     "\tTue, 02 Jan 2024 14:31:00 +0000\r\nFrom: Anna Verdi <anna.verdi@esempio.it>\r\n"
                     "To: Marco Neri <marco.neri@esempio.it>\r\nSubject: Offerta riservata\r\n"
                     "Date: Tue, 02 Jan 2024 15:30:00 +0100\r\nMessage-ID: <pst-1@esempio.it>\r\nMIME-Version: 1.0\r\n"
                     "Content-Type: multipart/alternative; boundary=\"vecchio\"\r\n")
        nuova = lambda fmt, hdr, xid=None: con.execute(
            "INSERT INTO mail(part, inode, src_path, xid, fmt, folder, sender, recipients, cc, subject, date, body, html, "
            "n_att, headers) VALUES (0, '1', 'Outlook/archivio.pst', ?, ?, 'Posta in arrivo', 'Anna Verdi <anna.verdi@esempio.it>', "
            "'Marco Neri <marco.neri@esempio.it>', '', 'Offerta riservata – àèì', '2024-01-02T14:30:00', 'Testo della mail.', "
            "'<p>Testo della <b>mail</b>.</p>', 2, ?)", (xid, fmt, hdr)).lastrowid
        m1, m2 = nuova("PST/OST", trasporto), nuova("PST/OST", "")
        (tmp / "offerta.pdf").write_bytes(pdf)
        x1 = fe.new_xitem(con, kind="allegato", part=0, inode="1", mail=m1, inner="offerta.pdf", path="p", name="offerta.pdf")
        rel = fe.store_extracted(case, tmp / "offerta.pdf", "posta", x1, "offerta.pdf")
        con.execute("UPDATE xitems SET relpath=? WHERE id=?", (rel, x1))
        fe.new_xitem(con, kind="allegato", part=0, inode="1", mail=m1, inner="video.mp4", path="p", name="video.mp4",
                     note="non estratto (troppo grande)")
        (tmp / "messaggio.msg").write_bytes(b"\xd0\xcf\x11\xe0 msg di prova")
        xm = fe.new_xitem(con, kind="archivio", part=0, inode="1", inner="messaggio.msg", path="p", name="messaggio.msg")
        con.execute("UPDATE xitems SET relpath=? WHERE id=?", (fe.store_extracted(case, tmp / "messaggio.msg", "archivi", xm,
                                                                                  "messaggio.msg"), xm))
        m3 = nuova("MSG", "", xm)
        con.commit()
        r1, r2, r3 = (fpe.mail_eml(case, con, i) for i in (m1, m2, m3))
        e1 = email.message_from_bytes(r1["dati"], policy=email.policy.default)
        e2 = email.message_from_bytes(r2["dati"], policy=email.policy.default)
        pezzi = {p.get_content_type(): p for p in e1.walk()}
        allegati = {p.get_filename(): p.get_payload(decode=True) for p in e1.iter_attachments()}
        got = (r1["originale"], r1["dati"].startswith(trasporto.split("MIME-Version")[0].encode()),
               len(e1.get_all("Content-Type") or []), e1.get_content_type(), e1.get_all("MIME-Version"),
               "PST/OST" in str(e1["X-RepertIA-Ricostruzione"]), str(e1["Subject"]), "text/html" in pezzi,
               (pezzi.get("text/plain") or e1).get_content().strip() if "text/plain" in pezzi else None, allegati,
               any("video.mp4" in n for n in r1["note"]), any("PST/OST" in n for n in r1["note"]),
               str(e2["From"]), str(e2["Subject"]), str(e2["Date"]), any("intestazioni di trasporto" in n or "transport" in n
                                                                         for n in r2["note"]),
               r3["altri"][0][1] if r3["altri"] else None)
        att = (False, True, 1, "multipart/mixed", ["1.0"], True, "Offerta riservata", True, "Testo della mail.",
               {"offerta.pdf": pdf}, True, True, "Anna Verdi <anna.verdi@esempio.it>", "Offerta riservata – àèì",
               "Tue, 02 Jan 2024 14:30:00 +0000", True, b"\xd0\xcf\x11\xe0 msg di prova")
        check(tr("posta in .eml: PST/OST e MSG ricostruiti e dichiarati (intestazioni originali riga per riga, testo, HTML, "
                 "allegato con i byte identici, allegato non estratto segnalato, .msg originale accanto)"),
              got == att, str([(i, g, t2) for i, (g, t2) in enumerate(zip(got, att)) if g != t2])[:400], interno=True)
        con.close()

        # «Esporta file» della tabella Posta: un .eml per mail (due file per il MSG), manifest con le impronte
        with contextlib.redirect_stdout(io.StringIO()):
            r = G.export_selection(case, {"kind": "mail", "all": True, "query": {"kind": "mail"}}, lambda s: None)
        out = case.root / r["rel"]
        import csv as _csv
        with open(out / "manifest.csv", encoding="utf-8-sig") as fh:
            man = list(_csv.reader(fh, delimiter=";"))[1:]
        ok_sha = all(fa.sha256_file(out / x[6]) == x[5] for x in man)
        nomi = sorted(Path(x[6]).suffix for x in man)
        log = [json.loads(x) for x in open(case.root / "audit_log.jsonl", encoding="utf-8")]
        n_log = sum(1 for x in log if x.get("event") == "mail_esportata")
        got = (r["files"], nomi.count(".eml"), nomi.count(".msg"), nomi.count(".txt"), ok_sha, n_log >= 8)
        check(tr("posta in .eml: «Esporta file» della tabella Posta scrive un .eml per mail (e il .msg originale) con SHA-256 "
                 "nel manifest e nel registro"), got == (10, 8, 1, 1, True, True), str(got), interno=True)
        # (3.0.6) il nome dice che cosa è originale; intestazioni originali accanto, citate nel .eml; LEGGIMI per cartella
        s = fpe.suffissi()
        fx = {Path(x[6]).name: out / x[6] for x in man}
        orig = [n for n in fx if n.endswith(f"_{s['originale']}.eml")]
        ricos = [n for n in fx if n.endswith(f"_{s['ricostruita']}.eml")]
        txt = [n for n in fx if n.endswith(f"_{s['intestazioni']}.txt")]
        msg = [n for n in fx if n.endswith(f"_{s['originale']}.msg")]
        base_txt = txt[0][:-len(f"_{s['intestazioni']}.txt")] if txt else "?"
        e_txt = email.message_from_bytes(fx[f"{base_txt}_{s['ricostruita']}.eml"].read_bytes(), policy=email.policy.default) \
            if f"{base_txt}_{s['ricostruita']}.eml" in fx else None
        dich = str(e_txt["X-RepertIA-Ricostruzione"]) if e_txt else ""
        leggimi = out / tr("LEGGIMI.txt")
        testo_l = leggimi.read_text(encoding="utf-8-sig") if leggimi.is_file() else ""
        cima = sorted(x.name for x in out.iterdir())
        got = (len(orig), len(ricos), len(txt), len(msg), fx[txt[0]].read_bytes() == trasporto.encode() if txt else None,
               txt[0] in dich and fa.sha256_file(fx[txt[0]]) in dich if txt else None,
               all(Path(x[6]).parts[0] == "posta" for x in man), cima == sorted(["posta", "manifest.csv", leggimi.name]),
               "manifest.csv" in testo_l and f"- posta/ ({tr('{n} file').format(n=10)})" in testo_l
               and f"_{s['intestazioni']}.txt" in testo_l)
        check(tr("posta in .eml: nomi con ORIGINALE o RICOSTRUITA, intestazioni originali in un file accanto (byte come nel "
                 "file, citato con SHA-256 nel .eml), tutto in posta/ con LEGGIMI"),
              got == (5, 3, 1, 1, True, True, True, True, True), str(got) + " " + str(cima), interno=True)
        # esportata di nuovo: i file della stessa mail restano insieme con lo stesso numero
        con2 = sqlite3.connect(str(case.db_path))
        try:
            r2 = fpe.esporta(case, con2, m1, out / "posta")
        finally:
            con2.close()
        n2 = sorted(x["file"].name for x in r2["file"])
        check(tr("posta in .eml: la stessa mail esportata di nuovo ha tutti i suoi file con lo stesso nuovo nome iniziale"),
              len(n2) == 2 and n2[0].startswith(base_txt + "_2_") and n2[1].startswith(base_txt + "_2_"), str(n2), interno=True)
    except Exception as e:
        import traceback
        check(tr("posta in .eml: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}",
              interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_posta_destinatari(check):
    """(3.0.6) Mittente e destinatari dei PST/OST come sono nel file, con messaggi finti fatti come li dà libpff: tabella
    dei destinatari (un record set per destinatario, tipo A/Cc/Ccn), «Visualizza A/Cc/Ccn» quando la tabella manca,
    indirizzo del mittente (SMTP o il nome X.500 di Exchange) senza intestazioni di trasporto, intestazioni che restano
    la prima fonte quando ci sono; colonna Ccn aggiunta ai casi vecchi; il .eml ricostruito con Da, A, Cc e Ccn."""
    import datetime as _dt
    import email.policy
    import sqlite3
    import types
    import forense_estesa as fe
    import forense_posta_eml as fpe

    class Voce:
        def __init__(self, tipo, v):
            self.entry_type, self.v = tipo, v

        def get_data_as_string(self):
            if not isinstance(self.v, str):
                raise IOError("non è un testo")
            return self.v

        def get_data_as_integer(self):
            if not isinstance(self.v, int):
                raise IOError("non è un numero")
            return self.v

    class Rs:
        def __init__(self, d):
            self.voci = [Voce(k, v) for k, v in d.items()]
            self.number_of_entries = len(self.voci)

        def get_entry(self, i):
            return self.voci[i]

    class Elenco:                    # destinatari: record set (libpff attuale) o elementi (versioni precedenti)
        def __init__(self, righe, come_elementi=False):
            self.rs = [] if come_elementi else [Rs(r) for r in righe]
            self.el = [types.SimpleNamespace(number_of_record_sets=1, get_record_set=lambda i, r=r: Rs(r))
                       for r in righe] if come_elementi else []
            self.number_of_record_sets, self.number_of_sub_items = len(self.rs), len(self.el)

        def get_record_set(self, i):
            return self.rs[i]

        def get_sub_item(self, i):
            return self.el[i]

    def msg(oggetto, nome, props, dest, intest="", come_elementi=False):
        rs = [Rs(props)]
        return types.SimpleNamespace(
            subject=oggetto, sender_name=nome, transport_headers=intest, number_of_record_sets=1,
            get_record_set=lambda i: rs[i], recipients=None if dest is None else Elenco(dest, come_elementi),
            client_submit_time=_dt.datetime(2008, 7, 20, 1, 28, 47), delivery_time=None, creation_time=None,
            plain_text_body=b"testo", html_body=None, rtf_body=None, number_of_attachments=0)

    x500 = "/o=ExchangeLabs/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=25fb3fee-iaman"
    messaggi = [
        msg("inviata con tabella", "Jean", {0x0C1F: "jean@m57.biz", 0x0E04: "AlisonM57"},
            [{0x0C15: 1, 0x3001: "AlisonM57", 0x3003: "alison@m57.biz"},
             {0x0C15: 1, 0x3001: "alison@m57.biz", 0x3003: "tuckgorge@gmail.com"},   # come in M57-Jean: il nome inganna
             {0x0C15: 2, 0x3001: "Bob", 0x3003: "/o=Org/cn=bob", 0x39FE: "bob@esempio.it"},
             {0x0C15: 3, 0x3001: "Capo", 0x3003: "/o=Org/cn=Recipients/cn=capo"}]),
        msg("inviata senza tabella", "iaman", {0x0C1F: x500, 0x5D01: "iaman@nist.gov", 0x0E04: "Alison; Bob",
                                               0x0E03: "Carla", 0x0E02: "Dario"}, None),
        msg("ricevuta", "Marco", {0x0C1F: "marco@esempio.it"},
            [{0x0C15: 1, 0x3001: "altro", 0x3003: "altro@esempio.it"}, {0x0C15: 3, 0x3001: "io", 0x3003: "io@esempio.it"}],
            intest="From: Marco Neri <marco@esempio.it>\r\nTo: Anna <anna@esempio.it>\r\nCc: Luca <luca@esempio.it>\r\n"
                   "Subject: ricevuta\r\n"),
        msg("libpff vecchio", "spy", {0x0C1F: x500}, [{0x0C15: 1, 0x3001: "iaman", 0x39FE: "iaman@nist.gov"}],
            come_elementi=True)]
    cartella = types.SimpleNamespace(name="Sent Items", number_of_sub_folders=0, number_of_sub_messages=len(messaggi),
                                     get_sub_message=lambda i: messaggi[i])
    radice = types.SimpleNamespace(name="", number_of_sub_folders=1, get_sub_folder=lambda i: cartella,
                                   number_of_sub_messages=0)
    finto = types.ModuleType("pypff")
    finto.file = lambda: types.SimpleNamespace(open=lambda p: None, close=lambda: None, get_root_folder=lambda: radice)
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_dest_"))
    prima = sys.modules.get("pypff")
    try:
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE mail(id INTEGER PRIMARY KEY, part INTEGER, inode TEXT, src_path TEXT, xid INTEGER, fmt TEXT, "
                    "folder TEXT, sender TEXT, recipients TEXT, cc TEXT, subject TEXT, date TEXT, body TEXT, html TEXT, "
                    "n_att INTEGER, headers TEXT)")          # tabella come nei casi letti prima della 3.0.6
        vecchio = fe.mail_bcc(con)
        fe.ensure_schema(con)
        case = types.SimpleNamespace(root=tmp)
        ctx = fe.Ctx(case, con, "Archivi e posta")
        sys.modules["pypff"] = finto
        n = fe.process_pst(ctx, tmp / "finto.pst", "Outlook/finto.pst", (0, "5", "Outlook/finto.pst"), 0, None)
        ctx.close()
        got = {r[0]: r[1:] for r in con.execute("SELECT subject, sender, recipients, cc, bcc FROM mail")}
        att = {"inviata con tabella": ("Jean <jean@m57.biz>", 'AlisonM57 <alison@m57.biz>, "alison@m57.biz" <tuckgorge@gmail.com>',
                                       "Bob <bob@esempio.it>",
                                       "Capo </o=Org/cn=Recipients/cn=capo>"),
               "inviata senza tabella": ("iaman <iaman@nist.gov>", "Alison; Bob", "Carla", "Dario"),
               "ricevuta": ("Marco Neri <marco@esempio.it>", "Anna <anna@esempio.it>", "Luca <luca@esempio.it>",
                            "io <io@esempio.it>"),
               "libpff vecchio": (f"spy <{x500}>", "iaman <iaman@nist.gov>", "", None)}
        check(tr("posta PST/OST: mittente e destinatari come nel file (tabella dei destinatari con A, Cc e Ccn, «Visualizza "
                 "A/Cc/Ccn» senza tabella, indirizzo del mittente anche X.500, intestazioni prima fonte)"),
              (vecchio, n, got) == ("NULL", 4, att),
              str((vecchio, n, [(k, v, att.get(k)) for k, v in got.items() if v != att.get(k)]))[:400], interno=True)
        testo = con.execute("SELECT body FROM doc_text WHERE source='posta' AND body LIKE '%inviata con tabella%'").fetchone()
        mid = con.execute("SELECT id FROM mail WHERE subject='inviata con tabella'").fetchone()[0]
        e = email.message_from_bytes(fpe.mail_eml(case, con, mid)["dati"], policy=email.policy.default)
        mid2 = con.execute("SELECT id FROM mail WHERE subject='inviata senza tabella'").fetchone()[0]
        dati2 = fpe.mail_eml(case, con, mid2)["dati"]
        e2 = email.message_from_bytes(dati2, policy=email.policy.default)
        # «Visualizza A» ha solo nomi separati da «;»: nel .eml si scrive com'è (il «;» lo leggerebbe come un gruppo)
        # un nome che è un indirizzo va tra virgolette, se no i programmi di posta leggono quello come indirizzo
        got = (str(e["From"]), [(a.display_name, a.addr_spec) for a in e["To"].addresses], str(e["Cc"]),
               "Capo" in str(e["Bcc"]), b"\r\nTo: Alison; Bob\r\n" in dati2, str(e2["Bcc"]),
               bool(testo and "Ccn: Capo" in testo[0]))
        att = ("Jean <jean@m57.biz>", [("AlisonM57", "alison@m57.biz"), ("alison@m57.biz", "tuckgorge@gmail.com")],
               "Bob <bob@esempio.it>", True, True, "Dario", True)
        check(tr("posta PST/OST: il .eml ricostruito e il testo cercabile riportano Da, A, Cc e Ccn letti dal file"),
              got == att, str([(i, g, t2) for i, (g, t2) in enumerate(zip(got, att)) if g != t2])[:400], interno=True)
        con.close()
    except Exception as e:
        import traceback
        check(tr("posta PST/OST: preparazione delle prove su mittente e destinatari"), False,
              f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}", interno=True)
    finally:
        if prima is not None:
            sys.modules["pypff"] = prima
        else:
            sys.modules.pop("pypff", None)
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_posta_intestazioni(check):
    """(3.0.6) Intestazioni di trasporto originali di una mail PST/OST: nel caso si salvano fino a 20.000 caratteri; se
    troncate si rileggono dal PST (pypff finto: messaggio della stessa cartella che comincia con quelle salvate; due
    candidati diversi = nessuna scelta, resta l'avvertenza); per MSG l'avvertenza rimanda al .msg originale."""
    import email.policy
    import sqlite3
    import types
    import forense_estesa as fe
    import forense_posta_eml as fpe
    lunghe = "".join(f"Received: from relay{i}.esempio.it by mx.esempio.it; Tue, 02 Jan 2024 14:31:00 +0000\r\n"
                     for i in range(400)) + "Subject: lunga\r\nMessage-ID: <lunga@esempio.it>\r\n"
    simile = lunghe[:fpe.INTEST_MAX] + "X-Diverso: si\r\n"
    def pff(intestazioni):
        mm = [types.SimpleNamespace(transport_headers=h) for h in intestazioni]
        cart = types.SimpleNamespace(name="Posta in arrivo", number_of_sub_folders=0, number_of_sub_messages=len(mm),
                                     get_sub_message=lambda i: mm[i])
        altra = types.SimpleNamespace(name="Altro", number_of_sub_folders=0, number_of_sub_messages=1,
                                      get_sub_message=lambda i: types.SimpleNamespace(transport_headers=simile))
        top = types.SimpleNamespace(name="Top of Personal Folders", number_of_sub_folders=2,
                                    get_sub_folder=lambda i: (cart, altra)[i], number_of_sub_messages=0)
        radice = types.SimpleNamespace(name="", number_of_sub_folders=1, get_sub_folder=lambda i: top,
                                       number_of_sub_messages=0)
        finto = types.ModuleType("pypff")
        finto.file = lambda: types.SimpleNamespace(open=lambda p: None, close=lambda: None, get_root_folder=lambda: radice)
        return finto
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_intest_"))
    prima, contenitore = sys.modules.get("pypff"), fpe._contenitore
    try:
        m = {"headers": lunghe[:fpe.INTEST_MAX], "folder": "Posta in arrivo"}
        sys.modules["pypff"] = pff(["From: altro\r\n", lunghe])
        unica = fpe._pst_intestazioni(tmp / "finto.pst", m)
        sys.modules["pypff"] = pff([lunghe, simile])
        doppia = fpe._pst_intestazioni(tmp / "finto.pst", m)
        # mail completa nel caso: export con il .txt delle intestazioni intere e il .eml che lo cita
        con = sqlite3.connect(":memory:")
        fe.ensure_schema(con)
        mid = con.execute("INSERT INTO mail(part, inode, src_path, fmt, folder, sender, recipients, cc, subject, date, body, "
                          "n_att, headers) VALUES (0, '9', 'Outlook/archivio.pst', 'PST/OST', 'Posta in arrivo', 'a <a@esempio.it>', "
                          "'b <b@esempio.it>', '', 'lunga', '2024-01-02T14:31:00', 'testo', 0, ?)",
                          (lunghe[:fpe.INTEST_MAX],)).lastrowid
        mid_msg = con.execute("INSERT INTO mail(part, inode, src_path, fmt, folder, sender, recipients, cc, subject, date, body, "
                              "n_att, headers) VALUES (0, '9', 'Posta/m.msg', 'MSG', '', 'a <a@esempio.it>', 'b <b@esempio.it>', "
                              "'', 'lunga msg', '2024-01-02T14:31:00', 'testo', 0, ?)", (lunghe[:fpe.INTEST_MAX],)).lastrowid
        case = types.SimpleNamespace(root=tmp, log=lambda *a, **k: None)
        (tmp / "finto.pst").write_bytes(b"!BDN")
        fpe._contenitore = lambda case, con, m, tmpd: tmp / "finto.pst"
        sys.modules["pypff"] = pff(["From: altro\r\n", lunghe])
        r = fpe.esporta(case, con, mid, tmp / "posta")
        s = fpe.suffissi()
        f_txt = next((x["file"] for x in r["file"] if x["file"].name.endswith(f"_{s['intestazioni']}.txt")), None)
        eml = next((x["file"] for x in r["file"] if x["file"].suffix == ".eml"), None)
        dich = str(email.message_from_bytes(eml.read_bytes(), policy=email.policy.default)["X-RepertIA-Ricostruzione"]) if eml else ""
        h_msg, note_msg = fpe.intestazioni_originali(case, con, fpe._riga(case, con, mid_msg))
        sys.modules["pypff"] = pff([lunghe, simile])
        h_dop, note_dop = fpe.intestazioni_originali(case, con, fpe._riga(case, con, mid))
        con.close()
        got = (unica == lunghe, doppia is None, f_txt.read_bytes() == lunghe.encode() if f_txt else None,
               bool(f_txt) and f_txt.name in dich and fa.sha256_file(f_txt) in dich, r["note"] == [n for n in r["note"]
                                                                                            if "troncat" not in n and "truncat" not in n],
               eml.read_bytes().startswith(lunghe.split("Subject:")[0].encode()) if eml else None,
               h_msg == lunghe[:fpe.INTEST_MAX] and any(".msg" in n for n in note_msg),
               h_dop == lunghe[:fpe.INTEST_MAX] and len(note_dop) == 1)
        check(tr("posta PST/OST: intestazioni originali troncate nel caso rilette intere dal PST (stessa cartella, un solo "
                 "messaggio che corrisponde), esportate in un file accanto e citate nel .eml; avvertenza se non si può"),
              got == (True,) * 8, str(got), interno=True)
    except Exception as e:
        import traceback
        check(tr("posta PST/OST: preparazione delle prove sulle intestazioni originali"), False,
              f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}", interno=True)
    finally:
        fpe._contenitore = contenitore
        if prima is not None:
            sys.modules["pypff"] = prima
        else:
            sys.modules.pop("pypff", None)
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_avviso_chat_esportate(check):
    """(3.0.6) Copie di dischi e di telefoni: all'apertura del caso RepertIA dice quante chat esportate da WhatsApp ci
    sono nell'elenco dei file (non le legge da sola). Casi finti con nomi inventati: la ricerca si fa una volta sola e
    finisce nel caso e nel registro; l'avviso smette solo con «Non chiedere più»; non si cerca nelle sorgenti
    logiche, nei dump della RAM, a preparazione non finita o a chat già lette."""
    import sqlite3
    import types
    import forense_mobile_gui as fmg
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_avviso_wa_"))
    G = types.SimpleNamespace(PREP=types.SimpleNamespace(running=False))
    FILE = [("WhatsApp Chat - Anna Verdi.zip", "r/r"), ("consegna/Chat WhatsApp con Gita a Roma.txt", "r/r"),
            ("consegna/WhatsApp Chat with Trip to Rome.txt", "r/r"), ("20260314-nota.zip", "r/r"), ("appunti.txt", "r/r"),
            ("Chat WhatsApp con Cartella.txt", "d/d")]

    def caso(nome, meta, righe=FILE):
        d = tmp / nome
        d.mkdir()
        (d / "case.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        con = sqlite3.connect(str(d / "caso.sqlite"))
        con.execute("CREATE TABLE files (part, inode, deleted, type, path)")
        con.executemany("INSERT INTO files VALUES (63, ?, 0, ?, ?)", [(str(i + 10), t, n) for i, (n, t) in enumerate(righe)])
        con.commit()
        con.close()
        return fa.Case(d)

    def eventi(c):
        return [json.loads(r)["event"] for r in c.log_path.read_text(encoding="utf-8").splitlines()] if c.log_path.exists() else []

    try:
        pronto = {"timeline": {"tsk_events": 0, "plaso_events": 0}}
        for tipo, extra in (("disco", {}), ("smartphone", {"tipo_caso": "smartphone"})):
            c = caso(tipo, dict(pronto, **extra))
            a, b = fmg.waexport_avviso(G, c, {}), fmg.waexport_avviso(G, c, {})
            riletto = fa.Case(c.root)
            dopo = fmg.waexport_avviso(G, riletto, {})                    # alla riapertura torna, senza cercare di nuovo
            v = fmg.waexport_avviso(G, riletto, {"visto": "non chiedere più"})
            fine = fmg.waexport_avviso(G, fa.Case(c.root), {})
            ev = eventi(c)
            got = (a == {"trovate": 3, "visto": False}, b == a, dopo == a, v == {"trovate": 3, "visto": True}, fine == v,
                   ev.count("chat_esportate_trovate") == 1, ev.count("chat_esportate_avviso") == 1)
            check(tr("chat esportate da WhatsApp in una copia di {tipo}: all'apertura l'avviso dice quante sono nell'elenco "
                     "dei file, torna finché non si sceglie «Non chiedere più», ricerca e risposta nel registro").format(
                         tipo=tr("disco") if tipo == "disco" else tr("smartphone")), got == (True,) * 7, str(got), interno=True)
        senza = caso("senza", pronto, [("appunti.txt", "r/r"), ("20260314-nota.zip", "r/r")])
        casi = [("logica", dict(pronto, logica=True)), ("ram", dict(pronto, ram_dump={"file": "x"})), ("non_finito", {}),
                ("lette", dict(pronto, chat={"app": {"whatsapp_export": {"conversazioni": 1, "messaggi": 2}}}))]
        esiti = [fmg.waexport_avviso(G, senza, {}) == {"trovate": 0, "visto": True}]
        for nome, meta in casi:
            c = caso(nome, meta)
            esiti.append(fmg.waexport_avviso(G, c, {}) == {"trovate": 0, "visto": True}
                         and "chat_esportate_avviso" not in fa.Case(c.root).meta and not eventi(c))
        occupato = caso("occupato", pronto)
        esiti.append(fmg.waexport_avviso(types.SimpleNamespace(PREP=types.SimpleNamespace(running=True)), occupato, {})
                     == {"trovate": 0, "visto": True} and not eventi(occupato))
        check(tr("chat esportate da WhatsApp: nessun avviso se non ce ne sono, e nessuna ricerca in sorgenti logiche, dump "
                 "della RAM, casi non finiti di preparare, chat già lette o con una preparazione in corso"),
              all(esiti), str(esiti), interno=True)
    except Exception as e:
        import traceback
        check(tr("chat esportate da WhatsApp: prova dell'avviso in dischi e smartphone"), False,
              f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}", interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# (3.0.7) file firmati di prova (.p7m), inventati e fatti con openssl (lavoro/script/una_tantum_3.0.7/
# crea_campioni_collaudo.py): una fattura elettronica con due allegati firmata da «Anna Verdi» (RSA) e poi di nuovo
# da «Marco Neri» (EC): firma doppia; un testo di 120 righe firmato a pezzi (BER); una firma separata.
# JSON nome -> base64, gzip + base64, 6944 caratteri
FIRMATI_307 = (
    "H4sIAAAAAAACCu1bWZOjSJL+K2P9qrUVQqBjzeYhuEECxC1445BAgCSUOjjW9r+vB1JmZWZV9TBPvWM7bZbWSUSAX59/7hFR+d9/"
    "JOeqOoT/Wc2Pf/zX3/5QZdnzU19ZnQM5e8QaMmL2DGNOx7JCsWCRwTecjdZMWqZZkTKBofIo5es0U2ImLS5ZcRCXNcEwtZjCmMbI"
    "smXZLMsXjshaF9GSoyln8BK6wFjuw3tyC+8zqkHUbO0rvhzIyHM4BskM6LJO0RddGNBlHRsWy5LEYjPNbhHLkMFW6UJved9YcrPO"
    "0UEW3btPLovQo08bS3Fd3r/prDzepOdFzFWivzWJZKtkpteUiWS2EUlXPsmnydFtY7J8REdnKReB4eR8Kx8YKvKae9xVNXzrDOtr"
    "/bB4hNsgi0m3TY7lLLToLCDd++5YZoFHE/FRIAKLPkVT/x5ujUcgLvO4XVIxCb/DXCK5bWAtSdWiWjmnVhs+yOC7E3hPiEQX5hXQ"
    "ocx9Jyt9zyzjnFqYokCErtn6W+0WbrXe3sCmFpZnOvBeF3klkYDdieiMNnwJ3hbKmHRGlmss1sSPZzxn9L7Ryk2OGjVXCc32pzpX"
    "1Bt2qQS8BvqWOf42fs+VFLBzUoF+ZXQyS+xDB/QLpkoZT7UqOS6V6BRUUUfVKodq1a4fv5lfmMdlG3kCEU2+20GLjiCDLvXj92uo"
    "xbvepuh2iVjeIY5ZfCwfm0JgjY5v1Q7b+tLfAb9NzSoCf/tbpZe/JswM3nv3V/eK9YjNGy7wnvaB7vg9WLdsscze745w972k9b0A"
    "cFL0PjSPZeeTwjVwSs94xsHwPbcDWxSXqx8/nvs5LiJNeNcZqVyv50TLY0q3Ue/jH/Ho3xPB5twHbFpuwGB/Gx7ga6pkAcZEr5N7"
    "jyAmYNvs5b9NcMS6gU8sxoiPS9K30NH3JrXeMmLoJdfQYuz1Sb5HbO+HMjoub5AfGWC29wHEnoHvncA3R9Al2+SNFXhJFXnuhz6b"
    "UhFB/8V6opQBWd4CJ6hiUssisX+fh3hUn3UNbcC2oJXBE5N3iEsbbqtZ1NFe6PGp5dEkzhccR4y96GhWEM/Z7riA9fQEZLcRgTFU"
    "5hC/BtboiTcpwT4O8g/sxes0xuEw9nj4qR8GIRigO/h7MsF2OWCnD5gEH98SjwYfN71/wPYcdBg5BQH2MG00BYwetQr71/7h1z6W"
    "P57Bd5OXPezyd5iBfNZ67AOv9PjEsr/mZ4/Dz/6unjpjjHz2d2CZPK0bdlobttFYnFOrbvoJ45/8z3/GKI/994g8ZwTxuGP7bfDD"
    "K4dOUf877QFvFuHTN68xjI1v3/nn4mqEngDx41PID7CVT9Ue03QRQg7uTtUD22m4aKRi7uEw/vv4LT7iUwCuReEedV9ipvvbCvsT"
    "5ksH4+DjGb7vkG7x1P0f+J1d/ob7BTnwhCLYypgLfreGhfjQoEvvDxP4HvwHvi/e4ykBlgGbwjV0zIc/dW8Y25h3XLGsI+LzGO2Y"
    "HMJ4dsIt8zChPmBcA5awf3iM7Rh8b7quhf3//vyUw2PftRpL1GpLNBrED3OU3+PulTMdRaiHJfMjX3CelLcY8AkYdSLAKtQZPiI1"
    "vB58s4BvGgTUzr4GRKBTDLq44pLAOPymH+dv3e7FB1UsCu17LGTRrGSpzyWczz/W5U8dQycB3nEBW0319Zs/z2Pee44pMFba4GsS"
    "MIbzhA8gPj7mNG+pQh6XOPb2CXy7VR421IUA8hrXoe9j4D+ogRrG6gtLkwxwX0RTBnzE97z4ZT5vzMQTwD8l9m/78s/nsYXr0VUi"
    "ChrkLNRvfhRB3YM1LuhM+M6kiqdgD6zDHIHx/1rfht5ipNno3ucA8E+A82fiQr/wqmk9T7mQS+/xgtpho/qlw09zkP/XcCtM8HNf"
    "N3L5XV8mEssm8SCWr1qF7QRcQ8/SVBEBP0e3fPobeg9ROMH6l8+cTzzcr4O6IMP738dwTKCi4V7oyZsWriGRh+suji3gYAr5/15r"
    "BGHiQx5gWzc5//LB57EP259+fNZvzBf/x/yFezKlCrYMcBZwKOS6AdiNt+4D/Ki4Bc5V+akz8V1e0+cZ2HcIca2HWg3YwXzRfthJ"
    "9Dl7D7EfRfcjL9/fxTVn8z1v+7FGgN7m9HyvfNlBK7DmF+MffRHEzK1Bl0eA6+o77x/Bxy7wKvRwu2OB+bEfh37y5H/iBMiX4pU3"
    "X+dK01A5ua9ZuL4/MVBCb5Rk79yD8/LDvxMG/i98cKftLQvMB+DPL+/YLqox9/1u/smVgg28XcC3Zr775bvgY5lY2wh++MnL1syB"
    "WhqIuI///q0P7vwy/ivO/OYXxSgEHdcsLWd8lXMINU8b1YZeBbDZ98sf/SDUSUdh7Pwb3r754xWrL3pATACzDfRkgMe+f4Fa7gg4"
    "l/NQxLoYo/WBjvFPcHIfkC9xIJrE+mRSCffqDb6thz0JrJvgnobBuvhk1usA8fRxT/TRpxPf3/vKoUbP1dq515WjP9ecNBCLNMH7"
    "i+kL1xCHLzzyk05fn50ipsOjuVW95hCVCmk5iRXzpeycSqB7eurn2koVFdo43jKHUKY+SdBqWdrGyVVDh+8MMl5ucP/zRce+B7pC"
    "vp0wzp/9d3OFXhh8Ubz6KverT07KA54f6yPkVf47f359Bo7APeNDFuF7B467sMwB9jullhu4dn79Pnzzsw5sv0967iN9x73iegg9"
    "7R1zrgH1bIdzeopmv1uzSS9pmm4q2F9zNOzN0ZVMUS0zKJUdSbglVLjeZ+eRN1IbYha2x4dULNO5U3PG5704v2YMVKc+37AdUphU"
    "cxnk2wiwrppELdY+5xrGimNMG3SA/c0idaG245ivXj3CyuZtleFFNHF4VNervle1mFdfyu9VhujnGFP1XL7UYS97c0uFtwua0TmG"
    "0ThBhhraeByvqejar12lNf/seXldRfXzfVQLL9m1lMWamvuQgzIBedjpnFx7eKzrx5qPsZxlUptfq6h4fiNTWZDfSDaKnraeVUHQ"
    "iMSDPWb70tlC5xj2vsmRr1RTBUV6H3AcqqDXpzNZCKDPMGFuUUvPOYFvAsdyYJ/BTjynMHW74CmV5wnVSScqJ/ivcxG89sIhs/+O"
    "alA1h/oxnkPuy18QR0v+HiMGYsSlKb9BHMwbZxZ+Z5BepEgXY7XbhEWzZduIZ1K9bchNVE3WVffWorI7uoc3dqtf2+pQ7pF9CFbz"
    "rRkl6eyUWSzlKd0+6lYjYXwh9TO7hF3nW3mchfG+dskHtbLbqKDZ04pE2xUz3l+PHe0rSj4y0VnRH1Z6OC4Os2BH0QuTnOSr0pEN"
    "Z1/z6YKa08peKhaTrS3r0VIzODQtDG/hJPs8jEQfdhan9eS4pBjuzZ7PNio9uY+vTKpS6TY4K+VeEbfS+I2wOxTrSI23uZcvL1fd"
    "aMeudD6PCr3SJIu/OpPbfuIbl+tVP91U5XH0q3Gz4iwntVUpvpeLCy0wzXpz0fd2Mb9QtQc5VJNyOdHzS5zGkjgl4tFuQYzli+FE"
    "7ILnWVTzCIWarQr8M74moTOMzwu6Hs2IjhC8otjzpO1lXlfa4W3JUwuVWWB8JXJt+CoToj9di55r+ZpnxrUhqEhl0H7xq7zk+jiv"
    "VlLJT7dz70RSq9KNb/qhXHAuamfqY9xe5Qua2QlDjS/EKZ1LyyYXbCLJWifjbpHt79bGTOz0XXsqKm25ps7LvSPJ072QEp7Q2Ip2"
    "tw75STS42WpLZmtPndmBRY48Uzg3k8XsxLyV1KF2kzt55VXKr7xryCbiqVaNqzZvg0TVZhc01gTEO82yu9AzV59IEkqygnpbUY3b"
    "1efdm1DZLsPXydneR2btm7etzqfyccG2PGHEM8c181bnvEJ4I6cC6ZvQndviRDw3ykmahO6WOBYRkkyqvJJ864/ne0kRaKqMdmgb"
    "shsrYR02nx7vrWxXUS3ntazarM5xs2UsGsfFOLtljW0jOkc2Va6t5a4MiCZNV2/AnWyFOdNmmeO/GlcYf87z389hz7JUqEz6+fxW"
    "QR3g7Mt5L2D+y1ltIajGYsvZMgmc2moc36hd2qrCuV7XX9bxqiXz8srbndfjVdJdr9lxI93kGblfROy1cAX3TEpxvDegibrJQXVV"
    "peKLLlwnXFXx/E1v/oJrAuuxooWEEtUGI+Tfzq0NuWZTX/7QpY5r7suzzKKURSoiRJZ9l6fCmABjschYVx3WSD/P8+d+7IeODDIc"
    "xMiAF0a67c7VTWe8x71ICiZx0Z3L9md9JtHz0SXc+UJmaOR66ewjcW66HTkpR1a7ozriyEnXWYPcq4GivehFNLvLCnY/daTJ2Qud"
    "MzUX0CU/71YnlC211so0fXc30WZrZ9TSeJsL4oM2NmIzWR556u6/6a0Vi+b5XPqpR12le3Q9c0Qy3SJDCZapcFrNYn++4CcjJh3b"
    "2imhpdEhaSOKhJ0XHXnETS6AX5jqdN0D6XeKZsenu5/Xl25a6CZRdONrdU42EprtMjIqmKMbtFKXdnWwX/L1aDpK99FGyi5ldIiO"
    "ChkQxPpBFJz9sFa1S1NHuz0tZP60b89Gop26hXWetmPTPxNNi+ah3kjrQKECYlHWLfQz8gbnJNtBnYvEj34m0GalPz28OW+b5X6l"
    "X05HcnXZ3hOLRB+x73IC+g+o+d3POQyYcd5zmHP6c6S+b3WeudvwHSRaP6+qbDGBvaj2kHl8DlQ0UoeS55xjC6Wp2NAbrR3aMp2J"
    "ZXTxxMhRa+Zyrbnnf6IvYSIg0Jp9coLI14ricrynMkavN5vWmgk9Y2AxwDGvs+BvfZbtCa1PLlIbeqLf9Vl2qQi2q3Ba57Iqp4hq"
    "jiYgO1AZVWRawLVKLQHnT9zj32teQoSMGD3ZZeNSFsUrt7zwpaeu1sHyUhK5eMsRLy03p2zmP+YPudmKsbI61Udl1W69DdUk0XQ0"
    "W5X3w/auOYekcmWhXO/rJWtkh9zpQLunngmXGh40Ntujs7/Z85CbOCU/a2aETh/L/D7ixRztsd8lS+VFDnnpn6/d9GvNvpbyjI04"
    "ZEhjFZ0/bIPYsohIkco7rIxutnNoqKlGuHPqwuwSm1OrdWPeidE5yTRhQU7lrkxyh/fQgUcXq8uV1V4ldXW+0iuL20RUmhji6WY8"
    "EqPTLpeNuj/q0hgqXppKImCYqVNcV5hOFa6/6K39WkCv3hpNBHz+3J+7Cc+e+lst0fytkkPN0YH3f1dLdKdwNadQp5oj12rhw97Y"
    "DVFmFtOLm+9WN+s6nizOs8su8i/Vjp6sfe77/Z+YpjsDmu0vvM4BTr/e+dnoyx0hazgN1/wC9zl6fF1nNHJqpG0juTvJOOcefVm8"
    "sW9rqSvu9+moWbMJ4PKKrtxFv3qJZaj17ktPVGxUr67D7/xv/VQzvO81A+VoxaTpuy4c0yH98zNwDItkhHuwr3XDQTVT+8KqpmBN"
    "/PO8lX7nH97iGBFj5m0eUo6r3HfMdk6T14ykKQu20kvrbXpsbrK7mpy4MpwolEyxssElM+4WctahJMPOus1UY1w1JpEKbuiRKX8T"
    "dqNtfWKKeXKo//73P/7jb39cb2+78Pjjxhd9v5lFMPb7m96fbmQRbCcslgsVK/Ca9xulniVfHc5VlpQqIPlUZamVc3SvvzoxXrNM"
    "G8IOV+b4O1sqZSS+bl2eTFY/b7XqND6WJ99C7Tqt/rG8dog8Y4i8yRB52mGIvHiIPGqIPN0a5M96kK/sQX5v1EE28t0wmYN832jD"
    "7CSHyRzk/0YfhlV6kMwcDcK0OshOeRj2c3WQTG2QnfJkmEx/mMxBeSlTw2QWQ2R2w7hHbQbJ7ORhMgfZqRLDZDqDZA7jIHU6TGY6"
    "SOYwHjIG8ZA2jP+JYTxkdMNkDuIhYhgPGeQwmYN4iBjGQ8YgHsI3jkNq3TAectphMgfx0GQYDznD6rDtD5M5KD8dapjMQTxEDuMh"
    "fxAPabk8TOYgO31imMxBPEQO4yF/OkzmIB4ih/FQPIyHukE8NB3GQ/EwHuoG8dB0GA/Fw3ioG8RD02E8FA/iIZ0bxEPUMB5K22Ey"
    "B/EQNYyH0skwmf4wmYPyMx22J+AG8RA9jIeKQTyk2/IwmYPsLIhhMgfxED2Mh4rpMJmDeIgeui8buB+u1aHfOwxc1w5bpw3Ub+D+"
    "rNYG6qcN1G/gHq0eGI9mYDwadej3DgPXDbO3GRiPofvlZmA8moHxGLpnbnA80Ou/syyzHD61T691morNGZ+2GjIriPau8jTqMll1"
    "422bXyr6driU85NzS7+fzv6VJ6UqQ/3qlgvG1H4Mfj5uvv7KGwbPRjaTxpesyPWNITPPU0z8u8owkOkI2afteU9bTPaGxmGmuDl7"
    "IPdhlcjNm18zzNimqd1xPZq3qtucWKtaKAfrWk7ykbr1luP7oYrO5Tx35VPoWkxgTRcbo5D980StHfupp2RQvJAajkCX0twZkenS"
    "VUz9urtx96Dy54+MOddS3d+c56BgLZzRn67lnmttfGIPPqgRvhnv3k9ssW0Gh1JNRhwjoANaOxP5utO6RNiNVun25NTdylo40W1z"
    "kXzb3Gu3VqW3/oQRUjlDq+JKtdap0/JcB/g5aUeOZMlhqrmznjpqF17yTqLzbNzeVV9mGvwvMGIen5vWcfcX3tL8o1uvv+J2VyLi"
    "pbfVCIKaKuSOXpXu5Y6k6HoYjchMVpTZyMtoaoksSvvXuN39yj8MH9emAZjRkPNYTOMwWEpyFEjeyZzvo/tNj5N442WHNyENte6x"
    "lNv9A/BINksrmG+3ZcN6BGvMj84mrwrqcCbWNzlfbrtH4hGP0yOa1u9s+X6CH8ZxePv8V1s8V//0V1t8/69+xvVvz/LZ+qe/rvo3"
    "F/+bi//1uTjHXCz/m4v/X3JxWpsYM9ppMQ35h0Tb3Er3xo/zqjOt+27GXqij0hCcbhcLbZtsmdEW37qeRWOxEqq5gEKPHJ1CtnFP"
    "SamJ23hRAnoXnu6N9uFmz6XE3//4n/8FA++6tDg7AAA="
)


def _caso_logico(tmp, nome, voci):
    """Caso da una sorgente logica (zip) fatta con le voci date: {percorso: byte o testo}. Restituisce (caso, zip)."""
    import contextlib
    import types
    import forense_mobile as fm
    z = tmp / f"{nome}.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for k, v in voci.items():
            zf.writestr(k, v)
    a = types.SimpleNamespace(case=str(tmp / f"caso_{nome}"), image=str(z), no_hash=True, no_indice=True, hash_file=False,
                              chat=False, leapp=False, drone=False, logica=True, decomprimi=False, info=None, lingua=None,
                              fuso="UTC", keychain=None, sysdiagnose=None, wa_backup=False, trascrizione=None)
    with contextlib.redirect_stdout(io.StringIO()):
        fm.cmd_prepara(a)
    return fa.Case(a.case), z


def _diversi(got, att):
    return str([(i, g, a) for i, (g, a) in enumerate(zip(got, att)) if g != a])[:500]


def controlli_firmati_fatture(check):
    """(3.0.7) File firmati .p7m e fatture elettroniche, con file inventati (FIRMATI_307): lettura della busta (DER, BER a
    pezzi, PEM, firma doppia, firma separata, documento alterato dopo la firma), fattura elettronica letta e resa senza
    script, analisi «Archivi e posta» (documento estratto, firme e fatture nel database, allegati, anomalia), caselle mbox
    riconosciute dal contenuto, report e strumenti dell'agente."""
    import base64
    import contextlib
    import sqlite3
    import forense_estesa as fe
    import forense_fattura as ff
    import forense_p7m as p7
    import forense_agent_report as far
    d = {k: base64.b64decode(v) for k, v in json.loads(gzip.decompress(base64.b64decode("".join(FIRMATI_307)))).items()}
    testo = "".join("Relazione di prova, riga %d.\n" % i for i in range(120)).encode()
    allegato = b"Documento di trasporto di prova n. 7\n"
    doppia = p7.leggi(d["doppia.p7m"]) or {"contenuto": b"", "firme": [{}]}
    busta = doppia["contenuto"] or b""                      # la fattura firmata da Anna Verdi, dentro la seconda firma
    dentro = p7.leggi(busta) or {"contenuto": b"", "firme": [{}]}
    xml = dentro["contenuto"] or b""
    alterata = busta.replace(b"<Descrizione>Manodopera", b"<Descrizione>MANODOPERA")
    pem = b"-----BEGIN PKCS7-----\n" + base64.encodebytes(busta) + b"-----END PKCS7-----\n"
    f1, f2 = doppia["firme"][0], dentro["firme"][0]
    a_pezzi, staccata, da_pem, alt = (p7.leggi(x) or {"contenuto": 0, "firme": [{}]} for x in (d["stream.p7m"], d["staccata.p7m"], pem, alterata))
    got = ((f1.get("firmatario"), f1.get("codice"), f1.get("organizzazione"), f1.get("paese"), f1.get("algoritmo"), f1.get("impronta_ok")),
           (f2.get("firmatario"), f2.get("codice"), f2.get("organizzazione"), f2.get("impronta_ok")),
           (f2.get("data_firma") or "")[:10], (f1.get("cert_dal") or "")[:10], (f1.get("cert_al") or "")[:4],
           a_pezzi["contenuto"] == testo and a_pezzi["firme"][0].get("impronta_ok"),
           (staccata["contenuto"], staccata["firme"][0].get("firmatario"), staccata["firme"][0].get("impronta_ok")),
           da_pem["contenuto"] == xml and da_pem.get("base64"), alt["firme"][0].get("impronta_ok"),
           [p7.leggi(x) for x in (b"ciao", b"PK\x03\x04" + bytes(40), busta[:200], b"", b"0\x82")],
           [p7.nome_contenuto(x) for x in ("a.pdf.p7m", "A.PDF.P7M", ".p7m", "x.p7m", "doc.xml")],
           p7.is_p7m_head(busta[:32]), p7.is_p7m_head(xml[:32]))
    att = (("Marco Neri", "TINIT-NREMRC75B02F205Z", "Ente di Prova", "IT", "sha256", True),
           ("Anna Verdi", "TINIT-VRDNNA80A41H501X", "Studio Verdi (prova)", True), "2026-11-24", "2026-11-24", "2036", True,
           (None, "Marco Neri", None), True, False, [None] * 5, ["a.pdf", "A.PDF", "contenuto", "x", "doc.xml"], True, False)
    check(tr("file firmati .p7m: busta letta in DER, BER a pezzi e PEM, firma doppia e firma separata; firmatario, codice, "
             "organizzazione e date dal certificato; documento alterato dopo la firma riconosciuto dall'impronta; ciò che non è "
             "una busta non si legge"), got == att, _diversi(got, att), interno=True)
    fatt = ff.leggi(xml) or {"cedente": {}, "cessionario": {}, "documenti": [{"linee": [], "pagamenti": [{}], "allegati": []}], "semplificata": None}
    doc = fatt["documenti"][0]
    pag = ff.pagina(fatt) if fatt.get("trasmissione") else ""
    try:
        pdf = ff.pdf(fatt, "collaudo")
    except Exception as e:
        pdf = str(e).encode()
    cattivo = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><p:FatturaElettronica xmlns:p="x" versione="FPR12"/>'
    altro = b'<?xml version="1.0"?><rss><channel><title>Parla di FatturaElettronica ma non lo e</title></channel></rss>'
    got = ((fatt["cedente"].get("nome"), fatt["cedente"].get("iva"), fatt["cessionario"].get("nome"), fatt["cessionario"].get("cf")),
           (doc.get("tipo"), doc.get("numero"), doc.get("data"), doc.get("totale"), doc.get("divisa"), len(doc["linee"])),
           doc["pagamenti"][0].get("iban"), [(a["nome"], a["size"], a["sha256"]) for a in doc["allegati"]],
           fatt["semplificata"], ff.leggi(cattivo), ff.leggi(altro), ff.is_fattura_head(xml[:2048]), ff.is_fattura_head(altro),
           all(x in pag for x in ("42/A", "Officina Prova &amp; Figli S.r.l.", "IT60X0542811101000000123456", "Content-Security-Policy")),
           "<script" in pag.lower() or "http://" in pag.replace("http://ivaservizi", ""), pdf[:5] == b"%PDF-" and len(pdf) > 1500,
           "IT60X0542811101000000123456" in (ff.testo(fatt) if fatt.get("trasmissione") else ""))
    att = (("Officina Prova & Figli S.r.l.", "IT01234567890", "Anna Verdi", "VRDNNA80A41H501X"),
           ("TD01", "42/A", "2024-03-15", "244.00", "EUR", 2), "IT60X0542811101000000123456",
           [("ddt.txt", len(allegato), hashlib.sha256(allegato).hexdigest()), ("rotto.bin", None, None)], False, None, None, True, False,
           True, False, True, True)
    check(tr("fatture elettroniche: soggetti, documento, righe, pagamento e allegati letti dall'XML (nome dell'allegato senza "
             "cartelle, allegato non decodificabile segnato); XML con DOCTYPE rifiutato; resa in pagina senza script né risorse "
             "esterne, in PDF e in testo"), got == att, _diversi(got, att), interno=True)

    msg = lambda n, c: ("From - Mon Jan 0%d 10:00:00 2024\nX-Mozilla-Status: 0001\nFrom: Anna Verdi <anna.verdi@esempio.it>\n"
                        "To: Marco Neri <marco.neri@esempio.it>\nSubject: Prova %d\nDate: Mon, 0%d Jan 2024 10:00:00 +0000\n\n%s\n\n" % (n, n, n, c))
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_firme_"))
    con = None
    try:
        case, _z = _caso_logico(tmp, "firmati", {
            "Firmati/fattura.xml.p7m.p7m": d["doppia.p7m"], "Firmati/relazione.txt.p7m": d["stream.p7m"],
            "Firmati/staccata.p7m": d["staccata.p7m"], "Firmati/alterata.xml.p7m": alterata, "Firmati/rinominato.dat": busta,
            "Firmati/finto.p7m": b"questo non e' un file firmato\n", "Fatture/IT01234567890_00001.xml": xml,
            "Fatture/senza_estensione": xml, "Fatture/altro.xml": altro,
            "Profilo/ImapMail/pec/INBOX": msg(1, "uno") + msg(2, "due"),
            "Profilo/ImapMail/pec/posta inviata mail@pec.it": msg(3, "tre") + msg(4, "quattro"),
            "Profilo/ImapMail/pec/INBOX.msf": "// <!-- <mdb:mork:z v=\"1.4\"/> -->\n",
            "Altro/archivio vecchio.2019": msg(5, "cinque"), "Altro/nota.txt": "From what I understand, the meeting is on Monday.\nSubject: none\n",
            "Altro/lettera.2020": "From Anna to Marco\n\nCaro Marco,\n"})
        con = sqlite3.connect(str(case.db_path))
        with contextlib.redirect_stdout(io.StringIO()):
            fe.ensure_schema(con)
            res = fe.run_archivi(case, con)
            con.commit()
        case.meta.setdefault("estese", {})["archivi"] = res
        case.save()
        nf = con.execute("SELECT COUNT(*), SUM(firmatario='Anna Verdi'), SUM(firmatario='Marco Neri'), SUM(impronta_ok=1), "
                         "SUM(impronta_ok=0), SUM(impronta_ok IS NULL) FROM firme").fetchone()
        # buste: doppia (Neri) con dentro quella di Verdi, relazione (Neri), staccata (Neri), alterata (Verdi), rinominato (Verdi)
        an = con.execute("SELECT path FROM anomalies WHERE kind='firma'").fetchall()
        estr = {p: (rel, h, nota) for p, rel, h, nota in con.execute("SELECT path, relpath, sha256, note FROM xitems WHERE kind='archivio'")}
        rel_txt = next((v for p, v in estr.items() if p.endswith("relazione.txt.p7m › relazione.txt")), (None, None, ""))
        stacc = next((v for p, v in estr.items() if "staccata.p7m" in p), ("x", None, ""))
        got = (nf, len(an), an[0][0].endswith("alterata.xml.p7m") if an else None, res.get("file firmati (.p7m)"), res.get("file firmati non letti"),
               rel_txt[1], bool(rel_txt[0]) and (case.root / rel_txt[0]).read_bytes() == testo, stacc[0],
               sum(1 for v in estr.values() if v[1] == hashlib.sha256(xml).hexdigest()), any("finto.p7m" in p for p in estr))
        att = ((6, 3, 3, 4, 1, 1), 1, True, 6, 1, hashlib.sha256(testo).hexdigest(), True, None, 2, False)
        check(tr("file firmati .p7m nell'analisi «Archivi e posta»: documento estratto con la sua impronta (anche da una firma doppia "
                 "e da un file con un altro nome), firme nel database, firma separata annotata, documento alterato fra le anomalie, "
                 "un .p7m che non è una busta contato fra i non letti"), got == att, _diversi(got, att), interno=True)
        ft = con.execute("SELECT path, numero, data, cedente, cedente_iva, cessionario, cessionario_iva, totale, divisa, allegati, xid "
                         "FROM fatture ORDER BY path").fetchall()
        ddt = [h for p, (rel, h, nota) in estr.items() if p.endswith("› ddt.txt")]
        got = (res.get("fatture elettroniche"), res.get("allegati di fatture"), len(ft),
               {r[1:10] for r in ft}, sum(1 for r in ft if r[10]), sorted(Path(r[0].split(" › ")[0]).name for r in ft),
               len(ddt), set(ddt), any("altro.xml" in r[0] for r in ft))
        att = (5, 10, 5, {("42/A", "2024-03-15", "Officina Prova & Figli S.r.l.", "IT01234567890", "Anna Verdi", "VRDNNA80A41H501X", "244.00", "EUR", 2)},
               3, ["IT01234567890_00001.xml", "alterata.xml.p7m", "fattura.xml.p7m.p7m", "rinominato.dat", "senza_estensione"],
               5, {hashlib.sha256(allegato).hexdigest()}, False)
        check(tr("fatture elettroniche nell'analisi «Archivi e posta»: riconosciute dal contenuto (anche senza estensione e dentro un "
                 ".p7m), una riga per documento nel database, allegati estratti con la loro impronta; un altro XML non è una fattura"),
              got == att, _diversi(got, att), interno=True)
        caselle = {}
        for (nome,) in con.execute("SELECT COALESCE(x.name, m.src_path) FROM mail m LEFT JOIN xitems x ON x.id = m.xid"):
            caselle[Path(str(nome)).name] = caselle.get(Path(str(nome)).name, 0) + 1
        att = {"INBOX": 2, "posta inviata mail@pec.it": 2, "archivio vecchio.2019": 1}
        check(tr("posta: caselle mbox riconosciute dal contenuto, anche con un punto nel nome («posta inviata mail@pec.it») o con "
                 "un'estensione qualsiasi; un testo che comincia con «From » non è una casella"), caselle == att, str(caselle), interno=True)
        with contextlib.redirect_stdout(io.StringIO()):
            rep = far.write_report(fa.Case(case.root)).read_text(encoding="utf-8")
        righe_f = [r for r in rep.splitlines() if r.startswith("| ") and "42/A" in r]
        got = (tr("### File firmati (.p7m)") in rep, tr(p7.AVVERTENZA) in rep, tr("**DIVERSA da quella firmata**") in rep,
               sum(1 for r in rep.splitlines() if r.startswith("| ") and "TINIT-" in r), tr("### Fatture elettroniche") in rep,
               tr(ff.AVVERTENZA) in rep, len(righe_f), all("IT01234567890" in r and "244.00" in r for r in righe_f))
        att = (True, True, True, 6, True, True, 5, True)
        check(tr("report: file firmati (firmatario, codice, data scritta nella firma, esito dell'impronta, avvertenza che firma e "
                 "certificato non sono verificati) e fatture elettroniche (una riga per documento)"), got == att, _diversi(got, att), interno=True)
        st = {t.__name__: t for t in fe.agent_tools(fa.Case(case.root))}
        try:
            fir, el = st["list_signatures"](), st["list_invoices"]()
            ids = [int(x) for x in re.findall(r"^- \S+ (\d+) \|", el, re.M)]
            letti = [st["read_invoice"](i) for i in ids]
            got = (fir.count("TINIT-VRDNNA80A41H501X"), tr("DIVERSA da quella firmata") in fir, tr(p7.AVVERTENZA)[:40] in fir,
                   "Anna Verdi" in st["list_signatures"](contains="zzz-non-esiste"), len(ids), "42/A" in st["list_invoices"](start="2099-01-01"),
                   sum(1 for x in letti if "IT60X0542811101000000123456" in x and "ddt.txt" in x), "list_invoices" in st["read_invoice"](99999),
                   all(k in "\n".join(fe.prompt_extra(fa.Case(case.root))) for k in ("list_signatures", "list_invoices", "read_invoice")))
        except Exception as e:
            got = (f"{type(e).__name__}: {e}", sorted(st))
        att = (3, True, True, False, 5, False, 5, True, True)
        check(tr("agente: list_signatures (con l'avvertenza che la firma non è verificata), list_invoices con i filtri e read_invoice "
                 "anche per le fatture dentro un .p7m; istruzioni aggiornate"), got == att, _diversi(got, att) if len(got) == len(att) else str(got),
              interno=True)
    except Exception as e:
        import traceback
        check(tr("file firmati e fatture: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}", interno=True)
    finally:
        if con:
            con.close()
        shutil.rmtree(tmp, ignore_errors=True)


# (3.0.7) video di prova del mosaico: 160x90, 32 s, 1 fotogramma al secondo, H.264, fatto con ffmpeg (sorgente lavfi «testsrc»,
# niente dati di nessuno); gzip + base64, 15.285 byte. Sta qui perché l'ffmpeg ridotto del pacchetto Mac non ha lavfi.
VIDEO_MOSAICO_PROVA = (
    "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"
    "TTQnRC8vIE6MTfV/AcpmapO1OwAA"
)


def controlli_mosaico(check):
    """(3.0.7) Mosaico dei video: il video di prova incluso (VIDEO_MOSAICO_PROVA, niente dati di nessuno) dà 16
    fotogrammi in una griglia 4x4 con l'istante; un file che non è un video non dà niente; l'analisi aggiuntiva lo prepara
    per i video del caso e il report lo dice."""
    import base64
    import contextlib
    import sqlite3
    import forense_estesa as fe
    import forense_mosaico as fmo
    import forense_agent_report as far
    ffm = fmo.ffmpeg()
    try:
        from PIL import Image
    except ImportError:
        Image = None
    if not ffm or not Image:
        check(tr("mosaico dei video: 16 fotogrammi a intervalli regolari in una griglia 4x4"), False,
              tr("ffmpeg non trovato") if not ffm else "Pillow", interno=True)
        return
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_mosaico_"))
    con = None
    try:
        v = tmp / "prova.mp4"
        v.write_bytes(gzip.decompress(base64.b64decode("".join(VIDEO_MOSAICO_PROVA))))
        (tmp / "finto.mp4").write_bytes(b"questo non e' un video\n" * 50)
        r = fmo.crea(v, tmp / "m.jpg") if v.exists() else None
        dim, diversi = None, None
        if r:
            with Image.open(tmp / "m.jpg") as im:
                dim = im.size
                diversi = im.crop((4, 4, 324, 184)).tobytes() != im.crop((4 + 3 * 324, 4 + 3 * 204, 4 + 3 * 324 + 320, 4 + 3 * 204 + 180)).tobytes()
        d = fmo.durata(v) if v.exists() else None
        got = (r, dim, diversi, d is not None and abs(d - 32) < 0.5, [fmo.istante(32 * (i + 0.5) / 16) for i in (0, 1, 15)],
               fmo.crea(tmp / "finto.mp4", tmp / "f.jpg"), (tmp / "f.jpg").exists())
        att = ({"fotogrammi": 16, "durata": 32.0}, (4 + 4 * 324, 4 + 4 * 204), True, True, ["0:00:01", "0:00:03", "0:00:31"], None, False)
        check(tr("mosaico dei video: 16 fotogrammi a intervalli regolari in una griglia 4x4 con l'istante di ognuno, primo e ultimo "
                 "diversi; un file che non è un video non dà un mosaico"), got == att, _diversi(got, att), interno=True)
        case, _z = _caso_logico(tmp, "video", {"Video/prova.mp4": v.read_bytes(), "Video/finto.mp4": (tmp / "finto.mp4").read_bytes(),
                                                "Video/nota.txt": "niente\n"})
        con = sqlite3.connect(str(case.db_path))
        with contextlib.redirect_stdout(io.StringIO()):
            fe.ensure_schema(con)
            ok = fe.run(case, con, "mosaico")
            con.commit()
            case.save()
            rep = far.write_report(fa.Case(case.root)).read_text(encoding="utf-8")
        res = (fa.Case(case.root).meta.get("estese") or {}).get("mosaico") or {}
        part, inode = con.execute("SELECT part, inode FROM files WHERE path LIKE '%/prova.mp4'").fetchone()
        f = fmo.percorso(case, fmo.chiave("fs", part, inode))
        got = (ok, res.get("video"), res.get("fatti"), res.get("fotogrammi"), f.exists() and f.read_bytes()[:3] == b"\xff\xd8\xff",
               tr("## Mosaico dei video") in rep)
        att = (True, 2, 1, 16, True, True)
        check(tr("mosaico dei video: l'analisi aggiuntiva lo prepara per i video del caso, lo conserva fra gli estratti e il report "
                 "lo riporta"), got == att, _diversi(got, att), interno=True)
    except Exception as e:
        import traceback
        check(tr("mosaico dei video: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}", interno=True)
    finally:
        if con:
            con.close()
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_dispositivi(check):
    """(3.0.7) Lettura diretta di dischi e pendrive collegati, SIMULATA (un file al posto del dispositivo, finti /sys e
    mounts): percorsi riconosciuti, letture allineate al settore, dispositivo del caso riconosciuto da modello, numero di
    serie e dimensione, dischi interni e di sistema mai proposti, sola lettura rilevata dal sistema su Linux e avvisi,
    righe del report. La lettura di un dispositivo vero non fa parte del collaudo."""
    import forense_dispositivi as fd
    import forense_agent_report as far
    si = ["\\\\.\\PhysicalDrive3", "\\\\.\\physicaldrive12", "/dev/disk4", "/dev/rdisk4", "/dev/sdb", "/dev/nvme0n1", "/dev/mmcblk0"]
    no = ["\\\\.\\PhysicalDrive3\\x", "C:\\copie\\PhysicalDrive3", "/dev/null",
          "pendrive.dd", "", None]
    got = ([x for x in si if not fd.is_dispositivo(x)], [x for x in no if fd.is_dispositivo(x)],
           [fd.normale(x) for x in ("\\\\.\\physicaldrive12", "/dev/disk4", "/dev/sdb")],
           [fd.nome(x) for x in ("\\\\.\\PhysicalDrive3", "/dev/disk4", "/dev/sdb")],
           [fd.proponibile(x) for x in ({"esterno": True, "sistema": False}, {"esterno": False, "sistema": False}, {"esterno": True, "sistema": True})])
    att = ([], [], ["\\\\.\\PhysicalDrive12", "/dev/rdisk4", "/dev/sdb"], ["PhysicalDrive3", "rdisk4", "sdb"], [True, False, False])
    check(tr("dispositivi collegati: percorsi dei dischi interi riconosciuti (non partizioni né file), scritti in un solo modo; "
             "solo i dischi esterni che non sono quello del sistema si propongono"), got == att, _diversi(got, att), interno=True)
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_disp_"))
    veri = {k: getattr(fd, k) for k in ("is_dispositivo", "normale", "nome", "elenco", "leggibile")}
    try:
        dati = bytes((i * 7 + i // 251) % 256 for i in range(3 * 4096 + 1234))       # non un multiplo del settore
        finto = tmp / "finto_dispositivo.bin"
        finto.write_bytes(dati)
        F = str(finto)
        stato = {"d": {"percorso": F, "modello": "Pendrive di prova", "seriale": "PROVA0001", "bus": "USB", "size": len(dati),
                       "sistema": False, "esterno": True, "sola_lettura": True, "non_in_linea": False}, "leggibile": True}
        fd.is_dispositivo = lambda p: str(p) == F or veri["is_dispositivo"](p)
        fd.normale = lambda p: str(p)
        fd.nome = lambda p: "PhysicalDrive9" if str(p) == F else Path(str(p)).name
        fd.elenco = lambda fresco=False: [stato["d"]] if stato["d"] else []
        fd.leggibile = lambda p: stato["leggibile"]
        casi = [(0, 16), (1, 1), (511, 2), (4095, 3), (4096, 4096), (5000, 7001), (len(dati) - 5, 5), (len(dati) - 5, 500), (len(dati), 10)]
        meta = {"image": F, "dispositivo": {k: stato["d"][k] for k in ("modello", "seriale", "size", "sola_lettura")}}
        s1 = fd.stato(meta)
        stato["leggibile"] = False
        s2 = fd.stato(meta)
        stato["leggibile"] = True
        stato["d"] = dict(stato["d"], seriale="ALTRO9999")           # un altro disco allo stesso percorso
        altro = (fd.stesso(meta["dispositivo"], F), fd.copia_del_caso(meta), fd.stato(meta)["collegato"])
        stato["d"] = None                                            # scollegato
        via = (fd.copia_del_caso(meta), fd.stato(meta)["leggibile"], bool(fd.stato(meta)["messaggio"]))
        stato["d"] = dict(meta["dispositivo"], percorso=F, bus="USB", sistema=False, esterno=True, non_in_linea=False)
        got = ([(o, n) for o, n in casi if fd.leggi(F, o, n) != dati[o:o + n]], b"".join(fd.flusso(F, 4096)) == dati,
               (s1["collegato"], s1["leggibile"], s1["messaggio"]), (s2["collegato"], s2["leggibile"], bool(s2["messaggio"])),
               altro, via, fd.copia_del_caso(meta) == F)
        att = ([], True, (True, True, ""), (True, False, True), (False, fd.ASSENTE, False), (fd.ASSENTE, False, True), True)
        check(tr("dispositivi collegati (simulati): letture allineate al settore uguali ai byte del supporto, anche in fondo; il caso "
                 "legge solo il dispositivo con lo stesso modello, numero di serie e dimensione; senza permessi o scollegato lo dice "
                 "e non legge"), got == att, _diversi(got, att), interno=True)
    except Exception as e:
        import traceback
        check(tr("dispositivi collegati: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}", interno=True)
    finally:
        for k, v in veri.items():
            setattr(fd, k, v)
    try:
        def finto_sys(nome, disco, ro, parti, mounts):
            b = tmp / nome / "sys" / "block" / disco
            (b / "queue").mkdir(parents=True)
            (b / "ro").write_text(f"{ro}\n")
            for n, r in parti.items():
                (b / n).mkdir()
                (b / n / "ro").write_text(f"{r}\n")
            (tmp / nome / "mounts").write_text("".join(m + "\n" for m in mounts))
            return fd._protezione_linux(disco, str(tmp / nome / "sys"), str(tmp / nome / "mounts"))
        radice = "/dev/nvme0n1p2 / ext4 rw,relatime 0 0"
        p1 = finto_sys("a", "sdb", 1, {"sdb1": 1, "sdb2": 1}, [radice])
        p2 = finto_sys("b", "sdb", 0, {"sdb1": 0}, [radice, "/dev/sdb1 /media/utente/PEN\\040DRIVE vfat rw,nosuid 0 0"])
        p3 = finto_sys("c", "sdb", 0, {"sdb1": 0}, [radice, "/dev/sdb1 /mnt/x ntfs3 ro,relatime 0 0"])
        p4 = finto_sys("d", "sdc", 1, {"sdc1": 0, "sdc2": 1}, [radice])
        p5 = finto_sys("e", "nvme1n1", 1, {"nvme1n1p1": 1}, [radice, "/dev/sda1 /mnt/y ext4 rw 0 0"])
        p6 = fd._protezione_linux("sdz", str(tmp / "e" / "sys"), str(tmp / "e" / "mounts"))
        got = ((p1["sola_lettura"], p1["fonte"], p1["montati"], len(fd.avvisi_protezione(True, p1))),
               (p2["sola_lettura"], p2["montati_in_scrittura"], p2["montati"][0]["dove"], len(fd.avvisi_protezione(None, p2))),
               (len(p3["montati"]), p3["montati_in_scrittura"], len(fd.avvisi_protezione(True, p3)), len(fd.avvisi_protezione(p1, p2))),
               (p4["sola_lettura"], p4["partizioni_scrivibili"], len(fd.avvisi_protezione(None, p4))),
               (p5["sola_lettura"], p5["montati"]), p6["sola_lettura"], fd.testo_protezione(None) != fd.testo_protezione(False))
        att = ((True, "/sys/block/sdb/ro", [], 0), (False, ["/dev/sdb1"], "/media/utente/PEN DRIVE", 1), (1, [], 1, 2),
               (False, ["/dev/sdc1"], 1), (True, []), None, True)
        check(tr("dispositivi collegati su Linux (finti /sys/block e mounts): sola lettura rilevata dal sistema per disco e partizioni, "
                 "volumi montati e in scrittura, avvisi quando lo stato cambia o un volume è montato in scrittura; disco assente = "
                 "«non rilevabile»"), got == att, _diversi(got, att), interno=True)
        m = {"dispositivo": {"modello": "Pendrive di prova", "seriale": "PROVA0001", "bus": "USB", "size": 123, "sola_lettura": True,
                             "rilevato": "2026-11-24T10:00:00+00:00", "protezione": dict(p2, sola_lettura=True)}}
        righe = "\n".join(far.dispositivo_md(m))
        got = ("PROVA0001" in righe, "/sys/block/sdb/ro" in righe, "/dev/sdb1" in righe, far.dispositivo_md({}) == [])
        check(tr("report di un caso da dispositivo collegato: modello, numero di serie, sola lettura rilevata dal sistema con la "
                 "fonte e volumi montati in scrittura"), got == (True, True, True, True), str(got), interno=True)
    except Exception as e:
        import traceback
        check(tr("dispositivi collegati: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}", interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_triage_evt_paging(check):
    """(3.0.7) Triage dei dischi (comando della preparazione «solo file system» e più analisi in un solo avvio), registri
    eventi .evt di Windows XP (eventi sintetici passati al lettore: accessi di persona tenuti, accessi di rete scartati,
    sorgente controllata) e file di paging e di ibernazione dichiarati tra gli artefatti (solo quelli nella radice)."""
    import types
    import forense_gui as G
    import forense_estesa as fx
    import forense_art_windows_altri as fxa

    class A0:
        def __init__(self):
            self.v = []

        def add(self, cat, ts, title, detail="", user="", src=None, data=None):
            self.v.append((cat, ts, title, detail, data or {}))
    # 1. comando della preparazione
    salva_popen = G.subprocess.Popen
    visti = []

    class P0:
        stdout = []

        def __init__(self, cmd, **k):
            visti.append(list(cmd))

        def wait(self):
            return 0
    try:
        G.subprocess.Popen = P0
        G.Prep().start(Path("caso"), image="\\\\.\\PhysicalDrive9", no_hash=True, triage=True)
        G.Prep().start(Path("caso"), add=["indice", "archivi", "ocr"])
        G.Prep().start(Path("caso"), add="ocr")
        a, b, c = visti
        ok = (all(x in a for x in ("--triage", "--no-indice", "--no-hash")) and "--aggiungi" not in a
              and b[b.index("--aggiungi") + 1:] == ["indice", "archivi", "ocr"] and c[c.index("--aggiungi") + 1:] == ["ocr"])
        check(tr("triage dei dischi: preparazione con il solo elenco dei file (senza hash del disco né indice) e analisi scelte avviate insieme"),
              ok, f"{a[4:]} {b[4:]} {c[4:]}"[:200], interno=True)
    except Exception as e:
        check(tr("triage dei dischi: preparazione con il solo elenco dei file (senza hash del disco né indice) e analisi scelte avviate insieme"),
              False, f"{type(e).__name__}: {e}"[:200], interno=True)
    finally:
        G.subprocess.Popen = salva_popen
    # 1b. (3.0.7) triage sul computer acceso: volumi montati riconosciuti, dischi interni e di sistema proposti a parte
    try:
        import forense_dispositivi as fd
        B = "\\"
        vol = [B * 2 + "." + B + "c:", "/dev/disk3s1", "/dev/sda2", "/dev/nvme0n1p3", "/dev/mapper/luks-abc", "/dev/dm-0"]
        interi = [B * 2 + "." + B + "PhysicalDrive0", "/dev/rdisk4", "/dev/sdb"]
        d_usb = {"esterno": True, "sistema": False}
        d_int = {"esterno": False, "sistema": False}
        d_sis = {"esterno": False, "sistema": True}
        v_sis = {"esterno": False, "sistema": True, "volume": True, "disco": "X", "percorso": "V"}
        v_usb = {"esterno": True, "sistema": False, "volume": True, "disco": "Y", "percorso": "W"}
        got = ([x for x in vol if not (fd.is_volume(x) and fd.is_dispositivo(x))], [x for x in interi if fd.is_volume(x)],
               [fd.normale(vol[0]), fd.nome(vol[0]), fd.normale(vol[1])],
               [fd.proponibile(x) for x in (d_usb, d_int, d_sis, v_sis, v_usb)],
               [fd.di_questo_computer(x) for x in (d_usb, d_int, d_sis, v_sis, v_usb)],
               [fd.live(x) for x in (d_usb, d_int, d_sis, v_sis, v_usb)], [fd.disco_esaminato(v_sis), fd.disco_esaminato({"percorso": "P"})])
        att = ([], [], [B * 2 + "." + B + "C:", "volume_C", "/dev/rdisk3s1"], [True, False, False, False, False],
               [False, True, True, True, False], [False, True, True, True, False], ["X", "P"])
        check(tr("triage sul computer acceso: volumi montati riconosciuti e scritti in un solo modo; dischi interni, disco del sistema "
                 "e loro volumi proposti a parte da quelli collegati e segnati come lettura di un sistema in uso"), got == att, _diversi(got, att), interno=True)
    except Exception as e:
        check(tr("triage sul computer acceso: volumi montati riconosciuti e scritti in un solo modo; dischi interni, disco del sistema "
                 "e loro volumi proposti a parte da quelli collegati e segnati come lettura di un sistema in uso"), False, f"{type(e).__name__}: {e}"[:200], interno=True)
    # 1c. (3.0.7) macOS: i volumi APFS si propongono come contenitore (risposte di diskutil finte: gira su ogni sistema)
    nome_mac = tr("triage su macOS (diskutil simulato): i volumi APFS con dati proposti dal loro punto di montaggio, volumi di "
                  "servizio e di sistema esclusi, disco fisico del contenitore riconosciuto anche per la cartella del caso")
    try:
        import plistlib
        import forense_dispositivi as fd
        elenco_dischi = {"AllDisksAndPartitions": [
            {"DeviceIdentifier": "disk0", "Partitions": [{"DeviceIdentifier": "disk0s1", "Content": "Apple_APFS_ISC", "Size": 500 << 20},
                                                         {"DeviceIdentifier": "disk0s2", "Content": "Apple_APFS", "Size": 400 << 30}]},
            {"DeviceIdentifier": "disk1", "APFSVolumes": [{"DeviceIdentifier": "disk1s1", "MountPoint": "/System/Volumes/iSCPreboot", "VolumeName": "iSCPreboot"}]},
            {"DeviceIdentifier": "disk3", "APFSVolumes": [
                {"DeviceIdentifier": "disk3s1", "VolumeName": "Macintosh HD", "MountedSnapshots": [{"SnapshotBSD": "disk3s1s1", "SnapshotMountPoint": "/"}]},
                {"DeviceIdentifier": "disk3s2", "MountPoint": "/System/Volumes/Preboot", "VolumeName": "Preboot"},
                {"DeviceIdentifier": "disk3s5", "MountPoint": "/System/Volumes/Data", "VolumeName": "Data"}]},
            {"DeviceIdentifier": "disk4", "Partitions": [{"DeviceIdentifier": "disk4s1", "Content": "Windows_NTFS", "Size": 30 << 30,
                                                         "MountPoint": "/Volumes/USB", "VolumeName": "USB", "VolumeUUID": "U-1"}]}]}
        contenitori = {"Containers": [
            {"ContainerReference": "disk1", "CapacityCeiling": 500 << 20, "PhysicalStores": [{"DeviceIdentifier": "disk0s1"}],
             "Volumes": [{"DeviceIdentifier": "disk1s1", "Name": "iSCPreboot", "Roles": ["Preboot"]}, {"DeviceIdentifier": "disk1s2", "Name": "xART", "Roles": ["xART"]}]},
            {"ContainerReference": "disk3", "CapacityCeiling": 400 << 30, "APFSContainerUUID": "C-3", "PhysicalStores": [{"DeviceIdentifier": "disk0s2"}],
             "Volumes": [{"DeviceIdentifier": "disk3s1", "Name": "Macintosh HD", "Roles": ["System"], "Encryption": True},
                         {"DeviceIdentifier": "disk3s2", "Name": "Preboot", "Roles": ["Preboot"]},
                         {"DeviceIdentifier": "disk3s5", "Name": "Data", "Roles": ["Data"], "Encryption": True},
                         {"DeviceIdentifier": "disk3s6", "Name": "VM", "Roles": ["VM"]}]}]}

        def finto(cmd, timeout=30):
            c = [str(x) for x in cmd]
            if c[:3] == ["diskutil", "apfs", "list"]:
                return plistlib.dumps(contenitori)
            if c[:2] == ["diskutil", "list"]:
                return plistlib.dumps(elenco_dischi)
            if c[:2] == ["diskutil", "info"]:
                return plistlib.dumps({"ParentWholeDisk": "disk3", "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]})
            if c[0] == "df":
                return b"Filesystem 512-blocks Used Available Capacity Mounted on\n/dev/disk3s5 1 1 1 1% /System/Volumes/Data\n"
            return b""
        salva_run = fd._run
        try:
            fd._run = finto
            dd = [{"percorso": "/dev/rdisk0", "esterno": False, "bus": "Apple Fabric", "sola_lettura": False},
                  {"percorso": "/dev/rdisk4", "esterno": True, "bus": "USB", "sola_lettura": False}]
            vv = fd._volumi_mac(dd)
            caso_su = fd._disco_di_mac("/Users/x/casi")
        finally:
            fd._run = salva_run
        cont = next((v for v in vv if v["percorso"] == "/System/Volumes/Data"), {})
        got = (sorted(v["percorso"] for v in vv), cont.get("modello"), cont.get("sistema"), cont.get("esterno"), cont.get("disco"),
               cont.get("cifrato"), cont.get("size"), cont.get("montato_logico"), fd.is_dispositivo(cont.get("percorso")),
               fd.di_questo_computer(cont), fd.proponibile(cont),
               next((v.get("disco") for v in vv if v["percorso"] == "/dev/rdisk4s1"), None), caso_su, fd.disco_esaminato(cont) == caso_su,
               dd[0].get("non_leggibile"), dd[1].get("non_leggibile"))    # disco interno coi dati cifrati: non si sceglie
        att = (["/System/Volumes/Data", "/dev/rdisk4s1"], "Volume Macintosh HD - Data", True, False, "/dev/rdisk0", "filevault", 400 << 30,
               True, False, True, False, "/dev/rdisk4", "/dev/rdisk0", True, True, None)
        check(nome_mac, got == att, _diversi(got, att), interno=True)
    except Exception as e:
        check(nome_mac, False, f"{type(e).__name__}: {e}"[:200], interno=True)
    # 1d. (3.0.7) triage di un disco FAT/exFAT: all'apertura del caso le date non si ricalcolano finché l'elenco è rinviato
    nome_date = tr("triage di un disco FAT/exFAT: all'apertura del caso nessun ricalcolo delle date (e nessun elenco di tutto il disco) "
                   "finché l'elenco dei file è rinviato; il ricalcolo dei casi vecchi resta")
    try:
        import contextlib
        import tempfile
        import forense_fuso as ff
        chiamate = []
        salva_ff = (ff.rifai_timeline_fuso, ff.tsk_neutro)
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "caso.sqlite"
            db.write_bytes(b"")

            def finto_caso(rinviato):
                m = {"fuso_dispositivo": {"tz": "Europe/Rome"}, "partitions": [{"offset": 2048, "readable": True, "fs": "exFAT"}]}
                if rinviato:
                    m["elenco_rinviato"] = True
                return types.SimpleNamespace(meta=m, db_path=db, save=lambda: None, log=lambda *a, **k: None)
            try:
                ff.rifai_timeline_fuso = lambda case, con: chiamate.append(1) or True
                ff.tsk_neutro = lambda case: True
                c1, c2 = finto_caso(True), finto_caso(False)
                with contextlib.redirect_stdout(io.StringIO()):
                    r1 = ff.ripara_date_fat(c1)
                    n1 = len(chiamate)
                    r2 = ff.ripara_date_fat(c2)
            finally:
                ff.rifai_timeline_fuso, ff.tsk_neutro = salva_ff
        got = (r1, n1, "tsk_fuso" in c1.meta, r2, len(chiamate), c2.meta.get("tsk_fuso") == ff.TSK_FUSO_MARCA)
        att = (False, 0, False, True, 1, True)
        check(nome_date, got == att, _diversi(got, att), interno=True)
    except Exception as e:
        check(nome_date, False, f"{type(e).__name__}: {e}"[:200], interno=True)
    # 1e. (3.0.7) triage di un volume montato letto attraverso il sistema: una cartella di prova fa da volume
    nome_mont = tr("triage di un volume montato: caso aperto senza elenco, cartelle lette dal sistema quando si aprono, file letti "
                   "uguali agli originali, collegamenti non seguiti, elenco completo con l'analisi «elenco» senza la cartella del caso")
    nome_rif = tr("triage di un volume montato: rifiutato se la cartella del caso sta sul disco da esaminare")
    try:
        import contextlib
        import sqlite3 as _sq
        import tempfile
        import forense_dispositivi as fd
        import forense_gui_albero as ga
        import forense_mobile as fmob
        salva_fd = (fd.elenco, fd.disco_di)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            vol = base / "volume"
            (vol / "documenti" / "sotto").mkdir(parents=True)
            (vol / "documenti" / "nota.txt").write_bytes(b"nota di prova\n")
            (vol / "documenti" / "sotto" / "relazione.txt").write_bytes(b"relazione\n" * 20)
            (vol / "radice.txt").write_bytes(b"radice\n")
            try:
                os.symlink("documenti/nota.txt", vol / "collegamento")
                coll = True
            except (OSError, NotImplementedError):        # Windows senza il permesso di creare collegamenti
                coll = False
            stesso = {"v": False}
            try:
                fd.elenco = lambda fresco=False: []
                fd.disco_di = lambda c: "DISCO-A" if stesso["v"] or str(Path(c).resolve()).startswith(str(vol)) else "DISCO-B"

                def prep(caso):
                    try:
                        with contextlib.redirect_stdout(io.StringIO()):
                            fmob.main(["prepara", "--image", str(vol), "--case", str(caso), "--logica", "--triage", "--no-hash", "--lingua", lg.lingua()])
                        return None
                    except SystemExit as e:
                        return str(e.code)
                stesso["v"] = True
                e0 = prep(base / "caso_no")
                check(nome_rif, bool(e0) and not (base / "caso_no").exists(), str(e0)[:200], interno=True)
                stesso["v"] = False
                e1 = prep(vol / "caso_dentro")            # cartella del caso dentro il volume: rifiutata anch'essa
                e2 = prep(base / "caso")
                case = fa.Case(base / "caso")
                part = case.meta["partitions"][0]["offset"]
                all_inizio = (case.meta.get("elenco_rinviato"), bool(case.meta.get("volume_montato")), (case.meta.get("triage") or {}).get("stato"))
                ga.lazy_dir(case, part, "")
                ga.lazy_dir(case, part, "documenti")
                ga.lazy_scarica(case)
                db = ga.lazy_apri(case)
                try:
                    rad = {r[0]: (r[1], r[2]) for r in db.execute("SELECT name, isdir, inode FROM nav WHERE part=? AND parent=''", (part,))}
                    sot = {r[0]: (r[1], r[2]) for r in db.execute("SELECT name, isdir, inode FROM nav WHERE part=? AND parent='documenti'", (part,))}
                finally:
                    db.close()
                letto = b"".join(fmob.stream(case, part, sot["nota.txt"][1])) if "nota.txt" in sot else None
                link = b"".join(fmob.stream(case, part, rad["collegamento"][1])) if coll and "collegamento" in rad else b"documenti/nota.txt"
                con = _sq.connect(case.db_path)
                con.executescript(fa.SCHEMA)
                n_prima = con.execute("SELECT COUNT(*) FROM files").fetchone()[0]
                with contextlib.redirect_stdout(io.StringIO()):
                    fatto = fa.run_addon(case, con, "elenco")
                nomi = {r[0] for r in con.execute("SELECT path FROM files")}
                nev = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                con.close()
                case2 = fa.Case(base / "caso")
                ga.lazy_scarica_tutti()
                ga._LAZY_HR.clear()
            finally:
                fd.elenco, fd.disco_di = salva_fd
            got = (bool(e1), e2, *all_inizio,
                   rad.get("documenti", (None,))[0], rad.get("radice.txt", (None,))[0], sorted(sot), letto, link, n_prima,
                   bool(fatto), {"documenti/nota.txt", "documenti/sotto/relazione.txt", "radice.txt"} <= nomi,
                   any(x.startswith("caso") for x in nomi), nev > 0, bool(case2.meta.get("elenco_rinviato")))
            att = (True, None, True, True, "da_proporre", 1, 0, ["nota.txt", "sotto"], b"nota di prova\n", b"documenti/nota.txt",
                   len(rad) + len(sot), True, True, False, True, False)
            check(nome_mont, got == att, _diversi(got, att), interno=True)
    except Exception as e:
        check(nome_mont, False, f"{type(e).__name__}: {e}"[:300], interno=True)
    # 1f. (3.0.8) triage di un volume montato: la data di ultimo accesso dei file aperti
    nome_acc = tr("triage di un volume montato: ultimo accesso letto prima dell'apertura e annotato nel registro una volta per file, "
                  "invariato dove il sistema lo protegge, nessuna annotazione se il volume è in sola lettura, conto nel report")
    try:
        import contextlib
        import tempfile
        import time as _time
        import forense_agent_report as far
        import forense_dispositivi as fd
        import forense_gui_albero as ga
        import forense_mobile as fmob
        salva_fd = (fd.elenco, fd.disco_di)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            vol = base / "volume"
            vol.mkdir()
            ora = _time.time()
            for nome, giorni in (("vecchio.txt", 2), ("recente.txt", 0), ("terzo.txt", 2)):
                (vol / nome).write_bytes(nome.encode() * 50)
                os.utime(vol / nome, (ora - 86400 * (1 + giorni), ora - 86400 * 2))   # accesso prima oppure dopo la modifica
            try:
                fd.elenco = lambda fresco=False: []
                fd.disco_di = lambda c: "DISCO-A" if str(Path(c).resolve()).startswith(str(vol)) else "DISCO-B"
                with contextlib.redirect_stdout(io.StringIO()):
                    fmob.main(["prepara", "--image", str(vol), "--case", str(base / "caso"), "--logica", "--triage", "--no-hash",
                               "--lingua", lg.lingua()])
                case = fa.Case(base / "caso")
                part = case.meta["partitions"][0]["offset"]
                vm = case.meta["volume_montato"]
                ga.lazy_dir(case, part, "")
                ga.lazy_scarica(case)
                db = ga.lazy_apri(case)
                try:
                    ino = {r[0]: r[1] for r in db.execute("SELECT name, inode FROM nav WHERE part=? AND parent=''", (part,))}
                finally:
                    db.close()
                prima = {n: os.stat(vol / n).st_atime_ns for n in ("vecchio.txt", "recente.txt", "terzo.txt")}
                letti = [b"".join(fmob.stream(case, part, ino[n])) == n.encode() * 50 for n in ("vecchio.txt", "recente.txt")]
                b"".join(fmob.stream(case, part, ino["vecchio.txt"]))            # seconda lettura: non si annota di nuovo
                conto = fmob.accessi_annotati(case)
                righe = [json.loads(x) for x in case.log_path.read_text(encoding="utf-8").splitlines()]
                voci = {v["file"]: v for r in righe if r["event"] == fmob.ACC_EVENTO for v in r["data"]["file"]}
                dopo = {n: os.stat(vol / n).st_atime_ns for n in prima}
                frase = "\n".join(far.montato_md(case.meta, case))
                vm["sola_lettura"] = True                                         # come un volume montato in sola lettura
                b"".join(fmob.stream(case, part, ino["terzo.txt"]))
                conto_sl = fmob.accessi_annotati(case)
                frase_sl = far.montato_accesso(vm, case)
                frase_307 = far.montato_accesso({k: v for k, v in vm.items() if k not in ("sola_lettura", "protezione_accesso")}, case)
                catena = fa.audit_verifica(case.log_path)["ok"]
                ga.lazy_scarica_tutti()
                ga._LAZY_HR.clear()
            finally:
                fd.elenco, fd.disco_di = salva_fd
            prot = fd.protezione_accesso()
            got = (vm.get("protezione_accesso") == prot, letti, conto[0], sorted(voci),
                   [voci[n]["accesso"] == fmob._acc_iso(prima[n]) for n in sorted(voci)],
                   all(dopo[n] == prima[n] for n in voci if voci[n]["protetto"]),
                   prot is not None or not any(v["protetto"] for v in voci.values()),
                   conto[1] == sum(1 for v in voci.values() if not v["protetto"]),
                   fmob.ACC_EVENTO in frase and "2" in frase, conto_sl == conto, fmob.ACC_EVENTO in frase_sl,
                   fmob.ACC_EVENTO in frase_307, len({frase_sl, frase_307, fd.avvertenza_montato(True), fd.avvertenza_montato(False)}), catena)
            att = (True, [True, True], 2, ["recente.txt", "vecchio.txt"], [True, True], True, True, True, True, True, False, False, 4, True)
            check(nome_acc, got == att, _diversi(got, att), interno=True)
    except Exception as e:
        check(nome_acc, False, f"{type(e).__name__}: {e}"[:300], interno=True)
    # 2. registri .evt di Windows XP
    salva = {k: getattr(fx, k) for k in ("hive_rows", "fetch", "fw")}
    salva_evt = fxa.evt_records
    try:
        t0 = 1216600000                                   # 2008-07-21 (secondi dal 1970)
        sid = "S-1-5-21-1-2-3-1004"
        eventi = {"secevent.evt": [(528, t0, "Security", ["jean", "M57", "(0x0,0x1A2B)", "2", "User32", "Negotiate", "M57-JEAN"], sid, False),
                                   (528, t0 + 1, "Security", ["jean", "M57", "(0x0,0x1A2C)", "3", "NtLmSsp", "NTLM", "ALTRO"], sid, False),
                                   (529, t0 + 2, "Security", ["ospite", "M57", "2", "User32", "Negotiate", "M57-JEAN"], "", False),
                                   (551, t0 + 3, "Security", ["jean", "M57", "(0x0,0x1A2B)"], sid, True),
                                   (517, t0 + 4, "Security", ["SYSTEM", "NT AUTHORITY"], "", False)],
                  "sysevent.evt": [(6005, t0 + 5, "EventLog", [], "", False), (6005, t0 + 6, "AltraSorgente", [], "", False),
                                   (6006, t0 + 7, "EventLog", [], "", False)]}
        fx.hive_rows = lambda ctx, part, like: ([(0, 1, 0, like)] if like.split("/")[-1] in eventi else [])
        fx.fetch = lambda ctx, part, inode, path, limit=0: path
        fxa.evt_records = lambda f, ids, stats=None: [e for e in eventi.get(str(f).split("/")[-1], []) if e[0] in ids]
        A = A0()
        try:
            import pyevt  # noqa: F401
            fxa.win_eventi_xp(A, types.SimpleNamespace(), 0)
            got = [(d.get("evento"), ti) for c, _t, ti, _de, d in A.v if c == "eventi"]
            atteso = [(528, tr("Accesso: {v1} ({v2})").format(v1="jean", v2=tr("interattivo"))),
                      (529, tr("Accesso fallito: {v1}").format(v1="ospite")),
                      (551, tr("Uscita: {v1}").format(v1="jean") + tr(" (record recuperato)")), (517, None), (6005, None), (6006, None)]
            ok = ([g[0] for g in got] == [a[0] for a in atteso] and all(a[1] is None or a[1] == g[1] for g, a in zip(got, atteso))
                  and sum(1 for c, *_ in A.v if c == "sistema") == 2)
            check(tr("Eventi di Windows XP (.evt): accessi di persona (528), falliti (529), uscite (551), registro cancellato (517), "
                     "accensioni e spegnimenti (6005, 6006); accessi di rete e altre sorgenti scartati"), ok, f"{got}"[:200], interno=True)
        except ImportError:
            check(tr("Eventi di Windows XP (.evt): accessi di persona (528), falliti (529), uscite (551), registro cancellato (517), "
                     "accensioni e spegnimenti (6005, 6006); accessi di rete e altre sorgenti scartati"), False, tr("manca il modulo pyevt (libevt)"), interno=True)
        # 3. file di paging e di ibernazione
        presenti = {"pagefile.sys": [(0, 10, 0, "pagefile.sys"), (0, 11, 0, "Backup/pagefile.sys")],
                    "hiberfil.sys": [(0, 12, 0, "hiberfil.sys")], "swapfile.sys": []}
        fx.fw = lambda ctx, part, like, deleted_ok=False: presenti.get(like, [])
        hr = types.SimpleNamespace(read=lambda p, inode, n=4096, tail=0: ({10: 805306368, 12: 2147483648}.get(inode), b"hibr\x00\x00\x00\x00" if inode == 12 else b"\x00" * 8, b""))
        A = A0()
        fxa.win_paging(A, types.SimpleNamespace(hr=hr, case=None), 0)
        got = [(d.get("file"), d.get("dimensione")) for _c, _t, _ti, _de, d in A.v]
        hib = next((de for _c, _t, _ti, de, d in A.v if d.get("file") == "hiberfil.sys"), "")
        check(tr("file di paging e di ibernazione: dichiarati tra gli artefatti di sistema quelli nella radice, con dimensione, primi byte di hiberfil.sys e limiti"),
              got == [("pagefile.sys", 805306368), ("hiberfil.sys", 2147483648)] and "hibr" in hib
              and all(c == "sistema" and tr("RepertIA non interpreta questo file") in de for c, _t, _ti, de, _d in A.v), f"{got}"[:160], interno=True)
    except Exception as e:
        import traceback
        check(tr("registri .evt e file di paging: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-200:]}"[:300], interno=True)
    finally:
        for k, v in salva.items():
            setattr(fx, k, v)
        fxa.evt_records = salva_evt


def controlli_triage_cartelle(check):
    """(3.0.7) Triage dei dischi, prima fase: lettore delle cartelle NTFS dall'indice $I30 (indice costruito qui: due voci
    in $INDEX_ROOT, una nel primo blocco di $INDEX_ALLOCATION, una in un blocco che la $BITMAP dà per non in uso) e
    piano dell'interrogazione delle sottocartelle nell'albero (difetto trovato su un volume con 2,4 milioni di nomi)."""
    import struct
    try:
        import forense_estesa  # noqa: F401
        import forense_mft as fm

        def voce(ref, nome, ns, cart, size):
            n16 = nome.encode("utf-16-le")
            c = (struct.pack("<Q", 5) + struct.pack("<QQQQ", *([133000000000000000] * 4)) + struct.pack("<QQ", size, size)
                 + struct.pack("<II", 0x10000000 if cart else 0x20, 0) + bytes([len(nome), ns]) + n16)
            c += bytes(-len(c) % 8)
            return struct.pack("<QHHI", ref, 16 + len(c), len(c), 0) + c
        fine = struct.pack("<QHHI", 0, 16, 0, 2)
        e_root = voce(40, "relazione.docx", 1, False, 1234) + voce(40, "RELAZI~1.DOC", 2, False, 1234) + voce(5, ".", 3, True, 0) + fine
        root = struct.pack("<IIIB3x", 0x30, 1, 4096, 1) + struct.pack("<IIII", 16, 16 + len(e_root), 16 + len(e_root), 1) + e_root

        def blocco(ent):
            b = bytearray(4096)
            b[:4] = b"INDX"
            struct.pack_into("<HH", b, 4, 0x28, 9)
            struct.pack_into("<IIII", b, 0x18, 0x28, 0x28 + len(ent), 4096 - 0x18, 0)
            b[0x40:0x40 + len(ent)] = ent
            for k in range(1, 9):                       # array di aggiornamento: l'ultima coppia di byte di ogni settore
                q = k * 512 - 2
                b[0x28 + 2 * k:0x28 + 2 * k + 2] = b[q:q + 2]
                b[q:q + 2] = b"\x07\x00"
            b[0x28:0x2A] = b"\x07\x00"
            return bytes(b)
        alloc = blocco(voce(41, "Documenti", 1, True, 0) + voce(42, "in_blocco.txt", 3, False, 77) + fine) + blocco(voce(43, "vecchio.txt", 1, False, 9) + fine)
        dati = {(0x90, 1): root, (0xA0, 2): alloc, (0xB0, 3): b"\x01"}

        class Info:
            def __init__(self, ty, i, n):
                self.name, self.type, self.id, self.size = b"$I30", ty, i, n

        class Attr:
            def __init__(self, ty, i, n):
                self.info = Info(ty, i, n)

        class File0:
            def __iter__(self):
                return iter([Attr(ty, i, len(d)) for (ty, i), d in dati.items()])

            def read_random(self, off, n, ty, i):
                return dati[(int(ty), int(i))][off:off + n]

        class Fs0:
            def open_meta(self, inode):
                return File0()
        v = {x["nome"]: x for x in fm.ntfs_cartella(Fs0(), 5)}
        ok = (set(v) == {"relazione.docx", "Documenti", "in_blocco.txt"} and v["Documenti"]["cartella"] and v["Documenti"]["size"] is None
              and not v["relazione.docx"]["cartella"] and v["relazione.docx"]["size"] == 1234 and v["relazione.docx"]["inode"] == "40"
              and v["in_blocco.txt"]["size"] == 77 and str(v["relazione.docx"]["m"] or "").startswith("20") and not any(x["cancellato"] for x in v.values()))
        check(tr("triage dei dischi NTFS: cartella letta dal suo indice dei nomi (voci dell'indice in radice e nei blocchi in uso; scartati nome DOS, blocco non in uso e la cartella stessa)"), ok, str(sorted(v))[:160], interno=True)
    except Exception as e:
        check(tr("triage dei dischi NTFS: cartella letta dal suo indice dei nomi (voci dell'indice in radice e nei blocchi in uso; scartati nome DOS, blocco non in uso e la cartella stessa)"), False, f"{type(e).__name__}: {e}"[:200], interno=True)
    try:
        import forense_gui as G  # noqa: F401
        import forense_gui_albero as ga
        import sqlite3
        con = sqlite3.connect(":memory:")
        con.executescript(ga.LAZY_SCHEMA)
        piano = " | ".join(str(r[3]) for r in con.execute("EXPLAIN QUERY PLAN " + ga.NAV_TREE_SQL, (0, "Windows")))
        con.close()
        check(tr("albero del File System: le sottocartelle si cercano con l'indice per cartella madre, senza scorrere tutta la partizione"), "nav_parent" in piano and "nav_path" not in piano, piano[:160], interno=True)
    except Exception as e:
        check(tr("albero del File System: le sottocartelle si cercano con l'indice per cartella madre, senza scorrere tutta la partizione"), False, f"{type(e).__name__}: {e}"[:200], interno=True)


def controlli_raccolta(check):
    """(3.0.7) Raccolta in archivio: zip con manifest (percorso originale, offset, inode, stato, quattro date UTC, SHA-256),
    date anche nelle voci, impronta dell'archivio accanto, file illeggibile che resta nel manifest con l'avviso, write
    blocker dichiarato e sola lettura rilevata tenuti distinti; l'archivio riaperto come sorgente logica ridà ai file
    percorso, stato e date d'origine e non elenca i file di servizio."""
    import contextlib
    import csv
    import sqlite3
    import types
    import forense_mobile as fm
    import forense_raccolta as fr
    import forense_agent_report as far
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_raccolta_"))
    try:
        cont = {"Documenti/relazione.txt": b"relazione di prova\n" * 40, "Documenti/foto.jpg": bytes(range(256)) * 9,
                "Documenti/relazione.txt:Zone.Identifier": b"[ZoneTransfer]\r\nZoneId=3\r\n", "$RECYCLE.BIN/vecchio.doc": b"cancellato ma leggibile",
                "Documenti/rotto.bin": b"meta"}
        voci = [{"percorso": "/" + p, "part": 2048, "inode": f"{40 + k}-128-{k}", "cancellato": p.startswith("$RECYCLE"), "size": None if "rotto" in p else len(b),
                 "mtime": f"2024-0{k + 1}-02T03:04:05", "atime": f"2024-0{k + 1}-03T00:00:00" if k % 2 == 0 else None,
                 "ctime": f"2024-0{k + 1}-04T10:20:30", "crtime": f"2023-12-0{k + 1}T08:00:00"} for k, (p, b) in enumerate(cont.items())]

        def leggi(v):
            b = cont[v["percorso"][1:]]
            yield b
            if "rotto" in v["percorso"]:
                raise OSError("settore illeggibile (finto)")
        dati = {"versione": fa.APP_VERSION, "caso": "Caso di collaudo", "data_utc": "2026-11-24T10:00:00Z", "operatore": "Operatore di prova",
                "sorgente": {"descrizione": "PhysicalDrive9", "dispositivo": True, "modello": "Pendrive di prova", "seriale": "PROVA0001",
                             "bus": "USB", "size": 123, "sola_lettura": True},
                "write_blocker": tr("sì, dichiarato dall'operatore")}
        fine = lambda: {"sola_lettura_rilevata": {"alla_preparazione": True, "all_inizio": True, "alla_fine": False, "fonte": "/sys/block/sdb/ro",
                                                  "volumi_montati": [{"volume": "/dev/sdb1", "dove": "/media/x", "scrittura": True}]},
                        "write_blocker_dichiarato": "si", "avvisi_dispositivo": ["avviso di prova sul dispositivo"]}
        z = tmp / "raccolta.zip"
        riep = fr.scrivi(z, voci, leggi, dati, None, None, fine)
        with zipfile.ZipFile(z) as zf:
            man = json.loads(zf.read("manifest.json").decode("utf-8"))
            righe_csv = list(csv.reader(io.StringIO(zf.read("manifest.csv").decode("utf-8-sig")), delimiter=";"))
            leggimi = zf.read("LEGGIMI.txt").decode("utf-8")
            per = {x["percorso_originale"]: x for x in man["file"]}
            uguali = all(zf.read(x["voce_archivio"]) == cont[p[1:]] and x["sha256"] == hashlib.sha256(cont[p[1:]]).hexdigest()
                         and x["byte"] == len(cont[p[1:]]) for p, x in per.items())
            ut = []
            for x in man["file"]:               # campo UT (0x5455) delle voci: l'istante UTC della data di modifica
                ex, i, t = zf.getinfo(x["voce_archivio"]).extra, 0, None
                while i + 4 <= len(ex):
                    hid, sz = struct.unpack("<HH", ex[i:i + 4])
                    if hid == 0x5455:
                        t = struct.unpack("<i", ex[i + 5:i + 9])[0]
                    i += 4 + sz
                ut.append(t is not None and dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") == x["modificato_utc"])
            integro = zf.testzip() is None
        v0 = voci[0]
        got = (integro, len(man["file"]), len(righe_csv) - 1, righe_csv[0] == fr.COLONNE, uguali, all(ut),
               [per[v0["percorso"]][k] for k in ("partizione_offset", "inode", "cancellato", "modificato_utc", "accesso_utc", "modifica_metadati_utc", "creato_utc")],
               per["/$RECYCLE.BIN/vecchio.doc"]["cancellato"], per["/Documenti/relazione.txt:Zone.Identifier"]["esito"],
               riep["con_avvisi"], per["/Documenti/rotto.bin"]["esito"] != "ok" and per["/Documenti/rotto.bin"]["byte"] == 4,
               Path(str(z) + ".sha256.txt").read_text(encoding="utf-8").split()[0] == hashlib.sha256(z.read_bytes()).hexdigest() == riep["sha256_archivio"],
               os.access(z, os.W_OK), man["raccolta"]["formato"] == fr.FORMATO)
        att = (True, 5, 5, True, True, True, [2048, "40-128-0", False, "2024-01-02T03:04:05", "2024-01-03T00:00:00", "2024-01-04T10:20:30", "2023-12-01T08:00:00"],
               True, "ok", 1, True, True, False, True)
        check(tr("raccolta in archivio: zip integro con manifest.csv e manifest.json (percorso originale, offset, inode, stato, quattro "
                 "date UTC, SHA-256 di ogni file), date anche nelle voci, flussi alternativi come voci a sé, file illeggibile nel "
                 "manifest con l'avviso, impronta dell'archivio accanto, archivio in sola lettura"), got == att, _diversi(got, att), interno=True)
        rc = man["raccolta"]
        dich = [r for r in leggimi.splitlines() if r.startswith(tr("Write blocker, DICHIARATO DALL'OPERATORE: {w}").split("{")[0])]
        ril = [r for r in leggimi.splitlines() if "/sys/block/sdb/ro" in r]
        vecchio = {k: v for k, v in rc.items() if k not in ("write_blocker_dichiarato", "sola_lettura_rilevata", "avvisi_dispositivo")}
        got = (rc.get("write_blocker_dichiarato"), (rc.get("sola_lettura_rilevata") or {}).get("alla_fine"), rc.get("avvisi_dispositivo"),
               len(dich), len(ril), "avviso di prova sul dispositivo" in leggimi, "/dev/sdb1" in leggimi, "PROVA0001" in leggimi,
               len(fr.leggimi(vecchio)) > 8)
        att = ("si", False, ["avviso di prova sul dispositivo"], 1, 1, True, True, True, True)
        check(tr("raccolta da un dispositivo collegato: nel manifest e nel LEGGIMI il write blocker dichiarato dall'operatore e la sola "
                 "lettura rilevata dal sistema (alla preparazione, all'inizio e alla fine) sono dati distinti, con volumi montati e avvisi"),
              got == att, _diversi(got, att), interno=True)

        b = types.SimpleNamespace(case=str(tmp / "caso"), image=str(z), no_hash=True, no_indice=True, hash_file=False, chat=False,
                                  leapp=False, drone=False, logica=True, decomprimi=False, info=None, lingua=None, fuso="UTC",
                                  keychain=None, sysdiagnose=None, wa_backup=False, trascrizione=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fm.cmd_prepara(b)
        c2 = fa.Case(tmp / "caso")
        con = sqlite3.connect(str(c2.db_path))
        righe2 = {p: (ino, de) for ino, de, p in con.execute("SELECT inode, deleted, path FROM files")}
        con.close()
        mxc = fm.mx(c2)
        mf = {p: (m, at, c, cr, src) for p, m, at, c, cr, src in mxc.execute("SELECT path, mtime, atime, ctime, crtime, datesrc FROM mobile_files")}
        orig = {i: (po, io_, h) for i, po, io_, h in mxc.execute("SELECT id, part_orig, inode_orig, sha256 FROM raccolta_file")}
        mxc.close()
        sbagli = []
        for x in man["file"]:
            p2 = f"partizione_{x['partizione_offset']}/" + x["percorso_originale"].strip("/")
            if p2 not in righe2 or p2 not in mf:
                sbagli.append(("manca", p2))
                continue
            ino2, del2 = righe2[p2]
            date = tuple(x[k] or None for k in ("modificato_utc", "accesso_utc", "modifica_metadati_utc", "creato_utc"))
            if mf[p2][:4] != date or mf[p2][4] != "raccolta" or bool(del2) != x["cancellato"] \
                    or orig.get(int(ino2)) != (int(x["partizione_offset"]), str(x["inode"]), x["sha256"]):
                sbagli.append((p2, mf[p2], date, del2, orig.get(int(ino2))))
        uno = per["/Documenti/foto.jpg"]
        scheda = fm.istat_text(c2, int(c2.meta["partitions"][0]["offset"]), righe2.get("partizione_2048/Documenti/foto.jpg", (0, 0))[0])
        with contextlib.redirect_stdout(io.StringIO()):
            rep = far.write_report(c2).read_text(encoding="utf-8")
        got = ((c2.meta.get("raccolta_origine") or {}).get("formato"), sbagli, len(orig),
               [p for p in righe2 if Path(p).name in fr.FILE_DI_SERVIZIO], f"inode {uno['inode']}" in scheda and uno["sha256"] in scheda,
               all(x in rep for x in ("2026-11-24T10:00:00Z", "PhysicalDrive9", "PROVA0001", "Operatore di prova", "avviso di prova sul dispositivo")),
               "PhysicalDrive9" in "\n".join(__import__("forense_estesa").prompt_extra(c2)),
               fr.manifest_di(_caso_logico(tmp, "qualsiasi", {"a.txt": "x", "manifest.json": "{\"altro\": 1}"})[1]))
        att = (fr.FORMATO, [], 5, [], True, True, True, None)
        check(tr("raccolta riaperta come sorgente logica: riconosciuta, i file riprendono percorso, stato (cancellato o no) e le quattro "
                 "date della sorgente d'origine dal manifest, inode e SHA-256 della raccolta nella scheda Metadati; manifest e LEGGIMI "
                 "non sono elencati fra i file; report e istruzioni dell'agente lo dicono; uno zip qualsiasi non è preso per una raccolta"),
              got == att, _diversi(got, att), interno=True)
    except Exception as e:
        import traceback
        check(tr("raccolta in archivio: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-400:]}", interno=True)
    finally:
        for p in tmp.rglob("*"):
            try:
                os.chmod(p, 0o666)
            except OSError:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_chiudi(check):
    """(3.0.6) Pulsante «Chiudi»: con lavori in corso (agente, operazioni in background) li elenca e chiude solo con la
    conferma; un RepertIA avviato davvero si ferma dalla pagina e esce con codice 0, quello che chiude la sua finestra
    (il .bat su Windows, il terminale su Linux, avvia.command sul Mac)."""
    import queue
    import urllib.request
    import forense_gui as G
    spenti = []
    vero_spegni, vero_busy, veri_task = G._spegni, G.SES.busy, dict(G.SES.tasks)
    try:
        G._spegni = lambda: spenti.append(1)
        G.SES.busy = True
        G.SES.tasks = {"collaudo_finto": {"done": False, "progress": ""}}
        r1 = G.chiudi({})
        lavori = len(r1.get("lavori") or [])
        r2 = G.chiudi({"forza": True})
        import time as _t
        _t.sleep(0.2)
        G.SES.busy, G.SES.tasks = False, {}
        r3 = G.chiudi({})
        _t.sleep(0.2)
        got = (r1.get("chiuso"), lavori, r2.get("chiuso"), r3.get("chiuso"), r3.get("lavori"), len(spenti))
        att = (False, 2, True, True, None, 2)
        check(tr("pulsante «Chiudi»: con lavori in corso (agente, operazioni in background) li elenca e chiude solo con "
                 "la conferma"), got == att, str(got), interno=True)
    finally:
        G._spegni, G.SES.busy, G.SES.tasks = vero_spegni, vero_busy, veri_task
    # RepertIA vero, senza browser: «Chiudi» dalla pagina e uscita con codice 0
    env = dict(os.environ, FORENSE_NO_BROWSER="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.Popen([sys.executable, "-u", str(HERE / "forense_gui.py")], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env)
    righe = queue.Queue()
    threading_ = __import__("threading")
    threading_.Thread(target=lambda: [righe.put(x.decode("utf-8", "replace")) for x in proc.stdout], daemon=True).start()
    rc, dettaglio, url = None, "", None
    try:
        fine = time.time() + 60
        while time.time() < fine and not url:
            try:
                x = righe.get(timeout=1)
            except queue.Empty:
                continue
            m = re.search(r"http://127\.0\.0\.1:\d+/", x)
            url = m.group(0) if m else None
        if not url:
            raise RuntimeError(tr("RepertIA non è partito"))
        pagina = urllib.request.urlopen(url, timeout=20).read().decode("utf-8", "replace")
        token = re.search(r'const TOKEN = "([^"]+)"', pagina).group(1)
        rq = urllib.request.Request(url + "api/chiudi", data=b"{}", method="POST",
                                    headers={"X-Token": token, "Content-Type": "application/json"})
        risposta = json.loads(urllib.request.urlopen(rq, timeout=20).read().decode("utf-8"))
        rc = proc.wait(timeout=30)
        try:
            urllib.request.urlopen(url, timeout=3)
            fermo = False
        except OSError:
            fermo = True
        dettaglio = str((risposta, rc, fermo))
        ok = risposta.get("chiuso") is True and rc == 0 and fermo
    except Exception as e:
        ok, dettaglio = False, f"{type(e).__name__}: {e}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
    check(tr("pulsante «Chiudi»: RepertIA avviato si ferma dalla pagina ed esce con codice 0 (si chiude la sua finestra)"),
          ok, dettaglio, interno=True)


# (3.0.6) video MPEG-TS di prova: 32x32, 3 fotogrammi H.264 e 0,6 s di audio AAC, fatto con ffmpeg (sorgenti lavfi
# «color» e «sine», niente dati di nessuno); gzip + base64, 3.948 byte
VIDEO_TS_PROVA = (
    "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"
)


def controlli_video_ts(check):
    """(3.0.6) Video MPEG-TS (.ts delle microSD e delle videocamere, .mts/.m2ts): riconosciuti dal contenuto (sincronismo
    0x47 ogni 188 o 192 byte) e mai dal solo nome, perché .ts è anche TypeScript; tra foto/video/audio e nelle anomalie
    (estensione falsa); anteprima: riscritto in MP4 senza ricodificare le immagini H.264, audio in AAC."""
    import base64
    import gzip
    import forense_estesa as fe
    import forense_gui  # noqa: F401  (forense_gui_anteprime si carica attraverso forense_gui)
    import forense_gui_anteprime as ga
    import forense_mobile_media as fmm
    ts = gzip.decompress(base64.b64decode("".join(VIDEO_TS_PROVA)))
    pacchetti = lambda passo, primo, n: b"".join(bytes(primo) + b"\x47" + bytes(passo - primo - 1) for _ in range(n))
    typescript = b"export function somma(a: number, b: number): number {\n  return a + b;\n}\n" * 20
    letture = []

    def leggi(part, inode, n):
        letture.append(n)
        return len(ts), ts[:n]
    got = (fmm.mpegts(ts[:8192]), fmm.mpegts(pacchetti(188, 0, 4)), fmm.mpegts(pacchetti(192, 4, 4)),
           fmm.mpegts(pacchetti(188, 0, 2)), fmm.mpegts(typescript), fmm.firma(ts[:32]),
           fmm.riconosci(None, 0, 1, ".ts", leggi), max(letture or [0]) > 32, fmm.EXT_TIPO.get(".ts"),
           fe.detect_sig(ts[:4096])[0], fe.detect_sig(typescript)[0], "ts" in fe.FAMILY_EXT["ts"] and "ts" in fe.MEDIA_FAM)
    att = ("ts", "ts", "m2ts", None, None, None, ("video", "ts"), True, None, "ts", None, True)
    check(tr("video MPEG-TS: riconosciuti dal contenuto (188 e 192 byte, anche senza estensione), non i file TypeScript .ts; "
             "tra i video e nelle anomalie"),
          got == att, str([(i, g, t2) for i, (g, t2) in enumerate(zip(got, att)) if g != t2])[:400], interno=True)
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_ts_"))
    try:
        f = tmp / "videocamera.ts"
        f.write_bytes(ts)
        (tmp / "programma.ts").write_bytes(typescript)
        if not ga.tool("ffmpeg"):
            check(tr("video MPEG-TS: anteprima riscritta in MP4 (H.264 copiato, audio AAC)"), False,
                  tr("ffmpeg non trovato"), interno=True)
            return
        out = ga.riscrivi_mp4(f, tmp / "videocamera.mp4")
        mp4 = out.read_bytes()
        try:
            ga.riscrivi_mp4(tmp / "programma.ts", tmp / "programma.mp4")
            rifiuto = False
        except ValueError:
            rifiuto = True
        got = (ga.video_codec(f), mp4[4:8], b"moov" in mp4, b"avc1" in mp4, b"mp4a" in mp4, mp4.index(b"moov") < mp4.index(b"mdat"),
               rifiuto, (tmp / "programma.mp4").exists(), f.read_bytes() == ts)
        att = ("h264", b"ftyp", True, True, True, True, True, False, True)
        check(tr("video MPEG-TS: anteprima riscritta in MP4 (H.264 copiato, audio AAC), file del reperto invariato; "
                 "un file che non è un video H.264 non si converte"),
              got == att, str([(i, g, t2) for i, (g, t2) in enumerate(zip(got, att)) if g != t2])[:400], interno=True)
    except Exception as e:
        import traceback
        check(tr("video MPEG-TS: preparazione delle prove"), False, f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}",
              interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class _RamVfs:
    """File system di MemProcFS finto: percorso -> byte; le cartelle si ricavano dai percorsi."""
    def __init__(self, files, cartelle=()):
        self.files = files
        self.dirs = set(cartelle)
        for p in files:
            parti = p.strip("/").split("/")
            for i in range(1, len(parti)):
                self.dirs.add("/" + "/".join(parti[:i]))

    def list(self, path):
        path = "/" + path.strip("/")
        if path != "/" and path not in self.dirs:
            raise RuntimeError("percorso assente")
        pre = path.rstrip("/") + "/"
        out = {}
        for d in self.dirs:
            if d.startswith(pre) and "/" not in d[len(pre):]:
                out[d[len(pre):]] = {"f_isdir": True, "size": 0, "name": d[len(pre):]}
        for f, b in self.files.items():
            if f.startswith(pre) and "/" not in f[len(pre):]:
                out[f[len(pre):]] = {"f_isdir": False, "size": len(b), "name": f[len(pre):]}
        return out

    def read(self, path, size, offset=0):
        return self.files[path][offset:offset + size]


class _RamProc:
    def __init__(self, pid, ppid, name, cmd, sid):
        self.pid, self.ppid, self.name, self.fullname, self.cmdline, self.sid = pid, ppid, name, name, cmd, sid
        self.pathuser, self.pathkernel = "C:\\Windows\\" + name, "\\Device\\HarddiskVolume3\\Windows\\" + name
        self.session, self.integrity, self.is_wow64, self.state = 1, 3, False, 0

    def module_list(self):
        import types
        return [types.SimpleNamespace(name=self.name, fullname=self.pathuser, base=0x7ff600000000, image_size=77824)]


class _RamChiave:
    """Chiave del registro come la espone MemProcFS: nome, sottochiavi, valori (nome, tipo, byte), ultima scrittura."""
    def __init__(self, name, valori=None, figli=(), time_int=133855762028500675):          # 2025-03-04 15:36:42 UTC
        import types
        self.name, self.time_int, self._figli = name, time_int, list(figli)
        self._valori = [types.SimpleNamespace(name=n, type=tp, value=b, size=len(b)) for n, (tp, b) in (valori or {}).items()]

    def subkeys(self):
        return self._figli

    def values(self):
        return self._valori


def _ram_registro():
    """HKLM\\SYSTEM finto: un servizio, un driver (escluso dai servizi) e un valore predefinito."""
    u = lambda s: s.encode("utf-16-le") + b"\0\0"
    dhcp = _RamChiave("Dhcp", {"Type": (4, (0x20).to_bytes(4, "little")), "Start": (4, (2).to_bytes(4, "little")),
                               "ImagePath": (2, u("%SystemRoot%\\system32\\svchost.exe -k Dhcp")), "ObjectName": (1, u("NT Authority\\LocalService")),
                               "DisplayName": (1, u("Client DHCP")), "DependOnService": (7, u("NSI") + u("Afd")[:-2] + b"\0\0"),
                               "(Default)": (1, u("predefinito"))})
    disk = _RamChiave("disk", {"Type": (4, (1).to_bytes(4, "little")), "Start": (4, (0).to_bytes(4, "little"))})
    return _RamChiave("SYSTEM", figli=[_RamChiave("Select"), _RamChiave("ControlSet001", figli=[_RamChiave("Services", figli=[dhcp, disk])])])


def _ram_motore(files, cartelle, processi, aperture, hive=()):
    """Modulo memprocfs finto: stessi nomi che forense_ram.py usa di quello vero. Un dump che comincia con NONWIN
    non si apre, come una memoria che MemProcFS non riconosce."""
    import types

    class Vmm:
        def __init__(self, args):
            aperture.append(list(args))
            with open(args[args.index("-device") + 1], "rb") as fh:
                if fh.read(6) == b"NONWIN":
                    raise RuntimeError("Vmm.init(): Initialization of vmm failed.")
            self.vfs = _RamVfs(files, cartelle)
            self.maps = types.SimpleNamespace(
                user=lambda: [{"sid": "S-1-5-21-1-2-3-1001", "name": "Mario Rossi"}],
                kdriver=lambda: [{"name": "Prova", "path": "\\Driver\\Prova", "service_key_name": "prova"}])

        def process_list(self):
            return list(processi)

        def reg_key(self, percorso):
            if percorso.upper() != "HKLM\\SYSTEM":
                raise RuntimeError("Vmm.reg_key: Failed.")
            return _ram_registro()

        def reg_hive_list(self):
            return [types.SimpleNamespace(name=n, name_short=c, size=len(files["/registry/hive_files/" + n + ".reghive"])) for n, c in hive]

        def close(self):
            aperture.append(["chiuso"])
    return types.SimpleNamespace(Vmm=Vmm, __version__="finto")


def controlli_ram(check):
    """(3.0.4) Dump della memoria RAM: il caso si prepara con un motore finto che risponde come MemProcFS (stessi file di
    testo, nello stesso formato). Si controlla ciò che fa RepertIA: avvio senza server dei simboli, copia dei file
    ancora in memoria, record MFT, artefatti, timeline, fuso, report, strumenti dell'agente, dump non riconosciuto."""
    import contextlib
    import io
    import types
    import forense_estesa as fx
    import forense_mobile as fm
    import forense_ram as fr
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_ram_"))
    testa = "  Process                      Pid Parent   Flag User             Create Time              Exit Time              "

    def proc(liv, nome, pid, ppid, utente, cre, fin="***"):
        s = ("-" * liv + " " + nome).ljust(testa.find("Pid") + 3 - len(str(pid))) + str(pid)
        s = s + str(ppid).rjust(testa.find("Parent") + 6 - len(s))
        s = s.ljust(testa.find("User")) + utente
        s = s.ljust(testa.find("Create Time")) + cre + " UTC"
        return s + ("  " + fin + " UTC" if fin != "***" else "***".rjust(25))

    U = "Mario Rossi"
    files = {
        "/sys/proc/proc.txt": "\n".join([
            testa, "-" * len(testa),
            proc(1, "System", 4, 0, "", "2025-03-07 19:35:07"),
            proc(2, "smss.exe", 400, 4, "SYSTEM", "2025-03-07 19:35:07"),
            proc(2, "notepad.exe", 8860, 5000, U, "2025-03-07 19:40:00"),      # il padre 5000 è nato DOPO: PID riusato
            proc(2, "cmd.exe", 5000, 400, U, "2025-03-07 19:41:00"),
            proc(2, "vecchio.exe", 7000, 400, U, "2025-03-07 19:36:00", "2025-03-07 19:37:00")]) + "\n",
        "/sys/net/netstat-v.txt": "\n".join([
            "   #    PID Proto  State        Src                           Dst                          Process              Time                     Object Address    Process Path",
            "-" * 160,
            "0000   8860 TCPv4  ESTABLISHED  10.0.2.152:50079              203.0.113.7:443              notepad.exe          2025-03-07 19:41:08 UTC  ffffe00922cb69f0  \\Device\\HarddiskVolume3\\Windows\\notepad.exe",
            "0001      4 TCPv4  LISTENING    0.0.0.0:445                   ***                          System               2025-03-07 19:35:14 UTC  ffffe00921290ea0  System"]) + "\n",
        "/sys/tasks/tasks.txt": "\n".join([
            "   # Task GUID                              Task Name                        Time (Most Recent)      User         Command Line :: Parameters",
            "-" * 150,
            "0000 {15C0A147-AE3C-4CB5-873B-152CDFF2D37D} \\Prova\\Copia notturna             2025-03-07 19:35:30 UTC Author       C:\\Prova\\copia.exe :: /tutto"]) + "\n",
        "/sys/services/services.txt": "   #    PID Start Type   State      Type Type    Obj Address  Name / Display Name\n" + "-" * 80 + "\n",
        "/sys/computername.txt": "PC-PROVA                        ",
        "/sys/version.txt": "10.0.26100",
        "/sys/architecture.txt": "X64",
        "/sys/time-boot.txt": "2025-03-07 19:35:01 UTC",
        "/sys/time-current.txt": "2025-03-07 19:41:25 UTC",
        "/sys/timezone.txt": "Central Europe Standard Time [UTC+1]         ",
        "/conf/config_symbolserver_enable.txt": "0",
        "/forensic/progress_percent.txt": "100",
        "/sys/sysinfo/sysinfo.txt": "Windows Information:\n  Computer Name:   PC-PROVA\n\nHardware Information:\n  Architecture:    X64\n"
                                    "  Physical Memory: 4 GB\n  CPU:             CPU di prova\n  BIOS Vendor:     Prova\n  System Vendor:   Prova S.p.A.\n\n"
                                    "Network Interfaces:\n  Interface #2:\n    DhcpNameServer:     10.0.2.1\n    DhcpIPAddress:      10.0.2.152\n",
        # oggetti file ancora in memoria: il primo è arrotondato a 4.096 byte dalla cache (zeri in coda), il secondo è intero
        "/forensic/files/ROOT/Users/Mario/Desktop/ffffe00925182300-nota.txt": b"nota in memoria\n" + bytes(4080),
        "/forensic/files/ROOT/Windows/ffffe00925182301-intero.bin": bytes(range(1, 251)) * 20,
        # record MFT: dimensione vera di nota.txt, un file piccolo col contenuto nel record, uno grande senza contenuto,
        # uno piccolo di cui MemProcFS restituisce solo zeri
        "/forensic/ntfs/1/Users/Mario/Desktop/nota.txt": b"nota in memoria\n",
        "/forensic/ntfs/1/Users/Mario/Desktop/piccolo.txt": b"residente!!\n",
        "/forensic/ntfs/1/Users/Mario/Desktop/grande.docx": bytes(500000),
        "/forensic/ntfs/1/Users/Mario/Desktop/zeri.txt": bytes(100),
        # registro in memoria: SOFTWARE (percorso troncato, file non in elenco), l'hive dell'utente (c'è solo il record
        # MFT, senza contenuto) e un hive che non serve agli artefatti
        "/forensic/ntfs/1/Users/Mario/NTUSER.DAT": bytes(300000),
        "/registry/hive_files/0xffff000000001000-SOFTWARE-unknown.reghive": b"regf" + bytes(8188),
        "/registry/hive_files/0xffff000000002000-ntuserdat-unknown.reghive": b"regf" + bytes(range(1, 251)) * 40,
        "/registry/hive_files/0xffff000000003000-settingsdat-unknown.reghive": b"regf" + bytes(4092),
        "/forensic/ntfs/ntfs_files.txt": "\n".join([
            "     0           0       5       0                     *** :                     ***            0 A  D \\1",
            "     7    a389c000   26020   2f07c 2025-03-01 10:00:00 UTC : 2025-03-05 12:30:00 UTC           10 A    \\1\\Users\\Mario\\Desktop\\nota.txt",
            "     8    a389c400   26021   2f07c 2025-03-02 08:00:00 UTC : 2025-03-06 09:15:00 UTC            c A    \\1\\Users\\Mario\\Desktop\\piccolo.txt",
            "     9    a389c800   26022   2f07c 2025-03-03 08:00:00 UTC : 2025-03-04 18:00:00 UTC        7a120 A    \\1\\Users\\Mario\\Desktop\\grande.docx"]) + "\n",
        "/forensic/timeline/timeline_all.txt": "\n".join([
            "2025-03-07 19:41:39 UTC  Net    CRE      8860         0 ffffe009205e30a0 UDPv4  ***          0.0.0.0:57080                 10.0.2.1:53",
            "2025-03-07 19:41:40 UTC  NTFS   MOD         0         0        10dd86000 \\1\\Users\\Mario\\Desktop\\nota.txt",
            "2025-03-07 19:41:39 UTC  REG    MOD         0         0                0 \\ControlSet001\\Services\\bam\\State",
            "2025-03-07 19:41:38 UTC  THREAD CRE      4744      3280 ffffe0092255c080 TID: 3280",
            "2025-03-07 19:40:00 UTC  PROC   CRE      8860      5000 ffffe00922244080 notepad.exe [Mario Rossi] \\Device\\HarddiskVolume3\\Windows\\notepad.exe",
            "2025-03-07 19:40:35 UTC  WEB    CRE      9228         0                0 browser:[EDGE] type:[VISIT] url:[https://esempio.test/]"]) + "\n",
    }
    files = {k: (v.encode() if isinstance(v, str) else v) for k, v in files.items()}
    sid = "S-1-5-21-1-2-3-1001"
    processi = [_RamProc(4, 0, "System", None, "S-1-5-18"), _RamProc(400, 4, "smss.exe", "smss.exe", "S-1-5-18"),
                _RamProc(8860, 5000, "notepad.exe", "notepad.exe C:\\Users\\Mario\\Desktop\\nota.txt", sid),
                _RamProc(5000, 400, "cmd.exe", "cmd.exe", sid)]
    aperture = []
    vero = sys.modules.get("memprocfs")
    sys.modules["memprocfs"] = _ram_motore(files, ["/forensic/ntfs/1/Users/Mario/Documenti", "/forensic/ntfs/0"], processi, aperture,
                                           [("0xffff000000001000-SOFTWARE-unknown", "emRoot\\System32\\Config\\SOFTWARE"),
                                            ("0xffff000000002000-ntuserdat-unknown", "sers\\Mario\\NTUSER.DAT"),
                                            ("0xffff000000003000-settingsdat-unknown", "1h2txyewy\\Settings\\settings.dat")])

    def prepara(nome, dati):
        img = tmp / nome
        img.write_bytes(dati)
        a = types.SimpleNamespace(case=str(tmp / "casi" / nome), image=str(img), no_hash=True, no_indice=True, hash_file=False,
                                  lingua=None, info=None, fuso=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fr.prepara(a)
        return fa.Case(a.case)

    try:
        case = prepara("memoria.mem", b"PAGEDUMP" + bytes(4088))
        m = case.meta
        r = m.get("ram") or {}
        con = fa.sqlite3.connect(case.db_path)
        avvii = [x for x in aperture if x != ["chiuso"]]
        check(tr("RAM: MemProcFS avviato sempre senza server dei simboli; lettura dell'intera memoria alla preparazione"),
              bool(avvii) and all("-disable-symbolserver" in x for x in avvii) and any(x[-2:] == ["-forensic", "1"] for x in avvii)
              and r.get("simboli_da_rete") is False and aperture[-1] == ["chiuso"] and not fr._VMM, str(avvii)[:160], interno=True)
        mx = fm.mx(case)
        righe = {x[0]: x[1:] for x in mx.execute("SELECT path, id, size, mtime, datesrc, isdir FROM mobile_files")}
        mx.close()

        def leggi(p):
            x = righe.get(p)
            return b"".join(fm.stream(case, fm.part_key(0), x[0])) if x else None
        nota, intero = righe.get("Users/Mario/Desktop/nota.txt"), righe.get("Windows/intero.bin")
        check(tr("RAM: file ancora in memoria copiati nel caso; quello arrotondato dalla cache riportato alla dimensione del record MFT"),
              bool(nota) and bool(intero) and leggi("Users/Mario/Desktop/nota.txt") == b"nota in memoria\n" and nota[3] == "memoria"
              and leggi("Windows/intero.bin") == bytes(range(1, 251)) * 20 and (m.get("estratta") or {}).get("riportati_alla_dimensione_del_record") == 1,
              f"{nota} {intero} {m.get('estratta')}"[:160], interno=True)
        picc, grande, zeri = (righe.get("Users/Mario/Desktop/" + x) for x in ("piccolo.txt", "grande.docx", "zeri.txt"))
        check(tr("RAM: record MFT in memoria: contenuto dei file piccoli dal record, file grandi in elenco senza contenuto, cartelle"),
              bool(picc) and bool(grande) and bool(zeri) and leggi("Users/Mario/Desktop/piccolo.txt") == b"residente!!\n" and picc[3] == "mft_res"
              and leggi("Users/Mario/Desktop/grande.docx") == b"" and grande[3] == "mft" and zeri[3] == "mft"
              and leggi("Users/Mario/Desktop/zeri.txt") == b"" and (righe.get("Users/Mario/Documenti") or [0] * 5)[4] == 1,
              f"{picc} {grande} {zeri} {righe.get('Users/Mario/Documenti')}"[:160], interno=True)
        check(tr("RAM: date di creazione e modifica dei file dai record MFT (UTC)"),
              bool(nota) and bool(picc) and bool(grande) and [str(x[2])[:19] for x in (nota, picc, grande)] ==
              ["2025-03-05T12:30:00", "2025-03-06T09:15:00", "2025-03-04T18:00:00"], f"{nota} {picc} {grande}"[:160], interno=True)
        n = dict(con.execute("SELECT cat, COUNT(*) FROM artifacts WHERE src_path LIKE 'RAM:%' GROUP BY 1"))
        attesi = {"sistema": 2, "reti": 2, "utenti": 1, "processi": 5, "connessioni": 2, "attivita": 1, "driver": 1, "moduli": 4, "servizi": 1}
        check(tr("RAM: processi, connessioni, moduli, driver, attività, utenti e dati del sistema tra gli artefatti"),
              n == attesi and r.get("conteggi") == attesi, f"{n}", interno=True)
        pr = {x[0]: x[1:] for x in con.execute("SELECT title, ts, detail, user FROM artifacts WHERE cat='processi'")}
        note_p, vecchio = pr.get("notepad.exe (PID 8860)"), next((v for k, v in pr.items() if k.startswith("vecchio.exe (PID 7000)")), None)
        check(tr("RAM: processo terminato riconosciuto; padre non indicato se il suo PID è stato riusato da un processo nato dopo"),
              bool(note_p) and bool(vecchio) and note_p[0] == "2025-03-07T19:40:00" and tr("non più presente") in note_p[1] and note_p[2] == U
              and "2025-03-07 19:37:00" in vecchio[1] and tr(" · padre {p} (PID {i})").format(p="smss.exe", i=400) in pr.get("cmd.exe (PID 5000)", ("", ""))[1],
              f"{note_p} {vecchio}"[:160], interno=True)
        ev = con.execute("SELECT ts, source, message, path FROM events WHERE origin='ram' ORDER BY ts, rowid").fetchall()
        check(tr("RAM: timeline della memoria negli eventi del caso (UTC), senza thread e senza i record NTFS già nei file"),
              len(ev) == 4 and r.get("eventi") == {"NET": 1, "REG": 1, "PROC": 1, "WEB": 1} and (m.get("timeline") or {}).get("ram_events") == 4
              and ev[0][0] == "2025-03-07T19:40:00" and ev[0][2].endswith("| PID 8860") and not any(x[3] for x in ev)
              and not any("TID:" in x[2] for x in ev), f"{len(ev)} {r.get('eventi')}", interno=True)
        hv = sorted(x["file"] for x in (m.get("estratta") or {}).get("hive_del_registro") or [])
        with contextlib.redirect_stdout(io.StringIO()):
            fa.run_addon(case, con, "artefatti")            # rifare «Artefatti di sistema» non deve togliere quelli della memoria
        n2 = dict(con.execute("SELECT cat, COUNT(*) FROM artifacts WHERE src_path LIKE 'RAM:%' GROUP BY 1"))
        check(tr("RAM: hive del registro caricati in memoria messi al posto dei file (percorso troncato riconosciuto, hive inutili esclusi); gli artefatti della memoria restano rifacendo «Artefatti di sistema»"),
              hv == ["Users/Mario/NTUSER.DAT", "Windows/System32/config/SOFTWARE"] and (leggi("Windows/System32/config/SOFTWARE") or b"")[:4] == b"regf"
              and leggi("Users/Mario/NTUSER.DAT") == fr.hive_con_controllo(b"regf" + bytes(range(1, 251)) * 40)[0]
              and fr.hive_con_controllo(leggi("Users/Mario/NTUSER.DAT"))[1] is False       # intestazione con il controllo giusto
              and all(x.get("controllo_intestazione_ricalcolato") for x in m["estratta"]["hive_del_registro"]) and n2 == attesi, f"{hv} {n2}"[:200], interno=True)
        # registro letto chiave per chiave dalla memoria: stessi nomi di libregf, così lo usa il codice degli artefatti
        import forense_art_windows as faw
        hm = faw.HiveMem("memoria:Windows/System32/config/SYSTEM")
        hm.radice = fr.ChiaveMem(_ram_registro())
        _hv, radice = faw.open_hive(hm)
        dh = faw.rk(radice, "ControlSet001\\Services\\Dhcp")
        sv = con.execute("SELECT ts, title, detail, src_path FROM artifacts WHERE cat='servizi'").fetchall()
        check(tr("RAM: registro letto chiave per chiave dalla memoria con il codice degli artefatti (stringhe, numeri, elenchi, valore predefinito, data della chiave); servizi dal registro, driver esclusi"),
              faw.rv(dh, "ImagePath") == "%SystemRoot%\\system32\\svchost.exe -k Dhcp" and faw.rv(dh, "Start") == 2 and faw.rv(dh, "DependOnService") == ["NSI", "Afd"]
              and faw.rv(dh, "") == "predefinito" and faw.lw(dh) == "2025-03-04T15:36:42" and faw.rk(radice, "ControlSet001\\Assente") is None
              and [x.name for x in faw.subkeys(faw.rk(radice, "ControlSet001\\Services"))] == ["Dhcp", "disk"]
              and len(sv) == 1 and sv[0][0] == "2025-03-04T15:36:42" and sv[0][1] == "Dhcp (Client DHCP)" and "svchost.exe -k Dhcp" in sv[0][2]
              and sv[0][3] == "RAM: registro HKLM\\SYSTEM\\ControlSet001\\Services\\Dhcp", f"{sv} {faw.rv(dh, 'DependOnService')} {faw.lw(dh)}"[:200], interno=True)
        # stato dei servizi: l'elenco di MemProcFS (c'è solo con i simboli nella cartella locale), letto dalle colonne
        ts = "   #    PID Start Type   State      Type Type    Obj Address  Name / Display Name                          User                    Image Path                          Object Name / Command Line"

        def srv(i, pid, avvio, stato, tipo, nome, utente, percorso, comando):
            s = f"{i:04x} {pid:>6} "
            for campo, col in ((avvio, "Start Type"), (stato, "State"), (tipo, "Type Type"), ("01e1b612a040", "Obj Address"), (nome, "Name / Display Name"),
                               (utente, "User"), (percorso, "Image Path")):
                s = s.ljust(ts.find(col, ts.find("Start Type") + (11 if col == "State" else 0))) + campo
            return s.ljust(ts.find("Object Name") - 3) + (":: " + comando if comando else "")       # come nell'elenco vero
        finto = types.SimpleNamespace(vfs=_RamVfs({"/sys/services/services.txt": "\n".join([
            ts, "-" * len(ts), srv(0, 1376, "AUTO_START", "RUNNING", "PROC SHR", "Dhcp / Client DHCP", "LocalService", "C:\\Windows\\system32\\svchost.exe", "svchost.exe -k Dhcp"),
            srv(2, 0, "BOOT_START", "RUNNING", "DRV  KERNEL", "ACPI", "---", "System32\\drivers\\ACPI.sys", "\\Driver\\ACPI"),
            srv(1, 0, "DEMAND_START", "STOPPED", "PROC OWN", "Fax", "NetworkService", "C:\\Windows\\system32\\fxssvc.exe", "")]).encode()}))
        ss = fr.leggi_servizi_stato(finto)
        try:
            fr.scarica_simboli(tmp / "memoria.mem", False)
            senza_consenso = False
        except ValueError:
            senza_consenso = True
        check(tr("RAM: stato di esecuzione dei servizi letto dall'elenco di MemProcFS; lo scarico dei simboli non parte senza il consenso dell'analista"),
              [(x["pid"], x["avvio"], x["stato"], x["nome"], x["nome_mostrato"], x["utente"]) for x in ss] ==
              [(1376, "AUTO_START", "RUNNING", "Dhcp", "Client DHCP", "LocalService"), (0, "BOOT_START", "RUNNING", "ACPI", "", ""),
               (0, "DEMAND_START", "STOPPED", "Fax", "", "NetworkService")] and [x["tipo"] for x in ss] == ["PROC SHR", "DRV KERNEL", "PROC OWN"]
              and ss[1]["comando"] == "\\Driver\\ACPI" and ss[2]["comando"] == ""
              and ss[0]["percorso"].endswith("svchost.exe") and ss[0]["comando"] == "svchost.exe -k Dhcp" and senza_consenso
              and fr.leggi_servizi_stato(types.SimpleNamespace(vfs=_RamVfs({"/sys/services/services.txt": (ts + "\n" + "-" * 20 + "\n").encode()}))) == [],
              str(ss)[:200], interno=True)
        # adattatore verso la libreria (forense_vmm.py): strutture come in vmmdll.h, le stesse su Mac, Windows e Linux
        import ctypes
        import forense_vmm as fv
        dim = {n: ctypes.sizeof(getattr(fv, n)) for n in ("_ExInfo", "_FileList2", "_ProcInfo", "_HiveInfo", "_MappaTesta",
                                                           "_ModuloVoce", "_DriverVoce", "_UtenteVoce")}
        try:
            fv.libreria(tmp)
            senza_libreria = False
        except ImportError:
            senza_libreria = True
        check(tr("RAM: adattatore della libreria di MemProcFS con le strutture di vmmdll.h; una cartella senza libreria è rifiutata"),
              dim == {"_ExInfo": 32, "_FileList2": 32, "_ProcInfo": 448, "_HiveInfo": 640, "_MappaTesta": 40, "_ModuloVoce": 112,
                      "_DriverVoce": 280, "_UtenteVoce": 40}
              and fv._ProcInfo.win.offset == 136 and fv._ProcWin.IntegrityLevel.offset == 308 and fv._HiveInfo.uszName.offset == 84
              and senza_libreria and fr.carica() is sys.modules["memprocfs"], str(dim), interno=True)
        # (3.0.4) su Mac e Linux la libreria chiederebbe i simboli a Microsoft anche senza server dei simboli: lo scarico
        # va impedito prima di caricarla; permesso solo nel processo dello scarico esplicito; su Windows non serve
        import struct
        nomi_proxy = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
        amb_prima = {k: os.environ.get(k) for k in nomi_proxy + (fv.RETE_SIMBOLI_ENV,)}
        stato_prima = fv.SCARICO_SIMBOLI
        os.environ.pop(fv.RETE_SIMBOLI_ENV, None)
        st = [fv.impedisci_scarico_simboli(tmp)]                    # cartella senza libpdbcrust
        os.environ[fv.RETE_SIMBOLI_ENV] = "1"
        st.append(fv.impedisci_scarico_simboli(tmp))                # processo dello scarico esplicito
        os.environ.pop(fv.RETE_SIMBOLI_ENV, None)
        veri = [c / fv.nome_cartella() for c in fr.cartelle_motore()] if sys.platform != "win32" else []
        st.append(fv.impedisci_scarico_simboli(veri[0] if veri else tmp))               # con la libreria vera, se c'è
        for k, v in amb_prima.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        fv.SCARICO_SIMBOLI = stato_prima
        check(tr("RAM: su Mac e Linux lo scarico dei simboli dalla rete è impedito prima di caricare MemProcFS, permesso solo nel processo dello scarico esplicito; il proxy dell'ambiente resta com'era"),
              (st == ["non necessario"] * 3 if sys.platform == "win32" else st == ["impedito", "permesso", "impedito"])
              and {k: os.environ.get(k) for k in nomi_proxy} == {k: amb_prima[k] for k in nomi_proxy}, str(st), interno=True)
        # (3.0.4) cartella del motore non scrivibile (Mac: app eseguita da una posizione temporanea): motivo chiaro
        spostata = Path("/private/var/folders/x/T/AppTranslocation/0000/d/RepertIA.app/Contents/Resources/strumenti/memprocfs/memprocfs")
        protetta = Path("/opt/repertia/strumenti/memprocfs/memprocfs")
        mot = [fr.simboli_non_salvabili(spostata, False), fr.simboli_non_salvabili(protetta, False),
               fr.simboli_non_salvabili(spostata, True), fr.simboli_non_salvabili(tmp)]
        (tmp / "symsrv.dll").write_bytes(b"")
        prima_ram = (fr.cartella_motore, fr._motore_scrivibile)
        try:
            fr.cartella_motore = lambda: tmp
            fr._motore_scrivibile = lambda m: False
            st_no = fr.simboli_stato()
            fr._motore_scrivibile = lambda m: True
            st_si = fr.simboli_stato()
        finally:
            fr.cartella_motore, fr._motore_scrivibile = prima_ram
            (tmp / "symsrv.dll").unlink()
        check(tr("RAM: se la cartella del motore non è scrivibile lo scarico dei simboli non è offerto e ne dice il motivo (su Mac: app eseguita da una posizione temporanea, da spostare)"),
              mot[0] == tr("macOS sta eseguendo RepertIA da una posizione temporanea di sola lettura, quindi i simboli non si possono "
                           "salvare. Chiudi RepertIA, sposta RepertIA.app con il Finder in Applicazioni o in un'altra cartella e riaprila.")
              and mot[1] == tr("RepertIA non può scrivere nella cartella in cui salva i simboli ({c}). Sposta RepertIA in una cartella in "
                               "cui il tuo utente può scrivere e riaprila.").format(c=protetta)
              and mot[2:] == ["", ""] and (st_no["disponibile"], bool(st_no["motivo"]), st_no["scrivibile"]) == (False, True, False)
              and (st_si["disponibile"], st_si["motivo"], st_si["scrivibile"]) == (True, "", True), f"{mot} {st_no.get('motivo')}"[:200], interno=True)
        # (3.0.4) stato dei servizi letto da RepertIA nella memoria di services.exe (Mac e Linux): memoria finta
        import forense_ram_servizi as frs

        class _MemFinta(frs._Memoria):
            def __init__(self):
                self.byte = {}

            def scrivi(self, va, dati):
                self.byte.update({va + i: b for i, b in enumerate(dati)})

            def leggi(self, va, quanti):
                return bytes(self.byte.get(va + i, 0) for i in range(quanti)) if va in self.byte else None
        o19, o16 = frs.scostamenti(26100)
        mf = _MemFinta()
        for va, t in ((0x30000000, "Dhcp"), (0x30000100, "Client DHCP"), (0x30000200, "ACPI"), (0x30000300, "Fax"),
                      (0x30000400, "\\Driver\\ACPI"), (0x30000500, "svchost.exe -k Dhcp"), (0x30000600, "NT AUTHORITY\\LocalService")):
            mf.scrivi(va, t.encode("utf-16-le") + b"\0\0")
        x16 = bytearray(o16["dim"])
        x16[0:4] = b"Sc16"
        struct.pack_into("<I", x16, o16["pid"], 1376)
        struct.pack_into("<Q", x16, o16["comando"], 0x30000500)
        struct.pack_into("<Q", x16, o16["utente"], 0x30000600)
        mf.scrivi(0x21000000, bytes(x16))

        def rec(va, ordinale, avvio, tipo, stato, nome, mostrato, esteso, indietro, avanti, tag=b"Sc19"):
            r = bytearray(o19["dim"])
            r[o19["tag"]:o19["tag"] + 4] = tag
            struct.pack_into("<QQ", r, o19["indietro"], indietro, avanti)
            struct.pack_into("<II", r, o19["ordinale"], ordinale, avvio)
            struct.pack_into("<QQ", r, o19["nome"], nome, mostrato)
            struct.pack_into("<II", r, o19["stato"], tipo, stato)
            struct.pack_into("<Q", r, o19["esteso"], esteso)
            mf.scrivi(va, bytes(r))
        ra, rb, rc, rd = 0x20000100, 0x20000400, 0x20000700, 0x20000a00
        rec(ra, 2, 2, 0x20, 4, 0x30000000, 0x30000100, 0x21000000, 0, rb)
        rec(rb, 1, 0, 0x01, 4, 0x30000200, 0x30000200, 0x30000400, ra, rc)
        rec(rc, 3, 3, 0x10, 1, 0x30000300, 0, 0, rb, rd)
        rec(rd, 4, 2, 0x10, 4, 0x30000300, 0, 0, rc, ra, tag=b"XXXX")           # contrassegno sbagliato: scartato
        sm = sorted(frs.percorri(mf, [ra, rc], o19, o16), key=lambda d: d["ordinale"])
        base_pe = 0x7ff600000000
        pe = bytearray(0x1000)
        pe[0:2], pe[0x80:0x84] = b"MZ", b"PE\0\0"
        struct.pack_into("<I", pe, 0x3c, 0x80)
        struct.pack_into("<H", pe, 0x80 + 24, 0x20b)
        struct.pack_into("<II", pe, 0x80 + 24 + 112 + 6 * 8, 0x2000, 28)
        mf.scrivi(base_pe, bytes(pe))
        voce = bytearray(28)
        struct.pack_into("<III", voce, 12, 2, 37, 0x3000)
        mf.scrivi(base_pe + 0x2000, bytes(voce))
        mf.scrivi(base_pe + 0x3000, b"RSDS" + bytes.fromhex("FA698AA741AA58C6808C33157238D687") + struct.pack("<I", 1) + b"services.pdb\0")
        check(tr("RAM: stato dei servizi letto dalla memoria di services.exe (record Sc19 e Sc16, record non validi scartati, identificativo dei simboli dall'intestazione PE); build non nota o non a 64 bit rifiutate"),
              [(d["ordinale"], d["stato"], d["avvio"], d["tipo"], d["pid"], d["nome"]) for d in sm] ==
              [(1, "RUNNING", "BOOT_START", "DRV KERNEL", 0, "ACPI"), (2, "RUNNING", "AUTO_START", "PROC SHR", 1376, "Dhcp"),
               (3, "STOPPED", "DEMAND_START", "PROC OWN", 0, "Fax")]
              and sm[1]["utente"] == "NT AUTHORITY\\LocalService" and sm[1]["comando"] == "svchost.exe -k Dhcp" and sm[1]["nome_mostrato"] == "Client DHCP"
              and sm[0]["comando"] == "\\Driver\\ACPI"
              and frs.identificativo_simboli(mf, base_pe) == ("services.pdb", "A78A69FAAA41C658808C33157238D6871")
              and frs.identificativo_simboli(mf, 0x30000000) is None and frs.scostamenti(9600) is None
              and frs.scostamenti(19045)[0]["esteso"] == 0x128 and (o19["dim"], o19["stato"], o16["pid"]) == (0x158, 0x50, 0x28)
              and frs.leggi(None, tmp, 26100, "X86")[0] == [] and frs.leggi(None, tmp, 9600, "X64")[0] == []
              and fr.leggi_servizi_memoria(None, {"versione": "10.0.26100", "architettura": "X64"}) == [], str(sm)[:300], interno=True)
        fd = m.get("fuso_dispositivo") or {}
        check(tr("RAM: fuso orario rilevato dalla memoria; servizi senza dati dichiarati nell'esito"),
              fd.get("tz") == "Europe/Budapest" and fd.get("stato") == "rilevato" and any(x.startswith(tr("Servizi: {n} letti dalla configurazione nel registro in memoria (la data è l'ultima scrittura della chiave). Lo stato di esecuzione al momento dell'acquisizione non è disponibile: servirebbero i simboli di debug di Windows, che RepertIA non scarica.").format(n=1)[:40]) for x in r.get("avvisi") or [])
              and (r.get("sistema") or {}).get("computer") == "PC-PROVA", f"{fd} {r.get('avvisi')}"[:160], interno=True)
        txt = "\n".join(fx.report_md(case))
        tools = fa.make_tools(case)
        qa = tools["query_artifacts"](category="processi", contains="notepad", limit=20) if "query_artifacts" in tools else ""
        check(tr("RAM: sezione nel report e artefatti della memoria raggiungibili dall'agente"),
              tr("## Memoria RAM") in txt and "PC-PROVA" in txt and "notepad.exe (PID 8860)" in qa and tr("dump della memoria RAM") == m.get("disk_type"),
              f"{len(txt)} {qa[:80]}", interno=True)
        reg = [json.loads(x).get("event") for x in case.log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
        check(tr("RAM: copia dei file e analisi della memoria nel registro del caso"),
              "copia_derivata_file_in_memoria" in reg and "analisi_ram" in reg, str([x for x in reg if "ram" in str(x) or "memoria" in str(x)]), interno=True)
        # (3.0.4) report e istruzioni all'agente di un dump della memoria: non devono parlare di telefoni (il caso usa la
        # lettura per voci dei casi smartphone) e tra gli strumenti deve esserci il motore che ha letto il dump
        import forense_mobile_chat as fmc
        rep = fa.write_report(case).read_text(encoding="utf-8")
        usati = dict(fmc.strumenti_usati(case))
        istr = "\n".join(fmc.prompt_extra(case))
        tipi = [fa.tipo_sorgente(types.SimpleNamespace(meta=x)) for x in (
            {}, {"tipo_caso": "smartphone"}, {"tipo_caso": "smartphone", "logica": True},
            {"tipo_caso": "smartphone", "logica": True, "ram_dump": True})]
        del_telefono = [x for x in (tr("## Estrazione dello smartphone"), tr("## Chat e messaggi"), tr("## Limiti dell'analisi dello smartphone"),
                                    tr("- Estrazione: `{v1}`").split("`")[0], "WhatsApp", "iMessage") if x in rep]
        check(tr("RAM: report e istruzioni all'agente con i testi del dump della memoria, senza quelli dei telefoni; MemProcFS tra gli strumenti usati"),
              not del_telefono and tr("## File trovati in memoria") in rep and tr("## Hash del dump della memoria (SHA-256)") in rep
              and "MemProcFS" in usati and fa.tipo_sorgente(case) == "ram" and tipi == ["disco", "smartphone", "logica", "ram"]
              and "SMARTPHONE" not in istr.upper() and "IPHONE" not in istr.upper() and len(istr) > 50,
              f"{del_telefono} {sorted(usati)} {tipi}"[:200], interno=True)
        con.close()
        try:
            prepara("altro.mem", b"NONWIN" + bytes(4090))
            rifiuto = ""
        except SystemExit as e:
            rifiuto = str(e)
        check(tr("RAM: dump che il motore non riconosce rifiutato con il motivo, senza lasciare il motore aperto"),
              "MemProcFS" in rifiuto and not fr._VMM and not (tmp / "casi" / "altro.mem" / "caso.sqlite").exists(), rifiuto[:160], interno=True)
        # (3.0.5) tre oggetti con lo stesso nome e le stesse ultime 6 cifre dell'indirizzo: il terzo otteneva il percorso
        # del secondo e la preparazione si fermava con «Permission denied» (segnalazione del 14/11/2026)
        for ind, dato in (("ffffb80f12c1f340", b"primo"), ("ffffb80e55c1f340", b"secondo"), ("ffffb80a00c1f340", b"terzo")):
            files[f"/forensic/files/ROOT/Users/Mario/{ind}-$Directory"] = dato
        try:
            c2 = prepara("doppi.mem", b"PAGEDUMP" + bytes(4088))
            voci2 = json.loads((c2.root / "estratta" / "memoria.voci.json").read_text(encoding="utf-8"))
            dd = sorted(v["path"] for v in voci2 if "$Directory" in v["path"])
            cont = sorted((c2.root / "estratta" / "memoria" / p).read_bytes() for p in dd)
            esito, det = len({p.lower() for p in dd}) == 3 and cont == [b"primo", b"secondo", b"terzo"], str(dd)
        except (Exception, SystemExit) as e:
            esito, det = False, f"{type(e).__name__}: {e}"
        check(tr("RAM: oggetti con lo stesso nome e le stesse ultime cifre dell'indirizzo copiati in file distinti, senza fermare la preparazione"),
              esito, det[:200], interno=True)
    except (Exception, SystemExit) as e:        # (3.0.5) anche l'uscita di cmd_prepara (es. poco spazio nella cartella temporanea)
        check(tr("RAM: preparazione del caso di prova"), False, f"{type(e).__name__}: {e}"[:300], interno=True)
    finally:
        fr.chiudi()
        if vero is not None:
            sys.modules["memprocfs"] = vero
        else:
            sys.modules.pop("memprocfs", None)
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_agente_turni(check):
    """(3.0.4) Ciclo dell'agente con un modello finto: il limite dei turni è regolabile (impostazioni o FORENSE_PASSI, tra 10
    e 200), ogni turno è annunciato all'interfaccia e, finiti i turni, la risposta dichiara di essere parziale."""
    import types
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_turni_"))
    prima = (fa.client if hasattr(fa, "client") else None, fa.SETTINGS_PATH, os.environ.pop("FORENSE_PASSI", None))

    class Finto:
        def __init__(self, rispondi_al=0, numeri=None, strumento="eco", taglia_al=0):
            self.n, self.rispondi_al, self.numeri, self.strumento, self.taglia_al = 0, rispondi_al, numeri, strumento, taglia_al
            self.chat = types.SimpleNamespace(completions=types.SimpleNamespace(create=self.create))

        def create(self, **k):
            self.n += 1
            if "tools" not in k:
                msg = types.SimpleNamespace(content="risposta parziale", tool_calls=None)
            elif self.n == self.rispondi_al:
                msg = types.SimpleNamespace(content="risposta", tool_calls=None)
            else:
                if self.n == self.taglia_al:       # come trim_history: il risultato di prima non è più in memoria
                    for m in k["messages"]:
                        if m.get("role") == "tool":
                            m["content"] = fa.TRIMMED
                x = self.numeri[min(self.n, len(self.numeri)) - 1] if self.numeri else self.n   # senza elenco: ogni volta diverso
                msg = types.SimpleNamespace(content="", tool_calls=[types.SimpleNamespace(
                    id=f"c{self.n}", function=types.SimpleNamespace(name=self.strumento, arguments='{"x": %d}' % x))])
            return types.SimpleNamespace(choices=[types.SimpleNamespace(message=msg)])

    def eco(x: int) -> str:
        """Restituisce il numero.

        Args:
            x: numero
        """
        eseguite.append(x)
        return fa.pagina([], 0) if x < 0 else str(x)      # negativo: una ricerca senza righe

    eseguite = []

    def giro(rispondi_al=0, **opzioni):
        ev = []
        del eseguite[:]
        fa.client = Finto(rispondi_al, **opzioni)
        fa.agent_turn(fa.Case(tmp / "caso"), {"eco": eco, "record_finding": eco},
                      [{"role": "system", "content": "s"}, {"role": "user", "content": "d"}], lambda k, d: ev.append((k, d)))
        return ev, fa.client.n

    try:
        fa.SETTINGS_PATH = tmp / "impostazioni.json"
        pred = fa.passi_max()
        fa.save_settings({"passi": 60})
        salvato = fa.passi_max()
        limiti = []
        for v in ("5", "999", "x", "12"):
            os.environ["FORENSE_PASSI"] = v
            limiti.append(fa.passi_max())
        check(tr("agente: turni per domanda regolabili (predefinito 40, impostazioni, FORENSE_PASSI; sempre tra 10 e 200)"),
              (pred, salvato, limiti) == (40, 60, [10, 200, 40, 12]), f"{pred} {salvato} {limiti}", interno=True)
        ev, chiamate = giro()                      # FORENSE_PASSI=12: il modello chiede sempre uno strumento
        turni = [d for k, d in ev if k == "turno"]
        fine = tr("Analisi NON completa: raggiunto il limite di {n} passi. Scrivi «continua» per proseguire o restringi la domanda.").format(n=12)
        check(tr("agente: ogni turno annunciato; finiti i turni risponde con ciò che ha trovato e lo dichiara"),
              turni == [{"n": i, "max": 12} for i in range(1, 13)] and chiamate == 13 and sum(1 for k, _ in ev if k == "tool") == 12
              and ("answer", "risposta parziale") in ev and ev[-1] == ("info", fine), f"{len(turni)} {chiamate} {ev[-1]}"[:160], interno=True)
        ev, chiamate = giro(3)
        check(tr("agente: una risposta entro il limite chiude la domanda senza avvisi"),
              [d["n"] for k, d in ev if k == "turno"] == [1, 2, 3] and ev[-1] == ("answer", "risposta") and chiamate == 3
              and not any(k == "info" for k, _ in ev), f"{chiamate} {ev[-1]}"[:160], interno=True)
        # (3.0.4) chiamate ripetute: non si rieseguono; dopo tre turni di sole ripetizioni si chiede la risposta
        ev, chiamate = giro(numeri=[1, 1, 2, 2, 2, 2])
        esiti = [d["output"] for k, d in ev if k == "tool_result"]
        gia = tr("Chiamata identica già eseguita al passo {n} di questa domanda: il risultato è lo stesso ed è già "
                 "qui sopra. Non ripeterla: usa quel risultato, cambia i parametri oppure scrivi la risposta finale.")
        chiusa = tr("Ricerca chiusa al passo {n} di {max}: il modello ripeteva chiamate già fatte. La risposta usa ciò che "
                    "ha trovato fin lì; scrivi «continua» per proseguire o fai una domanda più mirata.").format(n=6, max=12)
        a = (eseguite == [1, 2] and esiti == ["1", gia.format(n=1), "2"] + [gia.format(n=3)] * 3 and chiamate == 7
             and ("answer", "risposta parziale") in ev and ev[-1] == ("info", chiusa))
        ev, chiamate = giro(3, numeri=[1, 1], taglia_al=2)            # risultato tolto dalla memoria: la chiamata si rifà
        b = eseguite == [1, 1] and ev[-1] == ("answer", "risposta")
        ev, chiamate = giro(4, numeri=[1, 1, 1], strumento="record_finding")      # uno strumento che scrive non è una ripetizione
        c = eseguite == [1, 1, 1] and ev[-1] == ("answer", "risposta")
        d = (fa.chiave_chiamata("eco", {"a": 1, "b": 2}) == fa.chiave_chiamata("eco", {"b": 2, "a": 1})
             and fa.chiave_chiamata("eco", {"a": 1}) != fa.chiave_chiamata("eco", {"a": 2})
             and fa.chiave_chiamata("export_file", {"a": 1}) is None and fa.chiave_chiamata("eco", None) is None)
        ev, chiamate = giro(3, numeri=[-1, -1])                       # la ricerca ripetuta non aveva trovato righe
        vuota = tr("Chiamata identica già eseguita al passo {n} di questa domanda: non aveva trovato nessuna riga e "
                   "rifarla dà lo stesso esito. Questo non dimostra che il dato manchi: cerca con termini diversi o più "
                   "corti, togli un filtro oppure elenca la categoria senza testo da cercare. Se lo hai già fatto, "
                   "scrivi la risposta finale dicendo che cosa hai cercato senza trovarlo.").format(n=1)
        e = eseguite == [-1] and [d["output"] for k, d in ev if k == "tool_result"] == [fa.pagina([], 0), vuota]
        check(tr("agente: una chiamata identica già fatta nella stessa domanda non si riesegue (si rifà se il risultato non è più in memoria o se lo strumento scrive; se non aveva trovato righe l'avviso dice di cercare in altro modo); dopo tre turni di sole ripetizioni risponde con ciò che ha trovato e lo dichiara"),
              a and b and c and d and e, f"{a} {b} {c} {d} {e} {eseguite} {chiamate}"[:160], interno=True)
    except Exception as e:
        check(tr("agente: prova del ciclo con il modello finto"), False, f"{type(e).__name__}: {e}"[:160], interno=True)
    finally:
        fa.client, fa.SETTINGS_PATH = prima[0], prima[1]
        os.environ.pop("FORENSE_PASSI", None)
        if prima[2] is not None:
            os.environ["FORENSE_PASSI"] = prima[2]
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_agente_308(check):
    """(3.0.8) Tre modifiche all'agente: il riepilogo del caso porta la verifica degli hash dei dati acquisiti e le versioni
    con cui il caso è stato preparato; libewf conta come presente quando gli E01 si leggono con lo Sleuth Kit incluso;
    gli errori nati durante una domanda finiscono nel registro del caso e nel log tecnico. Niente modello né strumenti veri."""
    import sqlite3
    import time
    import types
    import forense_diagnostica as fd
    import forense_gui as G
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_agente308_"))
    prima = (fa.client if hasattr(fa, "client") else None, fa.agent_turn, fd.FILE, G.shutil.which, G.subprocess.run,
             os.environ.get("REPERTIA_STRUMENTI"))
    try:
        # 1. riepilogo
        case = fa.Case(tmp / "caso")
        case.root.mkdir(parents=True)
        sqlite3.connect(case.db_path).close()
        md5, sha1 = "0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef01234567"
        case.meta = {"image": "prova.E01", "sha256": {"prova.E01": "ab" * 32}, "disk_type": "x", "timeline": {},
                     "partitions": [{"offset": 0, "readable": True, "fs": "Ext4"}],
                     "hash_dati": {"ts": "2026-12-11T10:00:00+00:00", "tipo": "E01", "dimensione": 1024, "esito": "corrisponde",
                                   "attesi": {"md5": [md5], "sha1": [sha1]}, "calcolati": {"md5": md5, "sha1": sha1},
                                   "fonti": {"md5": ["registrato nell'E01"], "sha1": ["registrato nell'E01"]},
                                   "confronti": {"md5": True, "sha1": True}, "errori_lettura": [],
                                   "intestazione": {"examiner_name": "prova", "acquiry_software_version": "20140814"}},
                     "tool_versions": {"sleuthkit": "The Sleuth Kit ver 4.15.0", "exiftool": "13.64"},
                     "ambiente": {"versione": "3.0.8", "avvio": "portatile", "file_programma": {"a.py": "0" * 64}}}
        r = json.loads(fa.make_tools(case)["case_overview"]())
        h, pr = r.get("hash_dei_dati_acquisiti") or {}, r.get("preparazione") or {}
        a = (h.get("esito") == fa.hash_dati_testo(case.meta["hash_dati"]) and h.get("calcolati") == {"md5": md5, "sha1": sha1}
             and h.get("attesi") == {"md5": [md5], "sha1": [sha1]} and h.get("tipo") == "E01"
             and (h.get("intestazione") or {}).get("acquiry_software_version") == "20140814" and "blocchi_illeggibili" not in h)
        b = pr == {"repertia": "3.0.8", "avvio": "portatile", "strumenti": case.meta["tool_versions"]}
        for k in ("hash_dati", "tool_versions", "ambiente"):          # caso vecchio o speditivo: le due voci non compaiono
            del case.meta[k]
        r2 = json.loads(fa.make_tools(case)["case_overview"]())
        c = sorted(r2) == ["disk_type", "image", "partitions", "sha256", "timeline"]
        check(tr("agente: il riepilogo del caso riporta la verifica degli hash dei dati acquisiti (attesi, calcolati, esito, dati dell'acquisizione) e le versioni di RepertIA e degli strumenti; nulla se il caso non li ha"),
              a and b and c, f"{a} {b} {c} {sorted(r)}"[:160], interno=True)

        # 2. libewf presente: ewfexport, oppure img_cat di uno Sleuth Kit che legge gli E01
        strum = tmp / "strumenti"
        (strum / "sleuthkit" / "bin").mkdir(parents=True)
        os.environ["REPERTIA_STRUMENTI"] = str(strum)
        formati = [b"raw\n"]

        def scena(programmi):
            G.shutil.which = lambda n, *a_, **k_: programmi.get(n)
            return G.ewf_ok()
        G.subprocess.run = lambda *a_, **k_: types.SimpleNamespace(stdout=formati[0], stderr=b"", returncode=0)
        dentro, fuori = str(strum / "sleuthkit" / "bin" / "img_cat"), str(tmp / "altrove" / "img_cat")
        e1 = scena({"ewfexport": "/x/ewfexport"})
        e2 = scena({"img_cat": dentro})
        e3 = scena({})
        e4 = scena({"img_cat": fuori, "img_stat": fuori})            # Sleuth Kit del sistema senza libewf
        formati[0] = b"Supported image format types:\n\traw (Single or split raw file (dd))\n\tewf (Expert Witness Format (EnCase))\n"
        e5 = scena({"img_cat": fuori, "img_stat": fuori})            # Sleuth Kit del sistema con libewf
        attesi = [True, True, False, bool(G.IS_WIN), True]
        check(tr("strumenti: libewf risulta presente con ewfexport o con uno Sleuth Kit che legge gli E01 (quello incluso nel pacchetto, o quello del sistema se elenca il formato), assente negli altri casi"),
              [e1, e2, e3, e4, e5] == attesi, f"{[e1, e2, e3, e4, e5]} attesi {attesi}", interno=True)
        G.shutil.which, G.subprocess.run = prima[3], prima[4]

        # 3. errori annotati
        fd.FILE = tmp / "diagnostica.log"
        case = fa.Case(tmp / "caso_errori")

        def risposta(nome=None, testo=""):
            tc = [types.SimpleNamespace(id="c1", function=types.SimpleNamespace(name=nome, arguments="{}"))] if nome else None
            return types.SimpleNamespace(choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=testo, tool_calls=tc))])

        def cliente(seq):
            it = iter(seq)

            def create(**k):
                x = next(it)
                if isinstance(x, BaseException):
                    raise x
                return x
            return types.SimpleNamespace(chat=types.SimpleNamespace(completions=types.SimpleNamespace(create=create)))

        def rotto() -> str:
            """Strumento di prova che fallisce."""
            raise OSError(22, "Invalid argument")

        base = [{"role": "system", "content": "s"}, {"role": "user", "content": "d"}]
        fa.client = cliente([risposta("rotto"), risposta(testo="fine")])
        ev1 = []
        fa.agent_turn(case, {"rotto": rotto}, list(base), lambda k, d: ev1.append((k, d)))
        try:
            try:
                raise TimeoutError(60, "Operation timed out")
            except TimeoutError as causa:
                raise RuntimeError("Connection error.") from causa
        except RuntimeError as e:
            avvolto = e
        fa.client = cliente([avvolto])
        ev2 = []
        fa.agent_turn(case, {}, list(base), lambda k, d: ev2.append((k, d)))
        s = G.Session()
        s.case, s.tools, s.conv, s.messages = case, {}, None, []
        fa.agent_turn = lambda *a_, **k_: (_ for _ in ()).throw(OSError(22, "Invalid argument"))
        s.ask("domanda di prova")
        for _ in range(200):
            if not s.busy:
                break
            time.sleep(0.05)
        fa.agent_turn = prima[1]
        err = [json.loads(x)["data"] for x in open(case.log_path, encoding="utf-8") if '"errore_agente"' in x]
        diag = [json.loads(x) for x in open(fd.FILE, encoding="utf-8")]
        a = ev1[-1] == ("answer", "fine") and ev2[-1][0] == "error" and any(e["kind"] == "error" for e in s.events) and not s.busy
        b = ([d["dove"] for d in err] == ["strumento rotto", "server LLM", "domanda"] and err[0].get("errno") == 22
             and err[2].get("errno") == 22 and all(d["pila"] for d in err)
             and [(x["tipo"], x.get("errno")) for x in err[1]["cause"]] == [("TimeoutError", 60)])
        c = ([d["evento"] for d in diag] == ["errore", "errore_agente"] * 3 and diag[1].get("errno") == 22
             and "TimeoutError errno=60" in diag[3].get("cause", ""))
        d = fa.audit_verifica(case.log_path)["ok"]
        check(tr("agente: un errore durante la domanda (strumento, server del modello, domanda) resta a schermo e viene annotato nel registro del caso e nel log tecnico con tipo, numero d'errore, pila e cause; la catena del registro resta valida"),
              a and b and c and d, f"{a} {b} {c} {d} {[x.get('dove') for x in err]}"[:160], interno=True)
    except Exception as e:
        check(tr("agente: prova delle modifiche della 3.0.8 (riepilogo, libewf, errori annotati)"), False, f"{type(e).__name__}: {e}"[:160], interno=True)
    finally:
        fa.client, fa.agent_turn, fd.FILE, G.shutil.which, G.subprocess.run = prima[:5]
        os.environ.pop("REPERTIA_STRUMENTI", None)
        if prima[5] is not None:
            os.environ["REPERTIA_STRUMENTI"] = prima[5]
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_agente_dati_306(check):
    """(3.0.6) Che cosa l'agente IA riceve sui dati nuovi, senza modello, in un caso disco finto (nomi e testi inventati):
    chat esportate da WhatsApp (copia di chi usa il telefono, chi ha esportato al posto di «TELEFONO», ora del telefono
    con o senza fuso, verso non indicato, allegati non inclusi, strumenti delle chat anche nei dischi); posta (Ccn,
    indirizzo dietro il nome visualizzato, intestazioni originali, .eml ricostruito); video MPEG-TS (anteprima = copia di
    lavoro)."""
    import sqlite3
    import forense_estesa as fe
    import forense_mobile_chat as fmc
    import forense_mobile_media as fmm
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_agente306_"))
    try:
        come = tr("indicato dall'operatore")
        meta = {"disk_type": "disco di prova", "timeline": {"tsk_events": 0, "plaso_events": 0},
                "partitions": [{"offset": 63, "fs": "ntfs", "desc": "NTFS", "os": "Windows", "files": 3, "deleted": 0,
                                "readable": True}],
                "estese": {"archivi": {"messaggi": 2, "archivi": 0, "file in archivi": 0}},
                "chat": {"app": {"whatsapp_export": {"conversazioni": 2, "messaggi": 4, "allegati": 1, "fonti": []}},
                         "esportazioni": [{"file": "WhatsApp Chat - Anna Verdi.zip › _chat.txt", "formato": "ios",
                                           "esportato_da": "Marco Neri", "esportato_da_come": come, "fuso": "Europe/Rome"},
                                          {"file": "Chat WhatsApp con Gita.txt", "formato": "android", "esportato_da": None,
                                           "fuso": None}]}}
        (tmp / "case.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        con = sqlite3.connect(str(tmp / "caso.sqlite"))
        fmc.ensure_schema(con)
        fe.ensure_schema(con)
        con.executescript(fmm.SCHEMA)
        con.execute("INSERT INTO chat_threads(id, app, title, participants, is_group, n_msg, first_ts, last_ts, src_path, local) "
                    "VALUES (1, 'whatsapp_export', 'Anna Verdi', '[\"Anna Verdi\"]', 0, 3, '2026-03-14T08:12:40', "
                    "'2026-03-14T08:20:00', 'WhatsApp Chat - Anna Verdi.zip', 'Marco Neri')")
        con.execute("INSERT INTO chat_threads(id, app, title, participants, is_group, n_msg, first_ts, last_ts, src_path, local) "
                    "VALUES (2, 'whatsapp_export', 'Gita', '[\"Luca Bianchi\"]', 1, 1, '2026-03-15T08:05:00 locale', "
                    "'2026-03-15T08:05:00 locale', 'Chat WhatsApp con Gita.txt', NULL)")
        x = lambda **k: json.dumps({"esportazione": "_chat.txt", **k})
        msg = [(1, '2026-03-14T08:12:40', 'in', 'Anna Verdi', 'Ciao, sei partito?', 'testo', 0, '_chat.txt', 2,
                x(riga=2, ora_locale="2026-03-14T09:12:40", fuso="Europe/Rome", ora_dubbia="doppia")),
               (1, '2026-03-14T08:13:40', 'out', None, 'porto io le chiavi', 'testo', 0, '_chat.txt', 3,
                x(riga=3, ora_locale="2026-03-14T09:13:40", fuso="Europe/Rome", modificato=True)),
               (1, '2026-03-14T08:20:00', 'in', 'Anna Verdi', None, 'allegato', 1, '_chat.txt', 5,
                x(riga=5, ora_locale="2026-03-14T09:20:00", fuso="Europe/Rome", tipo=tr("immagine"))),
               (2, '2026-03-15T08:05:00 locale', 'unk', 'Luca Bianchi', 'Domani alle 7', 'testo', 0, 'Chat WhatsApp con Gita.txt',
                4, json.dumps({"esportazione": "Chat WhatsApp con Gita.txt", "riga": 4, "ora_locale": "2026-03-15T08:05:00"}))]
        for i, (th, ts, d, nome, testo, kind, na, tab, riga, ex) in enumerate(msg, 1):
            con.execute("INSERT INTO chat_messages(id, thread, app, ts, direction, sender, sender_name, text, kind, n_att, "
                        "src_table, src_row, extra) VALUES (?, ?, 'whatsapp_export', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (i, th, ts, d, nome or "", nome, testo, kind, na, tab, riga, ex))
        con.execute("INSERT INTO chat_attachments(msg, name) VALUES (3, ?)", (tr("immagine"),))
        intest = "Received: from mx.esempio.it by posta.esempio.it\r\nMessage-ID: <prova306@esempio.it>\r\n"
        con.execute("INSERT INTO mail(id, part, inode, src_path, fmt, folder, sender, recipients, cc, bcc, subject, date, "
                    "body, n_att, headers) VALUES (1, 63, '9', 'Outlook/archivio.pst', 'PST/OST', 'Posta inviata', "
                    "'Marco <marco@esempio.it>', '\"anna@esempio.it\" <altro@esterno.example>', '', 'Carla <carla@esempio.it>', "
                    "'Dati richiesti', '2026-03-14T10:00:00', 'in allegato', 0, ?)", (intest,))
        con.execute("INSERT INTO mail(id, part, inode, src_path, fmt, folder, sender, recipients, cc, subject, date, body, "
                    "n_att, headers) VALUES (2, 63, '9', 'Outlook/archivio.pst', 'PST/OST', 'Posta inviata', "
                    "'Marco <marco@esempio.it>', 'Anna <anna@esempio.it>', '', 'Senza intestazioni', '2026-03-14T11:00:00', "
                    "'testo', 0, NULL)")
        con.execute("INSERT INTO media_file VALUES (63, '20', 'DCIM/video.ts', 'video', 'ts', 'contenuto', '~dcim', 'condivisa', 1880)")
        con.commit()
        con.close()
        case = fa.Case(tmp)
        p = fa.system_prompt(case)
        tools = fa.make_tools(case)
        attesi = fmc.prompt_esportate(case)
        got = (len(attesi) == 4 and all(r in p for r in attesi), any("Europe/Rome" in r for r in attesi),
               any("Marco Neri" in r for r in attesi),
               any(r in p for r in fe.prompt_extra(case) if tr("RICOSTRUITA") in r),
               any(tr("RICOSTRUITA") in r for r in fe.prompt_extra(case)),
               any("MPEG-TS" in r and r in p for r in fmm.prompt_extra(case)),
               {"list_chats", "read_chat", "search_messages", "read_message"} <= set(tools))
        check(tr("agente: nel prompt di un disco con chat esportate da WhatsApp le righe su copia, chi ha esportato e orari "
                 "(con e senza fuso), sulla posta (indirizzi, Ccn, .eml ricostruito) e sui video MPEG-TS; strumenti delle chat "
                 "anche nei dischi"), got == (True,) * 7, str(got), interno=True)
        c1, c2, lc = tools["read_chat"](1), tools["read_chat"](2), tools["list_chats"]()
        sm, rm = tools["search_messages"]("chiavi"), tools["read_message"](2)
        attese = [tr("ora del telefono {o} {fuso}").format(o="2026-03-14 09:13:40", fuso="Europe/Rome") in c1,
                  "2026-03-14 08:13:40 UTC" in c1, tr("{nome} (chi ha esportato)→").format(nome="Marco Neri") in c1,
                  tr("TELEFONO→") not in c1 + c2 + sm + rm, tr("(modificato)") in c1,
                  tr("ora da verificare: {d}").format(d=tr(fmc.ORA_DUBBIA["doppia"])) in c1,
                  tr(" [non incluso nell'esportazione]") in c1, "_chat.txt " + tr("riga {n}").format(n=3) in c1,
                  tr("{o} ora del telefono, fuso non indicato (non UTC)").format(o="2026-03-15 08:05:00") in c2,
                  "locale UTC" not in c2 and "08:05:00 UTC" not in c2,
                  tr("{nome} (verso non indicato)→").format(nome="Luca Bianchi") in c2,
                  tr("esportata da {chi}").format(chi="Marco Neri") in lc, tr("orari: ora del telefono, fuso non indicato") in lc,
                  tr("{nome} (chi ha esportato)→").format(nome="Marco Neri") in sm,
                  tr("{nome} (chi ha esportato)→").format(nome="Marco Neri") in rm]
        check(tr("agente: righe delle chat esportate da WhatsApp con chi ha esportato (non «TELEFONO»), ora del telefono "
                 "accanto all'UTC o «fuso non indicato» senza UTC, ora da verificare, modificato, verso non indicato, "
                 "allegato non incluso nell'esportazione, file e riga"),
              all(attese), str([i for i, v in enumerate(attese) if not v]), interno=True)
        e1, e2 = tools["read_email"](1), tools["read_email"](2)
        s_ccn, s_ind = tools["search_emails"]("carla@esempio.it"), tools["search_emails"]("Dati richiesti")
        attese = ["Ccn: Carla <carla@esempio.it>" in e1, tr("INTESTAZIONI ORIGINALI (come nel file):") in e1,
                  "Message-ID: <prova306@esempio.it>" in e1,
                  tr("Se esportata, questa mail diventa un .eml RICOSTRUITO da RepertIA (il formato {f} non contiene la mail "
                     "come file): in cima riporta queste intestazioni, il resto lo ricompone RepertIA; la loro copia esatta va "
                     "nel file _{intest}.txt accanto.").format(
                      f="PST/OST", intest=tr("intestazioni_ORIGINALI")) in e1,
                  tr("Intestazioni di trasporto originali: assenti nel file (Received, Message-ID e indirizzi IP non "
                     "disponibili).") in e2, tr("intestazioni_ORIGINALI") not in e2,
                  "id 1 |" in s_ccn and "id 2 |" not in s_ccn, "<altro@esterno.example>" in s_ind and "carla@esempio.it" in s_ind]
        check(tr("agente: posta con Ccn cercato e mostrato, indirizzo dietro il nome visualizzato, intestazioni originali "
                 "del file (o «assenti»), .eml di PST/OST dichiarato ricostruito"),
              all(attese), str([i for i, v in enumerate(attese) if not v]), interno=True)
    except Exception as e:
        import traceback
        check(tr("agente: prova dei testi sui dati nuovi della 3.0.6"), False,
              f"{type(e).__name__}: {e} {traceback.format_exc()[-300:]}", interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_modelli(check):
    """(3.0.4) Scelta del modello dal menu: un server finto risponde come LM Studio e come Ollama. Si controlla l'elenco
    dei modelli, la richiesta di caricamento con il contesto, il collegamento al modello scelto e il ripiego su quello
    caricato se la scelta non esiste più. Nessun programma viene avviato e nessun modello caricato davvero."""
    import http.server
    import threading
    stato = {"tipo": "lmstudio", "post": [], "caricati": {"qwen-a": 8192}}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def manda(self, d, codice=200):
            b = json.dumps(d).encode()
            self.send_response(codice)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            lm, c = stato["tipo"] == "lmstudio", stato["caricati"]
            if self.path == "/v1/models":
                return self.manda({"object": "list", "data": [{"id": x, "object": "model"} for x in (("qwen-a", "gemma-b") if lm else ("llama3:8b", "qwen3:4b"))]})
            if lm and self.path == "/api/v0/models":
                return self.manda({"data": [
                    {"id": "qwen-a", "type": "llm", "state": "loaded" if "qwen-a" in c else "not-loaded", "loaded_context_length": c.get("qwen-a"), "max_context_length": 32768},
                    {"id": "gemma-b", "type": "vlm", "state": "loaded" if "gemma-b" in c else "not-loaded", "loaded_context_length": c.get("gemma-b"), "max_context_length": 16384},
                    {"id": "incorporamenti", "type": "embeddings", "state": "not-loaded"}]})
            if not lm and self.path == "/api/version":
                return self.manda({"version": "0.0-finto"})
            if not lm and self.path == "/api/tags":
                return self.manda({"models": [{"name": "qwen3:4b", "model": "qwen3:4b"}, {"name": "llama3:8b", "model": "llama3:8b"}]})
            if not lm and self.path == "/api/ps":
                return self.manda({"models": [{"name": k, "model": k, "context_length": v} for k, v in c.items()]})
            self.manda({"error": "non trovato"}, 404)

        def do_POST(self):
            b = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            stato["post"].append((self.path, b))
            if self.path == "/api/v1/models/unload" and stato["tipo"] == "lmstudio":
                stato["caricati"].pop(b.get("instance_id"), None)
                return self.manda({"instance_id": b.get("instance_id")})
            if self.path == "/api/v1/models/load" and stato["tipo"] == "lmstudio":
                stato["caricati"][b["model"]] = b.get("context_length")
                return self.manda({"type": "llm", "status": "loaded"})
            if self.path == "/api/generate" and stato["tipo"] == "ollama":
                stato["caricati"][b["model"]] = (b.get("options") or {}).get("num_ctx")
                return self.manda({"model": b["model"], "done": True})
            self.manda({"error": "non trovato"}, 404)

    prima = (fa.client, fa.MODEL, fa.NUM_CTX, fa.MAX_OUT, fa.API_KEY)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        el = fa.elenco_modelli(fa.identify(base), base)
        note = fa.carica_modello("lmstudio", base, "gemma-b", fa.CTX_MODELLO)
        llm = fa.connect_llm("auto", base, "gemma-b", 0, api_key="")
        check(tr("modelli: elenco di LM Studio, caricamento del modello scelto con il contesto che il modello consente, collegamento"),
              el == [{"id": "gemma-b", "caricato": False, "ctx_max": 16384, "ctx": 0}, {"id": "qwen-a", "caricato": True, "ctx_max": 32768, "ctx": 8192}]
              and stato["post"] == [("/api/v1/models/load", {"model": "gemma-b", "context_length": 16384})] and len(note) == 2 and "16384" in note[0] and "qwen-a" in note[1]
              and (llm["tipo"], llm["model"], llm["ctx"]) == ("lmstudio", "gemma-b", 16384) and [m["caricato"] for m in llm["elenco"]] == [True, True],
              f"{el} {stato['post']} {note} {llm.get('model')} {llm.get('ctx')}"[:200], interno=True)
        # (3.0.4) contesto scelto dall'analista: un modello già caricato con un altro contesto viene scaricato e ricaricato
        stato["post"] = []
        uguale = fa.carica_modello("lmstudio", base, "gemma-b", 16384)
        nessuna = list(stato["post"])
        fa.carica_modello("lmstudio", base, "qwen-a", 16384)
        fa.SETTINGS_PATH, vecchio = Path(tempfile.mkdtemp(prefix="collaudo_ctx_")) / "impostazioni.json", fa.SETTINGS_PATH
        try:
            liberi = [fa.contesto_modello()]
            for v in (20000, 100, 10 ** 9, "x"):          # un valore scritto a mano vale; fuori dai limiti si riporta dentro
                fa.save_settings({"contesto": v})
                liberi.append(fa.contesto_modello())
        finally:
            shutil.rmtree(fa.SETTINGS_PATH.parent, ignore_errors=True)
            fa.SETTINGS_PATH = vecchio
        check(tr("modelli: contesto scelto dall'analista; un modello già caricato con un altro contesto viene ricaricato, uno già a posto no"),
              liberi == [fa.CTX_MODELLO, 20000, fa.CTX_MIN, fa.CTX_MAX, fa.CTX_MODELLO] and not nessuna and not uguale and stato["post"] == [("/api/v1/models/unload", {"instance_id": "qwen-a"}),
                                                              ("/api/v1/models/load", {"model": "qwen-a", "context_length": 16384})]
              and stato["caricati"].get("qwen-a") == 16384, f"{liberi} {nessuna} {uguale} {stato['post']}"[:200], interno=True)
        stato.update(tipo="ollama", post=[], caricati={})
        el = fa.elenco_modelli(fa.identify(base), base)
        note = fa.carica_modello("ollama", base, "llama3:8b", fa.CTX_MODELLO)
        llm = fa.connect_llm("auto", base, "llama3:8b", 0, api_key="")
        check(tr("modelli: elenco di Ollama, modello scelto preparato con un contesto ampio, collegamento"),
              el == [{"id": "llama3:8b", "caricato": False, "ctx_max": 0, "ctx": 0}, {"id": "qwen3:4b", "caricato": False, "ctx_max": 0, "ctx": 0}] and not note
              and stato["post"] == [("/api/generate", {"model": "llama3:8b", "keep_alive": "30m", "options": {"num_ctx": fa.CTX_MODELLO}})]
              and (llm["tipo"], llm["model"], llm["ctx"]) == ("ollama", "llama3:8b", fa.CTX_MODELLO), f"{el} {stato['post']} {note} {llm.get('model')}"[:200], interno=True)
        stato["post"] = []
        note = fa.carica_modello("ollama", base, "non-installato")
        llm = fa.connect_llm("auto", base, "non-installato", 0, api_key="")
        check(tr("modelli: una scelta che il server non ha più non viene richiesta; si usa il modello caricato e lo si dice"),
              len(note) == 1 and not stato["post"] and llm["model"] == "llama3:8b" and any("non-installato" in x for x in llm["notes"]),
              f"{note} {llm.get('model')} {llm.get('notes')}"[:200], interno=True)
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / ".lmstudio" / "bin" / ("lms.exe" if fa.IS_WIN else "lms")
            f.parent.mkdir(parents=True)
            f.write_bytes(b"")
            trovati = fa.programmi_llm(d)
        check(tr("modelli: programmi di cui si può avviare il server riconosciuti dalla loro installazione"),
              "lmstudio" in trovati and all(Path(v).name.split(".")[0] in ("lms", "ollama") for v in trovati.values()), str(sorted(trovati)), interno=True)
    except Exception as e:
        check(tr("modelli: prova con il server finto"), False, f"{type(e).__name__}: {e}"[:200], interno=True)
    finally:
        srv.shutdown()
        srv.server_close()
        fa.client, fa.MODEL, fa.API_KEY = prima[0], prima[1], prima[4]
        fa.NUM_CTX, fa.MAX_OUT = prima[2], prima[3]


def controlli_conversazione_export(check):
    """(3.0.8) Esportazione della conversazione con l'IA: documento con le sole domande e risposte (senza i passaggi
    dell'agente), domanda rimasta senza risposta segnata, file scritti nei tre formati con le impronte nel registro."""
    import forense_gui  # noqa: F401
    import forense_conversazione as fcv
    conv = {"id": "20260101_000000", "created": "2026-01-01T00:00:00+00:00", "updated": "2026-01-01T00:05:00+00:00",
            "questions": 2,
            "events": [{"kind": "summary", "data": {"title": "RIEPILOGO-CALCOLATO", "md": "x"}},
                       {"kind": "user", "data": "DOMANDA-UNO"},
                       {"kind": "tool", "data": {"name": "find_files", "args": {"q": "ARGOMENTO-STRUMENTO"}}},
                       {"kind": "tool_result", "data": {"output": "ESITO-STRUMENTO"}},
                       {"kind": "answer", "data": "RISPOSTA-UNO con `percorso/file.txt`", "model": "modello-di-prova"},
                       {"kind": "user", "data": "DOMANDA-DUE"}]}
    senza = tr("Nessuna risposta registrata: l'elaborazione è stata interrotta o non si è conclusa.")
    d = tempfile.mkdtemp(prefix="collaudo_conv_")
    try:
        case = fa.Case(d)
        case.meta = {"lingua": lg.lingua(), "info_caso": {"nome": "caso di prova"}}
        case.save()
        (case.root / "conversazioni").mkdir()
        orig = case.root / "conversazioni" / (conv["id"] + ".json")
        orig.write_text(json.dumps(conv, ensure_ascii=False), encoding="utf-8")
        try:
            md = fcv.conv_md(case, conv)
            ok = (all(x in md for x in ("DOMANDA-UNO", "RISPOSTA-UNO", "DOMANDA-DUE", "modello-di-prova"))
                  and not any(x in md for x in ("ESITO-STRUMENTO", "ARGOMENTO-STRUMENTO", "RIEPILOGO-CALCOLATO")))
            check(tr("conversazione esportata: solo domande e risposte, senza i passaggi dell'agente né il riepilogo calcolato"),
                  ok, md[:200], interno=True)
            check(tr("conversazione esportata: la domanda rimasta senza risposta è segnata, quella con risposta no"),
                  md.count(senza) == 1 and md.index(senza) > md.index("DOMANDA-DUE"), f"{md.count(senza)}", interno=True)
        except Exception as e:
            check(tr("conversazione esportata: solo domande e risposte, senza i passaggi dell'agente né il riepilogo calcolato"),
                  False, f"{type(e).__name__}: {e}"[:200], interno=True)
        try:
            r = fcv.conv_export(case, conv["id"])
            file = {f["rel"].rsplit(".", 1)[1]: f for f in r["file"]}
            dati = {k: (case.root / f["rel"]).read_bytes() for k, f in file.items()}
            ok = (set(file) == {"html", "pdf", "docx"} and dati["pdf"][:5] == b"%PDF-" and dati["docx"][:2] == b"PK"
                  and "DOMANDA-UNO" in dati["html"].decode("utf-8") and b"http" not in dati["html"].split(b"</style>")[0]
                  and "RISPOSTA-UNO" in zipfile.ZipFile(io.BytesIO(dati["docx"])).read("word/document.xml").decode("utf-8"))
            check(tr("conversazione esportata: HTML, PDF e Word scritti in export/conversazione_<id>/"), ok,
                  str({k: len(v) for k, v in dati.items()}), interno=True)
            ev = [json.loads(x) for x in case.log_path.read_text(encoding="utf-8").splitlines()]
            ev = [x for x in ev if x["event"] == "conversazione_esportata"]
            ok = (len(ev) == 1 and ev[0]["data"]["origine_sha256"] == hashlib.sha256(orig.read_bytes()).hexdigest()
                  and all(hashlib.sha256(dati[f["rel"].rsplit(".", 1)[1]]).hexdigest() == f["sha256"] for f in ev[0]["data"]["file"])
                  and len(ev[0]["data"]["file"]) == 3 and fa.audit_verifica(case.log_path)["ok"])
            check(tr("conversazione esportata: impronte dei file e della conversazione di origine nel registro del caso"),
                  ok, str(ev)[:200], interno=True)
        except Exception as e:
            check(tr("conversazione esportata: HTML, PDF e Word scritti in export/conversazione_<id>/"),
                  False, f"{type(e).__name__}: {e}"[:200], interno=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def controlli_sistema_operativo(check):
    """(3.0.8) Sistema operativo delle memorie in evidenza, con file sintetici passati al lettore (os-release,
    SystemVersion.plist) e date di creazione nella timeline: tipo, versione, data di installazione come indizio con la
    fonte, partizione senza sistema; e l'avvio portatile dichiarato nell'ambiente del caso."""
    import plistlib
    import sqlite3
    import forense_sistema as fs
    nome = tr("sistema operativo in evidenza: Linux e macOS da file sintetici (tipo, versione, installazione come indizio), niente su una partizione di dati")
    file = {(1, "usr/lib/os-release"): b'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\n',
            (2, "system/library/coreservices/systemversion.plist"):
                plistlib.dumps({"ProductName": "macOS", "ProductVersion": "14.6.1", "ProductBuildVersion": "23G93"}),
            (4, "etc/os-release"): b'NAME="Debian GNU/Linux"\nVERSION_ID="13"\n'}
    salva = fa.lookup, fa.icat_read
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE events(ts TEXT, kind TEXT, source TEXT, path TEXT, message TEXT, origin TEXT, part INTEGER)")
        for off, ts, path, kind, orig in ((1, "2025-02-03T10:11:12", "/etc/machine-id", "B", "tsk"),
                                          (1, "2025-02-03T09:00:00", "/var/log/installer", "B", "tsk"),
                                          (1, "2026-01-01T00:00:00", "/etc/machine-id", "M", "tsk"),
                                          (3, "2024-09-10T07:08:09", "/private/var/db/.AppleSetupDone", "B", "apfs")):
            con.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (ts, kind, "FILE", path, "", orig, off))
        fa.lookup = lambda c, off, pth: (off, pth) if (off, pth) in file else None
        fa.icat_read = lambda case, off, ino, n: file[ino]
        r = {o: fs.os_info(None, o, con) for o in (1, 2, 3, 4, 5)}
        ok = bool(r[1] and (r[1]["tipo"], r[1]["nome"], r[1]["versione"], r[1].get("installato"), r[1].get("indizio"))
                  == ("Linux", "Ubuntu", "24.04.1 LTS (Noble Numbat)", "2025-02-03T09:00:00", True)
                  and r[2] and (r[2]["tipo"], r[2]["versione"], r[2]["build"], "installato" in r[2]) == ("macOS", "14.6.1", "23G93", False)
                  and r[3] and (r[3]["tipo"], r[3]["installato"], r[3]["indizio"], r[3].get("volume_dati")) == ("macOS", "2024-09-10T07:08:09", True, True)
                  and r[4] and (r[4]["nome"], r[4]["versione"], "installato" in r[4]) == ("Debian GNU/Linux", "13", False)
                  and r[5] is None)
        check(nome, ok, str({o: (x or {}).get("nome") for o, x in r.items()})[:200], interno=True)
        riga, t = fs.riga(r[1]), fs.testi(r[1])
        check(tr("sistema operativo in evidenza: riga per Riepilogo e report con versione, data e fonte dichiarata"),
              all(x in riga for x in ("Ubuntu", "24.04.1", "2025-02-03")) and bool(t.get("installato_fonte")) and t["installato_fonte"] in riga,
              riga[:200], interno=True)
    except Exception as e:
        check(nome, False, f"{type(e).__name__}: {e}"[:200], interno=True)
    finally:
        fa.lookup, fa.icat_read = salva
        con.close()
    # avvio portatile dichiarato nell'ambiente del caso e nel report
    nome = tr("avvio portatile: dichiarato nell'ambiente del caso e nel report solo quando RepertIA è partito così")
    prima = os.environ.pop("REPERTIA_PORTATILE", None)
    try:
        import forense_agent_report as far
        normale = fa.avvio_portatile()
        os.environ["REPERTIA_PORTATILE"] = "1"
        port = fa.avvio_portatile()
        frase = tr("  - Avvio portatile da disco esterno: il programma, i casi, le impostazioni e i file temporanei "
                   "stavano sul disco esterno e nulla è stato installato sul computer in uso.").strip()
        amb = {"ts": "t", "versione": "v", "impronta_programma": "i", "strumenti": {"python": "p"}}
        con_p = "\n".join(far.ambiente_md({"ambiente": dict(amb, **port), "lingua": lg.lingua()}))
        senza_p = "\n".join(far.ambiente_md({"ambiente": amb, "lingua": lg.lingua()}))
        # la stesura del report qui avviene «in portatile»: la riga può comparire sotto la stesura, non sotto la preparazione
        os.environ.pop("REPERTIA_PORTATILE", None)
        senza_n = "\n".join(far.ambiente_md({"ambiente": amb, "lingua": lg.lingua()}))
        check(nome, normale == {} and port == {"avvio": "portatile"} and frase in con_p and frase not in senza_n
              and senza_p.count(frase) <= 1, f"{normale} {port} {con_p.count(frase)} {senza_n.count(frase)}", interno=True)
    except Exception as e:
        check(nome, False, f"{type(e).__name__}: {e}"[:200], interno=True)
    finally:
        os.environ.pop("REPERTIA_PORTATILE", None)
        if prima is not None:
            os.environ["REPERTIA_PORTATILE"] = prima


def controlli_orari(check):
    """(3.0.4) Orari nei Dettagli degli artefatti: scritti con la sigla UTC alla preparazione e mostrati nel fuso scelto
    (interfaccia, report, esportazioni) come la colonna Data. Gli orari dichiarati «ora locale», quelli con un fuso
    proprio e quelli dentro nomi e percorsi non si toccano."""
    import sqlite3
    import types
    import forense_estesa as fx
    import forense_art_windows as faw
    import forense_gui as G
    try:
        casi = [("ultimo accesso 2024-01-02 10:00:00 (SAM); password impostata 2024-01-03 11:00:00",
                 "ultimo accesso 2024-01-02 10:00:00 UTC (SAM); password impostata 2024-01-03 11:00:00 UTC"),
                ("12 eventi dal 2024-01-02 10:00:00 al 2024-01-05 09:00:00 (UTC)", "12 eventi dal 2024-01-02 10:00:00 UTC al 2024-01-05 09:00:00 UTC"),
                ("primo collegamento 2024-01-02 10:00:00 (ora locale); chiave scritta 2024-01-02 09:00:00 (UTC)",
                 "primo collegamento 2024-01-02 10:00:00 (ora locale); chiave scritta 2024-01-02 09:00:00 UTC"),
                ("first connection 2024-01-02 10:00:00 (local time)", "first connection 2024-01-02 10:00:00 (local time)"),
                ("sync_log.log, ora locale 2024-01-02 10:00:00 +0100 convertita in UTC", "sync_log.log, ora locale 2024-01-02 10:00:00 +0100 convertita in UTC"),
                ("file C:\\x\\report_2024-01-02 10:00:00.txt; visto 2024-01-02T10:00:00Z; fine 2024-01-02 10:00:00.",
                 "file C:\\x\\report_2024-01-02 10:00:00.txt; visto 2024-01-02T10:00:00Z; fine 2024-01-02 10:00:00 UTC."),
                ("terminato 2025-03-07 19:35:18 UTC", "terminato 2025-03-07 19:35:18 UTC"), ("", "")]
        esiti = [faw.marca_utc(a) for a, _ in casi]
        con = sqlite3.connect(":memory:")
        fx.ensure_schema(con)
        faw.Art(types.SimpleNamespace(con=con)).add("utenti", "2024-01-02T10:00:00", "Mario", "ultimo accesso 2024-01-02 10:00:00 (SAM)")
        salvato = con.execute("SELECT detail FROM artifacts").fetchone()[0]
        con.close()
        check(tr("orari: nei Dettagli degli artefatti ogni orario calcolato da RepertIA porta la sigla UTC; ora locale, fusi propri, nomi e percorsi non toccati"),
              esiti == [b for _, b in casi] and salvato == "ultimo accesso 2024-01-02 10:00:00 UTC (SAM)",
              str([x for x, (_, b) in zip(esiti, casi) if x != b] or salvato)[:200], interno=True)
        testo = "ultimo accesso 2024-07-02 10:00:00 UTC (SAM); ora locale 2024-01-02 10:00:00; 2024-01-02 23:30:00 UTC"
        rome = G.testo_fuso(None, "rome", testo)
        ny = G.testo_fuso(None, "America/New_York", testo)
        check(tr("orari: gli orari marcati UTC nei testi seguono il fuso scelto con la sigla (ora legale compresa); gli altri restano come sono"),
              rome == "ultimo accesso 2024-07-02 12:00:00 CEST (SAM); ora locale 2024-01-02 10:00:00; 2024-01-03 00:30:00 CET"
              and G.testo_fuso(None, "utc", testo) == testo and (G._zone_obj("America/New_York") is None or
                                                               ny.startswith("ultimo accesso 2024-07-02 06:00:00 UTC-04:00")), f"{rome} | {ny}"[:200], interno=True)
        md, conv, lasciati = G.md_to_zone_ex("- 2024-01-02 10:00:00 UTC, Mario: ciao\n| 2024-01-02 10:00:00 | x | creato 2024-07-02 10:00:00 UTC; "
                                             "file a_2024-01-02 10:00:00.txt |", "Europe/Rome")
        check(tr("orari: nel report gli orari marcati UTC dentro i Dettagli sono convertiti come le colonne delle date"),
              md == "- 2024-01-02 11:00:00 CET, Mario: ciao\n| 2024-01-02 11:00:00 CET | x | creato 2024-07-02 12:00:00 CEST; file a_2024-01-02 10:00:00.txt |"
              and (conv, lasciati) == (3, 1), f"{md} {conv} {lasciati}"[:200], interno=True)
        riga = "2014-02-10 16:14:39 CET; 2014-07-10 11:14:39 UTC-04:00; 2014-02-10 09:00:00 (ora locale); file_2014-02-10 09:00:00.txt; 2014-02-10"
        gma, iso = G.data_fmt(riga, "gma"), G.data_fmt(riga, "iso")
        check(tr("orari: nelle anteprime le date con la sigla seguono il formato di data scelto; nomi di file e date senza ora non toccati"),
              gma == "10/02/2014 16:14:39 CET; 10/07/2014 11:14:39 UTC-04:00; 10/02/2014 09:00:00 (ora locale); file_2014-02-10 09:00:00.txt; 2014-02-10"
              and iso == riga and G.data_fmt(riga, "mga").startswith("02/10/2014 16:14:39 CET"), gma[:200], interno=True)
    except Exception as e:
        check(tr("orari: prova della sigla e della conversione"), False, f"{type(e).__name__}: {e}"[:200], interno=True)


def controlli_nist_lacune(check):
    """(3.0.2) Lacune emerse dal caso NIST CFReDS «Data Leakage»: eventi di Windows 4608/1100/4634/4647/20001/20003/133
    (XML sintetici passati al lettore, provider controllato, uscite di rete scartate) e Google Drive per Windows
    (sync_config.db, snapshot.db anche con un record cancellato, sync_log.log in ora locale), costruiti sul modello delle
    risposte NIST."""
    import sqlite3
    import types
    import forense_estesa as fx
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_nist_"))
    salva = {k: getattr(fx, k) for k in ("hive_rows", "fetch", "evtx_records", "find_files", "fetch_sqlite")}

    class A0:
        def __init__(self):
            self.v = []

        def add(self, cat, ts, title, detail="", user="", src=None, data=None):
            self.v.append((cat, ts, title, detail, data or {}))
    try:
        sec = "Microsoft-Windows-Security-Auditing"

        def ev(eid, prov, campi, ft):
            return (eid, ft, prov, "<Event><EventData>" + "".join(
                f'<Data Name="{k}">{v}</Data>' if k else f"<Data>{v}</Data>" for k, v in campi) + "</EventData></Event>", False)
        ft0 = 130715000000000000                          # FILETIME 2015-03-23
        eventi = {"security.evtx": [ev(4608, sec, [], ft0), ev(1100, "Microsoft-Windows-Eventlog", [], ft0 + 1),
                                    ev(4634, sec, [("TargetUserName", "informant"), ("LogonType", "2"), ("TargetLogonId", "0x1")], ft0 + 2),
                                    ev(4634, sec, [("TargetUserName", "informant"), ("LogonType", "3")], ft0 + 3),
                                    ev(4647, sec, [("TargetUserName", "informant"), ("TargetLogonId", "0x1")], ft0 + 4),
                                    ev(4608, "AltroProvider", [], ft0 + 5)],
                  "system.evtx": [ev(20001, "Microsoft-Windows-UserPnp", [("DeviceInstanceID", "USBSTOR\\DISK&VEN_SANDISK"),
                                                                           ("DriverName", "disk.inf")], ft0 + 6),
                                  ev(20003, "Microsoft-Windows-UserPnp", [("DeviceInstanceID", "USBSTOR\\DISK&VEN_SANDISK"),
                                                                           ("ServiceName", "disk")], ft0 + 7),
                                  ev(133, "cdrom", [(None, "\\Device\\CdRom0")], ft0 + 8)]}
        fx.hive_rows = lambda ctx, part, like: ([(0, 1, 0, like)] if like.split("/")[-1] in eventi else [])
        fx.fetch = lambda ctx, part, inode, path, limit=0: path
        fx.evtx_records = lambda f, ids, raw=False, stats=None: [e for e in eventi.get(str(f).split("/")[-1], []) if e[0] in ids]
        A = A0()
        fx.win_eventi(A, types.SimpleNamespace(), 0)
        got = sorted((d.get("evento"), c) for c, _t, _ti, _de, d in A.v if d.get("evento"))
        uscite = [ti for c, _t, ti, _de, d in A.v if d.get("evento") in (4634, 4647)]
        check(tr("Eventi di Windows: avvio e chiusura (4608, 1100), uscite (4634 solo interattive, 4647), driver installati "
                 "(20001, 20003) e masterizzazione (133), con il provider controllato"),
              got == [(133, "dispositivi"), (1100, "eventi"), (4608, "eventi"), (4634, "eventi"), (4647, "eventi"),
                      (20001, "usb"), (20003, "usb")] and uscite == [tr("Uscita: {v1}").format(v1="informant")] * 2,
              f"{got} {uscite}"[:160], interno=True)
        for k, v in salva.items():
            setattr(fx, k, v)
        # Google Drive: file costruiti sul modello delle risposte NIST (domande 30, 31 e 49)
        gd = tmp / "Users/informant/AppData/Local/Google/Drive/user_default"
        gd.mkdir(parents=True)
        db = sqlite3.connect(str(gd / "sync_config.db"))
        db.executescript("""CREATE TABLE data(entry_key TEXT, data_key TEXT, data_value TEXT);
            INSERT INTO data VALUES ('user_email', 'value', 'iaman.informant.personal@gmail.com'),
                                    ('local_sync_root_path', 'value', '\\\\?\\C:\\Users\\informant\\Google Drive'),
                                    ('tango_storage', 'value', 'gettone-che-non-deve-entrare-nel-caso');""")
        db.commit()
        db.close()
        db = sqlite3.connect(str(gd / "snapshot.db"))
        db.executescript("""PRAGMA secure_delete = 0; PRAGMA auto_vacuum = 0;
            CREATE TABLE cloud_entry(doc_id TEXT, filename TEXT, modified INTEGER, created INTEGER, acl_role INTEGER,
                doc_type INTEGER, removed INTEGER, size INTEGER, checksum TEXT, shared INTEGER, resource_type TEXT, PRIMARY KEY (doc_id));
            INSERT INTO cloud_entry VALUES ('0Bz0ye6gXtiZaTEST0000000001', 'happy_holiday.jpg', 1422636560, 1427142765, 0, 1, 0, 440517,
                                            'aabbccddeeff00112233445566778899', 0, 'file');
            INSERT INTO cloud_entry VALUES ('0Bz0ye6gXtiZaVl8yVU5mWHlGbWc', 'do_u_wanna_build_a_snow_man.mp3', 1422636560, 1427142765, 0, 1, 0,
                                            6844294, '00112233445566778899aabbccddeeff', 0, 'file');""")
        db.commit()
        db.execute("DELETE FROM cloud_entry WHERE doc_id = '0Bz0ye6gXtiZaVl8yVU5mWHlGbWc'")
        db.commit()
        db.close()
        (gd / "sync_log.log").write_text(
            "2015-03-23 16:05:32,279 -0400 INFO pid=2576 2828:LaunchThreads common.service.user:64 Initializing User instance "
            "with new credentials. iaman.informant.personal@gmail.com\n"
            "2015-03-23 16:42:17,026 -0400 INFO pid=2576 4004:LocalWatcher common.aggregator:114 --------> Received event "
            "RawEvent(DELETE, path=u'\\\\\\\\?\\\\C:\\\\Users\\\\informant\\\\Google Drive\\\\happy_holiday.jpg', time=1427143337.0, "
            "ino=4503599627374809L, parent_ino=844424930207017L, affects_gdoc=False) None\n"
            "2015-03-23 16:42:17,026 -0400 INFO pid=2576 4004:LocalWatcher common.change_buffer:1017 Adding event to change buffer: "
            "RawEvent(DELETE, path=u'\\\\\\\\?\\\\C:\\\\Users\\\\informant\\\\Google Drive\\\\happy_holiday.jpg', time=1427143337.0, "
            "ino=4503599627374809L, parent_ino=844424930207017L, affects_gdoc=False)\n",
            encoding="utf-8")
        righe = [(0, i, 0, f"Users/informant/AppData/Local/Google/Drive/user_default/{n}")
                 for i, n in enumerate(("sync_config.db", "snapshot.db", "sync_log.log"), 1)]
        fx.find_files = lambda con, part, like, deleted_ok=False: [r for r in righe if r[3].lower().endswith(like.split("/")[-1])]
        ctx = types.SimpleNamespace(con=None, tmp=tmp / "lavoro")
        ctx.tmp.mkdir()
        fx.fetch = lambda ctx, part, inode, path, limit=0: tmp / path
        import forense_agent as fag
        lk = fag.lookup
        fag.lookup = lambda con, part, path: None
        try:
            A = A0()
            fx.win_gdrive(A, ctx, 0)
        finally:
            fag.lookup = lk
        v = {(c, t, ti) for c, t, ti, _de, _d in A.v}
        att = {("cloud", None, tr("Google Drive: account {v1}").format(v1="iaman.informant.personal@gmail.com")),
               ("cloud", "2015-03-23T20:05:32", tr("Google Drive: accesso con l'account {v1}").format(v1="iaman.informant.personal@gmail.com")),
               ("cloud", "2015-03-23T20:42:17", tr("Google Drive: {v1} {v2}").format(v1=tr("file") + " " + tr("cancellato"), v2="happy_holiday.jpg")),
               ("cloud", "2015-01-30T16:49:20", tr("Google Drive (cloud): {v1}").format(v1="happy_holiday.jpg")),
               ("cloud", "2015-01-30T16:49:20", tr("Google Drive (cloud): {v1}").format(v1="do_u_wanna_build_a_snow_man.mp3")
                + tr(" (record cancellato, da verificare)"))}
        dele = [d for _c, _t, _ti, _de, d in A.v if d.get("azione") == "DELETE"]
        segreti = [1 for _c, _t, _ti, de, d in A.v if "gettone" in de + json.dumps(d)]
        check(tr("Google Drive per Windows: account, accesso e file cancellato in UTC dal registro, file del cloud anche da un "
                 "record cancellato di snapshot.db"),
              v == att and len(dele) == 1 and not segreti and dele[0].get("percorso") == "C:\\Users\\informant\\Google Drive\\happy_holiday.jpg",
              str(sorted(v ^ att, key=str))[:160], interno=True)
    except Exception as e:
        check(tr("Lacune NIST: eventi di Windows e Google Drive"), False, f"{type(e).__name__}: {e}"[:160], interno=True)
    finally:
        for k, v in salva.items():
            setattr(fx, k, v)
        shutil.rmtree(tmp, ignore_errors=True)


# (3.0.2) StickyNotes.snt del PC del caso NIST CFReDS «Data Leakage» (opera del governo degli Stati Uniti, pubblico
# dominio; SHA-256 6ccbffc4e978aafeb950ca5d87a413f96435514ca16d6be5508ed68df071b7b2), compresso con lzma
NIST_SNT = (
    "/Td6WFoAAATm1rRGAgAhARwAAAAQz1jM4A//ArpdAGgzvhyGMHdg9KSEKkAMHHYngvKRhtyIyirh/cWK+fpgy3DJNRrUYuGP2nim9xJii5vgHY"
    "6sXFLCHrj6nhy74/ZRqLP6U2SuhQyLHchbSrIfFZacPOAkdeVQyXlanQm9a0cKIBDEyEWVso6gGS/3cBTvGAH4I10sKaZjqqpyuT5kJ96t/Qkw"
    "rOWs9utlawpzd5OGS2+LJ1RqXdyMFL8e/LpLqN5wBxF9hBvmEhFXeiriPYCjxcClatcW/JexAqHf0Yn5cAMBb6jTeLB3JqJSd4Vys/187LBQgG"
    "baO0HIqEytH4T3WyFGZRimGTX7RlYPH9NAqbqJx4VIEi4pjnzqTrjg2Z/BEFlM/BcxqfvI2+BvXkaiKHbPnqWCVsEPVRnkWxs2skO3zxL7Mdta"
    "djqRRFs58XrNrXIG/OZgI2qfVHLljC1hExCQgpV1+ad/skYcLfMns23V6WkfeaIhZVBMJMuZvkC2Zss/84hUR0T8PhyCeVwCooUfIdDWv3gwbG"
    "bEnanHhhtq44tNev6Sf9X6kVkVvr8VfF29fdSzpBu9onU68oTvgH5XWXPMBpv7CAnsaqfOPSX2DYOA/KIlHf5uJmM4K+BWyMpokb16xODbCEzL"
    "2/l5WWWTRIZLgNYwYOlNzUPiAfDnzXxa6LAM2dH/bIxYYP18KBY9gETqPVdCzR6w+QvtQ416pllPKl0M4UVf+hHi86KhBbgKZ6Xq5YdDHTDdZj"
    "6rQldacdyYxNLZjTkkJn1qv0EwxdNI5TOND0e66jFM1j3XVihIyG7edZVYX6wvS2zf38/NGhgm+UU+XBWTrXhRyCBjCPu38so4SNf+XbGUz7go"
    "2clkBwgn/MqTe750oSyTuBqM6xlWV2EA4INZ2i1Upe+fO9++c5g7g8PoVuy1WFCpKouoztmFE0QePl4DI9gjpWbh5ZSAAAAAhI/PhCo0nOEAAd"
    "YFgCAAAERUxhqxxGf7AgAAAAAEWVo=")


class _EseCol:
    def __init__(self, name, tipo):
        self.name, self.type = name, tipo


class _EseRec:
    def __init__(self, valori):
        self.v = valori

    def get_value_data(self, j):
        x = self.v[j]
        return x if isinstance(x, bytes) or x is None else str(x).encode("utf-16-le")

    def get_value_data_as_string(self, j):
        return self.v[j]

    def get_value_data_as_integer(self, j):
        return self.v[j]


class _EseTab:
    """Tabella ESE costruita per il collaudo, con la stessa interfaccia di pyesedb (colonne e record)."""
    def __init__(self, name, colonne, righe):
        self.name, self._c = name, [_EseCol(n, t) for n, t in colonne]
        self.number_of_columns, self.number_of_records = len(colonne), len(righe)
        self._r = [_EseRec([r.get(n) for n, _t in colonne]) for r in righe]

    def get_column(self, j):
        return self._c[j]

    def get_record(self, i):
        return self._r[i]


class _EseDb:
    def __init__(self, tabelle):
        self._t = tabelle
        self.number_of_tables = len(tabelle)

    def get_table(self, i):
        return self._t[i]

    def get_table_by_name(self, n):
        return next((t for t in self._t if t.name == n), None)


def controlli_nist_validazione(check):
    """(3.0.2) Difetti trovati confrontando RepertIA con le risposte NIST del caso «Data Leakage» (domande 23 e 55):
    nel journal NTFS un file rinominato più volte prendeva per tutte le rinomine il nome vecchio dell'ultima; i documenti
    rinominati .amr o .svg non erano segnalati come estensione falsa. Record USN v2 costruiti come quelli del PC NIST."""
    import sqlite3
    import types
    import forense_estesa as fx

    def rec(usn, fref, pref, reason, attr, nome, ft):
        n = nome.encode("utf-16-le")
        rl = (60 + len(n) + 7) & ~7
        b = struct.pack("<IHH", rl, 2, 0) + struct.pack("<QQQQI", fref, pref, usn, ft, reason) + \
            struct.pack("<III", 0, 0, attr) + struct.pack("<HH", len(n), 60) + n
        return b + bytes(rl - len(b))

    class A0:
        def __init__(self):
            self.v = []

        def add(self, cat, ts, title, detail="", user="", src=None, data=None):
            self.v.append((title, detail))
    ft = 130716000000000000
    cart, file_ = (1 << 48) | 100, (1 << 48) | 200          # (sequenza 1) cartella «S data» e il file
    buf = b"".join([rec(1, file_, cart, 0x1000, 0x20, "[secret_project]_detailed_design.pptx", ft),
                    rec(2, file_, cart, 0x2000, 0x20, "winter_whether_advisory.zip", ft),
                    rec(3, file_, cart, 0x80002000, 0x20, "winter_whether_advisory.zip", ft),
                    rec(4, file_, cart, 0x1000, 0x20, "winter_whether_advisory.zip", ft + 10 ** 7),
                    rec(5, file_, cart, 0x2000, 0x20, "winter_storm.amr", ft + 10 ** 7),
                    rec(6, file_, cart, 0x80002000, 0x20, "winter_storm.amr", ft + 10 ** 7)])
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE files (part, inode, deleted, type, path)")
    con.execute("INSERT INTO files VALUES (0, '100-144-1', 0, 'd/d', 'Users/informant/Desktop/S data')")
    A = A0()
    fx.usn_to_artifacts(A, types.SimpleNamespace(con=con), 0, [(0, len(buf))], len(buf), lambda p, n: buf[p:p + n])
    pr = tr(" (prima: {v1})").split("{")[0].lstrip()            # «(prima: » / «(before: »: il dettaglio è tradotto
    prima = [(t.rsplit("/", 1)[-1], d.split(pr, 1)[-1].split(")")[0].rsplit("/", 1)[-1]) for t, d in A.v
             if pr in d]
    check(tr("Journal NTFS: un file rinominato due volte ha per ogni rinomina il suo nome vecchio (difetto trovato con il "
             "caso NIST «Data Leakage», domanda 23)"),
          prima == [("winter_whether_advisory.zip", "[secret_project]_detailed_design.pptx"),
                    ("winter_storm.amr", "winter_whether_advisory.zip")], str(prima)[:160], interno=True)
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504)
    fam = fx.detect_sig(ole)[0]
    check(tr("Estensioni false: un documento Office rinominato .amr o .svg è riconosciuto (audio AMR e SVG tra le "
             "estensioni conosciute; caso NIST «Data Leakage», domanda 55)"),
          fam == "ole" and fx.detect_sig(b"#!AMR\n" + bytes(32))[0] == "amr" and {"amr", "svg"} <= fx.KNOWN_EXT
          and "amr" not in fx.FAMILY_EXT["ole"] and "svg" not in fx.FAMILY_EXT["ole"], fam, interno=True)


def controlli_nist_ese(check):
    """(3.0.2) Indice di Ricerca di Windows (Windows.edb), cronologia di Internet Explorer 11 (WebCacheV01.dat) e Sticky
    Notes, sul modello del caso NIST «Data Leakage» (domande 13-15 e 40-46). Un database ESE non si può scrivere: si
    usano valori grezzi veri copiati dal Windows.edb NIST (7 bit, XOR, date big endian) e tabelle costruite con la stessa
    interfaccia di pyesedb, con i testi codificati come in Windows 7; StickyNotes.snt è il file NIST vero."""
    import types
    import forense_ese as fz
    import forense_estesa as fx
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_ese_"))
    salva = {k: getattr(fx, k) for k in ("fw", "fetch", "find_files", "fetch_sqlite")}
    salva_z = {k: getattr(fz, k) for k in ("windows_search", "webcache")}

    class A0:
        def __init__(self):
            self.v = []

        def add(self, cat, ts, title, detail="", user="", src=None, data=None):
            self.v.append((cat, ts, title, detail, data or {}))

    def sette(s, tipo=0x13):                     # testo a 7 bit di Windows 7
        out, acc, n = bytearray([tipo]), 0, 0
        for ch in s.encode("ascii"):
            acc |= ch << n
            n += 7
            while n >= 8:
                out.append(acc & 0xFF)
                acc >>= 8
                n -= 8
        if n:
            out.append(acc & 0xFF)
        return bytes(out)

    def blocchi(s):                              # UTF-16 a blocchi: [quanti][byte alto][byte bassi…]
        out, i = bytearray([0]), 0
        while i < len(s):
            hi, j = ord(s[i]) >> 8, i
            while j < len(s) and ord(s[j]) >> 8 == hi and j - i < 255:
                j += 1
            out += bytes([j - i, hi]) + bytes(ord(c) & 0xFF for c in s[i:j])
            i = j
        return bytes(out)

    def xor(b):                                  # maschera di Windows 7 (chiave dalla lunghezza)
        m = 0x05000113 ^ len(b)
        return bytes(c ^ (((m >> (8 * (k % 4))) & 0xFF) ^ (k & 0xFF)) for k, c in enumerate(b))

    def ft(s):                                   # FILETIME da 'AAAA-MM-GGTHH:MM:SS' (UTC)
        return int((dt.datetime.fromisoformat(s) - dt.datetime(1601, 1, 1)).total_seconds()) * 10 ** 7

    try:
        # 1. valori grezzi veri del Windows.edb NIST
        vero = {"store": fz.ws_testo(b"\x14Szz\xbc\xce;\xdf\xf4\xf2\x1c"),
                "url": fz.ws_testo(b"\x12h:\x1d\xae{\xbd\xee\xf7\xbb\xab=w\xbb\xc6\xef\xf6\xeb\xf7\x1e\xa7\xc9\xbdt\x19\r\x07"),
                "data": fz.ws_data(b"\x01\xd0d\xb2.%\xf4`"),
                "nota": fz.ws_testo(b"\x14\xd4w\xfb-\x97\xbf\xef.\x97\xab\xa1h(\x8a\xf6\xb2<OG\xa7\xddg\xd0=\xcdf\x83\xc4e"
                                    b"\xd0s\xe9r\xb9\x1a\x8a\x86\x02"),
                "riassunto": fz.ws_testo(fz.smaschera(b":TmkPvtmD&$ :\x01K|NbkbG}xu\x03osrK<|\x7f;oi\x081\n+/"))}
        check(tr("Ricerca di Windows: valori veri del caso NIST decodificati (testo a 7 bit, data big endian, testo mascherato)"),
              vero["store"] == "StickyNotes" and vero["url"] == "http://www.msn.com/?ocid=iehp"
              and vero["data"] == "2015-03-22T15:09:23" and vero["nota"] == "Tomorrow...\r\n\r\nEverything will be OK..."
              and (vero["riassunto"] or "").startswith("Tomorrow...") and "Everything will be OK" in vero["riassunto"],
              str(vero)[:160], interno=True)

        # 2. indice costruito: un file del Desktop, una mail con allegato, una visita di IE (colonne con il prefisso di Windows 10)
        C = [("System_ItemPathDisplay", 12), ("4447-System_Search_Store", 12), ("System_DateCreated", 9),
             ("System_DateModified", 9), ("System_Size", 9), ("System_Subject", 12), ("System_Message_FromName", 12),
             ("System_Message_ToAddress", 12), ("System_Message_ToName", 12), ("System_Message_DateSent", 9),
             ("System_Message_DateReceived", 9), ("System_Message_AttachmentNames", 12), ("System_Search_AutoSummary", 11),
             ("System_ItemFolderPathDisplay", 12), ("Microsoft_IE_TargetUrl", 12), ("Microsoft_IE_VisitCount", 14)]
        be = lambda s: ft(s).to_bytes(8, "big")
        desk = r"C:\Users\informant\Desktop\Resignation_Letter_(Iaman_Informant).docx"
        righe = [{"System_ItemPathDisplay": sette(desk), "4447-System_Search_Store": sette("file"),
                  "System_DateCreated": be("2015-03-24T18:48:40"), "System_DateModified": be("2015-03-24T18:50:00"),
                  "System_Size": (12345).to_bytes(8, "big")},
                 {"System_ItemPathDisplay": sette("/iaman.informant@nist.gov/Sent Items/RE: Good job, buddy."),
                  "4447-System_Search_Store": sette("mapi15", 0x11), "System_Subject": blocchi("RE: Good job, buddy."),
                  "System_Message_FromName": sette("iaman"), "System_Message_ToAddress": sette("spy.conspirator@nist.gov"),
                  "System_Message_ToName": sette("spy"), "System_Message_DateSent": be("2015-03-23T19:19:22"),
                  "System_Message_DateReceived": be("2015-03-23T19:19:22"),
                  "System_Message_AttachmentNames": sette("space_and_earth.mp4"),
                  "System_Search_AutoSummary": xor(blocchi("This is a sample. I’ll be in touch.")),
                  "System_ItemFolderPathDisplay": sette("/iaman.informant@nist.gov/Sent Items")},
                 {"System_ItemPathDisplay": sette("http://www.msn.com/?ocid=iehp", 0x16), "4447-System_Search_Store": sette("iehistory", 0x16),
                  "Microsoft_IE_TargetUrl": sette("http://www.msn.com/?ocid=iehp", 0x16),
                  "System_DateModified": b"\x01\xd0d\xb2.%\xf4`", "Microsoft_IE_VisitCount": (2).to_bytes(4, "little")},
                 {"System_Size": b"*" * 8}]                         # riga senza percorso: scartata
        db_ws = _EseDb([_EseTab("MSysObjects", [("Name", 12)], []), _EseTab("SystemIndex_0A", C, righe)])
        fz.windows_search = lambda f, max_righe=0: fz.ws_righe(db_ws)
        fx.fw = lambda ctx, part, like, deleted_ok=False: ([(0, 1, 0, "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb")]
                                                             if like.endswith("windows.edb") else [])
        fx.fetch = lambda ctx, part, inode, path, limit=0: tmp / "x"
        A = A0()
        fx.win_ricerca(A, types.SimpleNamespace(), 0, {})
        ind = {d.get("store"): (ts, ti, d) for c, ts, ti, _de, d in A.v if c == "indice"}
        rie = [d for c, _ts, _ti, _de, d in A.v if c == "sistema" and d.get("fonte") == "Windows Search"]
        f, m, ie = ind.get("file"), ind.get("mapi15"), ind.get("iehistory")
        ok = (f and f[2].get("percorso") == desk and f[2].get("creato") == "2015-03-24T18:48:40" and f[2].get("dimensione") == 12345
              and m and m[0] == "2015-03-23T19:19:22" and m[1] == "RE: Good job, buddy." and m[2].get("a") == "spy <spy.conspirator@nist.gov>"
              and m[2].get("allegati") == "space_and_earth.mp4" and m[2].get("testo") == "This is a sample. I’ll be in touch."
              and ie and ie[0] == "2015-03-22T15:09:23" and ie[2].get("url") == "http://www.msn.com/?ocid=iehp" and ie[2].get("visite") == 2
              and len(rie) == 1 and rie[0].get("elementi") == 3 and rie[0].get("contenuti") == {"file": 1, "mapi15": 1, "iehistory": 1})
        check(tr("Ricerca di Windows (Windows.edb): file del Desktop con la data di creazione, posta con destinatario, allegato e "
                 "testo, visita di Internet Explorer, riepilogo dell'indice"), bool(ok),
              str([(k, v[0], v[1]) for k, v in ind.items()] + rie)[:160], interno=True)

        # 3. WebCache costruita: contenitore History (UTC), MSHist (ModifiedTime locale da ignorare), cache dei contenuti esclusa
        cont = _EseTab("Containers", [("ContainerId", 4), ("Name", 12), ("Directory", 12)], [
            {"ContainerId": 1, "Name": "History", "Directory": r"C:\Users\informant\AppData\Local\Microsoft\Windows\History\Low\History.IE5" "\\"},
            {"ContainerId": 2, "Name": "MSHist012015032320150324", "Directory": r"C:\Users\informant\History.IE5\MSHist012015032320150324" "\\"},
            {"ContainerId": 3, "Name": "Content", "Directory": r"C:\Users\informant\Content.IE5" "\\"}])
        cc = [("Url", 12), ("AccessedTime", 15), ("ModifiedTime", 15), ("AccessCount", 4)]
        tab = [cont,
               _EseTab("Container_1", cc, [{"Url": "Visited: informant@http://go.microsoft.com/fwlink/?LinkId=69157",
                                            "AccessedTime": ft("2015-03-23T17:27:36"), "ModifiedTime": ft("2015-03-22T15:09:01"),
                                            "AccessCount": 2}]),
               _EseTab("Container_2", cc, [{"Url": ":2015032320150324: informant@http://www.bing.com/news?q=sports+news&FORM=NSBABR",
                                            "AccessedTime": ft("2015-03-23T20:55:57"), "ModifiedTime": ft("2015-03-23T16:55:57"),
                                            "AccessCount": 1},
                                           {"Url": ":2015032320150324: informant@:Host: www.bing.com",
                                            "AccessedTime": ft("2015-03-23T20:55:57"), "ModifiedTime": 0, "AccessCount": 1}]),
               _EseTab("Container_3", cc, [{"Url": "http://non.deve.comparire/immagine.jpg", "AccessedTime": ft("2015-03-23T20:00:00"),
                                            "ModifiedTime": 0, "AccessCount": 1}])]
        fz.webcache = lambda f, max_righe=0: fz.wc_visite(_EseDb(tab))
        wc = "Users/informant/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"
        fx.find_files = lambda con, part, like, deleted_ok=False: [(0, 2, 0, wc)] if like.endswith("webcachev01.dat") else []
        A = A0()
        fx.win_webcache(A, types.SimpleNamespace(con=None), 0)
        web = sorted((ts, d.get("url"), d.get("prima"), d.get("visite")) for c, ts, _ti, _de, d in A.v if c == "web")
        att = [("2015-03-23T17:27:36", "http://go.microsoft.com/fwlink/?LinkId=69157", "2015-03-22T15:09:01", 2),
               ("2015-03-23T20:55:57", "http://www.bing.com/news?q=sports+news&FORM=NSBABR", None, 1)]
        check(tr("Internet Explorer 11 (WebCacheV01.dat): visite dei contenitori History e MSHist in UTC, prima visita, "
                 "voci «:Host:» e cache dei contenuti escluse"), web == att, str(web)[:160], interno=True)

        # 4. Sticky Notes: StickyNotes.snt vero del caso NIST
        import base64
        import lzma
        snt = tmp / "StickyNotes.snt"
        snt.write_bytes(lzma.decompress(base64.b64decode(NIST_SNT)))
        sp = "Users/informant/AppData/Roaming/Microsoft/Sticky Notes/StickyNotes.snt"
        fx.find_files = lambda con, part, like, deleted_ok=False: [(0, 3, 0, sp)] if like.endswith("stickynotes.snt") else []
        fx.fetch = lambda ctx, part, inode, path, limit=0: snt
        A = A0()
        fx.win_sticky(A, types.SimpleNamespace(con=None), 0)
        note = [(c, ts, d.get("testo")) for c, ts, _ti, _de, d in A.v]
        check(tr("Sticky Notes (StickyNotes.snt del caso NIST): testo della nota e data di modifica"),
              note == [("note", "2015-03-24T18:31:17", "Tomorrow...\r\n\r\nEverything will be OK...")], str(note)[:160], interno=True)
    except Exception as e:
        check(tr("Lacune NIST: Ricerca di Windows, Internet Explorer e Sticky Notes"), False, f"{type(e).__name__}: {e}"[:160],
              interno=True)
    finally:
        for k, v in salva.items():
            setattr(fx, k, v)
        for k, v in salva_z.items():
            setattr(fz, k, v)
        shutil.rmtree(tmp, ignore_errors=True)


# (3.0.2) dati di prova incorporati per la sorgente logica: AD1 compresso dei test di dissect.evidence (Fox-IT,
# AGPL-3.0-or-later, tests/_data/ad1/compressed.ad1); RAR 4 e RAR 5 dei test di libarchive (BSD-2-Clause,
# libarchive/test/test_read_format_rar.rar.uu e test_read_format_rar5_stored.rar.uu)
GPX_PROVA = ('<?xml version="1.0" encoding="UTF-8"?><gpx version="1.1" xmlns="http://www.topografix.com/GPX/1/1">'
             '<wpt lat="41.9028" lon="12.4964"><name>Roma</name></wpt><trk><name>giro</name><trkseg><trkpt lat="41.90" '
             'lon="12.49"/><trkpt lat="41.91" lon="12.50"/><trkpt lat="41.92" lon="12.51"/></trkseg></trk></gpx>')
LOGICA_AD1 = (
    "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")
# (3.0.2) immagini di CD/DVD costruite per il collaudo (hdiutil makehybrid su macOS, compresse con lzma): UDF e
# ISO 9660 con prezzi.txt e cartella/nota.txt (15/03/2024 09:30 UTC)
LOGICA_UDF = (
    "/Td6WFoAAATm1rRGAgAhARwAAAAQz1jM8Nf/BGZdAABv/f//o7f/Rz5IFXI5YVG4kijmo4YH+e7kHoLTL8U6PAFLsX7JiopNL6MN2X+m44wjEV"
    "PgWRjFdYrid/dF3wqDSd0lzkOkZMb7/GykU+G5zXr6KWg4QtDYrIBvgm1s5XpPPTTB4c8EnY1U6CaIAheQl/XMLk870P9oQE551pREtf6udvj/"
    "yR6g50DjpoNCiPe+vWY77dq+Z9/bXmL+mphI57ZwVA4JBD0lJGPT6trFe6/uR50d0HnRRnrPBKQMvdvhLCJBJrZYSRsKPzBUomHvv2rwNDBmTN"
    "vyQUHATmif+twESdpzsbF/viGPQyxsaZWMaJ5TNs5acyJ5ibLyj8rdt1v8f7GpHJDP/J0jdUH24XCRsIXSuXdQ2JqbDrJ7B9TccCVgqf7lVeI3"
    "16eRLZ2gVAmugnIM/8PLSI6lMLzNJnTXJlpqdQLn1pXPAc5wahxpuRAJ21zXB1EO7snNuedezYu591Q2PToY6/SolIeOuEoBWAXEkorfjCuJBv"
    "eaPUPVL7Z2ybq0HeZ/9eaasraYPAX9aYtCdvWIT4Q62ZvT2Cz9D0kGdUJVmcnbPa8FihZDJPFCoywMJVRdRJ3k9P/XDB1yKDrJmT3/QfHvKDFf"
    "CfcUZuWA6Z+mi5T3i0sOdFc/8MNRxRCSuNvNnW5LlYEm8/fijsQzqVT/7wo4HB7OHTNAaYi3BhoKhLDhhUhq+zWQ2v1aaTELslaJWd2JEHC5am"
    "u6NUMnuY7aZuFO6j2ZSRYrlflH+k7nUuKSBlYZnkSe4tLkRvTBpIa2awmYOSOrnIWIny+sF7+kByxKm94rkl2XB+d5nE0PnetjpZEITDMvWLz2"
    "UJh991zBvsKc3aGpEG+u0/fZPPvh7g+DETifHmKsM1N5TIdLNGbBP1LeGVgrS8x6KF7c2DrP88S+3xbtUrA301VrnPbmmh+fDB0o/TC54/peeZ"
    "PEDd0AcaHnLlF+sT8Hg7p08h1zpab7agLYFF/Jmd1INMr9PA4Q+cyTpLFJY2B50Sy7E9AKCPTUkVgxralnCb+UBz5mwsrRn4PdH3hdmzGpbhz+"
    "Eix8M70eS1PB2wmuNYggrK1kFz5dKVKSP5LKrXBFecfA84jTTsXsMRosHSxw6CodpUSYWKfUaUy5VQtRg0C2izM8RAjqQFtePMa7wOuG0nOY2q"
    "rzdtNNyAQFkQTcLFhgKSdTDN6euKWy/kfOnFOysR8TenGaieJGQWPIT5HeFUub+7zR0vR+BAC8s5ZIGj/PhFknaUjs+dGf8WMXxf/VOx23Moca"
    "IFHoQrdIrVZhtWFnyC5EX4ENgo5WhkXnMofxFMD1vHDmj3i/fpYWXczFuk61DtBIcljfZkPf+1TS0VvGRQp0JQt/Cs5SaA9glwqeR4F4J+gEJS"
    "LSPPqWVftNJSueW3NE6uNWjHAaO4FHZv5eLf8u65odus6xJxhcWYbpZlJYvul2rFnk5VsFCPnH2q38+1IrdM0eWyBC+d1TPfgpZAk7gMspK0Oo"
    "wAAAAABQ8ERM7d7cDQABggmAsEMAkldubrHEZ/sCAAAAAARZWg==")
LOGICA_ISO = (
    "/Td6WFoAAATm1rRGAgAhARwAAAAQz1jM7g//A05dAABv/f//o7f/Rz5IFXI5YVG4kijmo4YH+e7kHoLTL8U6PAFLsX7JiopNL6MN2X+m44wjEV"
    "PgWRjFdYrid/dE790OjkefKuUNGdrowmcelHU2dZCyW5owxKOVQ9hRXzInsxkkP5dyFYHZ/C3IKETEDzfOzic0KEYB/RKDASrld9e9zYFhiRJt"
    "pJFVMIZdc7Gyq+Jc6LMhQwkIw1AN9ecbw7e5VtoUJm8JNaU7aSyZBmR+9/UP/bxUMDjiYKmVTiCA3xU4cBeEXmRxXfynK3EQJ6KUkMYOVI1o/e"
    "GBg43stbN9k5RePqE1k7OCiLwO4GRFNWUFE9d1crFgfbamb9tl/wj1oPjze79Y1cUmzMOTz2Q+4M8pvSOE06UcEuyOYz9Bf2YAIA3XRvoz1HCk"
    "vu119Z6yB5+9GhAa8YQCPWAPRaoYWDlsWAlfgvnJbjmkR14QwoVCjugLsr/NMpO9e2IWHtcox8r1dc763gYfbE8WU/MW46hIa7oRonMAHgyg/R"
    "3tm6kRZeDCTu6pnsMYagiWaSUewi97d/KtcB2FE8HdGa3v6Gx8RFfngIVppob142meYcD9Tqe6cJj0XtvY5L/wQygLgYtl1HC+ws7iVfNdK41Y"
    "lk/TRt8j9OjrGSSZIdUmTtv4bVsoo9DIcFz46ztp+j0sUWFNWGOv74ciAj/jzgkjoG5GpEY57u+bZn77FyS7GdkMDx6fJCEdgrONS24QzMPuFS"
    "zuBB6834iimfxSaBJ7zFDxobiAo2gPQ1TbfC5wwmDxZKDOnKubW8Vt3Y6iNwZXmPlYtl4+mFE1xa/RgwGQNhNijupsJpgf4JQ4pqGDEky3cvBW"
    "9QSb5VjxEFQ/pwVqijYVL5uE76dBRk7zAob6VOF08bMYBPI8xqd0Svj4TlBhj/JiFuYme08XYaWKKNP9N/tNOb2xHUiJpHBiLrM17suUAp1UNj"
    "0YuSBJ2BqIGAEPa1ZEfskPsfGTVdBi9EnKwLoCxCImUUKY92z48h/ftTvwxL0uX6oPPktmQpATDv8Qk/hxeFn4C83/lShGD6n8fN77mjAuVsCP"
    "hfODgcBlxCVT+PWRNjEFpbDub8FwTUcM0ZERqq1gHbrOsScYXFmG6WZSWL7pdqsLkCcgAAAAAAN0tBtXNXNEAAHqBoCgOAA5TnTYscRn+wIAAA"
    "AABFla")
LOGICA_RAR4 = (
    "UmFyIRoHAM+QcwAADQAAAAAAAACEUnQgkDIAFAAAABQAAAADQqLIvrd22j4UMAgApIEAAHRlc3QudHh0gAi3dto+t3baPnRlc3QgdGV4dCBkb2"
    "N1bWVudA0KnS90IJAyAAgAAAAIAAAAA3tEybbRTNg+FDAIAP+hAAB0ZXN0bGlua8AI0UzYPlBf2j50ZXN0LnR4dM3gdCCQOgAUAAAAFAAAAANC"
    "osi+Y3faPhQwEACkgQAAdGVzdGRpclx0ZXN0LnR4dMDMY3faPmN32j50ZXN0IHRleHQgZG9jdW1lbnQNCqHIdOCQMQAAAAAAAAAAAAMAAAAAY3"
    "faPhQwBwDtQQAAdGVzdGRpcsDMY3faPmR32j7m53TgkDYAAAAAAAAAAAADAAAAAJ2r1T4UMAwA7UEAAHRlc3RlbXB0eWRpcoDMnavVPsVd2j7E"
    "PXsAQAcA")
LOGICA_RAR5 = (
    "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgAA4MAZjLAIDC50ABJ0ApIMCtEOglYAAAQ5oZWxsb3dvcmxkLnR4dAoDE34Oq1tW6Q4aaGVsbG8gbGliYX"
    "JjaGl2ZSB0ZXN0IHN1aXRlIQodd1ZRAwUEAA==")

def controlli_copia_smartphone(check):
    """(3.0) Un caso smartphone collegato a una nuova posizione legge i file da lì, anche se collegato con la 2.21."""
    import forense_mobile as fm

    class Caso:
        def __init__(self, x, meta):
            self.root, self.meta = Path(x), meta

        def save(self):
            pass

        def log(self, *_a, **_k):
            pass

    with tempfile.TemporaryDirectory() as d:
        nuovo = Path(d) / "estrazione.zip"
        nuovo.write_bytes(b"PK")
        chiave = fm.part_key(0)
        parti = [{"offset": chiave, "readable": True, "mobile": {"file": "/non/esiste/estrazione.zip", "formato": "zip", "nome": "estrazione.zip"}}]
        vecchio = Caso(d, {"tipo_caso": "smartphone", "evidence": str(nuovo), "image": str(nuovo), "partitions": parti})
        letto = fm._sorgente(vecchio, chiave)["file"]
        c2 = Caso(d, {"tipo_caso": "smartphone", "evidence": "/non/esiste/estrazione.zip", "image": "/non/esiste/estrazione.zip",
                      "partitions": [dict(parti[0], mobile=dict(parti[0]["mobile"]))]})
        fa.collega_copia(c2, str(nuovo), conferma=True)
    check(tr("Collega copia forense: nei casi smartphone i file si leggono dalla nuova posizione"),
          letto == str(nuovo) and c2.meta["partitions"][0]["mobile"]["file"] == str(nuovo.resolve()), letto[-30:], interno=True)


def controlli_cache_web(check):
    """(3.0.1) Voci della Simple Cache di Chromium costruite con contenuto noto: inizio e lunghezza del contenuto, indirizzo,
    nome del file, intestazione vecchia di 20 byte, voce troncata, voce che non è una foto (pagina HTML)."""
    import hashlib
    import struct
    import zlib
    import forense_mobile_media as fmm
    ini, fin = struct.pack("<Q", 0xfcfb6d1ba7725c30), struct.pack("<Q", 0xf4fa6f45970d41d8)

    def voce(key, body, hdr=24):
        k = key.encode()
        s0 = b"HTTP/1.1 200\0content-type: image/jpeg\0\0"
        return (ini + struct.pack("<III", 5, len(k), zlib.crc32(k)) + (b"\0" * 4 if hdr == 24 else b"") + k + body + fin
                + struct.pack("<IIII", 1, zlib.crc32(body), 0, 0) + s0 + hashlib.sha256(k).digest() + fin
                + struct.pack("<IIII", 3, zlib.crc32(s0), len(s0), 0))
    jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + bytes(range(256)) * 4 + b"\xff\xd9"
    key = "1/0/_dk_https://a.test https://a.test https://img.a.test/foto/gatto%20nero.jpg?w=800"
    v = voce(key, jpg)
    r = fmm.voce_chromium(v)
    ok1 = r == (24 + len(key), len(jpg), "https://img.a.test/foto/gatto%20nero.jpg?w=800") and v[r[0]:r[0] + r[1]] == jpg
    r2 = fmm.voce_chromium(voce("https://b.test/a.png", jpg, hdr=20))
    r3 = fmm.voce_chromium(v[:24 + len(key) + 500])
    r4 = fmm.voce_chromium(voce("https://c.test/index.html", b"<html></html>"))
    ok2 = r2 is not None and r2[0] == 20 + len("https://b.test/a.png") and r2[1] == len(jpg)
    ok3 = r3 is not None and r3[1] == 500 and fmm.firma(v[r3[0]:r3[0] + 32]) == ("foto", "jpg")
    ok4 = r4 is not None and fmm.firma(b"<html></html>" + b"\0" * 20) is None
    nomi = (fmm.nome_da_url(r[2], "jpg"), fmm.nome_da_url("https://b.test/a.png", "jpg"), fmm.nome_da_url("https://v.test/clip", "mp4"))
    ok5 = nomi == ("gatto_nero.jpg", "a.png.jpg", "clip.mp4") and fmm.voce_chromium(jpg) is None
    check(tr("Cache dei browser (Chromium): foto riconosciuta dentro la voce, con offset, lunghezza e indirizzo giusti"), ok1,
          f"{r[:2] if r else None}", interno=True)
    check(tr("Cache dei browser: intestazione di 20 byte, voce troncata e pagina HTML (non è una foto)"), ok2 and ok3 and ok4,
          f"{r2[:2] if r2 else None} · {r3[:2] if r3 else None}", interno=True)
    check(tr("Cache dei browser: nome del file dall'indirizzo con l'estensione del formato vero"), ok5, " · ".join(nomi), interno=True)


def controlli_recupero(check):
    """(3.0) Record cancellati su database costruiti con cancellazioni note: valori veri o nessun record, mai valori inventati."""
    import shutil as _sh
    import sqlite3 as _sq
    import forense_database as fdb
    import forense_recupero as fr

    def crea(f, sec="OFF", wal=False):
        c = _sq.connect(str(f))
        c.execute(f"PRAGMA secure_delete={sec}")
        if wal:
            c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE m(id INTEGER PRIMARY KEY, ts INTEGER, chi TEXT, testo TEXT)")
        c.executemany("INSERT INTO m VALUES (?,?,?,?)", [(i, 1700000000 + i, f"+39000{i:05d}", f"testo numero {i:06d} " + "x" * 30) for i in range(1, 301)])
        c.commit()
        return c

    def vero(r):
        v = [x[1] for x in r["valori"]]
        i = int(v[3].split()[2])
        return v[1:] == [str(1700000000 + i), f"+39000{i:05d}", f"testo numero {i:06d} " + "x" * 30], i

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        f = d / "sparsi.db"
        c = crea(f)
        tolte = list(range(10, 300, 10))
        c.executemany("DELETE FROM m WHERE id=?", [(i,) for i in tolte])
        c.commit()
        c.close()
        r = fr.recupera(str(f))
        sicuri = [x for x in r["record"] if x["livello"] != "ambiguo"]
        esiti = [vero(x) for x in sicuri]
        rid = all((x["rowid"] is None and x["valori"][0][0] == "?") or x["valori"][0][1] == str(x["rowid"]) for x in sicuri)
        check(tr("Record cancellati: righe sparse lette con i valori veri, nessuna riga viva, ROWID mai inventato"),
              len(sicuri) >= 10 and all(e[0] and e[1] in tolte for e in esiti) and rid, f"{len(sicuri)}/{len(tolte)}", interno=True)
        f = d / "wal.db"
        c = crea(f, wal=True)
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.executemany("DELETE FROM m WHERE id=?", [(i,) for i in tolte])
        c.commit()
        lav = d / "wal_lav"
        lav.mkdir()
        for suf in ("", "-wal"):
            _sh.copy(str(f) + suf, str(lav / ("wal.db" + suf)))
        c.close()
        rw = fr.recupera(str(lav / "wal.db"))
        nw = {x["rowid"] for x in rw["record"] if x["fonte"] == "cancellata_nel_wal"}
        f = d / "secure.db"
        c = crea(f, sec="ON")
        c.executemany("DELETE FROM m WHERE id=?", [(i,) for i in tolte])
        c.commit()
        c.close()
        rs = fr.recupera(str(f))
        check(tr("Record cancellati: le righe cancellate nel WAL risultano tali; con secure_delete nessun record"),
              nw == set(tolte) and not rs["record"], f"WAL {len(nw)}/{len(tolte)}, secure_delete {len(rs['record'])}", interno=True)
        f = d / "default.db"
        c = _sq.connect(str(f))
        c.execute("PRAGMA secure_delete=OFF")
        c.execute("CREATE TABLE m(id INTEGER PRIMARY KEY, chi TEXT, n INTEGER)")
        c.executemany("INSERT INTO m VALUES (?,?,?)", [(i, f"+39000{i:05d}", 200 + i) for i in range(1, 101)])
        c.commit()
        c.execute("ALTER TABLE m ADD COLUMN sub INTEGER DEFAULT -1")
        c.executemany("DELETE FROM m WHERE id=?", [(i,) for i in range(10, 100, 10)])
        c.commit()
        c.close()
        rd = fr.recupera(str(f))
        sd = [x for x in rd["record"] if x["livello"] != "ambiguo"]
        check(tr("Record cancellati: colonna aggiunta dopo la riga presa dal DEFAULT e segnata"),
              bool(sd) and all(x["valori"][3][1] == "-1" and x["dal_default"] == [3] for x in sd),
              f"{len(sd)}", interno=True)

        class Caso:
            def __init__(self, x):
                self.root, self.export_dir, self.voci = Path(x), Path(x) / "export", []

            def log(self, azione, dati):
                self.voci.append((azione, dati))

        class G:
            @staticmethod
            def file_ident(_case, _b):
                return {"source": "x", "path": "/sparsi.db", "name": "sparsi.db", "part": None, "inode": None, "id": 1}

        base = Path(d) / "caso"
        base.mkdir()
        tmp = base / (fdb.PREFISSO + "prova")

        def copia(_g, _c, _i):
            tmp.mkdir()
            _sh.copy(d / "sparsi.db", tmp / "sparsi.db")
            return tmp, tmp / "sparsi.db"

        caso, orig_copia = Caso(base), fdb._copia_lavoro
        fdb._copia_lavoro = copia
        try:
            a = fdb.apri(G, caso, {})
        finally:
            fdb._copia_lavoro = orig_copia
        rc = fdb.recuperati(caso, {"id": a["id"]})
        x0 = next(x for x in rc["record"] if x["livello"] != "ambiguo")
        fq = d / "fq.csv"
        fq.write_bytes(b"_TBLNAME;_PLL;_ROWID;_STATUS;_OFFSET;id\n" + f"m;[9|4];-1;D;{x0['offset'] + 3};testo\nspezzato\n".encode()
                       + b"m;[9|4];7; ;99999;viva\n")
        e = fdb.riscontro_csv(caso, {"id": a["id"], "path": str(fq), "strumento": "FQLite 5.0"})
        rifiuto = False
        estraneo = d / "altro.csv"
        estraneo.write_text("a;b;c\n1;2;3\n", encoding="utf-8")
        try:
            fdb.riscontro_csv(caso, {"id": a["id"], "path": str(estraneo)})
        except ValueError:
            rifiuto = True
        scelta = next(i for i in tolte if any(y["valori"][3][1].startswith(f"testo numero {i:06d}") for y in rc["record"] if y["livello"] != "ambiguo"))
        viva = fdb.cerca(caso, {"id": a["id"], "testo": "+3900000001"})
        solo = fdb.cerca(caso, {"id": a["id"], "testo": f"testo numero {scelta:06d}", "recuperati": True})
        jolly = fdb.cerca(caso, {"id": a["id"], "testo": "100%_"})
        check(tr("Gestore database: ricerca di un valore: tabelle e colonne giuste, anche nei record cancellati e con caratteri speciali"),
              [t["tabella"] for t in viva["tabelle"]] == ["m"] and viva["tabelle"][0]["colonne"][0]["colonna"] == "chi"
              and not solo["tabelle"] and solo["recuperati"] == {"m": 1} and not jolly["tabelle"]
              and bool(fdb.query(caso, {"id": a["id"], "sql": viva["tabelle"][0]["sql"]})["righe"]), f"{viva['tabelle']}"[:90], interno=True)
        hx = fdb.esadecimale(caso, {"id": a["id"], "file": "db", "offset": x0["offset"]})
        azioni = {v[0] for v in caso.voci}
        fdb.chiudi(caso, {"id": a["id"]})
        check(tr("Record cancellati: riscontro col CSV per posizione, formato estraneo rifiutato, voce nel registro"),
              e["abbinati"] == 1 and rifiuto and bool(hx["testo"]) and {"db_recupero", "db_riscontro_csv"} <= azioni,
              f"{e['abbinati']}", interno=True)


def controlli_reperti_ia(case, check):
    """(2.20.1, AI Act) Un reperto registrato dall'agente (strumento record_finding, con un modello finto) risulta
    «modello IA – da verificare» in findings.json e nel report, che non dice «ogni reperto è stato verificato»; Word e PDF
    dichiarano nei metadati il testo generato da IA; dopo «Confermo, verificato» il reperto è verificato con operatore e
    data, anche nel registro. Più la distinzione fra server LLM locali/privati ed esterni."""
    import forense_gui as G
    import tempfile as _tf

    class _Finto:
        log_path = None
        findings = staticmethod(lambda: [])
    with _tf.TemporaryDirectory() as td:
        _Finto.log_path = Path(td) / "audit_log.jsonl"
        righe = [{"ts": "t0", "event": "sessione", "data": {"model": "m-a", "url": "http://127.0.0.1:1", "backend": "b"}}]
        _Finto.log_path.write_text("\n".join(json.dumps(r) for r in righe), encoding="utf-8")
        solo_collegato = fa.modelli_report_md(_Finto)
        righe += [{"ts": "t1", "event": "user", "data": "d"}, {"ts": "t2", "event": "assistant", "data": {"tool_calls": [1]}},
                  {"ts": "t3", "event": "assistant", "data": {"tool_calls": None}}]
        _Finto.log_path.write_text("\n".join(json.dumps(r) for r in righe), encoding="utf-8")
        usato = fa.modelli_usati(_Finto)
    check(tr("report: server collegato senza domande = nessun modello; con domande = nome, domande e risposte"),
          "m-a" not in solo_collegato[0] and len(usato) == 1 and usato[0]["model"] == "m-a"
          and (usato[0]["domande"], usato[0]["risposte"], usato[0]["al"]) == (1, 1, "t3"), solo_collegato[0][:70], interno=True)
    md0 = fa.write_report(case).read_text(encoding="utf-8")
    check(tr("report: riga sul modello IA presente e note metodologiche coerenti con il registro"),
          any(l.startswith(tr("- Modello IA")) for l in md0.splitlines()) and fa.modello_metodo_md(case).strip() in md0, "", interno=True)
    m0, llm0 = fa.MODEL, case.meta.get("llm")
    fa.MODEL = "modello-collaudo"
    case.meta["llm"] = {"backend": "collaudo", "url": "http://127.0.0.1:1234", "model": fa.MODEL, "remoto": False,
                        "esterno": False}
    try:
        tools = fa.make_tools(case)
        tools["record_finding"]("Collaudo: reperto dell'agente", "Descrizione scritta dal modello finto del collaudo.",
                                "offset 0, inode 0")
        x = case.findings()[-1]
        check(tr("AI Act: reperto dell'agente in findings.json come «modello IA», con modello, server e «da verificare»"),
              x.get("origine") == fa.FINDING_IA and x.get("modello") == fa.MODEL and x.get("server") == "http://127.0.0.1:1234"
              and x.get("stato") == "da verificare", json.dumps({k: x.get(k) for k in ("origine", "modello", "server", "stato")},
                                                                ensure_ascii=False), interno=True)
        md = fa.write_report(case).read_text(encoding="utf-8")
        lbl = fa.finding_label(x)
        tutti = tr("Ogni reperto è stato verificato dall'analista sugli strumenti forensi. ").strip()
        check(tr("AI Act: nel report il reperto è «da verificare» e non c'è la frase «ogni reperto è stato verificato»"),
              f"**[{lbl}]**" in md and tutti not in md, lbl, interno=True)
        ia = fa.report_ia(case)
        dx, pdf = G.report_docx(md, "collaudo", ia), G.report_pdf(md, "collaudo", ia)
        import io as _io
        core = zipfile.ZipFile(_io.BytesIO(dx)).read("docProps/core.xml").decode("utf-8")
        check(tr("AI Act: i metadati di Word e PDF dichiarano il testo generato da IA"),
              ia and "AI-generated content" in core and b"/Keywords (AI-generated content" in pdf,
              tr("Word: cp:keywords; PDF: /Keywords"), interno=True)
        fa.confirm_finding(case, x["n"], "Operatore del collaudo")
        y = next(f for f in case.findings() if f["n"] == x["n"])
        md2 = fa.write_report(case).read_text(encoding="utf-8")
        log = [json.loads(r) for r in case.log_path.read_text(encoding="utf-8").splitlines() if r.strip()]
        conf = [r for r in log if r.get("event") == "finding_verificato" and (r.get("data") or {}).get("n") == x["n"]]
        check(tr("AI Act: dopo «Confermo, verificato» il reperto è verificato (operatore e data) nel report e nel registro"),
              y.get("stato") == "verificato" and y.get("verificato_da") == "Operatore del collaudo" and y.get("verificato_il")
              and f"**[{fa.finding_label(y)}]**" in md2 and tr("Verificato da {op} il {data}").format(
                  op="Operatore del collaudo", data=y.get("verificato_il")) in md2
              and (tutti in md2) == all(fa.finding_verificato(f) for f in case.findings())
              and bool(conf) and conf[-1]["data"].get("operatore") == "Operatore del collaudo",
              fa.finding_label(y), interno=True)
    finally:
        fa.MODEL = m0
        if llm0 is None:
            case.meta.pop("llm", None)
        else:
            case.meta["llm"] = llm0
    interni = ["http://localhost:1234", "127.0.0.1:8080", "http://10.1.2.3:11434", "172.16.0.5", "172.31.255.1:1234",
               "192.168.1.20", "http://server-ia:8080", "http://ia.local:8080", "http://[fd00::1]:8080"]
    esterni = ["http://172.32.0.1:8080", "https://8.8.8.8", "https://api.example.com/v1", "http://11.0.0.1"]
    sbagliati = [u for u in interni if fa.url_esterno(u)] + [u for u in esterni if not fa.url_esterno(u)]
    check(tr("AI Act: server LLM locali e della rete privata riconosciuti, server esterni segnalati"), not sbagliati,
          ", ".join(sbagliati) or tr("{a} locali/privati, {b} esterni").format(a=len(interni), b=len(esterni)), interno=True)


def controlli_verifica_registro(case, check, scenari):
    """(2.20) Verifica a posteriori del registro (forense_registro, la stessa di «Verifica registro» e di
    tools/verifica_registro.py). Sempre: registro del caso integro, hash finale trovato. Con `scenari`, su copie del
    registro: una riga modificata, una tolta in mezzo, righe tolte alla fine senza e con l'hash finale."""
    import forense_registro as frg
    R = frg.verifica(case.root)
    av = fa.audit_verifica(case)
    check(tr("verifica del registro: catena integra, stesso hash finale del programma"),
          R["integro"] and R["hash_finale"] == av.get("ultimo_hash") and R["voci"] == av.get("righe"),
          "; ".join(frg.testo(R)[1:3]), interno=True)
    R2 = frg.verifica(case.root, R["hash_finale"], R["voci"])
    check(tr("verifica del registro: hash finale e voci del report trovati"), (R2.get("atteso") or {}).get("esito") == "trovato",
          str((R2.get("atteso") or {}).get("esito")), interno=True)
    x = R.get("esportati") or {}
    if x.get("controllati") or (x.get("manifest") or {}).get("controllati"):
        check(tr("verifica del registro: file esportati ancora uguali"), not x["diversi"] and not x["manifest"]["diversi"],
              tr("{c} file controllati").format(c=x["controllati"] + x["manifest"]["controllati"]), interno=True)
    if not scenari:
        return
    lines = case.log_path.read_bytes().rstrip(b"\n").split(b"\n")
    if len(lines) < 8:
        check(tr("verifica del registro: scenari di manomissione"), False, tr("registro troppo corto ({n} righe)").format(n=len(lines)))
        return
    hf, nv = R["hash_finale"], R["voci"]
    tmp = Path(tempfile.mkdtemp())

    def prova(nome, righe, hash_finale=None, voci=None):
        d = tmp / nome
        d.mkdir()
        (d / "audit_log.jsonl").write_bytes(b"\n".join(righe) + b"\n")
        return frg.verifica(d, hash_finale, voci, file_esportati=False)
    try:
        k = len(lines) // 2
        mod = list(lines)
        mod[k] = mod[k].replace(b'"ts": "', b'"ts": "X', 1)
        r = prova("modificata", mod)
        pa = r.get("prima_alterata") or {}
        check(tr("verifica del registro: una riga modificata viene indicata (riga {k})").format(k=k + 1),
              frg.esito_breve(r) == "alterato" and pa.get("riga") == k + 1, tr("indicata la riga {r}").format(r=pa.get("riga")))
        r = prova("tolta_mezzo", lines[:k] + lines[k + 1:])
        mm = r.get("mancanti") or [{}]
        check(tr("verifica del registro: una riga tolta in mezzo viene indicata (voce n. {k})").format(k=k + 1),
              frg.esito_breve(r) == "mancanti" and mm[0].get("da_n") == k + 1 and mm[0].get("quante") == 1,
              tr("mancanti: {m}").format(m=mm))
        r = prova("tolte_fondo", lines[:-3])
        check(tr("verifica del registro: righe tolte alla fine, senza hash finale: non scopribili (catena integra)"),
              frg.esito_breve(r) == "integro", frg.esito_breve(r))
        r = prova("tolte_fondo_hash", lines[:-3], hf, nv)
        check(tr("verifica del registro: righe tolte alla fine scoperte con l'hash finale e le voci del report"),
              frg.esito_breve(r) == "mancanti_in_fondo" and (r.get("atteso") or {}).get("quante") == 3,
              str(r.get("atteso")))
        r = prova("aggiunte_dopo", lines + [lines[-1]], hf, nv)
        check(tr("verifica del registro: righe aggiunte dopo il report non sono una manomissione delle righe di allora"),
              (r.get("atteso") or {}).get("esito") == "trovato", str((r.get("atteso") or {}).get("esito")), interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_report_strumenti(case, txt, check):
    """(2.20) Report: i casi smartphone elencano solo gli strumenti usati (niente Sleuth Kit, metodo = estrazione del file
    system); i casi dei dischi restano come prima."""
    if not fa.is_mobile(case):
        check(tr("report del disco: metodo con The Sleuth Kit"), tr("L'analisi è stata condotta su copia in sola lettura con The Sleuth Kit") in txt, "")
        return
    import forense_mobile_chat as fmc
    usati = fmc.strumenti_usati(case)
    lp = case.meta.get("leapp") or {}
    tipo = fa.tipo_sorgente(case)        # (3.0.4) dump della RAM e sorgenti logiche: metodo e titolo propri, niente «telefono»
    metodo = {"ram": tr("L'analisi è stata condotta su un dump della memoria RAM di un computer Windows"),
              "logica": tr("L'analisi è stata condotta su una sorgente logica")}.get(
        tipo, tr("L'analisi è stata condotta sull'estrazione del file system del telefono"))
    ok = ("Sleuth Kit" not in txt and "sleuthkit" not in txt and "plaso" not in txt.lower().split(tr("## Artefatti con iLEAPP/ALEAPP"))[0]
          and metodo in txt
          and (tipo == "smartphone" or tr("L'analisi è stata condotta sull'estrazione del file system del telefono") not in txt))
    if lp.get("esito") == "ok":
        ok = ok and f"{lp.get('strumento')}: {lp.get('versione')}, " in txt and (lp.get("impronta") or "") in txt
    for v in case.meta.get("sysdiagnose") or []:
        ok = ok and v.get("sha256", "") in txt
    if case.meta.get("portachiavi"):
        ok = ok and case.meta["portachiavi"].get("sha256", "") in txt
    check({"ram": tr("report del dump della memoria: solo gli strumenti usati, metodo del dump"),
           "logica": tr("report della sorgente logica: solo gli strumenti usati, metodo della sorgente")}.get(
        tipo, tr("report dello smartphone: solo gli strumenti usati, metodo dell'estrazione")), ok,
          ", ".join(k for k, _v in usati), interno=True)


def controlli_sysdiagnose(case, con, a, check):
    """(2.20) Sysdiagnose forniti a parte: SHA-256 nel caso e nel registro, nessuna copia nel caso, data di creazione e
    dispositivo dal nome, righe di iLEAPP nel gruppo «Sysdiagnose» marcate con il nome del file, processi di ps.txt
    contati senza iLEAPP, togli e rimetti."""
    import forense_mobile_sysdiagnose as fms
    reg = {v.get("sha256"): v for v in fms.elenco(case)}
    log = [json.loads(x) for x in case.log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    for s in a["sysdiagnose"]:
        v = reg.get(s["sha256"]) or {}
        in_log = any(x.get("event") == "sysdiagnose" and (x.get("data") or {}).get("sha256") == s["sha256"] for x in log)
        check(tr("sysdiagnose {f}: SHA-256 nel caso e nel registro a catena").format(f=s["file"][:40]), bool(v) and in_log, s["sha256"][:16])
        copie = [p for p in case.root.rglob("*") if p.is_file() and p.name == s["file"]]
        check(tr("sysdiagnose {f}: non copiato nel caso").format(f=s["file"][:40]), not copie, ", ".join(str(p) for p in copie[:3]), interno=True)
        check(tr("sysdiagnose {f}: data di creazione e dispositivo").format(f=s["file"][:40]),
              v.get("creato_utc") == s["creato_utc"] and v.get("build") == s["build"] and v.get("dispositivo") == s["dispositivo"],
              tr("{c}, {d}").format(c=v.get("creato_utc"), d=fms.descrivi_dispositivo(v)))
        il = v.get("ileapp") or {}
        if il.get("esito") != "ok":
            check(tr("sysdiagnose {f}: letto con iLEAPP").format(f=s["file"][:40]), False, str(il.get("esito") or tr("non eseguito")), misura=not il)
            continue
        rows = con.execute("SELECT grp, sub, data FROM artifacts WHERE cat='leapp' AND (CASE WHEN json_valid(data) THEN "
                           "json_extract(data, '$.sysdiagnose_sha256') END) = ?", (s["sha256"],)).fetchall()
        marc = tr("da sysdiagnose {n}").format(n=s["file"])
        ok = bool(rows) and all(r[0] == fms.GRUPPO and (json.loads(r[2]).get("campi") or {}).get(tr("Origine")) == marc for r in rows)
        check(tr("sysdiagnose {f}: righe nel gruppo «Sysdiagnose» marcate con il nome del file").format(f=s["file"][:40]), ok,
              tr("{n} righe").format(n=len(rows)))
        for art, n in (s.get("righe_min") or {}).items():
            got = sum(1 for r in rows if r[1] == art)
            check(tr("sysdiagnose: «{art}» = processi di ps.txt contati senza iLEAPP ({n})").format(art=art, n=n),
                  got == n if s.get("righe_esatte") else got >= n, tr("righe {g}").format(g=got))
    if len(reg) >= 2:                    # togli e rimetti: solo le righe di quel sysdiagnose
        s = a["sysdiagnose"][-1]
        prima = con.execute("SELECT COUNT(*) FROM artifacts WHERE cat='leapp'").fetchone()[0]
        n = fms.togli(case, con, s["sha256"])
        dopo = con.execute("SELECT COUNT(*) FROM artifacts WHERE cat='leapp'").fetchone()[0]
        altri = con.execute("SELECT COUNT(*) FROM artifacts WHERE grp=?", (fms.GRUPPO,)).fetchone()[0]
        check(tr("sysdiagnose: «Togli» toglie solo le righe di quel file"), n > 0 and prima - dopo == n and altri > 0,
              tr("tolte {n}, restano {r} righe di altri sysdiagnose").format(n=n, r=altri), interno=True)


def controlli_righe_tsv(check):
    """TSV di iLEAPP come li scrive su Windows (righe chiuse da \\r\\r\\n): nessuna riga vuota nel caso, su ogni sistema."""
    import forense_mobile_leapp as fml
    d = Path(tempfile.mkdtemp(prefix="repertia_tsv_"))
    con = fa.sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE artifacts(id INTEGER PRIMARY KEY, cat TEXT, ts TEXT, title TEXT, detail TEXT, user TEXT, "
                    "src_path TEXT, part INTEGER, inode TEXT, data TEXT)")
        (d / "_TSV Exports").mkdir()
        (d / "_TSV Exports" / "Prova.tsv").write_bytes("\ufeffColonna\tValore\r\r\na\t1\r\r\nb\t2\r\r\nc\t3\r\r\n".encode("utf-8"))
        res = fml.import_tsv(con, d, "iLEAPP", 0)[0]
        n = con.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0]
        check(tr("TSV di iLEAPP scritto su Windows: 3 righe nel file, 3 nel caso"), n == 3 and res.get("Prova") == 3,
              tr("righe {got}").format(got=n), interno=True)
    finally:
        con.close()
        shutil.rmtree(d, ignore_errors=True)


def controlli_chiamate_chat(con, check):
    """Chiamate WhatsApp nella chat (lette da call_log o CallHistory.sqlite dell'app): ognuna ha la sua riga nelle
    Chiamate (stessa tabella e riga della fonte), lo stesso orario e la stessa durata, e sta nella conversazione del
    contatto della chiamata."""
    import forense_mobile_chat as fmc
    try:
        msgs = con.execute("SELECT m.ts, m.src_table, m.src_row, m.extra, t.key FROM chat_messages m JOIN chat_threads t "
                           "ON t.id = m.thread WHERE m.kind = 'chiamata'").fetchall()
    except fa.sqlite3.Error:
        return
    if not msgs:
        return
    fonti = {}
    for (d,) in con.execute("SELECT data FROM artifacts WHERE cat='chiamate'"):
        c = json.loads(d or "{}")
        for f in c.get("fonti") or []:
            if f.get("strumento") == "RepertIA" and f.get("tabella"):
                fonti[(f["tabella"], f.get("riga"))] = c
    bad = []
    for ts, tb, row, ex, key in msgs:
        c, e = fonti.get((tb, row)), json.loads(ex or "{}")
        if not c:
            bad.append(f"{tb}#{row}: " + tr("non nelle Chiamate"))
        elif c.get("ts") != ts or c.get("durata_s") != e.get("durata_s") or fmc.norm_number(key) != fmc.norm_number(c.get("numero") or ""):
            bad.append(f"{tb}#{row}: {ts} {e.get('durata_s')} {key} ≠ {c.get('ts')} {c.get('durata_s')} {c.get('numero')}")
    check(tr("chiamate WhatsApp nella chat: {n} eventi con riga, orario, durata e contatto uguali alle Chiamate").format(n=len(msgs)),
          not bad, "; ".join(bad[:3]))


def controlli_fase4(case, con, check):
    """(2.20) Foto e video ↔ chat, Solo foto/Solo video, avvisi di WhatsApp, backup WhatsApp decifrati (con un backup
    FINTO costruito qui con una chiave inventata: i backup veri non si possono distribuire)."""
    import forense_gui as G
    import forense_mobile_gui as fmg
    if fa.table_exists(con, "meta"):
        tot = con.execute("SELECT COUNT(*) FROM meta").fetchone()[0]
        nf_ = con.execute("SELECT COUNT(*) FROM meta WHERE " + G.photo_where(), G.photo_args()).fetchone()[0]
        nv = con.execute("SELECT COUNT(*) FROM meta WHERE " + G.video_where(), G.video_args()).fetchone()[0]
        both = con.execute(f"SELECT COUNT(*) FROM meta WHERE {G.photo_where()} AND {G.video_where()}",
                           G.photo_args() + G.video_args()).fetchone()[0]
        check(tr("Foto e metadati: «Solo foto» e «Solo video» senza sovrapposizioni (foto {f}, video {v}, su {t})").format(
            f=nf_, v=nv, t=tot), both == 0 and nf_ + nv <= tot, tr("in comune {n}").format(n=both), interno=True)
        cm = fmg.meta_counts(con)
        if cm["n"]:
            w, a = [], []
            fmg.meta_filter(con, {"orig": "*"}, w, a)
            rows = con.execute("SELECT part, inode FROM meta WHERE " + " AND ".join(w), a).fetchall()
            bad = [f"{p}/{i}" for p, i in rows if not fmg.origine(case, {"part": p, "inode": i})["origine"]]
            check(tr("Foto e metadati «Dalle chat»: {n} file, ognuno con il messaggio di origine").format(n=len(rows)),
                  len(rows) == cm["n"] and not bad, "; ".join(bad[:3]), interno=True)
    st = G.requirements()["strumenti"]
    manca = [x["nome"] for x in st if not x["ok"] and not x.get("facoltativo")]
    check(tr("strumenti: elenco completo con iLEAPP e ALEAPP, stato di ciascuno; mancanti: {m}").format(m=", ".join(manca) or "-"),
          len(st) >= 25 and {"ileapp", "aleapp", "7zip", "pypff"} <= {x["id"] for x in st} and all(isinstance(x["ok"], bool) for x in st), "", interno=True)
    # (3.0) Documenti e Foto/Video/Audio: dimensione e date del file, con il filtro per dimensione e l'ordinamento
    for sez, tab in (("doc", "doc_text"), ("meta", "meta")):
        if not fa.table_exists(con, tab) or not con.execute(f"SELECT 1 FROM {tab} WHERE source IN ('fs', 'carving') LIMIT 1").fetchone():
            continue
        for _ in range(600):        # l'indice di navigazione si prepara in un thread
            if G.ensure_nav(case)["state"] != "building":
                break
            time.sleep(0.5)
        r = G.results(case, {"kind": sez}, limit=None)["rows"]
        con_dim = [x["size"] for x in r if x.get("source") in ("fs", "carving") and x.get("size") is not None]
        soglia = max(con_dim) if con_dim else 0
        filt = G.results(case, {"kind": sez, "cf": json.dumps({"size": {"min": soglia}})}, limit=None)["rows"]
        ord_ = G.results(case, {"kind": sez, "sk": "size", "sd": "desc"}, limit=None)["rows"]
        check(tr("{sez}: dimensione e date dei file, filtro per dimensione e ordinamento ({n} file con dimensione)").format(sez=sez, n=len(con_dim)),
              bool(con_dim) and (any(x.get("mtime") for x in r) or not any(x.get("source") == "fs" for x in r)) and bool(filt) and all(x["size"] >= soglia for x in filt)
              and ord_[0]["size"] == soglia, f"{len(filt)}/{len(r)}", interno=True)
    # (2.20) sottovoce «Audio» di Foto/Video/Audio: i file audio dall'elenco dei file, quelli delle chat con il messaggio
    mf = G.media_contenuto(case, con)      # (3.0.1) audio riconosciuti dal contenuto
    na = con.execute("SELECT COUNT(*) FROM files WHERE type LIKE '%/r' AND " + (mf.filtro("audio") if mf else G.audio_where())).fetchone()[0]
    if na:
        r = G.results(case, {"kind": "meta", "aud": "1"}, limit=None)
        ok_ext = all((x.get("mtipo") == "audio") if mf else Path(x["path"]).suffix.lower() in G.AUDIO_EXT for x in r["rows"])
        check(tr("Foto/Video/Audio «Audio»: {n} file audio dell'estrazione, tutti nell'elenco").format(n=na),
              r["total"] == na and ok_ext, tr("nell'elenco {n}").format(n=r["total"]), interno=True)
        ca = fmg.media_counts(con, "files", "type LIKE '%/r' AND " + mf.filtro("audio"), [],
                              "t.type LIKE '%/r' AND " + mf.filtro("audio", "t.part", "t.inode")) if mf else \
            fmg.media_counts(con, "files", "type LIKE '%/r' AND " + G.audio_where(), [])
        if ca["n"]:
            rc = G.results(case, {"kind": "meta", "aud": "1", "orig": "*"}, limit=None)
            bad = [x["path"] for x in rc["rows"] if not fmg.origine(case, {"part": x["part"], "inode": x["inode"]})["origine"]]
            check(tr("Foto/Video/Audio «Audio › Dalle chat»: {n} file, ognuno con il messaggio di origine").format(n=rc["total"]),
                  rc["total"] == ca["n"] == sum(n for _, n in ca["app"]) and not bad, "; ".join(bad[:3]), interno=True)
    try:
        r = con.execute("SELECT COUNT(*), SUM(direction='out'), (SELECT COUNT(*) FROM chat_receipts c JOIN chat_messages x ON "
                        "x.id = c.msg WHERE x.kind='sistema' AND x.app='whatsapp') FROM chat_messages WHERE app='whatsapp' "
                        "AND kind='sistema'").fetchone()
    except fa.sqlite3.Error:
        r = None
    if r and r[0]:
        check(tr("WhatsApp: {n} avvisi di sistema, nessuno «inviato» e senza ricevute").format(n=r[0]), not r[1] and not r[2],
              tr("inviati {a}, ricevute {b}").format(a=r[1], b=r[2]), interno=True)
    # (2.20) avvisi di WhatsApp iOS (ChatStorage.sqlite, tipi 6 e 10): di sistema, con valori registrati e senza ricevute
    try:
        r = con.execute("SELECT COUNT(*), SUM(direction != 'sys'), SUM(json_extract(extra, '$.avviso.db') IS NOT "
                        "'ChatStorage.sqlite'), (SELECT COUNT(*) FROM chat_receipts c JOIN chat_messages x ON x.id = c.msg "
                        "WHERE x.app='whatsapp' AND x.src_table='ZWAMESSAGE' AND json_extract(x.extra, '$.codice') IN (6, 10)) "
                        "FROM chat_messages WHERE app='whatsapp' AND src_table='ZWAMESSAGE' "
                        "AND json_extract(extra, '$.codice') IN (6, 10)").fetchone()
    except fa.sqlite3.Error:
        r = None
    if r and r[0]:
        check(tr("WhatsApp iOS: {n} avvisi di sistema (tipi 6 e 10), tutti «di sistema», con i valori registrati e senza ricevute").format(n=r[0]),
              not r[1] and not r[2] and not r[3], tr("non di sistema {a}, senza dettaglio {b}, ricevute {c}").format(a=r[1], b=r[2], c=r[3]),
              interno=True)
    # (2.20) WhatsApp iOS: «letto» (ZSENTDATE) solo sui messaggi ricevuti, con la fonte, mai prima della ricezione - 5 s
    try:
        r = con.execute("SELECT COUNT(*), SUM(direction != 'in'), SUM(json_extract(extra, '$.letto_fonte') IS NOT "
                        "'ZWAMESSAGE.ZSENTDATE'), SUM(read_ts < datetime(ts, '-5 seconds')) FROM chat_messages "
                        "WHERE app='whatsapp' AND src_table='ZWAMESSAGE' AND read_ts IS NOT NULL").fetchone()
    except fa.sqlite3.Error:
        r = None
    if r and r[0]:
        check(tr("WhatsApp iOS: {n} messaggi ricevuti con l'ora di lettura su questo telefono (ZSENTDATE), solo ricevuti e con la fonte").format(n=r[0]),
              not r[1] and not r[2] and not r[3], tr("non ricevuti {a}, senza fonte {b}, lettura prima della ricezione {c}").format(a=r[1], b=r[2], c=r[3]),
              interno=True)
    controlli_wa_backup(case, check)
    controlli_crypt15(case, check)
    controlli_media(case, con, check)


def controlli_media_dftt8(t, con, check):
    """(3.0.1) DFTT 8 (NTFS): secondo la documentazione del test, alloc/file2.dat è un JPEG con l'estensione sbagliata e
    del2/file7.hmm un JPEG cancellato con un'estensione inventata: per estensione restavano fuori da Foto."""
    if t.get("nome") != "DFTT_08_NTFS_JPEG" or not fa.table_exists(con, "media_file"):
        return
    got = {p: (tp, m) for p, tp, m in con.execute("SELECT path, tipo, metodo FROM media_file")}
    for p in ("alloc/file2.dat", "del2/file7.hmm"):
        check(tr("DFTT 8: {p} tra le foto, riconosciuto dal contenuto").format(p=p), got.get(p) == ("foto", "contenuto"),
              str(got.get(p) or tr("assente")))


def controlli_media(case, con, check):
    """(3.0.1) Foto, video e audio riconosciuti dal contenuto: la firma letta di nuovo dal file, ogni file con la sua app,
    nessun file con l'estensione di una foto o di un video lasciato fuori, elenchi e voci per app con gli stessi numeri."""
    import forense_gui as G
    import forense_mobile as fm
    import forense_mobile_media as fmm
    mf = G.media_contenuto(case, con)
    if not mf:
        if "media" in (case.meta.get("indice") or {}):      # indicizzazione della 3.0.1 (telefoni e dischi)
            check(tr("foto, video e audio riconosciuti dal contenuto (indicizzazione della 3.0.1)"), False, tr("elenco assente"), interno=True)
        return
    rows = con.execute("SELECT part, inode, path, tipo, formato, metodo, app FROM media_file ORDER BY random() LIMIT 300").fetchall()
    if not rows and not con.execute("SELECT COUNT(*) FROM meta WHERE " + G.photo_where() + " OR " + G.video_where(),
                                    G.photo_args() + G.video_args()).fetchone()[0]:
        return                  # estrazione senza foto, video né audio (es. le prove del portachiavi)
    bad = []
    leggi = fmm.lettore(case)
    for part, inode, path, tipo, fmt, metodo, app in rows:
        f = fmm.riconosci(case, part, inode, Path(path).suffix.lower(), leggi)
        # «estensione» con una firma di un altro tipo: solo un file cancellato il cui contenuto non è verificabile (dischi)
        if not app or (metodo == "contenuto" and f != (tipo, fmt)) or (metodo == "estensione" and ((f and f[0] == tipo) or fmm.EXT_TIPO.get(Path(path).suffix.lower()) != tipo)):
            bad.append(f"{path}: {tipo}/{fmt}/{metodo} ≠ {f}")
    tot = con.execute("SELECT COUNT(*), SUM(metodo='contenuto'), SUM(area='cache') FROM media_file").fetchone()
    check(tr("foto, video e audio per contenuto: {n} file ({c} dal contenuto, {k} nelle cache), firma riletta e app di {m} a caso").format(
        n=tot[0], c=tot[1], k=tot[2], m=len(rows)), bool(rows) and not bad, "; ".join(bad[:3]), interno=True)
    scambiati = [p for p, t in con.execute("SELECT path, tipo FROM media_file WHERE tipo = 'video'")
                 if fmm.EXT_TIPO.get(Path(p).suffix.lower()) == "audio"]
    check(tr("audio in contenitore MP4 (es. .m4a) riconosciuti come audio, non come video"), not scambiati, "; ".join(scambiati[:3]), interno=True)
    fuori = con.execute("SELECT COUNT(*) FROM meta WHERE source = 'fs' AND (" + G.photo_where() + " OR " + G.video_where() + ") AND (part, inode) NOT IN "
                        "(SELECT part, inode FROM media_file)", G.photo_args() + G.video_args()).fetchone()[0]
    check(tr("foto e video per estensione: tutti anche nell'elenco per contenuto"), fuori == 0, tr("fuori {n}").format(n=fuori), interno=True)
    rt = G.res_tree(case)
    pa = rt.get("mediaapp") or {}
    for k, tipo, flt in (("foto", "foto", {"foto": "1"}), ("video", "video", {"vid": "1"}), ("audio", "audio", {"aud": "1"})):
        n = rt.get(k) or 0
        somma = sum(x[2] for x in pa.get(tipo, []))
        r = G.results(case, {"kind": "meta", **flt}, limit=None)
        if not n:
            continue
        app0 = (pa.get(tipo) or [[None]])[0][0]
        ra = G.results(case, {"kind": "meta", **flt, "mapp": app0}, limit=None)
        check(tr("Foto/Video/Audio «{k}»: {n} file, elenco, somma delle voci per app e voce «{a}» uguali").format(k=k, n=n, a=fmm.etichetta(app0)),
              r["total"] == n == somma and all(x.get("mtipo") == tipo for x in r["rows"]) and ra["total"] == pa[tipo][0][2]
              and all(x.get("mapp") == app0 for x in ra["rows"]), tr("elenco {a}, somma {b}, voce {c}").format(a=r["total"], b=somma, c=ra["total"]),
              interno=True)
    senza = con.execute("SELECT part, inode, path FROM media_file WHERE tipo='foto' AND metodo='contenuto' AND formato IN ('jpg', 'png') "
                        "AND path NOT LIKE '%.jpg' AND path NOT LIKE '%.jpeg' AND path NOT LIKE '%.png' LIMIT 1").fetchone()
    if senza:
        v = G.view_info(case, {"source": "fs", "part": senza[0], "inode": senza[1]})
        check(tr("anteprima di una foto senza estensione (cache): mostrata come immagine"), v.get("type") == "image", senza[2], interno=True)


def controlli_telegram_chiamate(check):
    """(3.0.1) Chiamate di Telegram scritte come messaggi di servizio: formato di ALEAPP («[Phone call (…)]») e di iLEAPP
    («Action: <phoneCall (…)>»), con id, esito, durata e video come scritti; senza «video call» ALEAPP non dice il tipo."""
    import forense_mobile_leapp_chat as fmlc
    mp = fmlc.carica()
    sa, si = mp["chiamate"]["ALEAPP|Telegram - Messages"]["estrai"], mp["chiamate"]["iLEAPP|Telegram Messages"]["estrai"]
    a = fmlc._chiamata(sa, {"Message": "[Phone call (call id 1873875638318552256, outcome hung up, duration seconds 96)]"})
    b = fmlc._chiamata(sa, {"Message": "[Phone call (call id 6381608536058416468, outcome missed)]"})
    c = fmlc._chiamata(si, {"Action Data": "Action: <phoneCall (id=5859382380446882168, discard reason=hung up, duration (seconds)=109, video call=yes)>"})
    d = fmlc._chiamata(si, {"Action Data": "Action: <phoneCall (id=6381608536056868852, discard reason=hung up, duration (seconds)=105)>"})
    n = fmlc._chiamata(sa, {"Message": "Ti chiamo [Phone call] dopo"})
    ok = (a and a["id"] == "1873875638318552256" and a["esito"] == "hung up" and a["durata_s"] == 96 and a["video"] is None
          and b and b["esito"] == "missed" and b["durata_s"] is None and fmlc._esito_chiamata(sa, b, "in")[:2] == ("persa", False)
          and c and c["video"] is True and c["durata_s"] == 109 and d and d["video"] is False and n is None)
    check(tr("Telegram: chiamate dai messaggi di servizio di ALEAPP e iLEAPP (id, esito, durata, video), un testo qualsiasi non è una chiamata"),
          bool(ok), str([a, b, c, d, n]), interno=True)


def _crypt14_finto(db, key, iv, firma):
    """Backup crypt14 FINTO con lo stesso formato di quelli veri (intestazione protobuf, AES-GCM, zlib)."""
    import zlib
    import forense_mobile_wabackup as fmwb
    AES = fmwb._aes()

    def ld(n, b):
        return bytes([n << 3 | 2]) + _vint(len(b)) + b
    inner = ld(1, b"\x00\x01") + ld(2, b"2") + ld(3, firma) + ld(4, bytes(16)) + ld(5, iv)
    hdr = b"\x08\x00" + ld(2, inner) + ld(4, b"\x0a\x072.24.14")
    ct, tag = AES.new(key, AES.MODE_GCM, nonce=iv).encrypt_and_digest(zlib.compress(db))
    return _vint(len(hdr)) + hdr + ct + tag + bytes(16)


def _vint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def controlli_portatile_timeline(case, con, check):
    """(2.20) Report portatile: timeline in file per giorno (in parti da EV_PARTE eventi) con tutti gli eventi una volta
    sola, e la ricerca veloce nei risultati del caso nella pagina."""
    import forense_portatile as fpo
    n_db = con.execute("SELECT COUNT(*) FROM events WHERE ts > '1970' AND origin IN ('tsk','plaso')").fetchone()[0]
    if not n_db:
        return
    out = fpo.export_portable(case, {"contenuto": "scelti", "testi": False}, lambda *a, **k: None)
    root = Path(out["path"])
    info = json.loads((root / "dati" / "caso.js").read_text(encoding="ascii").split(",", 1)[1].rsplit(");", 1)[0])
    righe, troppe, giorni = 0, 0, set()
    for f in sorted((root / "dati" / "eventi").rglob("*.js")):
        d = json.loads(f.read_text(encoding="ascii").split(",", 1)[1].rsplit(");", 1)[0])
        righe += len(d["rows"])
        troppe += len(d["rows"]) > fpo.EV_PARTE
        giorni.add(d["d"])
        if any(not r[0].startswith(d["d"]) for r in d["rows"]):
            troppe += 1
    parti = info.get("ev_parts") or {}
    check(tr("report portatile: timeline in file per giorno, {n} eventi tutti presenti una volta").format(n=n_db),
          righe == n_db and not troppe and set(parti) == giorni and sum(info["months"].values()) == n_db,
          tr("nei file {a}, nel caso {b}, file non conformi {c}").format(a=righe, b=n_db, c=troppe), interno=True)
    n_lp = con.execute("SELECT COUNT(*) FROM artifacts WHERE cat='leapp'").fetchone()[0] \
        if fa.table_exists(con, "artifacts") else 0
    if n_lp:
        est = json.loads((root / "dati" / "estese.js").read_text(encoding="ascii").split(",", 1)[1].rsplit(");", 1)[0])
        nf_ = 0
        for f in (root / "dati" / "leapp").rglob("*.js"):
            d = json.loads(f.read_text(encoding="ascii").split(",", 1)[1].rsplit(");", 1)[0])
            nf_ += sum(1 for r in d["rows"] if r[0] == "leapp")
        nest = sum(1 for r in est.get("art", []) if r[0] == "leapp")
        check(tr("report portatile: righe di iLEAPP/ALEAPP in file per artefatto caricati a richiesta ({n} righe)").format(n=n_lp),
              nf_ == n_lp and nest == 0 and est.get("leapp_n") == n_lp,
              tr("nei file {a}, nel caso {b}, rimaste nel file principale {c}").format(a=nf_, b=n_lp, c=nest), interno=True)
    html = (root / "index.html").read_text(encoding="utf-8")
    fmap = root / "dati" / "mappa.js"
    if fmap.exists():
        tm = fmap.read_text(encoding="ascii")
        check(tr("report portatile: mappa inclusa con i punti del caso e lo sfondo, senza richieste esterne"),
              (root / "dati" / "sfondo_mappa.js").exists() and '"punti"' in tm and "initMappa" in html and "maplibre-gl" not in html.lower(),
              "", interno=True)
    import forense_gui as Gt
    if fa.table_exists(con, "chat_messages"):
        n_m = con.execute("SELECT COUNT(*) FROM chat_messages WHERE ts GLOB '[0-9][0-9][0-9][0-9]-*'").fetchone()[0]
        h_m = sum(b["n"] for b in Gt.tl_hist(case, {"origin": "msg:"})["bins"])
        r_m = Gt.tl_evidenze_pagina(case, {"origin": "msg:"}, None, 0, 50)["total"]
        check(tr("Timeline per evidenza: tabella e grafico contano tutti i {n} messaggi con una data").format(n=n_m), h_m == n_m == r_m, f"{h_m}/{r_m}", interno=True)
    if fa.table_exists(con, "artifacts"):       # anche sui casi disco, i cui artefatti non hanno gruppo e voce
        n_a = con.execute("SELECT COUNT(*) FROM artifacts WHERE cat <> 'messaggi' AND ts GLOB '[0-9][0-9][0-9][0-9]-*'").fetchone()[0]
        r_a = Gt.tl_evidenze_pagina(case, {"origin": "ev:[]"}, None, 0, 50)
        h_a = sum(b["n"] for b in Gt.tl_hist(case, {"origin": "ev:[]"})["bins"])
        check(tr("Timeline per evidenza: tabella e grafico contano tutti i {n} artefatti con una data").format(n=n_a), h_a == n_a == r_a["total"] and len(r_a["rows"]) == min(n_a, 50), f"{h_a}/{r_a['total']}", interno=True)
    # (3.0) filtri di colonna sulle fonti per evidenza: i valori ci sono, sommano al totale e filtrano tabella e grafico
    fonti = (["msg:"] if fa.table_exists(con, "chat_messages") else []) + (["ev:[]"] if fa.table_exists(con, "artifacts") else [])
    if [x for x in fa.bookmarks_timeline(case, False) if x["ts"]]:
        fonti.append("preferiti")
    for o in fonti:
        tot, male = Gt.results(case, {"kind": "timeline", "origin": o})["total"], []
        for col in ("kind", "source", "detail"):
            vals = Gt.results(case, {"kind": "timeline", "origin": o, "cfv": col})["values"]
            if (sum(v[1] for v in vals) != tot and col != "detail") or (tot and not vals):
                male.append(col)
            if vals:
                fq = {"kind": "timeline", "origin": o, "cf": json.dumps({col: {"sel": [vals[0][0]]}})}
                if Gt.results(case, dict(fq))["total"] != vals[0][1] or sum(b["n"] for b in Gt.tl_hist(case, dict(fq))["bins"]) != vals[0][1]:
                    male.append(col + "=" + str(vals[0][0]))
        check(tr("Timeline per evidenza: i filtri di colonna elencano i valori e filtrano tabella e grafico ({o}, {n} righe)").format(o=o, n=tot), not male, ",".join(male), interno=True)
    # (3.0) pagine dell'agente: scorrendole si vede ogni riga una volta e la fine è dichiarata
    ta = fa.make_tools(case)
    if "query_artifacts" in ta and fa.table_exists(con, "artifacts"):
        n_a, off, viste, fine = con.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 0, [], False
        for _ in range(2000):
            t = ta["query_artifacts"](limit=7, offset=off).split("\n")
            nota = next((x for x in t if re.match(r"\S+ \d+–\d+", x)), "")
            righe = t[t.index(nota) + 1:] if nota in t else []
            if not righe:
                break
            viste += righe
            off += len(righe)
            if "=" not in nota:
                fine = True
                break
        conti = sum(int(x.rsplit(": ", 1)[1]) for x in ta["count_artifacts"]().split("\n")[1:]) if "count_artifacts" in ta else n_a
        check(tr("Agente: le pagine di artefatti e messaggi coprono ogni riga una volta sola e i conteggi coincidono ({n} righe)").format(n=n_a),
              off == n_a and conti == n_a and (fine or not n_a), f"{off}/{conti}", interno=True)
    # (3.0.1) ogni dato del caso che si vede nell'interfaccia arriva anche all'agente: tabella con righe -> suo strumento
    copre = {"files": "find_files", "events": "query_timeline", "doc_text": "search_text", "artifacts": "query_artifacts",
             "chat_messages": "read_chat", "mail": "search_emails", "xitems": "list_extracted", "anomalies": "list_anomalies",
             "carved": "carved_files", "features": "search_traces", "hashes": "find_by_hash", "media_file": "list_media"}
    manca = [f"{tb} ({s})" for tb, s in copre.items() if s not in ta and fa.table_exists(con, tb)
             and con.execute(f"SELECT 1 FROM {tb} LIMIT 1").fetchone()]
    check(tr("Agente: ogni tipo di dato presente nel caso ha il suo strumento ({n} strumenti)").format(n=len(ta)), not manca,
          ", ".join(manca), interno=True)
    if "read_chat" in ta and fa.table_exists(con, "chat_receipts"):
        r = con.execute("SELECT c.msg FROM chat_receipts c ORDER BY c.id LIMIT 1").fetchone()
        if r:
            t = ta["read_message"](r[0])
            check(tr("Agente: le ricevute di consegna e lettura arrivano con il messaggio, con la fonte"), "    ✓ " in t, t[-120:], interno=True)
    html_p = (Path(out["path"]) / "index.html").read_text(encoding="utf-8", errors="replace")
    n_doc = con.execute("SELECT COUNT(*) FROM doc_text").fetchone()[0] if fa.table_exists(con, "doc_text") else 0
    docs_p = (Path(out["path"]) / "dati" / "documenti.js").read_text(encoding="ascii")
    check(tr("report portatile: albero delle sezioni, Documenti ({n}) ed elenco dei file inclusi con dimensione e date").format(n=n_doc),
          "function navBuild" in html_p and 'id="attList"' in html_p and "datiFile(m[1], m[2])" in html_p
          and len(json.loads(docs_p[docs_p.index(",") + 1:docs_p.rindex(")")])) == n_doc, str(n_doc), interno=True)
    check(tr("report portatile: ricerca veloce nei risultati del caso presente"),
          'value="fast"' in html and "fastSearchP" in html, "", interno=True)


def controlli_lid(check):
    """(3.0) LID di WhatsApp e numero: solo coppie scritte da WhatsApp, in conversazioni, mittenti e rubrica; ripetibile."""
    import sqlite3
    import forense_mobile_chat as fmc
    db = sqlite3.connect(":memory:")
    db.executescript("""CREATE TABLE jid(_id INTEGER PRIMARY KEY, raw_string TEXT); CREATE TABLE jid_map(lid_row_id INTEGER, jid_row_id INTEGER);
        INSERT INTO jid VALUES (1, '205690463334636@lid'), (2, '390000000001@s.whatsapp.net'), (3, '999999999999999@lid');
        INSERT INTO jid_map VALUES (1, 2);
        CREATE TABLE ZWAADDRESSBOOKCONTACT(ZFULLNAME TEXT, ZWHATSAPPID TEXT, ZPHONENUMBER TEXT, ZLID TEXT);
        INSERT INTO ZWAADDRESSBOOKCONTACT VALUES ('Anna', '390000000002@s.whatsapp.net', NULL, '111111111111111@lid'), ('Solo LID', NULL, NULL, '222222222222222@lid');""")
    coppie = fmc.lid_da_db(db)
    check(tr("LID di WhatsApp: si leggono solo le coppie registrate (jid_map, ZLID), mai dedotte"),
          {x[:2] for x in coppie} == {("205690463334636@lid", "390000000001@s.whatsapp.net"), ("111111111111111@lid", "390000000002@s.whatsapp.net")},
          str(coppie), interno=True)
    con = sqlite3.connect(":memory:")
    fmc.ensure_schema(con)
    con.executemany("INSERT INTO chat_lid VALUES (?,?,?)", [(a, b, "msgstore.db · " + c) for a, b, c in coppie])
    con.execute("INSERT INTO chat_threads(id, app, key, title, participants) VALUES (1, 'whatsapp', '205690463334636@lid', '205690463334636@lid', '[\"205690463334636@lid\"]')")
    con.execute("INSERT INTO chat_messages(thread, app, sender) VALUES (1, 'whatsapp', '205690463334636@lid')")
    con.execute("INSERT INTO chat_contacts(source, name, value, norm) VALUES ('c', 'Anna', '111111111111111@lid', '111111111111111@lid')")
    fmc.lid_applica(con)
    primo = [con.execute(q).fetchone() for q in ("SELECT title, participants FROM chat_threads", "SELECT sender, sender_name FROM chat_messages", "SELECT value, norm FROM chat_contacts WHERE name = 'Anna'", "SELECT COUNT(*) FROM chat_contacts")]
    fmc.lid_applica(con)
    secondo = [con.execute(q).fetchone() for q in ("SELECT title, participants FROM chat_threads", "SELECT sender, sender_name FROM chat_messages", "SELECT value, norm FROM chat_contacts WHERE name = 'Anna'", "SELECT COUNT(*) FROM chat_contacts")]
    check(tr("LID di WhatsApp: conversazione, mittente e rubrica mostrano LID e numero, il valore grezzo resta, si può ripetere"),
          "+390000000001" in primo[0][0] and "205690463334636@lid (+390000000001)" in primo[0][1] and primo[1] == ("205690463334636@lid", "+390000000001")
          and primo[2] == ("111111111111111@lid (+390000000002)", fmc.norm_number("390000000002")) and primo[3][0] == 2 and primo == secondo, str(primo), interno=True)


def controlli_chiamate_wa(check):
    """(3.0.1) Chiamate WhatsApp Android: esiti 2 (non risposta) e 4 (rifiutata) di call_log, contatto col LID tradotto nel
    numero registrato da WhatsApp, chiamata col LID nella chat che ha il numero, sottovoci «esito › voce/video»."""
    import sqlite3
    import forense_mobile_chat as fmc
    import forense_mobile_chiamate as fmca
    import forense_mobile_leapp_chat as fmlc

    class W0:
        db = sqlite3.connect(":memory:")

        def tables(self):
            return {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    w = W0()
    w.db.row_factory = sqlite3.Row
    w.db.executescript("""CREATE TABLE jid(_id INTEGER PRIMARY KEY, raw_string TEXT);
        INSERT INTO jid VALUES (1, '205690463334636@lid'), (2, '390000000001@s.whatsapp.net');
        CREATE TABLE call_log(_id INTEGER PRIMARY KEY, jid_row_id INTEGER, from_me INTEGER, call_id TEXT, timestamp INTEGER,
                              video_call INTEGER, duration INTEGER, call_result INTEGER);
        INSERT INTO call_log VALUES (1, 1, 0, 'a', 1717000000000, 0, 0, 2), (2, 1, 1, 'b', 1717000600000, 1, 0, 2),
                                    (3, 2, 0, 'c', 1717001200000, 1, 0, 4), (4, 1, 1, 'd', 1717001800000, 0, 65, 5);""")
    recs = fmca.wa_android(w, (0, "1", "data/data/com.whatsapp/databases/msgstore.db"))
    con = sqlite3.connect(":memory:")
    fmc.ensure_schema(con)
    con.execute("INSERT INTO chat_lid VALUES ('205690463334636@lid', '390000000001@s.whatsapp.net', 'msgstore.db · jid_map')")
    W = fmc.Writer(con, "whatsapp", 0, 1, "msgstore.db")
    W.thread("390000000001@s.whatsapp.net", "Anna", ["390000000001@s.whatsapp.net"])
    n_chat = fmca.nella_chat(W, recs, "call_log")
    n_lid = fmlc.risolvi_lid(con, recs)
    sotto = [fmlc.sotto_chiamata(r) for r in recs]
    check(tr("Chiamate WhatsApp: esiti 2 e 4 di call_log, LID tradotto nel numero registrato, chiamate col LID nella chat del numero, sottovoci per esito e voce/video"),
          [r["risposta"] for r in recs] == [False, False, False, True] and n_chat == 4 and n_lid == 3
          and {r["numero"] for r in recs} == {"390000000001@s.whatsapp.net"} and recs[0]["lid"] == "205690463334636@lid"
          and sotto == [tr("Non risposte") + " › " + tr("Voce"), tr("Non risposte") + " › " + tr("Video"),
                        tr("Rifiutate") + " › " + tr("Video"), tr("Risposte") + " › " + tr("Voce")],
          f"{n_chat} {n_lid} {sotto}", interno=True)


def controlli_solo_chiamate(check):
    """(3.0.1) Chiamate WhatsApp con un contatto senza conversazione: conversazione «solo chiamate» (origin 'chiamate')
    col nome in rubrica e il numero (anche partendo dal LID), mai per i gruppi né per i backup."""
    import sqlite3
    import forense_mobile_chat as fmc
    import forense_mobile_chiamate as fmca

    def rec(jid, ts, riga):
        return {"chat": {"jid": jid}, "ts": ts, "verso": "in", "durata_s": 0, "tipo": "voce", "esito": None,
                "risposta": None, "fonti": [{"artefatto": "msgstore.db", "riga": riga}]}
    recs = [rec("390000000001@s.whatsapp.net", "2024-06-01T10:00:00", 1), rec("205690463334636@lid", "2024-06-01T11:00:00", 2),
            rec("390000000002@s.whatsapp.net", "2024-06-01T12:00:00", 3), rec("120363000000@g.us", "2024-06-01T13:00:00", 4)]
    esiti = []
    for solo in (True, False):
        con = sqlite3.connect(":memory:")
        fmc.ensure_schema(con)
        con.execute("INSERT INTO chat_lid VALUES ('205690463334636@lid', '390000000003@s.whatsapp.net', 'msgstore.db · jid_map')")
        W = fmc.Writer(con, "whatsapp", 0, 1, "msgstore.db")
        W.thread("390000000001@s.whatsapp.net", "Anna", ["390000000001@s.whatsapp.net"])
        n = fmca.nella_chat(W, recs, "call_log", {fmc.norm_number("390000000003"): "Bruno"}, solo_chiamate=solo)
        esiti.append((n, sorted(con.execute("SELECT title, origin FROM chat_threads WHERE origin IS NOT NULL").fetchall())))
    check(tr("Chiamate WhatsApp senza conversazione: conversazione «solo chiamate» a parte (nome e numero, anche dal LID), non per gruppi e backup"),
          esiti == [(3, [("+390000000002", "chiamate"), ("Bruno +390000000003", "chiamate")]), (1, [])], str(esiti), interno=True)


def controlli_recupero_wa(check):
    """(3.0.1) Messaggi e chiamate WhatsApp cancellati: letti dai byte del database (forense_recupero), uguali agli originali,
    segnati come recuperati, mai doppioni delle righe vive."""
    import shutil
    import sqlite3
    import tempfile
    import forense_mobile_chat as fmc
    import forense_mobile_chiamate as fmca
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_rec_"))
    try:
        f = tmp / "db" / "msgstore.db"
        f.parent.mkdir()
        db = sqlite3.connect(str(f))
        db.executescript("""PRAGMA secure_delete = 0; PRAGMA auto_vacuum = 0;
            CREATE TABLE jid(_id INTEGER PRIMARY KEY, raw_string TEXT); INSERT INTO jid VALUES (1, '390000000001@s.whatsapp.net');
            CREATE TABLE message(_id INTEGER PRIMARY KEY AUTOINCREMENT, chat_row_id INTEGER, from_me INTEGER, key_id TEXT NOT NULL,
                                 timestamp INTEGER, message_type INTEGER, text_data TEXT);
            CREATE TABLE call_log(_id INTEGER PRIMARY KEY AUTOINCREMENT, jid_row_id INTEGER, from_me INTEGER, call_id TEXT,
                                  timestamp INTEGER, video_call INTEGER, duration INTEGER, call_result INTEGER);""")
        for i in range(30):
            db.execute("INSERT INTO message(chat_row_id, from_me, key_id, timestamp, message_type, text_data) VALUES (1, ?, ?, ?, 0, ?)",
                       (i % 2, f"KEY{i:02d}", 1717000000000 + i * 1000, f"messaggio di prova numero {i:02d}"))
            db.execute("INSERT INTO call_log(jid_row_id, from_me, call_id, timestamp, video_call, duration, call_result) VALUES (1, ?, ?, ?, ?, ?, ?)",
                       (i % 2, f"call:{i:02d}", 1717000000000 + i * 60000, i % 3 == 0, 0 if i % 4 else 30, (2, 4, 5)[i % 3]))
        db.commit()
        db.execute("DELETE FROM message WHERE key_id IN ('KEY05', 'KEY12', 'KEY20')")
        db.execute("DELETE FROM call_log WHERE call_id IN ('call:05', 'call:12', 'call:20')")
        db.commit()
        db.close()

        class W0:
            pass
        w = W0()
        w.tmp, w.file = f.parent, f
        w.db = sqlite3.connect(str(f))
        w.db.row_factory = sqlite3.Row
        w.tables = lambda: {r[0] for r in w.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        fmc._RECUPERO.clear()
        rec = fmc.recuperati_wa(w, (0, "1", "msgstore.db"))
        msg = sorted((d["key_id"], d["text_data"], d["timestamp"]) for d, _i in rec.get("message", []))
        calls = [r for r in fmca.wa_android(w, (0, "1", "msgstore.db")) if r.get("recuperato")]
        w.db.close()
        fmc._RECUPERO.clear()
        check(tr("WhatsApp: messaggi e chiamate cancellati letti dai byte del database, uguali agli originali e segnati come recuperati"),
              {k for k, _t, _s in msg} <= {"KEY05", "KEY12", "KEY20"} and len(msg) >= 2
              and all(t == f"messaggio di prova numero {k[3:]}" and s == 1717000000000 + int(k[3:]) * 1000 for k, t, s in msg)
              and len(calls) >= 2 and all(r["esito"] == tr(fmca.WA_AND_ESITO[(2, 4, 5)[int(r["chat"]["id"][5:]) % 3]])
                                          and tr("record cancellato") in r["fonti"][0]["artefatto"] for r in calls),
              f"{msg} {[(r['chat']['id'], r['esito']) for r in calls]}", interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def controlli_eliminati_recenti(check):
    """(3.0.2) iMessage cancellati dall'utente ma ancora in «Eliminati di recente» (sms.db di iOS 16 e successivi): riconosciuti
    da chat_recoverable_message_join, con la conversazione e la data della cancellazione; i messaggi normali no."""
    import sqlite3
    import forense_mobile_chat as fmc
    db = sqlite3.connect(":memory:")
    db.executescript("""CREATE TABLE message(ROWID INTEGER PRIMARY KEY, text TEXT);
        CREATE TABLE chat_message_join(chat_id INTEGER, message_id INTEGER);
        CREATE TABLE chat_recoverable_message_join(chat_id INTEGER, message_id INTEGER, delete_date INTEGER, ck_sync_state INTEGER);
        INSERT INTO message VALUES (1, 'normale'), (2, 'cancellato');
        INSERT INTO chat_message_join VALUES (7, 1);
        INSERT INTO chat_recoverable_message_join VALUES (7, 2, 743872096906034048, 0);""")
    r = fmc.eliminati_recenti(db)
    vuoto = sqlite3.connect(":memory:")
    vuoto.execute("CREATE TABLE message(ROWID INTEGER PRIMARY KEY)")
    check(tr("iMessage in «Eliminati di recente»: riconosciuti con conversazione e data della cancellazione"),
          r == {2: (7, "2024-07-28T15:08:16")} and fmc.eliminati_recenti(vuoto) == {}, str(r), interno=True)


def controlli_gps_segno(check):
    """(3.0) Il segno di latitudine e longitudine viene dalla direzione: Ovest e Sud sono negativi."""
    con_c = {"GPS:GPSLatitude": 35.6, "GPS:GPSLatitudeRef": "S", "GPS:GPSLongitude": 78.8, "GPS:GPSLongitudeRef": "W",
             "Composite:GPSLatitude": -35.6, "Composite:GPSLongitude": -78.8}
    senza = {k: v for k, v in con_c.items() if not k.startswith("Composite")}
    est = {"GPS:GPSLatitude": 35.6, "GPS:GPSLatitudeRef": "N", "GPS:GPSLongitude": 14.5, "GPS:GPSLongitudeRef": "E"}
    check(tr("coordinate delle foto: Sud e Ovest negativi, Nord ed Est positivi"),
          fa.gps_da(con_c) == (-35.6, -78.8) and fa.gps_da(senza) == (-35.6, -78.8) and fa.gps_da(est) == (35.6, 14.5), interno=True)


def controlli_artefatto(check):
    """(3.0.5) Scheda «Decodifica»: tipo dal nome, collegamento LNK e indice del cestino costruiti qui, date NTFS
    dall'istat, identificatore di tipo UUID 1 (MAC e data)."""
    import struct as _st
    import forense_artefatto as art
    ft = lambda a, m, g, h=12: int((dt.datetime(a, m, g, h) - dt.datetime(1601, 1, 1)).total_seconds()) * 10_000_000
    rel, orig = r"..\Documenti\prova.txt", r"C:\prova.txt"
    lnk = (_st.pack("<I", 0x4C) + bytes.fromhex("0114020000000000c000000000000046") + _st.pack("<II", 0x88, 0x20)
           + _st.pack("<QQQ", ft(2024, 1, 2), ft(2024, 1, 3), ft(2024, 1, 4)) + _st.pack("<IiIHHII", 1234, 0, 1, 0, 0, 0, 0)
           + _st.pack("<H", len(rel)) + rel.encode("utf-16-le") + bytes(4))
    try:
        righe = {k: v for s in art.analizza_lnk(lnk) for k, v in s["righe"]}
    except Exception as e:
        righe = {"errore": str(e)}
    ci = _st.pack("<QQQI", 2, 4096, ft(2024, 5, 6), len(orig) + 1) + orig.encode("utf-16-le") + bytes(2)
    rc = {k: v for s in art.analizza_cestino(ci) for k, v in s["righe"]}
    riga = lambda nome, giorno: f"{nome}:\t2024-01-{giorno:02d} 10:00:00.000000000 (UTC)"
    blocco = lambda titolo, giorno: [f"${titolo} Attribute Values:", "Flags: Archive"] + [riga(n, giorno) for n in ("Created", "File Modified", "MFT Modified", "Accessed")] + [""]
    nt = art.date_ntfs("\n".join(blocco("STANDARD_INFORMATION", 1) + blocco("FILE_NAME", 5) + ["Attributes:", ""]))
    gi = art._guid_info("a2f20552-d228-11e4-b630-000c29ff2429")
    tipi = [art.tipo(n) for n in ("Recent/a.docx.LNK", "x/1b4dd67f29cb1962.automaticDestinations-ms", "x/28c.customDestinations-ms",
                                  "Windows/Prefetch/CMD.EXE-4A81B364.pf", "$Recycle.Bin/S-1/$IKXD1U3.jpg", "a/b.txt")]
    ok = (tipi == ["lnk", "jump_auto", "jump_custom", "prefetch", "cestino", None]
          and righe.get(tr("Data di creazione")) == "2024-01-02 12:00:00 UTC" and righe.get(tr("Percorso relativo")) == rel
          and righe.get(tr("Dimensione del file")) == tr("{n} byte").format(n=1234)
          and rc.get(tr("Percorso originale")) == orig and rc.get(tr("Data di cancellazione")) == "2024-05-06 12:00:00 UTC"
          and nt is not None and nt["righe"][0][1].startswith("2024-01-01") and nt["righe"][0][2].startswith("2024-01-05")
          and art.date_ntfs("Directory Entry: 5") is None
          and gi.get("mac") == "00:0c:29:ff:24:29" and gi.get("data", "").startswith("2015-03-24 13:21:10"))
    check(tr("scheda Decodifica: collegamento LNK, indice del cestino, date NTFS dei due attributi e identificatore con indirizzo MAC letti correttamente"),
          ok, f"{tipi} {righe} {rc} {nt} {gi}"[:600], interno=True)
    # (3.0.6) strumento decode_file dell'agente: stesso testo della scheda, a pezzi con «start», su un caso vero
    import contextlib
    import types
    import forense_mobile as fm
    tmp = Path(tempfile.mkdtemp(prefix="collaudo_decodifica_"))
    try:
        z = tmp / "artefatti.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("Recent/prova.txt.lnk", lnk)
            zf.writestr("$Recycle.Bin/S-1-5-21-1/$IKXD1U3.jpg", ci)
            zf.writestr("Documenti/nota.txt", b"testo qualsiasi")
        a = types.SimpleNamespace(case=str(tmp / "caso"), image=str(z), no_hash=True, no_indice=True, hash_file=False,
                                  chat=False, leapp=False, drone=False, logica=True, decomprimi=False, info=None, lingua=None,
                                  fuso="UTC", keychain=None, sysdiagnose=None, wa_backup=False, trascrizione=None)
        with contextlib.redirect_stdout(io.StringIO()):
            fm.cmd_prepara(a)
        case = fa.Case(a.case)
        con = fa.db_ro(case)
        try:
            ino = {pth.rsplit("/", 1)[-1]: (part, str(i)) for part, i, pth in con.execute(
                "SELECT part, inode, path FROM files WHERE type NOT LIKE 'd%'")}
        finally:
            con.close()
        dec = fa.make_tools(case)["decode_file"]
        tl = dec(*ino["prova.txt.lnk"])
        tc = dec(*ino["$IKXD1U3.jpg"])
        tx = dec(*ino["nota.txt"])
        pezzo = dec(*ino["prova.txt.lnk"], start=40)
        oltre = dec(*ino["prova.txt.lnk"], start=10 ** 6)
        import forense_gui_anteprime as fga
        scheda = fga.file_artefatto(case, {"part": ino["prova.txt.lnk"][0], "inode": ino["prova.txt.lnk"][1]})["testo"]
        got = (rel in tl and "2024-01-02 12:00:00 UTC" in tl, orig in tc and "2024-05-06 12:00:00 UTC" in tc,
               tx == tr("Per questo tipo di file non c'è una decodifica."), len(scheda) <= fa.MAX_OUT and tl == scheda,
               pezzo == scheda[40:40 + fa.MAX_OUT], oltre == tr("Nessun altro testo."))
        ok = got == (True,) * 6
        det = f"{got} {tl[:200]!r}"
    except Exception as e:
        ok, det = False, f"{type(e).__name__}: {e}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    check(tr("agente: strumento decode_file con lo stesso testo della scheda Decodifica (collegamento LNK e indice del cestino), "
             "a pezzi con «start», rifiuto dei file senza decodifica"), ok, det[:400], interno=True)


def controlli_ricerca_veloce(case, con, check):
    """(2.20) Ricerca veloce nei risultati del caso: indice costruito, un messaggio ritrovato da una parte del testo, un
    numero della rubrica ritrovato scritto in un altro formato, nessun valore segreto del portachiavi nell'indice."""
    import forense_ricerca_veloce as rv
    rv.costruisci(case, fa.db_ro)
    st = rv.stato(case) or {}
    ok = rv.aggiornato(case, con) and not st.get("errore")
    check(tr("ricerca veloce: indice dei risultati costruito ({n} righe)").format(n=st.get("fatte", 0)), ok,
          st.get("errore") or "", interno=True)
    if not ok:
        return
    if fa.table_exists(con, "chat_messages"):
        r = con.execute("SELECT id, text FROM chat_messages WHERE length(trim(text)) >= 14 ORDER BY id LIMIT 1").fetchone()
        if r:
            q = r[1].strip()[3:13]
            ids, tot, _x = rv.cerca_id(case, q, rv.MAX_SALVA)
            check(tr("ricerca veloce: messaggio ritrovato da una parte del testo («{q}», {n} risultati)").format(q=q, n=tot),
                  ("msg", r[0]) in {(f, int(i)) for f, i, _t in ids}, interno=True)
    # (3.0) confronto, ricerche corte, limite per fonte e fonti senza indice
    check(tr("ricerca veloce: maiuscole, accenti, apostrofi e spazi non contano nel confronto"),
          rv._piega(rv._spazi("PERCHÉ  It’s\nok")) == "perche it's ok", interno=True)
    if fa.table_exists(con, "chat_messages"):
        r = con.execute("SELECT id, text FROM chat_messages WHERE length(trim(text)) >= 2 ORDER BY id LIMIT 1").fetchone()
        if r:
            q = r[1].strip()[:2]
            ids, tot, _x = rv.cerca_id(case, q, rv.MAX_SALVA)
            check(tr("ricerca veloce: messaggio ritrovato con due soli caratteri («{q}», {n} risultati)").format(q=q, n=tot),
                  ("msg", r[0]) in {(f, int(i)) for f, i, _t in ids}, interno=True)
            ids, tot, _x = rv.cerca_id(case, q, 1)
            fonti = [f for f, _i, _t in ids]
            check(tr("ricerca veloce: il limite vale per fonte, una fonte non nasconde le altre"),
                  "msg" in fonti and len(fonti) == len(set(fonti)), ", ".join(fonti), interno=True)
    import forense_gui as G0
    for _ in range(600):        # l'albero si prepara in un thread
        if G0.ensure_nav(case)["state"] != "building":
            break
        time.sleep(0.5)
    nav = G0.nav_db(case)
    try:
        r = nav.execute("SELECT name FROM nav WHERE isdir = 0 AND type NOT LIKE 'v/%' AND length(name) >= 5 ORDER BY id LIMIT 1").fetchone()
        if r:
            gr, _non = rv.altri(con, nav, r[0])
            check(tr("ricerca veloce: file ritrovato dal nome («{q}»)").format(q=r[0]),
                  any(g["chiave"] == "file" and g["n"] for g in gr), interno=True)
    finally:
        nav.close()
    if fa.table_exists(con, "chat_contacts"):
        for cid, value in con.execute("SELECT id, value FROM chat_contacts WHERE value IS NOT NULL ORDER BY id"):
            d = re.sub(r"\D", "", value.split("@")[0])
            if len(d) >= 10:
                fmt = "+" + d[:-9] + " (" + d[-9:-6] + ") " + d[-6:-3] + "-" + d[-3:]
                ids, tot, _x = rv.cerca_id(case, fmt, rv.MAX_SALVA)
                check(tr("ricerca veloce: numero della rubrica ritrovato scritto in un altro formato ({a} → {b}, {n} risultati)")
                      .format(a=value, b=fmt, n=tot), ("rub", cid) in {(f, int(i)) for f, i, _t in ids}, interno=True)
                import forense_gui as G
                import forense_mobile_gui as fmg
                v = fmg.rub_view(G, case, {"id": cid})
                src = con.execute("SELECT source FROM chat_contacts WHERE id=?", (cid,)).fetchone()[0]
                check(tr("ricerca veloce: anteprima della voce della rubrica con valore e database di origine"),
                      v.get("valore") == value and v.get("src_path") == src and (not src or v.get("inode")),
                      f"{v.get('src_path')} · inode {v.get('inode')}", interno=True)
                break
    if fa.table_exists(con, "leapp_segreti"):
        trovati = []
        for (v,) in con.execute("SELECT valore FROM leapp_segreti WHERE length(valore) >= 4 LIMIT 200"):
            if rv.cerca_id(case, v, 1)[1]:
                trovati.append(v[:3] + "…")
        check(tr("ricerca veloce: nessun valore segreto del portachiavi nell'indice"), not trovati, ", ".join(trovati),
              interno=True)


def controlli_wa_backup(case, check):
    """Backup finto del msgstore.db dell'estrazione con un messaggio in più: decifrato uguale all'originale, rifiutato con
    un'altra chiave o un byte cambiato, letto come conversazioni «backup» con quel solo messaggio «solo nel backup»."""
    import tempfile
    import forense_mobile as fm
    import forense_mobile_chat as fmc
    import forense_mobile_wabackup as fmwb
    try:
        fmwb._aes()
    except ImportError:
        check(tr("backup WhatsApp: libreria AES (pycryptodome di iLEAPP/ALEAPP)"), False, tr("non trovata"), misura=True)
        return
    for p in fm.sorgenti(case):
        part = int(p["offset"])
        m = fm.mx(case)
        try:
            r = m.execute("SELECT id, path FROM mobile_files WHERE part=? AND isdir=0 AND path LIKE '%com.whatsapp/databases/msgstore.db'",
                          (part,)).fetchone()
        finally:
            m.close()
        if not r:
            continue
        w = fmc.WorkDB(case, part, str(r[0]), r[1], None)
        tmp = Path(tempfile.mkdtemp(prefix="collaudo_bk_", dir=str(case.root)))
        try:
            tab = "message" if w.db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='message'").fetchone()[0] and \
                w.db.execute("SELECT COUNT(*) FROM message").fetchone()[0] else "messages"
            cols = [c[1] for c in w.db.execute(f"PRAGMA table_info({tab})") if c[1] != "_id"]
            w.db.execute(f"INSERT INTO {tab}({','.join(cols)}) SELECT {','.join('? ' if c == 'key_id' else c for c in cols)} "
                         f"FROM {tab} WHERE _id=(SELECT MAX(_id) FROM {tab})", ("REPERTIA-COLLAUDO-BACKUP",))
            w.db.commit()
            w.db.execute(f"VACUUM INTO '{(tmp / 'msgstore.db').as_posix()}'")
            db = (tmp / "msgstore.db").read_bytes()
            key, iv, firma = bytes(range(1, 33)), bytes(range(40, 56)), bytes(range(100, 132))
            keyfile = bytes.fromhex("aced0005757200025b42acf317f8060854e002000078700000008300") [:27] + b"\x00\x01\x02" + firma + bytes(64) + key
            bk = _crypt14_finto(db, key, iv, firma)
            raw, (es, _m) = fmwb.decifra(bk, keyfile)
            check(tr("backup WhatsApp finto: decifrato uguale al database di partenza (tag GCM verificato)"),
                  raw == db and es == "decifrato", es, interno=True)
            _r2, (es2, _m2) = fmwb.decifra(bk, keyfile[:30] + bytes(32) + keyfile[62:])
            check(tr("backup WhatsApp finto: con un'altra chiave riconosciuto e non letto"), es2 == "altra_chiave", es2, interno=True)
            guasto = bytearray(bk)
            guasto[len(bk) // 2] ^= 1
            r3, (es3, _m3) = fmwb.decifra(bytes(guasto), keyfile)
            check(tr("backup WhatsApp finto: un byte cambiato → rifiutato (tag GCM non verificato)"), r3 is None and es3 == "errore",
                  es3, interno=True)
            (tmp / "dec.db").write_bytes(raw or b"")
            c2 = fa.sqlite3.connect(str(tmp / "prova.sqlite"))
            try:
                fmc.ensure_schema(c2)
                fmc.read_whatsapp_android(case, c2, part, str(r[0]), r[1], {})
                W = fmc.read_whatsapp_android(case, c2, part, str(r[0]), r[1], {},
                                              backup={"file": tmp / "dec.db", "nome": "msgstore.db.crypt14"})
                n = fmc.segna_backup(c2)
                k = [x[0] for x in c2.execute("SELECT json_extract(extra, '$.key_id') FROM chat_messages WHERE app='whatsapp_backup' "
                                              "AND json_extract(extra, '$.solo_nel_backup')")]
                nb = c2.execute("SELECT COUNT(*) FROM chat_messages WHERE app='whatsapp_backup'").fetchone()[0]
                nv = c2.execute("SELECT COUNT(*) FROM chat_messages WHERE app='whatsapp'").fetchone()[0]
                # (3.0.1) lo stesso database come WhatsApp Business (com.whatsapp.w4b): app a parte, backup a parte
                pb = r[1].replace("com.whatsapp/", "com.whatsapp.w4b/")
                Wb = fmc.read_whatsapp_android(case, c2, part, str(r[0]), pb, {})
                fmc.read_whatsapp_android(case, c2, part, str(r[0]), "WhatsApp Business/Databases/msgstore.db.crypt14", {},
                                          backup={"file": tmp / "dec.db", "nome": "msgstore.db.crypt14 (Business)"})
                nb2 = fmc.segna_backup(c2)
                # il database letto come Business non ha il suo -wal: i messaggi «solo nel backup» di Business si contano
                # confrontando con i messaggi Business letti, non con quelli di WhatsApp
                atteso_b = c2.execute("SELECT COUNT(*) FROM chat_messages WHERE app='whatsapp_business_backup' AND "
                                      "json_extract(extra, '$.key_id') IS NOT NULL AND json_extract(extra, '$.key_id') NOT IN "
                                      "(SELECT json_extract(extra, '$.key_id') FROM chat_messages WHERE app='whatsapp_business' "
                                      "AND json_extract(extra, '$.key_id') IS NOT NULL)").fetchone()[0]
                per = dict(c2.execute("SELECT app, COUNT(*) FROM chat_messages GROUP BY 1").fetchall())
                tb = dict(c2.execute("SELECT app, COUNT(*) FROM chat_threads GROUP BY 1").fetchall())
            finally:
                c2.close()
            check(tr("WhatsApp Business (com.whatsapp.w4b): conversazioni e backup separati da WhatsApp, messaggi solo nel backup per app"),
                  Wb is not None and Wb.app == "whatsapp_business" and per.get("whatsapp_business", 0) > 0 and per.get("whatsapp") == nv
                  and per.get("whatsapp_business_backup") == nb and tb.get("whatsapp_business", 0) > 0 and nb2 == n + atteso_b
                  and atteso_b >= n,
                  str(per), interno=True)
            check(tr("backup WhatsApp finto letto come conversazioni: {b} messaggi (attuale {v}), solo nel backup {n}").format(
                b=nb, v=nv, n=n), W is not None and nb == nv + 1 and k == ["REPERTIA-COLLAUDO-BACKUP"], ", ".join(map(str, k)),
                interno=True)
            # chiamata (tipo 90) prima degli allegati: un difetto della 2.20.2 fermava la lettura di tutto il database
            cols = [c[1] for c in w.db.execute("PRAGMA table_info(message)") if c[1] != "_id"]
            if tab == "message":
                w.db.execute("CREATE TABLE IF NOT EXISTS call_log(_id INTEGER PRIMARY KEY, video_call INTEGER, duration INTEGER, "
                             "call_result INTEGER, timestamp INTEGER, from_me INTEGER, jid_row_id INTEGER, call_id TEXT)")
                w.db.execute("CREATE TABLE IF NOT EXISTS message_call_log(message_row_id INTEGER, call_log_row_id INTEGER)")
                t0 = w.db.execute("SELECT MIN(timestamp) FROM message").fetchone()[0]
                sel = ",".join({"message_type": "90", "timestamp": "?", "key_id": "'REPERTIA-COLLAUDO-CHIAMATA'"}.get(c, c) for c in cols)
                w.db.execute(f"INSERT INTO message({','.join(cols)}) SELECT {sel} FROM message ORDER BY _id LIMIT 1", (t0 - 1000,))
                mid = w.db.execute("SELECT MAX(_id) FROM message").fetchone()[0]
                w.db.execute("INSERT INTO call_log(_id, video_call, duration, call_result, timestamp, from_me, jid_row_id, call_id) "
                             "VALUES (1, 0, 30, 5, ?, 1, 1, 'c1')", (t0 - 1000,))
                w.db.execute("INSERT INTO message_call_log VALUES (?, 1)", (mid,))
                w.db.commit()
                w.db.execute(f"VACUUM INTO '{(tmp / 'chiamata.db').as_posix()}'")
                c3 = fa.sqlite3.connect(str(tmp / "prova3.sqlite"))
                try:
                    fmc.ensure_schema(c3)
                    Wc = fmc.read_whatsapp_android(case, c3, part, str(r[0]), r[1], {},
                                                   backup={"file": tmp / "chiamata.db", "nome": "chiamata"})
                    nc = c3.execute("SELECT COUNT(*) FROM chat_messages WHERE kind='chiamata'").fetchone()[0]
                    check(tr("WhatsApp Android: una chiamata seguita da allegati non ferma la lettura del database"),
                          Wc is not None and nc == 1 and Wc.n_att > 0, tr("{n} chiamate, {a} allegati").format(n=nc, a=Wc.n_att), interno=True)
                finally:
                    c3.close()
        finally:
            w.close()
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


def controlli_crypt15(case, check):
    """Backup crypt15 VERO e la sua chiave (file di prova pubblici di wa-crypt-tools, GPL-3.0): decifrato con il tag GCM
    verificato, database SQLite integro; un'altra chiave e un byte cambiato sono rifiutati; chiave scritta a mano."""
    import forense_mobile_wabackup as fmwb
    if (case.meta.get("mobile") or {}).get("piattaforma") != "android":
        return
    d = next((Path(p).parent / "crypt15" for p in (case.meta.get("evidence"), case.meta.get("origine_decompressa"), case.meta.get("image"))
              if p and (Path(p).parent / "crypt15" / "msgstore-2.26.db.crypt15").is_file()), None)
    if d is None:
        check(tr("backup crypt15 reale: file di prova presenti"), False, tr("non trovati"), misura=True)
        return
    try:
        fmwb._aes()
    except ImportError:
        check(tr("backup WhatsApp: libreria AES (pycryptodome di iLEAPP/ALEAPP)"), False, tr("non trovata"), misura=True)
        return
    bk = (d / "msgstore-2.26.db.crypt15").read_bytes()
    k = fmwb.chiave_file15((d / "encrypted_backup.key").read_bytes())
    raw, (es, _m) = fmwb.decifra15(bk, k) if k else (None, ("errore", ""))
    integro = False
    if raw:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "x.db"
            f.write_bytes(raw)
            c = fa.sqlite3.connect(f)
            try:
                integro = c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            finally:
                c.close()
    check(tr("backup crypt15 reale (wa-crypt-tools): decifrato con encrypted_backup.key, tag GCM verificato, SQLite integro"),
          integro, es, interno=True)
    guasto = bytearray(bk)
    guasto[len(bk) // 2] ^= 1
    check(tr("backup crypt15 reale: un'altra chiave e un byte cambiato sono rifiutati"),
          fmwb.decifra15(bk, bytes(32))[0] is None and fmwb.decifra15(bytes(guasto), k)[0] is None, "", interno=True)
    check(tr("backup crypt15: la chiave di 64 cifre scritta dall'analista vale come il file"),
          bool(k) and fmwb.chiave_digitata(" ".join(k.hex()[i:i + 4] for i in range(0, 64, 4))) == k, "", interno=True)


def controlli_logica_nist(t, img, case, con, a, check):
    """(3.0.2) Sorgente logica su un'immagine pubblica NIST (CD-R RM#3 del «Data Leakage Case»): archivio uguale a quello
    pubblicato (SHA-1 NIST), file finali e file delle VAT precedenti con i nomi e gli orari delle risposte ufficiali."""
    import forense_mobile as fm
    arc = Path(img).parents[2] / "nist" / Path(img).parent.name
    for nome, sha1 in (a.get("sha1_archivio") or {}).items():
        h = hashlib.sha1()
        try:
            with open(arc.parent / nome, "rb") as f:
                while c := f.read(8 << 20):
                    h.update(c)
            got = h.hexdigest()
        except OSError:
            got = None
        check(tr("SHA-1 dell'archivio {nome} uguale a quello pubblicato da NIST").format(nome=nome), got == sha1.lower(),
              tr("atteso {want}, letto {got}").format(want=sha1.lower(), got=got))
    m = fm.mx(case)
    try:
        righe = m.execute("SELECT path, crtime FROM mobile_files WHERE isdir=0").fetchall()
    finally:
        m.close()
    if "radice" in a:
        got = sorted(p for p, _c in righe if "/" not in p)
        check(tr("file presenti alla fine sul disco: {v1}").format(v1=", ".join(a["radice"])), got == sorted(a["radice"]),
              ", ".join(got)[:300] + (f" — {a['nota_radice']}" if a.get("nota_radice") else ""))
    prec = {p.split("/", 1)[1]: c for p, c in righe if p.startswith("[") and "/" in p}
    if "vat_precedenti" in a:
        want = set(a["vat_precedenti"])
        check(tr("{n} file recuperati dalle VAT precedenti, con i nomi pubblicati").format(n=len(want)), set(prec) == want,
              (tr("differenze: {v1}").format(v1=sorted(set(prec) ^ want)) if set(prec) != want else str(len(prec)))[:300]
              + (f" — {a['nota_vat']}" if a.get("nota_vat") else ""))
    if "vat_creati_tra" in a:
        da, a_ = a["vat_creati_tra"]
        ore = sorted(c for c in prec.values() if c)
        check(tr("file delle VAT precedenti masterizzati tra {da} e {a} UTC").format(da=da, a=a_),
              len(ore) == len(prec) > 0 and ore[0] >= da and ore[-1] <= a_, f"{ore[:1]} … {ore[-1:]}"
              + (f" — {a['nota_ore']}" if a.get("nota_ore") else ""))
    if "cancellati_vat" in a:
        n = con.execute("SELECT count(*) FROM files WHERE deleted=1 AND type='r/r'").fetchone()[0]
        check(tr("file delle VAT precedenti segnati come cancellati"), n == a["cancellati_vat"],
              tr("attesi {v1}, trovati {v2}").format(v1=a["cancellati_vat"], v2=n))


DFR_TAG = re.compile(rb"\nDFR\n(?:File (?P<f1>\S+) path|Block (?P<b>\d+) Segment \d+ file (?P<f2>\S+) path)")


def controlli_dfr(t, img, case, con, a, check):
    """(3.0.2) Immagini NIST CFTT «Deleted File Recovery»: archivio uguale a quello pubblicato (SHA-256 NIST), file
    cancellati con i metadati elencati come cancellati e, per quelli non sovrascritti, contenuto letto come
    nell'interfaccia (icat_stream) uguale al file: dimensione NIST e ogni settore pieno con l'etichetta NIST del file,
    in ordine (primo settore «File <nome>», poi «Block 1, 2, …»), nessun settore di un altro file."""
    arc = Path(img).parents[2] / "nist" / Path(img).parent.name
    for nome, want in (a.get("sha256_archivio") or {}).items():
        h = hashlib.sha256()
        try:
            with open(arc.parent / nome, "rb") as f:
                while c := f.read(8 << 20):
                    h.update(c)
            got = h.hexdigest()
        except OSError:
            got = None
        check(tr("SHA-256 dell'archivio {nome} uguale a quello pubblicato da NIST").format(nome=nome), got == want.lower(),
              tr("atteso {want}, letto {got}").format(want=want.lower()[:16], got=(got or "-")[:16]))
    voci = con.execute("SELECT part, inode, type, path FROM files WHERE deleted>=1").fetchall()

    def cerca(nome):
        return [(p, i) for p, i, ty, pa in voci if (pa == nome or pa.endswith("/" + nome)) and ty.endswith("r")]
    if "cancellati_elencati" in a:
        manca = [f for f in a["cancellati_elencati"] if not cerca(f)]
        check(tr("{n} file cancellati con i metadati elencati come cancellati, con il nome intatto").format(
            n=len(a["cancellati_elencati"])), not manca,
            tr("mancano: {v1}").format(v1=", ".join(manca))[:300] if manca else ", ".join(a["cancellati_elencati"])[:300])
    for it in a.get("contenuto", []):
        data = b""
        for p, i in cerca(it["nome"]):
            data = fa.icat_read(case, p, i, it["byte"] + (1 << 20))
            if data:
                break
        st = []
        for k in range(0, len(data) // 512 * 512, 512):
            m = DFR_TAG.match(data[k:k + 512])
            st.append(None if not m else ((m.group("f1") or m.group("f2")).decode("latin-1"),
                                          0 if m.group("f1") else int(m.group("b"))))
        pieni = it["byte"] // 512
        propri = [x[1] for x in st if x and x[0] == it["etichetta"]]
        altri = sorted({x[0] for x in st if x and x[0] != it["etichetta"]})
        check(tr("{nome}: contenuto del file cancellato integro ({n} byte, settori in ordine)").format(
            nome=it["nome"], n=it["byte"]), len(data) == it["byte"] and propri == list(range(pieni)) and not altri,
            tr("{v1} byte, settori propri {v2}/{v3}").format(v1=len(data), v2=len(propri), v3=pieni)
            + (tr(", di altri file {v1}").format(v1=altri) if altri else ""))


def controlli_smartphone(t, img, case, con, a, check):
    """Controlli delle prove «smartphone» (2.20): estrazione, sistema, chat (numero, orari, testi, mittenti), allegati,
    iLEAPP/ALEAPP. Gli orari attesi sono confrontati come impronta SHA-256 dell'elenco ordinato."""
    m = case.meta
    if t.get("sha256_immagine"):
        got = (m.get("sha256") or {}).get(img.name)
        check(tr("estrazione di prova: SHA-256 uguale a quello registrato"), got == t["sha256_immagine"],
              tr("atteso {a}, calcolato {b}").format(a=t["sha256_immagine"], b=got))
    mob = m.get("mobile") or {}
    if "piattaforma" in a:
        check(tr("piattaforma del telefono"), mob.get("piattaforma") == a["piattaforma"],
              tr("attesa {a}, riconosciuta {b}").format(a=a["piattaforma"], b=mob.get("piattaforma")))
    if "sistema_versione" in a:
        v = (mob.get("sistema") or {}).get("versione")
        check(tr("versione del sistema del telefono"), v == a["sistema_versione"],
              tr("attesa {a}, letta {b}").format(a=a["sistema_versione"], b=v))
    if a.get("decompressa"):
        d = m.get("decompressa") or {}
        ok = bool(d) and d.get("sha256_origine") == (m.get("sha256") or {}).get(img.name) and Path(m["image"]).exists()
        if ok:
            h = hashlib.sha256()
            with open(m["image"], "rb") as fh:
                while b := fh.read(8 << 20):
                    h.update(b)
            ok = h.hexdigest() == d.get("sha256")
        check(tr("copia derivata decompressa: SHA-256 registrato e verificato"), ok, f"{d.get('sha256')}")
    mparts = [p for p in m.get("partitions", []) if p.get("mobile")]
    st = (mparts[0]["mobile"].get("statistiche") if mparts else None) or {}
    for k, key in (("date_utc_min", "utc"), ("date_dos_min", "dos")):
        if k in a:
            n = (st.get("date") or {}).get(key, 0)
            check(tr("voci con date {k} (almeno {n})").format(k=key.upper(), n=a[k]), n >= a[k], tr("trovate {n}").format(n=n))
    try:
        # le chiamate nella chat (genere «chiamata») non sono messaggi: i valori attesi vengono dai messaggi di iLEAPP/ALEAPP
        rows = con.execute("SELECT app, ts FROM chat_messages WHERE kind IS NOT 'chiamata'").fetchall()
    except fa.sqlite3.Error:
        rows = []
    for app, n in (a.get("chat_messaggi") or {}).items():
        got = sum(1 for r in rows if r[0] == app)
        check(tr("chat {app}: numero di messaggi").format(app=app), got == n, tr("attesi {n}, letti {got}").format(n=n, got=got))
    for app, want in (a.get("chat_orari_sha256") or {}).items():
        ts = sorted(r[1] or "" for r in rows if r[0] == app)
        got = hashlib.sha256("\n".join(ts).encode()).hexdigest()
        check(tr("chat {app}: orari (UTC) di tutti i messaggi uguali agli attesi").format(app=app), got == want,
              tr("impronta dell'elenco ordinato: attesa {a}, ottenuta {b}").format(a=want[:16], b=got[:16]))
    for app, n in (a.get("chat_conversazioni") or {}).items():
        got = con.execute("SELECT COUNT(*) FROM chat_threads WHERE app=?", (app,)).fetchone()[0]
        check(tr("chat {app}: numero di conversazioni").format(app=app), got == n, tr("attese {n}, trovate {got}").format(n=n, got=got))
    for it in a.get("chat_testi", []):
        r = con.execute("SELECT text, sender_name FROM chat_messages WHERE app=? AND ts=? AND text LIKE ?",
                        (it["app"], it["ts"], "%" + it["contiene"] + "%")).fetchone()
        ok = bool(r) and (not it.get("mittente") or it["mittente"] in (r[1] or ""))
        check(tr("chat {app}: messaggio «{c}» delle {ts}").format(app=it["app"], c=it["contiene"][:40], ts=it["ts"]) +
              (tr(" da {m}").format(m=it["mittente"]) if it.get("mittente") else ""), ok,
              tr("trovato, mittente «{s}»").format(s=r[1]) if r else tr("non trovato"))
    if "allegati_collegati_min" in a:
        n = con.execute("SELECT COUNT(*) FROM chat_attachments WHERE inode IS NOT NULL").fetchone()[0]
        check(tr("allegati collegati al file dell'estrazione (almeno {n})").format(n=a["allegati_collegati_min"]),
              n >= a["allegati_collegati_min"], tr("collegati {n}").format(n=n))
    for name, want in (a.get("allegato_sha256") or {}).items():
        r = con.execute("SELECT part, inode FROM chat_attachments WHERE name=? AND inode IS NOT NULL", (name,)).fetchone()
        got = sha_of(case, r[0], r[1]) if r else None
        check(tr("allegato {name}: contenuto letto dall'estrazione").format(name=name), got == want,
              tr("atteso {want}, letto {got}").format(want=want[:16], got=(got or "-")[:16]))
    if a.get("chat_messaggi"):
        ch = m.get("chat") or {}
        check(tr("chat: riepilogo dell'importazione salvato nel caso"), bool(ch.get("ts")), ch.get("ts") or tr("assente"))
    controlli_allegati(con, a, check)
    controlli_chiamate_chat(con, check)
    controlli_fase4(case, con, check)
    controlli_ricerca_veloce(case, con, check)
    controlli_gps_segno(check)
    controlli_lid(check)
    controlli_chiamate_wa(check)
    controlli_solo_chiamate(check)
    controlli_recupero_wa(check)
    controlli_eliminati_recenti(check)
    controlli_portatile_timeline(case, con, check)
    controlli_preferiti_chat(case, con, check)
    if a.get("posizione"):
        r = con.execute("SELECT COUNT(*) FROM chat_attachments WHERE abs(lat-?) < 1e-6 AND abs(lon-?) < 1e-6",
                        (a["posizione"]["lat"], a["posizione"]["lon"])).fetchone()[0]
        check(tr("posizione condivisa in chat"), r > 0, f"{a['posizione']}")
    if a.get("leapp_righe_min"):
        lp = m.get("leapp") or {}
        if lp.get("esito") != "ok":
            check(tr("iLEAPP/ALEAPP eseguito"), False, tr("non eseguito o non incluso: {e}").format(
                e=lp.get("esito") or tr("strumento non trovato")), misura=not lp)
        else:
            for art, n in a["leapp_righe_min"].items():
                got = (lp.get("artefatti") or {}).get(art, 0)
                check(tr("{s}: artefatto «{art}» (almeno {n} righe)").format(s=lp.get("strumento"), art=art, n=n), got >= n,
                      tr("righe {got}").format(got=got))
            controlli_leapp_chat(case, con, lp, check)
            controlli_file_citati(case, con, a, check)
    controlli_esporta_chat(case, con, check)
    if a.get("righe_citate"):
        controlli_righe_citate(case, a, check)
    if a.get("portachiavi") or a.get("segreti"):
        controlli_portachiavi(case, con, a, check)
    if a.get("sysdiagnose"):
        controlli_sysdiagnose(case, con, a, check)
        controlli_righe_tsv(check)
        controlli_diagnostica(check)
        controlli_database(check)
        controlli_recupero(check)
        controlli_copia_smartphone(check)
        controlli_cache_web(check)
        controlli_mappa(check)
        controlli_mappa_font(check)
        controlli_mappe_rete(check)
        controlli_aggiornamenti(check)
        controlli_telegram_chiamate(check)
        controlli_droni(check)
        controlli_sorgente_logica(check)
        controlli_chat_esportate(check)
        controlli_avviso_chat_esportate(check)
        controlli_posta_eml(check)
        controlli_posta_destinatari(check)
        controlli_posta_intestazioni(check)
        controlli_video_ts(check)
        controlli_firmati_fatture(check)
        controlli_mosaico(check)
        controlli_dispositivi(check)
        controlli_triage_evt_paging(check)
        controlli_triage_cartelle(check)
        controlli_conversazione_export(check)
        controlli_sistema_operativo(check)
        controlli_raccolta(check)
        controlli_chiudi(check)
        controlli_ram(check)
        controlli_agente_turni(check)
        controlli_agente_dati_306(check)
        controlli_agente_308(check)
        controlli_modelli(check)
        controlli_orari(check)
        controlli_artefatto(check)
        controlli_nist_lacune(check)
        controlli_nist_ese(check)
        controlli_nist_validazione(check)
    if a.get("leapp_righe_min") or a.get("sysdiagnose"):
        import forense_mobile_leapp as fml
        n = fml.righe_vuote(con)
        check(tr("iLEAPP/ALEAPP: nessuna riga vuota tra gli artefatti"), n == 0, tr("righe {got}").format(got=n), interno=True)
    if t["nome"] == TRASCRIZIONE_PROVA:
        controlli_trascrizione(case, check)


def controlli_portachiavi(case, con, a, check):
    """(2.20) Portachiavi di iOS (finto): SHA-256 nel registro a catena, passaggio a iLEAPP con --keychain, portachiavi
    usato dichiarato nel caso; valori segreti mai in chiaro nelle tabelle del caso, nell'interfaccia, nel report portatile
    (salvo scelta esplicita) e negli strumenti dell'agente; «Mostra» registrato."""
    import forense_mobile_portachiavi as fmk
    pa = a.get("portachiavi") or {}
    m = case.meta
    lp = m.get("leapp") or {}
    pk = lp.get("portachiavi") or {}
    log = []
    try:
        log = [json.loads(x) for x in case.log_path.read_text(encoding="utf-8").splitlines() if x.strip()]
    except (OSError, ValueError):
        pass
    if pa.get("sha256"):
        got = (m.get("portachiavi") or {}).get("sha256")
        in_log = any(x.get("event") == "portachiavi" and (x.get("data") or {}).get("sha256") == pa["sha256"] for x in log)
        check(tr("portachiavi: SHA-256 registrato nel caso e nel registro a catena"), got == pa["sha256"] and in_log,
              tr("atteso {a}, registrato {b}").format(a=pa["sha256"][:16], b=(got or "-")[:16]))
        cmd = " ".join(str(x) for x in lp.get("comando") or [])
        check(tr("portachiavi: passato a iLEAPP con --keychain e letto da iLEAPP"),
              "--keychain" in cmd and pk.get("voci_lette") == pa.get("voci_lette"),
              tr("voci lette da iLEAPP: {n}").format(n=pk.get("voci_lette")))
    if pa.get("uso"):
        ok = pk.get("uso") == pa["uso"] and (not pa.get("file_finisce") or str(pk.get("file") or "").endswith(pa["file_finisce"])) \
            and (not pa.get("anche_nell_estrazione") or bool(pk.get("anche_nell_estrazione")))
        check(tr("portachiavi usato da iLEAPP dichiarato nel caso: {u}").format(u=tr(fmk.USO.get(pa["uso"], pa["uso"]))), ok,
              fmk.testo_esito(pk))
    sg = a.get("segreti") or {}
    if not sg:
        return
    segreti = sg.get("mai_in_chiaro") or []
    # tabelle del caso: i valori solo in leapp_segreti
    trovati = []
    for (tab,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name <> 'leapp_segreti'"):
        cols = [r[1] for r in con.execute(f'PRAGMA table_info("{tab}")') if (r[2] or "").upper() in ("TEXT", "")]
        for c in cols:
            for v in segreti:
                try:
                    if con.execute(f'SELECT 1 FROM "{tab}" WHERE CAST("{c}" AS TEXT) LIKE ? LIMIT 1', (f"%{v}%",)).fetchone():
                        trovati.append(f"{tab}.{c}")
                except fa.sqlite3.Error:
                    pass
    check(tr("valori segreti: mai in chiaro nelle tabelle del caso (solo in leapp_segreti)"), not trovati,
          ", ".join(sorted(set(trovati))) or tr("nessuno"))
    r = con.execute("SELECT id, data FROM artifacts WHERE cat='leapp' AND sub=?", (sg["artefatto"],)).fetchone()
    if not r:
        check(tr("valori segreti: artefatto «{a}» presente").format(a=sg["artefatto"]), False, tr("non trovato"))
        return
    import forense_gui as G
    v = G.art_view(case, {"id": r[0]})
    check(tr("valori segreti: nascosti nell'interfaccia (dettagli di «{a}»)").format(a=sg["artefatto"]),
          sg["valore"] not in json.dumps(v, ensure_ascii=False) and sg["visibile"] in v["html"] and bool(v.get("segreti")),
          tr("campi nascosti: {c}").format(c=", ".join(v.get("segreti") or [])))
    n0 = sum(1 for x in log if x.get("event") == "segreto_mostrato")
    try:
        val = fmk.segreto(case, con, r[0], (v.get("segreti") or ["-"])[0], mostra_da="collaudo")
    except ValueError as e:
        val = f"errore: {e}"
    log2 = case.log_path.read_text(encoding="utf-8").splitlines()
    n1 = sum(1 for x in log2 if '"event": "segreto_mostrato"' in x)
    check(tr("valori segreti: «Mostra» rivela il valore e lo registra nel registro (senza il valore)"),
          val == sg["valore"] and n1 == n0 + 1 and not any(sg["valore"] in x for x in log2), "")
    # report portatile: senza la scelta i valori non ci sono, con la scelta sì
    import forense_portatile as fpo

    def report_ha(opts):
        out = fpo.export_portable(case, dict(opts, contenuto="scelti"), lambda d: None)
        root = Path(out["path"])
        testo = ""
        for f in root.rglob("*"):
            if f.is_file() and f.suffix.lower() in (".js", ".html", ".txt", ".csv", ".json", ".md"):
                testo += f.read_text(encoding="utf-8", errors="replace")
        return [x for x in segreti if x in testo]
    senza = report_ha({})
    con_scelta = report_ha({"segreti": True})
    check(tr("valori segreti: assenti dal report portatile, presenti solo con la scelta esplicita"),
          not senza and sg["valore"] in con_scelta,
          tr("senza scelta: {a}; con la scelta: {b} valori").format(a=", ".join(senza) or tr("nessuno"), b=len(con_scelta)))
    # strumenti dell'agente: gli artefatti arrivano con il segnaposto
    try:
        tools = fa.make_tools(case)
    except Exception:
        tools = {}
    txt = ""
    for nome, fn in (tools.items() if isinstance(tools, dict) else []):
        if nome in ("query_artifacts",):
            try:
                txt += str(fn(category="leapp", contains="", limit=300))
            except Exception as e:
                txt += f"errore: {e}"
    # (3.0) l'agente arriva agli elementi nuovi: voli, artefatto dalla riga citata nei riferimenti, preferiti
    if tools:
        r0 = con.execute("SELECT id, title FROM artifacts ORDER BY id LIMIT 1").fetchone()
        for nome in ("flights", "location_points", "query_database", "deleted_records", "list_bookmarks", "read_artifact"):
            check(tr("agente: strumento {n} disponibile").format(n=nome), nome in tools, interno=True)
        if r0 and "read_artifact" in tools:
            check(tr("agente: artefatto letto dal numero di riga"), (r0[1] or "") in tools["read_artifact"](r0[0]), interno=True)
    check(tr("valori segreti: non dati all'agente IA (strumento degli artefatti)"),
          bool(txt) and sg["visibile"] in txt and not any(x in txt for x in segreti),
          tr("righe lette dall'agente: {n}").format(n=txt.count("\n")))


def _conteggio(c):
    return ", ".join(f"{k} {v}" for k, v in sorted(c.items())) or "-"


def controlli_allegati(con, a, check):
    """(2.20) Allegati delle chat: come è stato trovato il file (percorso, hash), quelli con la sola miniatura del
    database e quelli assenti; SHA-256 dei file uguale a quello registrato dall'app."""
    from collections import Counter
    for app, want in (a.get("allegati_esito") or {}).items():
        got = Counter()
        for inode, path, metodo, th in con.execute(
                "SELECT a.inode, a.path, a.metodo, a.thumb IS NOT NULL FROM chat_attachments a JOIN chat_messages m "
                "ON m.id = a.msg WHERE m.app=? AND a.lat IS NULL", (app,)):
            got[(metodo or "percorso") if inode not in (None, "") else "rapporto" if str(path or "").startswith("leapp:")
                else "miniatura" if th else "assente"] += 1
        check(tr("allegati {app}: trovati (per percorso, per hash), con la sola miniatura, assenti").format(app=app),
              dict(got) == want, tr("attesi {a}; ottenuti {b}").format(a=_conteggio(want), b=_conteggio(got)))
    for app, n in (a.get("allegati_hash_verificati") or {}).items():
        got = con.execute("SELECT COUNT(*) FROM chat_attachments a JOIN chat_messages m ON m.id = a.msg WHERE m.app=? AND "
                          "a.verifica='uguale'", (app,)).fetchone()[0]
        bad = con.execute("SELECT COUNT(*) FROM chat_attachments a JOIN chat_messages m ON m.id = a.msg WHERE m.app=? AND "
                          "a.verifica='diverso'", (app,)).fetchone()[0]
        check(tr("allegati {app}: SHA-256 del file uguale a quello registrato dall'app").format(app=app), got == n and not bad,
              tr("uguali {g}, diversi {b} (attesi {n} uguali)").format(g=got, b=bad, n=n))


def controlli_file_citati(case, con, a, check):
    """(2.20) File citati dagli artefatti di iLEAPP/ALEAPP (es. «File Path» di Google Photos): trovati per percorso
    (tabella dei percorsi del telefono), per nome e dimensione, assenti."""
    from collections import Counter
    import forense_percorsi as fp
    cols = ("id", "cat", "ts", "title", "detail", "user", "src_path", "part", "inode", "data")
    for sub, want in (a.get("file_citati") or {}).items():
        got = Counter()
        try:
            with fp.Indice(case) as ix:
                for row in con.execute("SELECT " + ", ".join(cols) + " FROM artifacts WHERE cat='leapp' AND sub=?", (sub,)):
                    for x in fp.file_citati(case, dict(zip(cols, row)), idx=ix)["file"]:
                        if x["ruolo"] == "file":
                            got[x["metodo"] if x["stato"] == "trovato" else x["stato"]] += 1
        except Exception as e:
            got["errore: " + f"{type(e).__name__}: {e}"] += 1
        check(tr("file citati da «{sub}»: trovati per percorso, per nome e dimensione, assenti").format(sub=sub),
              dict(got) == want, tr("attesi {a}; ottenuti {b}").format(a=_conteggio(want), b=_conteggio(got)))
    for sub, want in (a.get("file_citati_livelli") or {}).items():
        got = Counter({"certo": 0, "probabile": 0, "assente": 0, "uniti": 0})
        try:
            with fp.Indice(case) as ix:
                for row in con.execute("SELECT " + ", ".join(cols) + " FROM artifacts WHERE cat='leapp' AND sub=?", (sub,)):
                    for x in fp.file_citati(case, dict(zip(cols, row)), idx=ix)["file"]:
                        if x["ruolo"] == "file":
                            got[x["livello"]] += 1
                            got["uniti"] += len(x["campi"]) > 1
        except Exception as e:
            got["errore: " + f"{type(e).__name__}: {e}"] += 1
        check(tr("file citati da «{sub}»: un solo file per riga, campi uniti, esito certo/probabile/assente").format(sub=sub),
              dict(got) == want, tr("attesi {a}; ottenuti {b}").format(a=_conteggio(want), b=_conteggio(got)), interno=True)


def controlli_righe_citate(case, a, check):
    """(2.20) Righe costruite nello stile di iLEAPP valutate sull'estrazione finta della prova: cartella + nome = percorso
    completo, un solo file citato per file diverso, esito certo/probabile/assente, candidati, copie, collegamento
    «cartella»; stessa risposta nella tabella (miniatura una volta sola) e nel report portatile."""
    import forense_percorsi as fp
    import forense_gui as G
    import forense_portatile as P
    mobile = fa.is_mobile(case)
    for i, rg in enumerate(a.get("righe_citate") or []):
        riga = {"id": -1 - i, "cat": "leapp", "title": rg["nome"], "src_path": None, "part": None, "inode": None,
                "user": None, "data": {"leapp": "iLEAPP", "artefatto": "collaudo", "campi": rg["campi"]}}
        diff = []
        try:
            with fp.Indice(case) as ix:
                fs = [x for x in fp.file_citati(case, dict(riga), idx=ix)["file"] if x["ruolo"] == "file"]
                rapido = [x for x in fp.file_citati(case, dict(riga), veloce=True, idx=ix)["file"] if x["ruolo"] == "file"]
            if len(fs) != len(rg["atteso"]):
                diff.append(tr("{n} file citati invece di {m}").format(n=len(fs), m=len(rg["atteso"])))
            for x, w in zip(fs, rg["atteso"]):
                if x["livello"] != w["livello"]:
                    diff.append(tr("esito {g} invece di {w}").format(g=x["livello"], w=w["livello"]))
                if w.get("metodo") and x.get("metodo") != w["metodo"]:
                    diff.append(tr("metodo {g} invece di {w}").format(g=x.get("metodo"), w=w["metodo"]))
                if w.get("verifica") and x.get("verifica") != w["verifica"]:
                    diff.append(tr("verifica dell'hash {g} invece di {w}").format(g=x.get("verifica"), w=w["verifica"]))
                if w.get("campi") and x.get("campi") != w["campi"]:
                    diff.append(tr("campi {g} invece di {w}").format(g=", ".join(x.get("campi") or []), w=", ".join(w["campi"])))
                if w.get("finisce") and not str(x.get("path") or "").endswith(w["finisce"]):
                    diff.append(tr("file {g}").format(g=x.get("path")))
                if "copie" in w and (x.get("copie") or 0) != w["copie"] or w.get("copie") and len(x.get("copie_elenco") or []) != w["copie"]:
                    diff.append(tr("copie {g} invece di {w}").format(g=x.get("copie") or 0, w=w["copie"]))
                if w.get("candidati") and (x.get("n_candidati") != w["candidati"] or len(x.get("candidati") or []) != w["candidati"]):
                    diff.append(tr("candidati {g} invece di {w}").format(g=x.get("n_candidati"), w=w["candidati"]))
                if w.get("cartella_finisce") and not any(str(d.get("path") or "").endswith(w["cartella_finisce"])
                                                         for d in x.get("cartelle") or []):
                    diff.append(tr("collegamento «cartella» mancante"))
                lab = fp.etichetta_disco(x, mobile)
                if tr(fp.LIVELLI[x["livello"]]) not in lab:
                    diff.append(tr("esito non scritto nel testo: {t}").format(t=lab))
            if [x["livello"] for x in rapido] != [x["livello"] for x in fs]:
                diff.append(tr("la ricerca veloce (tabella) dà un esito diverso"))
            tab = [dict(riga, data=json.dumps(riga["data"]))]
            G.cited_rows(case, tab)
            if (tab[0].get("cited") or {}).get("n", 0) != len(rg["atteso"]):
                diff.append(tr("tabella: {n} file citati").format(n=(tab[0].get("cited") or {}).get("n", 0)))
            prow = [["leapp", None, rg["nome"], "", None, None, None, None, None, None, None, json.dumps(riga["data"])]]
            with tempfile.TemporaryDirectory() as td:
                P.art_cited(case, Path(td), prow)
            pc = [c for c in prow[0][11] or [] if c[15] == "file"]
            if [c[8] for c in pc] != [w["livello"] for w in rg["atteso"]]:
                diff.append(tr("report portatile: esiti {g}").format(g=", ".join(c[8] for c in pc)))
        except Exception as e:
            diff.append(f"{type(e).__name__}: {e}")
        check(tr("file citati: {n}").format(n=rg["nome"]), not diff,
              "; ".join(diff) if diff else ", ".join(tr(fp.LIVELLI[w["livello"]]) for w in rg["atteso"]), interno=True)


def controlli_leapp_chat(case, con, lp, check):
    """(2.20) Chat e chiamate ricavate dagli artefatti di iLEAPP/ALEAPP: nessuna riga persa né contata due volte, durate
    uguali a quelle della fonte."""
    import forense_mobile_leapp_chat as fmlc
    lc = case.meta.get("leapp_chat") or {}
    cs = case.meta.get("chiamate") or {}
    if lc.get("chat"):
        n_msg = n_alt = 0
        for (ex,) in con.execute("SELECT m.extra FROM chat_messages m JOIN chat_threads t ON t.id = m.thread WHERE t.origin='leapp'"):
            n_msg += 1
            n_alt += len((json.loads(ex or "{}")).get("altre_fonti") or [])
        want = sum(lc["chat"].values())
        check(tr("chat da {s}: ogni riga degli artefatti è in un solo messaggio").format(s=lp.get("strumento")), n_msg + n_alt == want,
              tr("righe {r}, messaggi {m} + doppioni uniti {d}").format(r=want, m=n_msg, d=n_alt))
    if cs.get("artefatti"):
        calls = [json.loads(d) for (d,) in con.execute("SELECT data FROM artifacts WHERE cat='chiamate'")]
        refs = sum(len(c.get("fonti") or []) for c in calls)
        check(tr("chiamate da {s}: ogni riga delle fonti è in una sola chiamata").format(s=lp.get("strumento")), refs == cs.get("righe"),
              tr("righe {r}, riferimenti {f}, chiamate {n}").format(r=cs.get("righe"), f=refs, n=len(calls)))
        specs = fmlc.carica().get("chiamate") or {}
        bad, tot = [], 0
        for c in calls:
            f = (c.get("fonti") or [None])[0]
            spec = next((v for k, v in specs.items() if k.split("|")[-1] == (f or {}).get("artefatto")), None)
            if not f or not spec or not spec.get("durata") or len(c["fonti"]) != 1:
                continue
            r = con.execute("SELECT data FROM artifacts WHERE id=?", (f["riga"],)).fetchone()
            want = fmlc._durata(fmlc._get(json.loads(r[0]).get("campi") or {}, spec["durata"])) if r else None
            if want is None:
                continue
            tot += 1
            if c.get("durata_s") != want:
                bad.append(f"{c.get('ts')}: {c.get('durata_s')} ≠ {want}")
        if tot:
            check(tr("chiamate: durata uguale a quella della fonte ({n} chiamate)").format(n=tot), not bad, "; ".join(bad[:3]) or "")


def controlli_pulsanti(case, con, check):
    """(2.20) Pulsanti dell'interfaccia con le stesse richieste della pagina (/api/...): Preferiti, Reperto, Fonte e
    «Mostra nel File System» su un file, un artefatto e, nei casi smartphone, un artefatto di iLEAPP/ALEAPP, una chat e una
    chiamata; apertura delle cartelle dell'albero fino al secondo livello; indice dell'albero cancellato a caso aperto."""
    import time
    import forense_gui as G
    H = G.Handler.__new__(G.Handler)
    mobile = fa.is_mobile(case)
    bad_txt = ("undefined", "None", "null", "NaN")

    def call(method, path, b):
        try:
            return (H.post(path, b) if method == "P" else H.get(path, {k: str(v) for k, v in b.items()})), None
        except Exception as e:
            return None, f"{type(e).__name__}: {e}"
    r, err = call("P", "/api/open", {"root": str(case.root), "resume": False})
    if err:
        check(tr("interfaccia: apertura del caso"), False, err, interno=True)
        return

    def tree_ready():
        for _ in range(600):
            t, e = call("G", "/api/tree", {})
            if e or (t or {}).get("state") != "building":
                return t, e
            time.sleep(0.5)
        return None, tr("albero non pronto")
    root, err = tree_ready()
    if err or (root or {}).get("state") != "ready":
        check(tr("interfaccia: albero delle cartelle"), False, err or str(root), interno=True)
        return
    # elementi da provare, come li costruisce la pagina (itemRef / extRef / locRef)
    items = []
    nav = G.nav_db(case)
    try:
        fr = nav.execute("SELECT part, inode, path FROM nav WHERE isdir=0 AND deleted=0 AND inode IS NOT NULL "
                         "ORDER BY path LIMIT 1").fetchone()
    finally:
        nav.close()
    if fr:
        items.append((tr("file"), {"source": "fs", "part": fr[0], "inode": str(fr[1]), "path": fr[2]},
                      {"part": fr[0], "inode": str(fr[1]), "path": fr[2]}, fr[2]))
    cats = ([("leapp", tr("artefatto di iLEAPP/ALEAPP")), ("messaggi", tr("chat")), ("chiamate", tr("chiamata"))] if mobile
            else [(None, tr("artefatto"))])
    for cat, nome in cats:
        res, err = call("G", "/api/results", {"kind": "art", **({"cat": cat} if cat else {})})
        rows = [x for x in (res or {}).get("rows", []) if x.get("src_path") and (mobile or x.get("inode"))]   # con un file d'origine
        if cat == "leapp":              # (2.20) righe dei sysdiagnose: la fonte è fuori dall'estrazione (messaggio chiaro)
            sdr = [x for x in rows if (x.get("data") or {}).get("sysdiagnose")]
            if sdr:
                x = sdr[0]
                _r, err = call("P", "/api/locate_file", {"part": x["part"], "inode": x["inode"] or "", "path": x["src_path"]})
                check(tr("pulsante Fonte: riga di un sysdiagnose (fuori dall'estrazione, detto chiaramente)"),
                      bool(err) and "sysdiagnose" in err and (x["data"]["sysdiagnose"] in err), err or tr("nessun errore"), interno=True)
            rows = [x for x in rows if not (x.get("data") or {}).get("sysdiagnose")]
        if not rows:
            continue
        x = rows[0]
        loc = {"part": x["part"], "inode": x["inode"] or "", "path": x["src_path"]}      # come locRef della pagina
        items.append((nome, {"source": "art", "id": x["id"], "part": x["part"], "inode": x["inode"], "path": x["title"]},
                      loc, x["src_path"]))
    for nome, it, loc, want in items:
        # ⭐ Preferiti
        r, err = call("P", "/api/bm_add", {"cat": tr("collaudo"), "note": "", "item": it})
        last = None
        with open(case.root / "audit_log.jsonl", encoding="utf-8") as fh:
            for line in fh:
                if '"preferiti"' in line:
                    last = line
        refs = (json.loads(last).get("data") or {}).get("riferimenti") if last else None
        ok = not err and (r or {}).get("total", 0) >= 1 and bool(refs) and not any(b in " ".join(refs) for b in bad_txt)
        check(tr("pulsante Preferiti: {n}").format(n=nome), ok, err or "; ".join(refs or [])[:300], interno=True)
        # 📌 Reperto: riferimento scritto dal server, registrato tra i reperti
        rf, err = call("P", "/api/item_ref", it)
        txt = (rf or {}).get("text") or ""
        if not err:
            r, err = call("P", "/api/finding", {"title": tr("collaudo: {n}").format(n=nome), "description": "", "references": txt})
        ok = not err and bool(txt) and not any(b in txt for b in bad_txt) and \
            (not mobile or (tr("percorso nell'estrazione") in txt or tr("database {db}").format(db="").strip() in txt)) and \
            any(f.get("references") == txt for f in (r or {}).get("findings", []))
        check(tr("pulsante Reperto: {n}").format(n=nome), ok, err or txt[:300], interno=True)
        # Fonte / Mostra nel File System
        r, err = call("P", "/api/locate_file", loc)
        got = (r or {}).get("select") or (r or {}).get("dir")
        check(tr("pulsante {b}: {n}").format(b=tr("Mostra nel File System") if it["source"] == "fs" else tr("Fonte"), n=nome),
              not err and got == want, err or tr("atteso {a}, aperto {b}").format(a=want, b=got), interno=True)
    # cartelle dell'albero fino al secondo livello: ogni cartella si apre e mostra quanti elementi dice il numero accanto
    n = 0
    errs = []
    for p in root.get("parts", []):
        lv1, err = call("G", "/api/tree", {"part": p["part"], "path": ""})
        if err:
            errs.append(err)
            continue
        level = [(d, 1) for d in (lv1 or {}).get("dirs", [])]
        while level:
            d, depth = level.pop(0)
            n += 1
            lst, err = call("G", "/api/results", {"kind": "explore", "part": p["part"], "dir": d["path"]})
            if err or (not d.get("virtual") and (lst or {}).get("total") != d.get("nitems")):    # $Unalloc: senza numero
                errs.append(f"{d['path']}: {err or tr('{a} elementi invece di {b}').format(a=(lst or {}).get('total'), b=d.get('nitems'))}")
            if depth < 2 and d.get("ndirs"):
                sub, err = call("G", "/api/tree", {"part": p["part"], "path": d["path"]})
                if err:
                    errs.append(f"{d['path']}: {err}")
                level += [(s, depth + 1) for s in (sub or {}).get("dirs", [])]
    check(tr("albero: cartelle aperte fino al secondo livello ({n})").format(n=n), n > 0 and not errs, "; ".join(errs[:3]), interno=True)
    # indice dell'albero cancellato a caso aperto (es. dopo il cambio del fuso): si ricostruisce, nessun errore
    try:
        G.nav_file(case).unlink()
    except OSError:
        pass
    t, err = tree_ready()
    lst, err2 = call("G", "/api/results", {"kind": "explore", "part": (root.get("parts") or [{}])[0].get("part"), "dir": ""})
    check(tr("albero: indice cancellato a caso aperto, ricostruito"), not err and not err2 and (t or {}).get("state") == "ready",
          err or err2 or "", interno=True)


TRASCRIZIONE_PROVA = "21_smartphone_android_targz"     # (2.20) caso con le registrazioni pubbliche allegate agli MMS
TRASCR_PAROLA = "PAROLA-CHIAVE-COLLAUDO-TRASCRIZIONE"


def controlli_trascrizione(case, check):
    """(2.20) Trascrizione degli audio. I modelli NON sono nei pacchetti (si scaricano con il consenso), quindi i controlli
    che contano non dipendono dal modello: elenco dei modelli, consenso obbligatorio, file non validi rifiutati e il
    percorso del testo con un motore FINTO che restituisce una frase nota (tabella, ricerca nel testo, chat, registro,
    report). Misura (non conta): trascrizione vera delle registrazioni se motore, ffmpeg e un modello sono presenti."""
    import forense_trascrizione as ftr
    import forense_gui as G
    import forense_mobile_gui as fmg
    import re as _re
    ok = len(ftr.MODELLI) == 3 and all(_re.fullmatch(r"[0-9a-f]{64}", m["sha256"]) and m["size"] > 1 << 20 for m in ftr.MODELLI) \
        and ftr.HF_URL.endswith("/" + ftr.HF_COMMIT + "/") and sum(bool(m.get("consigliato")) for m in ftr.MODELLI) == 1
    check(tr("trascrizione: elenco dei modelli con SHA-256, dimensione e indirizzo a versione fissata"), ok,
          ", ".join(f"{m['file']} {m['sha256'][:12]}…" for m in ftr.MODELLI), interno=True)
    try:
        ftr.dettatura(b"", "it")
        det_ok = False
    except ValueError:
        det_ok = True
    check(tr("Dettatura: una registrazione vuota viene rifiutata e non resta alcun file"), det_ok and not list(Path(tempfile.gettempdir()).glob("repertia_dettatura_*")), "", interno=True)
    prima = set(ftr.models_dir().iterdir())
    try:
        ftr.scarica("base", False, lambda p: None)
        rif = False
    except ValueError:
        rif = True
    check(tr("trascrizione: senza il consenso dell'analista il modello non si scarica"),
          rif and set(ftr.models_dir().iterdir()) == prima, tr("nessun file scritto") if rif else tr("download partito"), interno=True)
    tmp = Path(tempfile.mkdtemp())
    try:
        f1 = tmp / "ggml-base-q5_1.bin"
        f1.write_bytes(b"non un modello")
        f2 = tmp / "uguale_dimensione.bin"
        with open(f2, "wb") as fh:                  # stessa dimensione del modello base, contenuto diverso
            fh.truncate(ftr.BY_ID["base"]["size"])
        esiti = []
        for f in (f1, f2):
            try:
                ftr.importa(f, lambda p: None)
                esiti.append(False)
            except ValueError:
                esiti.append(True)
        check(tr("trascrizione: un file che non è un modello dell'elenco viene rifiutato (dimensione o SHA-256 diversi)"),
              all(esiti) and set(ftr.models_dir().iterdir()) == prima, str(esiti), interno=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # misura: trascrizione vera, se possibile (non tocca il caso)
    inst = ftr.installed()
    con = fa.sqlite3.connect(case.db_path)
    try:
        rows = ftr.audio_rows(con, "chat")
        mid = next((k for k in ("small", "base", "turbo") if k in inst), None)
        if ftr.exe() and ftr.ffmpeg() and mid and rows:
            import forense_estesa as fe
            ctx = fe.Ctx(case, con, N_("Trascrizione"))
            testi, t0, errore = [], time.time(), None
            try:
                for k, (part, inode, _d, path) in enumerate(rows):
                    src, wav = ctx.tmp / f"m{k}{Path(path).suffix}", ctx.tmp / f"m{k}.wav"
                    fe.copy_fs_file(case, part, inode, src)
                    dur = ftr._wav(src, wav)
                    lingua, segs = ftr._whisper(Path(inst[mid]["path"]), wav, "auto", ctx.tmp / f"m{k}", 300)
                    testi.append(f"[{lingua}] " + " ".join(x[2] for x in segs))
            except Exception as e:
                # (3.0.6) ffmpeg o whisper-cli che non parte (es. programma di un'altra architettura: OSError) o che
                # fallisce: misura non riuscita, il collaudo continua
                errore = f"{type(e).__name__}: {e}"
            finally:
                ctx.close()
            if errore:
                check(tr("trascrizione vera delle registrazioni pubbliche"), False,
                      tr("non riuscita: ffmpeg o whisper-cli non parte o si ferma ({e})").format(e=errore[:200]), misura=True)
            else:
                check(tr("trascrizione vera delle {n} registrazioni pubbliche (modello {m}, {s} s)").format(
                    n=len(rows), m=inst[mid]["file"], s=round(time.time() - t0, 1)), all(len(x) > 8 for x in testi),
                    " | ".join(testi)[:400], misura=True)
        else:
            check(tr("trascrizione vera delle registrazioni pubbliche"), False,
                  tr("non eseguita: motore, ffmpeg o modello non presenti (il modello si installa con il consenso)"), misura=True)
        # percorso del testo con un motore finto (frase nota, nessun modello)
        n_audio = len(rows)
        vecchi = (ftr.exe, ftr.ffmpeg, ftr.installed, ftr._wav, ftr._whisper, ftr.sha256)
        ftr.exe = ftr.ffmpeg = lambda: "prova"
        ftr.installed = lambda: {"small": {"path": "prova"}}
        ftr._wav = lambda src, dest, timeout=600: 3.0
        ftr._whisper = lambda model, wav, lang, out, timeout: ("it", [[0.0, 1.5, "Prima frase"], [1.5, 3.0, TRASCR_PAROLA]])
        ftr.sha256 = lambda path, progress=None: "0" * 64
        try:
            case.meta["trascrizione_opzioni"] = {"scope": "chat", "modello": "small", "lingua": "auto", "rifai": True}
            res = ftr.run(case, con)
            con.commit()
        finally:
            ftr.exe, ftr.ffmpeg, ftr.installed, ftr._wav, ftr._whisper, ftr.sha256 = vecchi
        nt = con.execute("SELECT COUNT(*) FROM trascrizioni WHERE testo LIKE ?", ("%" + TRASCR_PAROLA + "%",)).fetchone()[0]
        check(tr("trascrizione (motore finto): {n} audio delle chat trascritti e salvati con i segmenti").format(n=n_audio),
              bool(res) and n_audio > 0 and res["con_testo"] == n_audio == nt, json.dumps(res, ensure_ascii=False)[:200], interno=True)
    finally:
        con.close()
    r = G.results(case, {"kind": "doc", "q": TRASCR_PAROLA}, limit=None)
    check(tr("trascrizione: il testo si trova con la ricerca nel testo, come «Trascrizione automatica»"),
          r["total"] == n_audio and all(x.get("kind") == tr(ftr.KIND) for x in r["rows"]), tr("trovati {n}").format(n=r["total"]),
          interno=True)
    con = fa.db_ro(case)
    try:
        ids = [x[0] for x in con.execute("SELECT DISTINCT msg FROM chat_attachments a JOIN trascrizioni t ON t.part = a.part "
                                         "AND t.inode = a.inode")]
        att = fmg._attachments(con, ids)
    finally:
        con.close()
    n_att = sum(1 for v in att.values() for x in v if TRASCR_PAROLA in ((x.get("trascrizione") or {}).get("testo") or ""))
    check(tr("trascrizione: il testo compare sotto l'allegato nella vista chat"), n_att >= n_audio,
          tr("allegati con trascrizione {n}").format(n=n_att), interno=True)
    log = [json.loads(x) for x in open(case.root / "audit_log.jsonl", encoding="utf-8")]
    av = [x for x in log if x.get("event") == "trascrizione_avviata"]
    ok = bool(av) and av[-1]["data"].get("modello_sha256") == ftr.BY_ID["small"]["sha256"] and av[-1]["data"].get("ambito") == "chat"
    case.meta.setdefault("estese", {})["trascrizione"] = res      # come fa l'analisi aggiuntiva
    fa.write_report(case)
    rep = (case.root / "report.md").read_text(encoding="utf-8")
    check(tr("trascrizione: registro del caso (modello e SHA-256, motore, ambito) e sezione nel report"),
          ok and tr("## Trascrizione automatica degli audio") in rep, json.dumps(av[-1]["data"] if av else {})[:200],
          interno=True)


def controlli_esporta_chat(case, con, check):
    """(2.20) «Esporta chat»: HTML e CSV scritti, SHA-256 dei file uguale a quello registrato nel registro a catena."""
    try:
        r = con.execute("SELECT t.id FROM chat_threads t ORDER BY (SELECT COUNT(*) FROM chat_attachments a JOIN chat_messages m "
                        "ON m.id = a.msg WHERE m.thread = t.id) DESC, t.n_msg DESC LIMIT 1").fetchone()
    except fa.sqlite3.Error:
        r = None
    if not r:
        return
    import forense_gui as G
    import forense_mobile_gui as fmg
    out = fmg.export_chat(G, case, {"thread": r[0], "tz": "utc"})
    d = case.root / out["rel"]
    ok = all((d / f["file"]).is_file() and hashlib.sha256((d / f["file"]).read_bytes()).hexdigest() == f["sha256"] for f in out["files"])
    last = None
    with open(case.root / "audit_log.jsonl", encoding="utf-8") as fh:
        for line in fh:
            if '"export_chat"' in line:
                last = json.loads(line)
    logged = {f["file"]: f["sha256"] for f in ((last or {}).get("data") or {}).get("file", [])}
    ok = ok and all(logged.get(f["file"]) == f["sha256"] for f in out["files"])
    check(tr("esporta chat: HTML e CSV scritti, SHA-256 uguale a quello del registro"), ok,
          ", ".join(f"{f['file']} {f['sha256'][:12]}…" for f in out["files"]))
    # (2.20) verifica del registro: un file esportato cambiato dopo l'esportazione viene scoperto (su una copia)
    import forense_registro as frg
    tmp = Path(tempfile.mkdtemp())
    try:
        shutil.copy2(case.log_path, tmp / "audit_log.jsonl")
        dd = tmp / out["rel"]
        shutil.copytree(d, dd)
        f0 = dd / out["files"][0]["file"]
        f0.chmod(0o644)
        f0.write_bytes(f0.read_bytes() + b" ")
        R = frg.verifica(tmp)
        diff = [y["file"] for y in (R.get("esportati") or {}).get("diversi") or []]
        check(tr("verifica del registro: un file esportato modificato viene scoperto"),
              any(y.endswith(out["files"][0]["file"]) for y in diff) and R["integro"], ", ".join(diff))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    if "--lingua" in sys.argv:
        i = sys.argv.index("--lingua")
        lg.imposta(sys.argv[i + 1] if i + 1 < len(sys.argv) else None)
        del sys.argv[i:i + 2]
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    base = Path(sys.argv[1]).expanduser().resolve()
    specs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(base.glob("atteso*.json"))]
    if not specs:
        sys.exit(tr("Nessun file atteso*.json in {base}").format(base=base))
    spec = {"set": " + ".join(x.get("set", "?") for x in specs), "prove": []}
    for x in specs:
        for t in x["prove"]:
            t.setdefault("fonte", x.get("fonte"))
            t.setdefault("indipendente", x.get("indipendente", False))
            spec["prove"].append(t)
    prepare_public(base)
    finder = Finder(base)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(sys.argv[2]).expanduser().resolve() if len(sys.argv) > 2 else \
        Path(os.environ.get("FORENSE_CASI", "~/CasiForensi")).expanduser() / "_collaudo" / stamp
    out.mkdir(parents=True, exist_ok=True)
    amb = fa.ambiente()
    L = [tr("# Collaudo di {APP_NAME} {APP_VERSION}").format(APP_NAME=fa.APP_NAME, APP_VERSION=fa.APP_VERSION), "",
         tr("- Eseguito: {v1} su {v2}").format(v1=fa.now(), v2=amb['strumenti'].get('sistema')),
         tr("- Cartella di collaudo: `{base}` (set «{v1}», {v2} prove)").format(base=base, v1=spec.get('set', '?'), v2=len(spec['prove'])),
         tr("- Impronta del programma: `{impronta_programma}`").format(impronta_programma=amb['impronta_programma']),
         tr("- Lingua dei casi di prova: {v1}").format(v1=lg.LINGUE[lg.lingua()]),
         tr("- Strumenti: ") + "; ".join(f"{k}: {v}" for k, v in amb["strumenti"].items()), ""]
    tot = ok = 0
    tot_i = ok_i = 0
    saltate, misure = [], []
    for t in spec["prove"]:
        print(f"\n=== {t['nome']}: {t.get('descrizione', '')}", flush=True)
        img = finder.find(t)
        if img is None:
            print(tr("  SALTATA: immagine non presente nella cartella di collaudo") + (tr(" (scaricala da {scarica})").format(scarica=t['scarica']) if t.get("scarica") else ""), flush=True)
            saltate.append(t)
            continue
        res, cp = run_test(t, img, out)
        L += [f"## {t['nome']}", "", t.get("descrizione", ""), ""]
        if t.get("fonte"):
            L += [tr("Valori attesi: {fonte}").format(fonte=t['fonte']) + (tr(" — **pubblicati da terzi, indipendenti da RepertIA**") if t.get("indipendente") else ""), ""]
        L += [tr("Immagine: `{name}`").format(name=img.name) + (tr(" (MD5 `{md5_immagine}`, uguale a quello pubblicato)").format(md5_immagine=t['md5_immagine']) if t.get("md5_immagine") else ""), "",
              tr("| Controllo | Esito | Dettaglio |"), "|---|---|---|"]
        for r in res:
            if r["misura"]:
                misure.append((t["nome"], r))
                tag = "  MISURA " + ("✓ " if r["ok"] else "✗ ")
                L.append(f"| {r['controllo']} | {tr('misura: sì') if r['ok'] else tr('misura: no')} | "
                         f"{str(r['dettaglio']).replace('|', '/').replace(chr(10), ' ')[:400]} |")
            else:
                tot += 1
                ok += r["ok"]
                if t.get("indipendente") and not r.get("interno"):
                    tot_i += 1
                    ok_i += r["ok"]
                tag = "  OK     " if r["ok"] else "  ERRORE "
                L.append(f"| {r['controllo']} | {tr('superato') if r['ok'] else '**' + tr('NON SUPERATO') + '**'} | "
                         f"{str(r['dettaglio']).replace('|', '/').replace(chr(10), ' ')[:400]} |")
            print(tag + r["controllo"] + (f" — {r['dettaglio']}" if r["dettaglio"] else ""), flush=True)
        L.append("")
        (out / f"{t['nome']}.log").write_text(cp.stdout + "\n" + cp.stderr, encoding="utf-8")
    head = ["", tr("**Esito: {ok} controlli superati su {tot}").format(ok=ok, tot=tot) + (tr(" — TUTTI SUPERATI**") if ok == tot else
                                                              tr(" — {v1} NON SUPERATI**").format(v1=tot - ok))]
    if tot_i:
        head.append(tr("- Di cui su immagini pubbliche con valori attesi pubblicati da terzi: {ok_i} su {tot_i}").format(ok_i=ok_i, tot_i=tot_i))
    if misure:
        head.append(tr("- Misure (limiti noti, non contano nell'esito): {v1} positive su {v2}; il dettaglio è "
                       "nelle tabelle").format(v1=sum(1 for _n, r in misure if r['ok']), v2=len(misure)))
    if saltate:
        head.append(tr("- Prove saltate perché l'immagine non è nella cartella: ") + ", ".join(
            f"{t['nome']}" + (f" ({t['scarica']})" if t.get("scarica") else "") for t in saltate))
    L[1:1] = head
    rep = out / f"collaudo_{stamp}.md"
    rep.write_text("\n".join(L), encoding="utf-8")
    print(tr("\nEsito: {ok}/{tot} controlli superati").format(ok=ok, tot=tot) + (tr(" ({ok_i}/{tot_i} su immagini pubbliche)").format(ok_i=ok_i, tot_i=tot_i) if tot_i else "")
          + (tr(", {v1} prove saltate").format(v1=len(saltate)) if saltate else "") + tr(". Rapporto: {rep}").format(rep=rep))
    sys.exit(0 if ok == tot else 1)


if __name__ == "__main__":
    main()
