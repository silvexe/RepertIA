#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - interfaccia, albero del file system.

(3.0.4) Codice spostato da forense_gui.py senza modifiche, per avere file più corti. Si carica tramite
forense_gui, che ne riesporta i nomi: gli altri moduli continuano a usare «G.<nome>». I nomi che possono
cambiare durante l'esecuzione si leggono ogni volta dal modulo di origine («G.<nome>»).
"""
import json
import re
import sqlite3
import threading
from forense_lingua import tr
import forense_agent as fa
import forense_lingua as lg

import forense_gui as G
from forense_gui import (
    PAGE, cf_apply, cf_order, cf_values, is_dir_type, yes)

# ------------------------------------------------- albero del file system

NAV_LOCK = threading.Lock()
NAV_STATE = {}
EV_RE = re.compile(r"\| inode (\S+) \| (-?\d+) B$")
NAV_COLS = ("id", "part", "parent", "name", "path", "isdir", "deleted", "type", "inode", "fid",
            "size", "mtime", "atime", "ctime", "crtime", "ndirs", "nitems")


# ------------------------------------------------- (3.0.7) triage: albero letto su richiesta
# Nel triage la preparazione fa solo le partizioni (meta «elenco_rinviato»): l'albero e la sezione File System leggono
# dal disco UNA cartella alla volta, quando la si apre, e la scrivono nell'indice di navigazione e nell'elenco dei file
# del caso, così anteprima, metadati, esportazione e preferiti lavorano come sempre. L'elenco completo, quando si fa,
# riparte da zero e l'indice si ricostruisce.
LAZY_LOCK = threading.Lock()
LEGGI_LOCK = threading.Lock()      # una lettura di cartella dal disco alla volta, senza fermare chi usa solo il database
LAZY_MAX = 20000
_LAZY_HR = {}
LAZY_SCHEMA = """
CREATE TABLE IF NOT EXISTS info(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS nav(id INTEGER PRIMARY KEY, part INTEGER, parent TEXT, name TEXT,
    path TEXT, isdir INTEGER, deleted INTEGER, type TEXT, inode TEXT, fid INTEGER,
    size INTEGER, mtime TEXT, atime TEXT, ctime TEXT, crtime TEXT,
    ndirs INTEGER DEFAULT 0, nitems INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS nav_parent ON nav(part, parent, isdir);
CREATE INDEX IF NOT EXISTS nav_path ON nav(part, path);
CREATE INDEX IF NOT EXISTS nav_inode ON nav(part, inode);
CREATE TABLE IF NOT EXISTS cnt(part INTEGER, parent TEXT, n INTEGER, nd INTEGER);
CREATE INDEX IF NOT EXISTS cnt_i ON cnt(part, parent);
CREATE TABLE IF NOT EXISTS letta(part INTEGER, path TEXT, quando TEXT, PRIMARY KEY(part, path));
"""


def lazy(case):
    return bool(case.meta.get("elenco_rinviato"))


def leggi_cartella(case, part, path, inode=None):
    """Voci di UNA cartella lette adesso dal file system con pytsk3 (sola lettura): nome, tipo, cancellato, inode,
    dimensione e date in UTC. Solleva ValueError con un testo per l'analista se la cartella non si legge.
    Con `inode` (numero del record della cartella, noto dalla cartella madre già letta) la cartella si apre
    direttamente: per percorso Sleuth Kit riapre ogni cartella del cammino, e sotto cartelle grandi costa secondi."""
    import time
    import forense_estesa  # noqa: F401  (va caricato prima di forense_mft: si importano a vicenda)
    from forense_mft import HeadReader
    if case.meta.get("dispositivo"):
        import forense_dispositivi as fdi
        st = fdi.stato(case.meta)
        if not st["leggibile"]:
            raise ValueError(st["messaggio"])
    if fa.is_mobile(case) and case.meta.get("volume_montato"):
        import forense_mobile as fmob          # (3.0.7) triage di un volume montato: la cartella si legge dal sistema
        return fmob.cartella_montata(case, part, path, LAZY_MAX)
    if fa.ap.is_apfs_part(part) or fa.is_mobile(case):
        raise ValueError(tr("Qui le cartelle si leggono solo dopo l'elenco completo dei file (menu «Analisi aggiuntive»)."))
    k = str(case.root)
    hr = _LAZY_HR.get(k)
    if hr is None:                  # resta lo stesso finché il caso è lo stesso: riaprirlo costa (vedi lazy_dir)
        _LAZY_HR.clear()
        hr = _LAZY_HR[k] = HeadReader(case)
    fs = hr._fs(part) if hr.ok else None
    if fs is None:
        _LAZY_HR.pop(k, None)
        raise ValueError(tr("Il file system di questa partizione non si apre per la lettura diretta delle cartelle."))
    pt = hr.pytsk3
    # Triage di un DISCO (non di una copia forense), NTFS: la cartella si legge dal suo indice dei nomi, senza Sleuth
    # Kit (vedi forense_mft.ntfs_cartella). Vale solo per questa prima fase: l'elenco completo, le copie forensi
    # (E01, dd…) e la lettura del contenuto dei file restano di Sleuth Kit. Se non riesce, o se il record della
    # cartella non è noto, resta la lettura con Sleuth Kit qui sotto.
    if case.meta.get("dispositivo") and hr.is_ntfs(part) and (inode is not None or not path.strip("/")):
        try:
            from forense_mft import ntfs_cartella
            return ntfs_cartella(fs, 5 if inode is None else int(inode), LAZY_MAX)
        except Exception:
            pass
    d = None
    if inode is not None:
        try:
            d = fs.open_dir(inode=int(inode))
        except Exception:
            d = None
    if d is None:
        try:
            d = fs.open_dir(path="/" + path.strip("/"))
        except Exception as e:
            _LAZY_HR.pop(k, None)       # disco staccato e ricollegato: al prossimo tentativo il file system si riapre
            raise ValueError(tr("Cartella non leggibile: {e}").format(e=str(e)[:160]))
    iso = lambda s: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(s)) if s else None      # noqa: E731
    voci = []
    for e in d:
        try:
            nome = e.info.name.name.decode("utf-8", "replace")
            if nome in (".", "..") or nome == "$OrphanFiles":
                continue
            m = e.info.meta
            canc = bool(int(e.info.name.flags) & int(pt.TSK_FS_NAME_FLAG_UNALLOC))
            # di un nome cancellato il record può essere stato riassegnato: il tipo è quello scritto nel nome
            cart = (int(m.type) == int(pt.TSK_FS_META_TYPE_DIR)) if m is not None and not canc else \
                int(e.info.name.type) == int(pt.TSK_FS_NAME_TYPE_DIR)
            voci.append({"nome": nome, "cartella": bool(cart), "cancellato": canc, "inode": str(m.addr) if m is not None else "",
                         "size": int(m.size) if m is not None and not cart else None,
                         "m": iso(m.mtime) if m is not None else None, "a": iso(m.atime) if m is not None else None,
                         "c": iso(m.ctime) if m is not None else None, "b": iso(m.crtime) if m is not None else None})
        except Exception:
            continue
        if len(voci) >= LAZY_MAX:
            break
    return voci


LAZY_TEMPI = None                  # per le misure (lavoro/prove): una lista qui raccoglie i tempi di ogni cartella letta

# (3.0.7) Le righe delle cartelle aperte entrano nell'elenco dei file del caso (caso.sqlite) A GRUPPI, con la scrittura
# ordinaria (quella che aspetta il disco): una scrittura per ogni cartella costava secondi a clic su un disco occupato,
# e togliere l'attesa del disco avrebbe messo a rischio il database del caso se manca la corrente. Le righe aspettano
# qui al più LAZY_ATTESA secondi; il numero di riga è già assegnato, così l'indice di navigazione lo conosce subito.
# Se il programma si ferma prima della scrittura, alla riapertura lazy_controlla se ne accorge e fa rileggere le cartelle.
LAZY_CODA = {}                     # cartella del caso -> {"righe": [(rowid, part, inode, deleted, type, path)], "prossimo": n, "timer": Timer}
LAZY_ATTESA = 1.5
LAZY_GRUPPO = 20000
LAZY_VISTI = set()


def _lazy_scarica_bloccato(case):
    """Scrive in caso.sqlite le righe in coda. Va chiamata con LAZY_LOCK già preso."""
    c = LAZY_CODA.pop(str(case.root), None)
    if not c:
        return 0
    if c.get("timer"):
        c["timer"].cancel()
    if not c["righe"]:
        return 0
    src = sqlite3.connect(case.db_path, timeout=60)
    try:
        src.executemany("INSERT OR REPLACE INTO files(rowid, part, inode, deleted, type, path) VALUES (?,?,?,?,?,?)", c["righe"])
        src.commit()
    finally:
        src.close()
    return len(c["righe"])


def lazy_scarica(case):
    """Scrive subito le righe in coda (prima di un'analisi che legge l'elenco dei file, alla chiusura del programma)."""
    with LAZY_LOCK:
        return _lazy_scarica_bloccato(case)


def lazy_scarica_tutti():
    for k in list(LAZY_CODA):
        try:
            lazy_scarica(fa.Case(k))
        except Exception:
            pass


def _lazy_accoda(case, righe_f):
    """Assegna i numeri di riga e mette in coda (LAZY_LOCK già preso). Restituisce il primo numero assegnato."""
    k = str(case.root)
    c = LAZY_CODA.get(k)
    if c is None:
        src = sqlite3.connect(case.db_path, timeout=30)
        try:
            primo = (src.execute("SELECT IFNULL(MAX(rowid), 0) FROM files").fetchone()[0] or 0) + 1
        finally:
            src.close()
        c = LAZY_CODA[k] = {"righe": [], "prossimo": primo, "timer": None}
    primo = c["prossimo"]
    c["righe"] += [(primo + i,) + r for i, r in enumerate(righe_f)]
    c["prossimo"] = primo + len(righe_f)
    if len(c["righe"]) >= LAZY_GRUPPO:
        _lazy_scarica_bloccato(case)
    elif c["timer"] is None:
        c["timer"] = threading.Timer(LAZY_ATTESA, lambda: lazy_scarica(case))
        c["timer"].daemon = True
        c["timer"].start()
    return primo


def lazy_controlla(case):
    """Una volta per caso e per avvio: se l'indice di navigazione nomina righe che nell'elenco dei file non ci sono (il
    programma si è fermato prima di scriverle), le cartelle lette su richiesta si dimenticano e si rileggono quando si
    aprono. Non tocca i casi con l'indice dei nomi o con l'elenco completo. LAZY_LOCK già preso."""
    k = str(case.root)
    if k in LAZY_VISTI:
        return
    LAZY_VISTI.add(k)
    if not lazy(case) or case.meta.get("indice_nomi") or k in LAZY_CODA or not nav_file(case).exists():
        return
    try:
        db = sqlite3.connect(nav_file(case), timeout=30)
        try:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nav'").fetchone():
                return
            mx = db.execute("SELECT MAX(fid) FROM nav").fetchone()[0]
            if mx is None:
                return
            src = sqlite3.connect(case.db_path, timeout=30)
            try:
                if (src.execute("SELECT IFNULL(MAX(rowid), 0) FROM files").fetchone()[0] or 0) >= mx:
                    return
                src.execute("DELETE FROM files")
                src.commit()
            finally:
                src.close()
            for tab in ("nav", "cnt", "letta"):
                db.execute(f"DELETE FROM {tab}")
            db.commit()
            case.log("cartelle_da_rileggere", {"motivo": "righe dell'elenco dei file non scritte prima dell'arresto"})
        finally:
            db.close()
    except sqlite3.Error:
        pass


import atexit                      # noqa: E402
atexit.register(lazy_scarica_tutti)


def lazy_apri(case):
    lazy_controlla(case)
    db = sqlite3.connect(nav_file(case), timeout=30)
    db.execute("PRAGMA synchronous=OFF")      # indice di comodo, ricostruibile: non serve aspettare il disco a ogni cartella
    # le tabelle si creano una volta sola: scriverle a ogni apertura costava una scrittura su disco per ogni clic
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='letta'").fetchone():
        db.executescript(LAZY_SCHEMA)
        db.execute("INSERT OR REPLACE INTO info VALUES ('stamp', 'su richiesta')")
        db.commit()
    return db


def lazy_dir(case, part, path):
    """Legge la cartella dal disco (una volta sola) e la aggiunge all'indice di navigazione e all'elenco dei file."""
    path = (path or "").strip("/")

    def gia_letta():
        with LAZY_LOCK:
            db = lazy_apri(case)
            try:
                return bool(db.execute("SELECT 1 FROM letta WHERE part=? AND path=?", (part, path)).fetchone())
            finally:
                db.close()
    if gia_letta():
        return
    # La cartella si legge dal disco FUORI dal blocco del database: una cartella enorme (decine di migliaia di voci)
    # può richiedere molti secondi, e intanto l'albero delle cartelle già lette e l'indice dei nomi devono proseguire.
    with LEGGI_LOCK:
        if gia_letta():
            return
        ino = None
        if path:                        # il record della cartella, se la madre è già stata letta
            with LAZY_LOCK:
                db = lazy_apri(case)
                try:
                    r = db.execute("SELECT inode FROM nav WHERE part=? AND path=? AND isdir=1 AND deleted=0", (part, path)).fetchone()
                finally:
                    db.close()
            try:
                ino = int(str(r[0]).split("-")[0]) if r and r[0] else None
            except ValueError:
                ino = None
        import time
        t0 = time.time()
        voci = leggi_cartella(case, part, path, ino)
        t1 = time.time()
        with LAZY_LOCK:
            t2 = time.time()
            db = lazy_apri(case)
            try:
                if db.execute("SELECT 1 FROM letta WHERE part=? AND path=?", (part, path)).fetchone():
                    return                  # nel frattempo l'indice dei nomi ha coperto tutto il volume
                con_inode = [v for v in voci if v["inode"]]
                primo = _lazy_accoda(case, [(part, v["inode"], 1 if v["cancellato"] else 0, "d/d" if v["cartella"] else "r/r",
                                             (path + "/" if path else "") + v["nome"]) for v in con_inode]) if con_inode else 0
                righe, k = [], 0
                for v in voci:
                    p = (path + "/" if path else "") + v["nome"]
                    tipo = "d/d" if v["cartella"] else "r/r"
                    fid = None
                    if v["inode"]:
                        fid, k = primo + k, k + 1
                    # di una cartella non ancora aperta non si sa che cosa contiene: freccia sì, numero no
                    righe.append((part, path, v["nome"], p, 1 if v["cartella"] else 0, 1 if v["cancellato"] else 0, tipo, v["inode"], fid,
                                  v["size"], v["m"], v["a"], v["c"], v["b"], 1 if v["cartella"] and not v["cancellato"] else 0, None))
                t3 = time.time()
                db.executemany("INSERT INTO nav(part, parent, name, path, isdir, deleted, type, inode, fid, size, mtime, atime, ctime, crtime, "
                               "ndirs, nitems) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", righe)
                nd = sum(1 for v in voci if v["cartella"])
                db.execute("DELETE FROM cnt WHERE part=? AND parent=?", (part, path))
                db.execute("INSERT INTO cnt VALUES (?,?,?,?)", (part, path, len(voci), nd))
                db.execute("UPDATE nav SET nitems=?, ndirs=? WHERE part=? AND path=? AND isdir=1", (len(voci), nd, part, path))
                db.execute("INSERT OR REPLACE INTO letta VALUES (?,?,?)", (part, path, fa.now()))
                db.commit()
                t4 = time.time()
            finally:
                db.close()
        # (3.0.8) volume montato: se la cartella è stata letta da amministratore lo si scrive qui, sessione per sessione
        # (nel caso «amministratore» è quello della creazione)
        dati = {"part": part, "percorso": path or "/", "voci": len(voci)}
        if case.meta.get("volume_montato"):
            import forense_dispositivi as fdi
            dati["amministratore"] = bool(fdi.amministratore())
        case.log("cartella_letta", dati)
        if LAZY_TEMPI is not None:      # lettura dal disco, attesa del blocco, elenco dei file, indice, registro
            LAZY_TEMPI.append((round(t1 - t0, 3), round(t2 - t1, 3), round(t3 - t2, 3), round(t4 - t3, 3), round(time.time() - t4, 3), len(voci)))


def indice_nomi_ntfs(case, part, progress=None, ferma=None):
    """(3.0.7) Triage: nomi, percorsi, dimensioni e date di TUTTI i file di un volume NTFS letti dalla MFT in una sola
    passata, senza attraversare le cartelle: in un paio di minuti l'albero e la ricerca per nome coprono tutto il
    volume, cancellati compresi. Non è l'elenco completo: niente timeline, niente flussi alternativi, e su un volume in
    uso la MFT può cambiare durante la lettura. Sostituisce nell'indice e nell'elenco del caso le cartelle già aperte.
    La lettura della MFT gira in un PROCESSO separato (forense_mft.indice_nomi_file) e qui restano solo istruzioni SQL
    intere: così l'interprete dell'interfaccia resta libero e le cartelle si aprono anche mentre l'indice lavora.
    Restituisce {file, cartelle, cancellati, senza_cartella, secondi, mft_byte}."""
    import os
    import subprocess
    import sys
    import time
    t0 = time.time()
    mftf = case.root / "navigazione.sqlite.mft"       # righe lette dalla MFT (processo separato)
    tmp = case.root / "navigazione.sqlite.nomi"       # indice di navigazione nuovo, poi scambiato con quello in uso
    PEZZO, intervalli, scarti = 20000, [], []
    COL = "part, parent, name, path, isdir, deleted, type, inode, fid, size, mtime, atime, ctime, crtime"

    def avanza(quota):                # quota 0..1 di tutto il lavoro (lettura 65%, elenco 10%, indice 25%)
        if progress:
            progress(int(quota * 1000), 1000)

    def interrotto():
        if ferma and ferma():
            raise ValueError(tr("Indice dei nomi interrotto."))

    def pulisci():
        for f in (mftf, tmp):
            try:
                if f.exists():
                    f.unlink()
            except OSError:
                pass

    def togli_nuove():
        if not intervalli:
            return
        with LAZY_LOCK:
            src = sqlite3.connect(case.db_path, timeout=60)
            try:
                for a, b in intervalli:
                    src.execute("DELETE FROM files WHERE rowid BETWEEN ? AND ?", (a, b))
                src.commit()
            finally:
                src.close()
    pulisci()
    try:
        # (1) lettura della MFT e percorsi: processo separato
        env = dict(os.environ, FORENSE_DA_GUI="1", PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
        extra = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if G.IS_WIN else {"start_new_session": True}
        proc = subprocess.Popen([sys.executable, "-u", str(G.HERE / "forense_mft.py"), "indice-nomi", str(case.root), str(part), str(mftf)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env, **extra)
        ultima, errore = "", None
        try:
            for raw in proc.stdout:
                riga = fa.dec(raw).strip()
                if riga.startswith("@@AV "):
                    try:
                        a, b = riga.split()[1:3]
                        avanza(0.65 * int(a) / max(int(b), 1))
                    except ValueError:
                        pass
                elif riga.startswith("@@ERR "):
                    errore = riga[6:]
                elif riga:
                    ultima = riga
                if ferma and ferma():
                    proc.terminate()
                    break
        finally:
            rc = proc.wait()
        interrotto()
        if rc or not mftf.exists():
            raise ValueError(errore or tr("La MFT di questo volume non si legge.") + (" (" + ultima[:200] + ")" if ultima else ""))
        # (2) le righe nuove entrano nell'elenco dei file a pezzi (un'istruzione SQL per pezzo, blocco tenuto solo per quella)
        src = sqlite3.connect(case.db_path, timeout=60)
        try:
            src.execute("PRAGMA cache_size=-262144")      # 256 MB: l'indice di `files` cresce in ordine sparso
            src.execute("ATTACH DATABASE ? AS t", (str(mftf),))
            st = json.loads(src.execute("SELECT v FROM t.st").fetchone()[0])
            tot = src.execute("SELECT COUNT(*) FROM t.n WHERE nf=0").fetchone()[0]    # k va da 0 a tot-1
            for a in range(0, tot, PEZZO):
                interrotto()
                n = min(PEZZO, tot - a)
                with LAZY_LOCK:
                    _lazy_scarica_bloccato(case)        # le righe delle cartelle aperte intanto: i numeri devono risultare
                    prima = src.execute("SELECT IFNULL(MAX(rowid), 0) FROM files").fetchone()[0] or 0
                    src.execute("INSERT INTO files SELECT part, inode, deleted, type, path FROM t.n WHERE nf=0 AND k BETWEEN ? AND ? ORDER BY k",
                                (a, a + n - 1))
                    if src.execute("SELECT MAX(rowid) FROM files").fetchone()[0] != prima + n:
                        src.rollback()
                        raise ValueError("numerazione delle righe non consecutiva")
                    src.commit()
                intervalli.append((prima + 1, prima + n))
                scarti.append((a, a + n - 1, prima + 1 - a))        # numero della riga in `files` = k + scarto
                avanza(0.65 + 0.10 * (a + n) / max(tot, 1))
        finally:
            src.close()
        # (3) indice di navigazione nuovo in un file a parte, senza blocco
        ist = [s.strip() for s in LAZY_SCHEMA.split(";") if s.strip()]
        db = sqlite3.connect(tmp)
        try:
            db.execute("PRAGMA synchronous=OFF")
            for s in ist:
                if s.startswith("CREATE TABLE"):
                    db.execute(s)
            db.commit()
            db.execute("ATTACH DATABASE ? AS t", (str(mftf),))
            db.execute("PRAGMA cache_size=-262144")
            db.execute("CREATE TABLE t.sc(a INTEGER, b INTEGER, d INTEGER)")
            db.executemany("INSERT INTO t.sc VALUES (?,?,?)", scarti)
            db.commit()
            db.execute(f"INSERT INTO nav({COL}) SELECT " + COL.replace("fid", "CASE WHEN nf=0 THEN k + (SELECT d FROM t.sc WHERE n.k BETWEEN a AND b) END")
                       + " FROM t.n AS n ORDER BY k")
            avanza(0.83)
            interrotto()
            for s in ist:
                if s.startswith("CREATE INDEX") and " ON nav" in s:
                    db.execute(s)
            avanza(0.92)
            interrotto()
            db.execute("INSERT INTO cnt SELECT part, parent, COUNT(*), COUNT(DISTINCT CASE WHEN isdir THEN path END) FROM nav "
                       "WHERE part=? GROUP BY part, parent", (part,))
            for s in ist:
                if s.startswith("CREATE INDEX") and " ON nav" not in s:
                    db.execute(s)
            db.execute("UPDATE nav SET nitems = IFNULL((SELECT n FROM cnt WHERE cnt.part = nav.part AND cnt.parent = nav.path), 0), "
                       "ndirs = IFNULL((SELECT nd FROM cnt WHERE cnt.part = nav.part AND cnt.parent = nav.path), 0) "
                       "WHERE isdir = 1 AND part = ?", (part,))
            db.execute("INSERT OR REPLACE INTO letta SELECT part, path, ? FROM nav WHERE isdir = 1 AND part = ?", (fa.now(), part))
            db.execute("INSERT OR REPLACE INTO letta VALUES (?, '', ?)", (part, fa.now()))
            db.execute("INSERT OR REPLACE INTO info VALUES ('stamp', 'su richiesta')")
            db.commit()
        finally:
            db.close()
        avanza(0.97)
        interrotto()
        # (4) lo scambio: breve
        with LAZY_LOCK:
            vecchio = nav_file(case)
            if vecchio.exists():        # cartelle di altre partizioni già aperte: passano nell'indice nuovo
                db = sqlite3.connect(tmp)
                try:
                    db.execute("ATTACH DATABASE ? AS v", (str(vecchio),))
                    db.execute(f"INSERT INTO nav({COL}, ndirs, nitems) SELECT {COL}, ndirs, nitems FROM v.nav WHERE part<>?", (part,))
                    db.execute("INSERT INTO cnt SELECT * FROM v.cnt WHERE part<>?", (part,))
                    db.execute("INSERT OR REPLACE INTO letta SELECT * FROM v.letta WHERE part<>?", (part,))
                    db.commit()
                except sqlite3.Error:
                    db.rollback()
                finally:
                    db.close()
            _lazy_scarica_bloccato(case)
            src = sqlite3.connect(case.db_path, timeout=60)
            try:                        # via le righe delle cartelle aperte prima e durante: restano solo quelle nuove
                fuori = " AND ".join("rowid NOT BETWEEN %d AND %d" % ab for ab in intervalli) or "1"
                src.execute("DELETE FROM files WHERE part=? AND " + fuori, (part,))
                src.commit()
            finally:
                src.close()
            fatto = False
            for _ in range(40):         # su Windows il file non si sostituisce mentre un'altra richiesta lo sta leggendo
                try:
                    tmp.replace(vecchio)
                    fatto = True
                    break
                except OSError:
                    time.sleep(0.25)
            if not fatto:               # ripiego: si copiano le righe dentro l'indice esistente (più lento)
                db = lazy_apri(case)
                try:
                    db.execute("ATTACH DATABASE ? AS n", (str(tmp),))
                    for tab in ("nav", "cnt", "letta"):
                        db.execute(f"DELETE FROM main.{tab}")
                    db.execute(f"INSERT INTO main.nav({COL}, ndirs, nitems) SELECT {COL}, ndirs, nitems FROM n.nav")
                    db.execute("INSERT INTO main.cnt SELECT * FROM n.cnt")
                    db.execute("INSERT INTO main.letta SELECT * FROM n.letta")
                    db.commit()
                finally:
                    db.close()
        intervalli = []
    except BaseException:
        togli_nuove()
        raise
    finally:
        pulisci()
    avanza(1.0)
    st.update(secondi=round(time.time() - t0, 1))
    return st


def nav_file(case):
    return case.root / "navigazione.sqlite"


def nav_stamp(case):
    con = fa.db_ro(case)
    try:
        return "v2:%d:%d:%d:%d" % (con.execute("SELECT COUNT(*), IFNULL(MAX(rowid),0) FROM files").fetchone()
                                   + con.execute("SELECT COUNT(*), IFNULL(MAX(rowid),0) FROM events WHERE origin='tsk'").fetchone())
    finally:
        con.close()


def ensure_nav(case):
    """Avvia (una volta) la costruzione dell'indice di navigazione; restituisce lo stato."""
    key = str(case.root)
    if lazy(case):                      # (3.0.7) triage: niente indice completo, le cartelle si leggono quando si aprono
        with NAV_LOCK:
            NAV_STATE.pop(key, None)
        with LAZY_LOCK:
            lazy_apri(case).close()
        return {"state": "ready"}
    with NAV_LOCK:
        st = NAV_STATE.get(key)
        if st and (st["state"] == "building" or (st["state"] == "ready" and nav_file(case).exists())):
            return st                   # pronto ma cancellato (es. ricalcolo delle date dopo il cambio del fuso): si rifà
        ok = False
        if nav_file(case).exists():
            try:
                c = sqlite3.connect(nav_file(case).as_uri() + "?mode=ro", uri=True)
                ok = c.execute("SELECT v FROM info WHERE k='stamp'").fetchone()[0] == nav_stamp(case)
                c.close()
            except Exception:
                ok = False
        if ok:
            NAV_STATE[key] = {"state": "ready"}
        else:
            NAV_STATE[key] = {"state": "building", "msg": tr("Preparo l'albero del file system…")}
            threading.Thread(target=build_nav, args=(case,), daemon=True).start()
        return NAV_STATE[key]


def build_nav(case):
    """Ricava dall'elenco dei file (fls) l'albero delle cartelle con dimensioni e date.
    È un indice di comodo, ricostruibile: sta in navigazione.sqlite, accanto a caso.sqlite,
    che resta invariato."""
    key = str(case.root)
    st = NAV_STATE[key]
    tmp = case.root / "navigazione.sqlite.tmp"
    try:
        if tmp.exists():
            tmp.unlink()
        stamp = nav_stamp(case)
        src = fa.db_ro(case)
        out = sqlite3.connect(tmp)
        out.executescript("""
            PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
            CREATE TABLE info(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE ev(part INTEGER, inode TEXT, size INTEGER, kind TEXT, ts TEXT);
            CREATE TABLE f(part INTEGER, parent TEXT, name TEXT, path TEXT, isdir INTEGER,
                           deleted INTEGER, type TEXT, inode TEXT, fid INTEGER);
        """)
        st["msg"] = tr("Albero: leggo date e dimensioni…")
        batch = []
        for ts, kind, msg, part in src.execute(
                "SELECT ts, kind, message, part FROM events WHERE origin='tsk'"):
            m = EV_RE.search(msg or "")
            if m:
                batch.append((part, m.group(1), int(m.group(2)), kind, ts))
            if len(batch) >= 50000:
                out.executemany("INSERT INTO ev VALUES (?,?,?,?,?)", batch)
                batch.clear()
        out.executemany("INSERT INTO ev VALUES (?,?,?,?,?)", batch)
        out.executescript("""
            CREATE TABLE info2 AS SELECT part, inode, MAX(size) size,
                MAX(CASE WHEN kind='M' THEN ts END) m, MAX(CASE WHEN kind='A' THEN ts END) a,
                MAX(CASE WHEN kind='C' THEN ts END) c, MAX(CASE WHEN kind='B' THEN ts END) b
                FROM ev GROUP BY part, inode;
            CREATE INDEX i2 ON info2(part, inode);
            DROP TABLE ev;
        """)
        st["msg"] = tr("Albero: ricostruisco le cartelle…")
        dirs, parents, batch, n = set(), set(), [], 0
        for fid, part, inode, deleted, typ, path in src.execute(
                "SELECT rowid, part, inode, deleted, type, path FROM files"):
            path = (path or "").strip("/")
            if not path:
                continue
            isdir = 1 if is_dir_type(typ) else 0
            parent, _, name = path.rpartition("/")
            batch.append((part, parent, name, path, isdir, deleted, typ, inode, fid))
            if isdir:
                dirs.add((part, path))
            parents.add((part, parent))
            n += 1
            if len(batch) >= 50000:
                out.executemany("INSERT INTO f VALUES (?,?,?,?,?,?,?,?,?)", batch)
                batch.clear()
                st["msg"] = tr("Albero: {n:,} voci…").format(n=n).replace(",", ".")
        src.close()
        # cartelle presenti solo come percorso (es. genitori di file orfani)
        for part, p in list(parents):
            while p and (part, p) not in dirs:
                dirs.add((part, p))
                par, _, name = p.rpartition("/")
                batch.append((part, par, name, p, 1, 0, "d/d", None, None))
                p = par
        out.executemany("INSERT INTO f VALUES (?,?,?,?,?,?,?,?,?)", batch)
        out.executescript("""
            CREATE TABLE nav(id INTEGER PRIMARY KEY, part INTEGER, parent TEXT, name TEXT,
                path TEXT, isdir INTEGER, deleted INTEGER, type TEXT, inode TEXT, fid INTEGER,
                size INTEGER, mtime TEXT, atime TEXT, ctime TEXT, crtime TEXT,
                ndirs INTEGER DEFAULT 0, nitems INTEGER DEFAULT 0);
            INSERT INTO nav(part, parent, name, path, isdir, deleted, type, inode, fid,
                            size, mtime, atime, ctime, crtime)
                SELECT f.part, f.parent, f.name, f.path, f.isdir, f.deleted, f.type, f.inode, f.fid,
                       CASE WHEN f.isdir THEN NULL ELSE i.size END, i.m, i.a, i.c, i.b
                FROM f LEFT JOIN info2 i ON i.part = f.part AND i.inode = f.inode
                ORDER BY f.part, f.parent, f.isdir DESC, f.name COLLATE NOCASE;
            DROP TABLE f; DROP TABLE info2;
            CREATE INDEX nav_parent ON nav(part, parent, isdir);
            CREATE INDEX nav_path ON nav(part, path);
            CREATE INDEX nav_inode ON nav(part, inode);
            CREATE TABLE cnt AS SELECT part, parent, COUNT(*) n,
                COUNT(DISTINCT CASE WHEN isdir THEN path END) nd FROM nav GROUP BY part, parent;
            CREATE INDEX cnt_i ON cnt(part, parent);
            UPDATE nav SET nitems = IFNULL((SELECT n FROM cnt WHERE cnt.part = nav.part
                                                AND cnt.parent = nav.path), 0),
                           ndirs = IFNULL((SELECT nd FROM cnt WHERE cnt.part = nav.part
                                                AND cnt.parent = nav.path), 0)
                WHERE isdir = 1;
        """)
        out.execute("INSERT INTO info VALUES ('stamp', ?)", (stamp,))
        out.commit()
        out.close()
        tmp.replace(nav_file(case))
        st.clear()
        st["state"] = "ready"
    except Exception as e:
        st.clear()
        st.update({"state": "error", "msg": tr("Albero non disponibile: {e}").format(e=e)})
        try:
            tmp.unlink()
        except OSError:
            pass


def nav_attach(con, case):
    """Collega all'archivio del caso l'indice di navigazione (dimensioni e date), se è pronto."""
    try:
        if ensure_nav(case).get("state") != "ready":
            return False
        con.execute("ATTACH DATABASE ? AS nv", (nav_file(case).as_uri() + "?mode=ro",))
        return True
    except sqlite3.Error:
        return False


def nav_db(case):
    st = ensure_nav(case)
    if st["state"] != "ready":
        raise ValueError(st.get("msg") or tr("Albero in preparazione…"))
    return sqlite3.connect(nav_file(case).as_uri() + "?mode=ro", uri=True)


# Sottocartelle di una cartella. «+path»: senza, SQLite sceglie l'indice sul percorso per raggruppare e scorre tutta la
# partizione (misurato: 10 s a cartella su un indice da 2,4 milioni di righe, 0,01 s così). Controllato dal collaudo.
NAV_TREE_SQL = ("SELECT path, name, MIN(deleted), MAX(ndirs), MAX(nitems) FROM nav "
                "WHERE part=? AND parent=? AND isdir=1 GROUP BY +path ORDER BY name COLLATE NOCASE LIMIT 5000")


def nav_tree(case, q):
    """Sottocartelle di una cartella (o le partizioni, se part è vuoto)."""
    if lazy(case):                      # (3.0.7) triage: la cartella chiesta si legge adesso dal disco
        if q.get("part") in (None, ""):
            for p in case.meta.get("partitions", []):
                if p.get("readable"):
                    try:
                        lazy_dir(case, p["offset"], "")
                    except ValueError:
                        pass
        elif (q.get("path") or "").strip("/") != "$Unalloc":
            lazy_dir(case, int(q["part"]), q.get("path") or "")
    st = ensure_nav(case)
    if st["state"] != "ready":
        return {"state": st["state"], "msg": st.get("msg")}
    con = nav_db(case)
    try:
        if q.get("part") in (None, ""):
            out = []
            enc = {int(v["offset"]): v.get("tipo") or "cifrato"
                   for v in case.meta.get("volumi_cifrati") or []}
            for p in case.meta.get("partitions", []):
                if not p.get("readable") and p["offset"] not in enc:
                    continue
                r = (con.execute("SELECT n, nd FROM cnt WHERE part=? AND parent=''",
                                 (p["offset"],)).fetchone() if p.get("readable") else None) or (0, 0)
                out.append({"part": p["offset"], "path": "",
                            "name": (tr("Volume APFS «{v1}»").format(v1=p['apfs'].get('name')) if p.get("apfs")
                                     else tr("Estrazione «{v1}»").format(v1=p.get('desc')) if p.get("mobile")
                                     else tr("Partizione {offset}").format(offset=p['offset'])),
                            "fs": lg.valore(p.get("fs")), "os": p.get("os"), "nitems": r[0], "ndirs": r[1],
                            "enc": enc.get(p["offset"])})
            lay = None
            try:
                lay = fa.layout_volumi(case)
            except Exception:
                lay = None
            if lay:
                lay = {"tipo": lay["tipo"], "unita": lay["unita"], "voci": [
                    dict(v, label=f"vol{v['n']} ({v['desc']}: {v['start']}-{v['end']})") for v in lay["voci"]]}
            return {"state": "ready", "parts": out, "layout": lay}
        rows = con.execute(NAV_TREE_SQL, (int(q["part"]), q.get("path") or "")).fetchall()
    finally:
        con.close()
    dirs = [{"path": p, "name": n, "deleted": d, "ndirs": nd, "nitems": ni} for p, n, d, nd, ni in rows]
    part = int(q["part"])
    if not (q.get("path") or "") and not fa.ap.is_apfs_part(part) and not fa.is_mobile(case):
        # cartella virtuale con lo spazio non allocato del file system (come $Unalloc di Autopsy)
        dirs.append({"path": "$Unalloc", "name": "$Unalloc", "deleted": 0, "ndirs": 0, "nitems": None, "virtual": "ua"})
    return {"state": "ready", "dirs": dirs}


def nav_list(case, q, ids=None, limit=PAGE):
    """Contenuto di una cartella (o dell'intero sottoalbero) per la sezione Esplora."""
    if (q.get("dir") or "").strip("/") == "$Unalloc" and not yes(q.get("sub")):
        return G.ua_list(case, q, ids, limit)
    if lazy(case) and ids is None and not yes(q.get("sub")):       # (3.0.7) triage: contenuto letto adesso dal disco
        lazy_dir(case, int(q.get("part") or 0), q.get("dir") or "")
    con = nav_db(case)
    off = int(q.get("offset", 0))
    w, a = [], []
    try:
        if ids is not None:
            w.append("id IN (SELECT value FROM json_each(?))")
            a.append(json.dumps([int(x) for x in ids if str(x).isdigit()]))
        else:
            part, d = int(q.get("part") or 0), (q.get("dir") or "").strip("/")
            w.append("part = ?"); a.append(part)
            if yes(q.get("sub")):
                if d:
                    w.append("substr(path, 1, ?) = ?"); a += [len(d) + 1, d + "/"]
            else:
                w.append("parent = ?"); a.append(d)
            text = (q.get("q") or "").strip()
            if text:
                w.append("name LIKE ? ESCAPE '\\'"); a.append(fa.like(text))
            if yes(q.get("deleted")):
                w.append("deleted >= 1")
            cf_apply(q, {"name": ("path" if yes(q.get("sub")) else "name", "t"), "size": ("size", "n"),
                         "mtime": ("mtime", "d"), "crtime": ("crtime", "d"), "atime": ("atime", "d"),
                         "ctime": ("ctime", "d")},
                     w, a)
        kn = known_attach(case, con)
        if kn and yes(q.get("noti")):
            w.append("NOT EXISTS (SELECT 1 FROM k.known WHERE k.known.part = nav.part AND k.known.inode = nav.inode "
                     "AND k.known.kind = 'noti')")
        if q.get("cfv"):
            cf_values(con, q, "nav", w, a)
        cond = " WHERE " + " AND ".join(w)
        order = ("path COLLATE NOCASE, deleted" if yes(q.get("sub")) and ids is None
                 else "isdir DESC, name COLLATE NOCASE, deleted")
        if ids is None:
            order = cf_order(q, order, "" if yes(q.get("sub")) else "isdir DESC, ")
        total = con.execute(f"SELECT COUNT(*) FROM nav{cond}", a).fetchone()[0]
        lim = f" LIMIT {int(limit)} OFFSET {off}" if limit else ""
        kcol = (", (SELECT k.known.kind || ':' || k.known.list FROM k.known WHERE k.known.part = nav.part "
                "AND k.known.inode = nav.inode LIMIT 1)") if kn else ", NULL"
        rows = con.execute(f"SELECT {', '.join(NAV_COLS)}{kcol} FROM nav{cond} "
                           f"ORDER BY {order}{lim}", a).fetchall()
    finally:
        con.close()
    return {"kind": "explore", "total": total, "offset": off, "page": PAGE,
            "rows": [dict(zip(NAV_COLS + ("known",), r)) for r in rows]}


def known_attach(case, con):
    """Collega i risultati del confronto con le liste di hash (tabella known del caso)."""
    if not case.meta.get("liste_hash"):
        return False
    try:
        con.execute("ATTACH DATABASE ? AS k", (case.db_path.as_uri() + "?mode=ro",))
        return bool(con.execute("SELECT name FROM k.sqlite_master WHERE name='known'").fetchone())
    except sqlite3.Error:
        return False


def clean_fs_path(p):
    p = (p or "").strip().strip("`'\"")
    p = re.sub(r" \((deleted|deleted-realloc|\$FILE_NAME)\)$", "", p)
    return p.replace("\\", "/").strip("/")


def _sysdiag_di(case, path):
    """(2.20) Sysdiagnose registrato da cui viene il percorso (nome dell'archivio o della sua cartella in testa), o None."""
    p = str(path or "").replace("\\", "/").lstrip("/")
    for v in (case.meta.get("sysdiagnose") or []) if fa.is_mobile(case) else []:
        if p and (p.startswith(v.get("nome") or "\0") or (v.get("cartella") and p.startswith(v["cartella"] + "/"))):
            return v
    return None


def nav_locate(case, b):
    """Dove si trova un file nell'albero: per offset+inode, per percorso, o per id di Esplora."""
    con = nav_db(case)
    try:
        r = None
        if b.get("inode") not in (None, ""):
            r = con.execute("SELECT part, path, isdir, deleted FROM nav WHERE part=? AND inode=? "
                            "ORDER BY deleted, length(path) LIMIT 1",
                            (int(b.get("part") or 0), str(b["inode"]))).fetchone()
        if not r and b.get("path"):
            p = clean_fs_path(b["path"])
            parts = [int(b["part"])] if b.get("part") not in (None, "") else None
            sql = "SELECT part, path, isdir, deleted FROM nav WHERE path = ?"
            r = con.execute(sql + (" AND part = ?" if parts else "") + " LIMIT 1",
                            [p] + (parts or [])).fetchone()
            if not r and p:
                r = con.execute("SELECT part, path, isdir, deleted FROM nav WHERE path LIKE ? "
                                "ESCAPE '\\' ORDER BY length(path) LIMIT 1",
                                ("%" + p.replace("\\", "\\\\").replace("%", "\\%")
                                 .replace("_", "\\_"),)).fetchone()
    finally:
        con.close()
    if not r:
        sd = _sysdiag_di(case, b.get("path"))
        if sd:                              # (2.20) fonte dentro un sysdiagnose acquisito a parte: non è nell'albero
            raise ValueError(tr("La fonte è dentro il sysdiagnose «{n}», acquisito a parte e non copiato nel caso: non è "
                                "nell'albero dell'estrazione. Il file letto da iLEAPP è nel suo rapporto ({r}).").format(
                n=sd.get("nome"), r=(sd.get("ileapp") or {}).get("rapporto") or "leapp/"))
        raise ValueError(tr("File non trovato nell'albero del file system."))
    part, path, isdir, deleted = r
    parent = path.rpartition("/")[0]
    index = 0
    if not isdir:   # posizione nella cartella, per aprire la pagina giusta
        con = nav_db(case)
        try:
            for i, (p, dl) in enumerate(con.execute(
                    "SELECT path, deleted FROM nav WHERE part=? AND parent=? "
                    "ORDER BY isdir DESC, name COLLATE NOCASE, deleted", (part, parent))):
                if p == path and dl == deleted:
                    index = i
                    break
        finally:
            con.close()
    return {"part": part, "path": path, "isdir": isdir, "deleted": deleted, "index": index,
            "dir": path if isdir else parent, "select": None if isdir else path}
