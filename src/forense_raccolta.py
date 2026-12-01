#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - raccolta di file in un archivio (3.0.7).

Esporta i file scelti in UN archivio zip con dentro un manifest che conserva quello che la copia in una cartella
perde: percorso originale, offset della partizione, inode, stato (cancellato o no), dimensione, le quattro date come le
riporta il file system (UTC) e lo SHA-256 calcolato mentre il file viene letto. Serve soprattutto nel triage di un
dispositivo collegato, dove dopo può non esserci più niente da rileggere; vale anche per le copie forensi.

Formato (aperto, verificabile con qualunque programma per gli zip):
  file/partizione_<offset>/<percorso>      i file, col loro percorso
  manifest.csv, manifest.json             una riga per file; il JSON ha anche i dati della raccolta
  LEGGIMI.txt                             che cosa c'è e che cosa non c'è
Accanto all'archivio: <nome>.zip.sha256.txt con l'impronta dell'archivio intero.

Le date scritte nelle voci dello zip (modifica nell'intestazione, modifica/accesso/creazione nel campo NTFS) sono una
comodità per chi lo apre con un altro programma: quelle che fanno fede sono nel manifest.

Che cosa NON è: non è una copia forense (niente spazio non allocato, niente file non scelti); di un file cancellato
c'è il contenuto solo se era ancora leggibile. I flussi alternativi NTFS dei file scelti entrano come voci a sé.

`manifest_di` riconosce un archivio fatto così: lo usa la sorgente logica per ridare ai file percorso, stato e date
originali (inode e SHA-256 della raccolta nella scheda Metadati).
"""
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import struct
import zipfile
from pathlib import Path

from forense_lingua import tr

FORMATO = "RepertIA-raccolta-1"
FILE_DI_SERVIZIO = ("manifest.csv", "manifest.json", "LEGGIMI.txt")     # descrivono la raccolta, non sono file del reperto
COLONNE = ["percorso_originale", "partizione_offset", "inode", "cancellato", "byte", "modificato_utc", "accesso_utc",
           "modifica_metadati_utc", "creato_utc", "sha256", "voce_archivio", "esito"]


def _data(s):
    """'2026-11-23T10:08:41' (UTC) -> datetime, None se assente o non valida."""
    try:
        d = dt.datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")
        return d if d.year >= 1601 else None
    except (ValueError, TypeError):
        return None


def epoca(s):
    """'2026-11-23T10:08:41' (UTC) -> secondi dall'epoca Unix, None se assente."""
    d = _data(s)
    return (d - dt.datetime(1970, 1, 1)).total_seconds() if d else None


def _filetime(d):
    return int((d - dt.datetime(1601, 1, 1)).total_seconds()) * 10_000_000


def _extra(m, a, c):
    """Campi aggiuntivi dello zip: NTFS (0x000a: modifica, accesso, creazione in FILETIME, UTC) e ora Unix (0x5455)."""
    out = b""
    if m:
        ft = [_filetime(x or m) for x in (m, a, c)]
        out += struct.pack("<HHIHH3Q", 0x000A, 32, 0, 1, 24, *ft)
        t = int((m - dt.datetime(1970, 1, 1)).total_seconds())
        if 0 <= t < 2 ** 31:
            out += struct.pack("<HHBi", 0x5455, 5, 1, t)
    return out


def scrivi(dest, voci, leggi, dati, progress=None, sicuro=None, a_fine_lettura=None):
    """Scrive l'archivio `dest`.
    voci: lista di dizionari con percorso, part, inode, cancellato, size, mtime, atime, ctime, crtime (date UTC ISO o None).
    leggi(voce): generatore dei blocchi del contenuto. dati: dizionario della raccolta (caso, sorgente, operatore…).
    sicuro(segmento): nome ammesso nei percorsi dell'archivio. a_fine_lettura(): dati da aggiungere al riepilogo quando
    tutti i file sono stati letti (stato del dispositivo ricontrollato). Restituisce il riepilogo (anche in manifest.json)."""
    sicuro = sicuro or (lambda s: s)
    righe, usati = [], set()
    tmp = Path(str(dest) + ".parziale")
    # avanzamento sui byte (un file grande non lascia ferma la barra): lettura 0-60%, rilettura 60-90%, impronta 90-100%
    attesi = sum(int(v["size"]) for v in voci if v.get("size")) or 1
    stato = {"letti": 0, "pct": -1}

    def avanza(testo, fatti, totale, da, a):
        pct = min(a, da + int((a - da) * fatti / max(1, totale)))
        if progress and (pct != stato["pct"] or fatti == 0):
            stato["pct"] = pct
            progress(testo.replace("{p}", str(pct)))
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=3, allowZip64=True) as zf:
        for n, v in enumerate(voci, 1):
            testo_voce = f"{n} di {len(voci)} " + "({p}%): " + str(v["percorso"])
            stato["pct"] = -1
            avanza(testo_voce, stato["letti"], attesi, 0, 60)
            segs = [sicuro(s) for s in str(v["percorso"]).strip("/").split("/") if s]
            nome = "/".join(["file", f"partizione_{v['part']}" if int(v["part"]) >= 0 else "disco", *segs])
            if nome.lower() in usati:
                p = Path(nome)
                nome = str(p.with_name(f"{p.stem}__inode_{str(v['inode']).replace('-', '_')}{p.suffix}")).replace("\\", "/")
            usati.add(nome.lower())
            m, a, c = _data(v.get("mtime")), _data(v.get("atime")), _data(v.get("crtime"))
            zi = zipfile.ZipInfo(nome, date_time=(m.timetuple()[:6] if m and m.year >= 1980 else (1980, 1, 1, 0, 0, 0)))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.extra = _extra(m, a, c)
            zi.external_attr = 0o444 << 16
            h, size, esito = hashlib.sha256(), 0, "ok"
            try:
                with zf.open(zi, "w", force_zip64=True) as fo:
                    for b in leggi(v):
                        fo.write(b)
                        h.update(b)
                        size += len(b)
                        stato["letti"] += len(b)
                        avanza(testo_voce, stato["letti"], attesi, 0, 60)
            except Exception as e:                    # un file che non si legge non ferma la raccolta: resta scritto
                esito = tr("errore di lettura: {e}").format(e=f"{type(e).__name__}: {e}")
            if esito == "ok" and v.get("size") is not None and int(v["size"]) != size:
                esito = tr("letti {a} byte, il file system ne dichiara {b}").format(a=size, b=v["size"])
            righe.append({"percorso_originale": v["percorso"], "partizione_offset": v["part"], "inode": v["inode"],
                          "cancellato": bool(v.get("cancellato")), "byte": size, "modificato_utc": v.get("mtime") or "",
                          "accesso_utc": v.get("atime") or "", "modifica_metadati_utc": v.get("ctime") or "",
                          "creato_utc": v.get("crtime") or "", "sha256": h.hexdigest(), "voce_archivio": nome, "esito": esito})
        buf = io.StringIO(newline="")
        wr = csv.writer(buf, delimiter=";")
        wr.writerow(COLONNE)
        for r in righe:
            wr.writerow([("si" if r[k] else "no") if k == "cancellato" else r[k] for k in COLONNE])
        riep = {"formato": FORMATO, **dati, **(a_fine_lettura() if a_fine_lettura else {}),
                "file": len(righe), "byte": sum(r["byte"] for r in righe),
                "con_avvisi": sum(1 for r in righe if r["esito"] != "ok")}
        ora = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)

        def testo(nome, dati_):                 # anche questi con l'istante UTC, non con la sola data DOS
            zi = zipfile.ZipInfo(nome, date_time=ora.timetuple()[:6])
            zi.compress_type, zi.extra, zi.external_attr = zipfile.ZIP_DEFLATED, _extra(ora, ora, ora), 0o444 << 16
            zf.writestr(zi, dati_)
        testo("manifest.csv", ("﻿" + buf.getvalue()).encode("utf-8"))
        testo("manifest.json", json.dumps({"raccolta": riep, "file": righe}, ensure_ascii=False, indent=1).encode("utf-8"))
        testo("LEGGIMI.txt", ("\r\n".join(leggimi(riep)) + "\r\n").encode("utf-8"))
    # rilettura: ogni file dell'archivio deve dare l'impronta calcolata mentre lo si leggeva dalla sorgente
    diversi = []
    scritti, riletti = sum(r["byte"] for r in righe) or 1, 0
    t_ril = tr("Rilettura dell'archivio e confronto delle impronte ({p}%)")
    stato["pct"] = -1
    with zipfile.ZipFile(tmp) as zf:
        for r in righe:
            h = hashlib.sha256()
            with zf.open(r["voce_archivio"]) as fi:
                while b := fi.read(1 << 20):
                    h.update(b)
                    riletti += len(b)
                    avanza(t_ril, riletti, scritti, 60, 90)
            if h.hexdigest() != r["sha256"]:
                diversi.append(r["voce_archivio"])
    if diversi:
        tmp.unlink()
        raise ValueError(tr("Archivio non scritto correttamente: {n} file riletti con un'impronta diversa.").format(n=len(diversi)))
    os.replace(tmp, dest)
    h = hashlib.sha256()
    t_imp = tr("Impronta SHA-256 dell'archivio ({p}%)")
    grande, fatti = os.path.getsize(dest) or 1, 0
    stato["pct"] = -1
    with open(dest, "rb") as f:
        while b := f.read(8 << 20):
            h.update(b)
            fatti += len(b)
            avanza(t_imp, fatti, grande, 90, 100)
    riep["sha256_archivio"] = h.hexdigest()
    Path(str(dest) + ".sha256.txt").write_text(f"{h.hexdigest()}  {Path(dest).name}\n", encoding="utf-8")
    os.chmod(dest, 0o444)
    return riep


def leggimi(r):
    s = r.get("sorgente") or {}
    out = [tr("Raccolta di file fatta con RepertIA {v}").format(v=r.get("versione", "")), "",
           tr("Caso: {c}").format(c=r.get("caso", "")), tr("Data della raccolta (UTC): {d}").format(d=r.get("data_utc", "")),
           tr("Operatore: {o}").format(o=r.get("operatore") or tr("non indicato")),
           tr("Sorgente: {s}").format(s=s.get("descrizione", ""))]
    if s.get("dispositivo"):
        out += [tr("LETTURA DIRETTA DI UN DISPOSITIVO COLLEGATO, senza copia forense."),
                tr("Dispositivo: {m}, n. di serie {n}, collegamento {b}, {s} byte").format(
                    m=s.get("modello") or "?", n=s.get("seriale") or "?", b=s.get("bus") or "?", s=s.get("size") or "?"),
                tr("Write blocker, DICHIARATO DALL'OPERATORE: {w}").format(
                    w={"si": tr("sì"), "no": tr("no")}.get(r.get("write_blocker_dichiarato"), tr("non dichiarato"))
                    if "write_blocker_dichiarato" in r else r.get("write_blocker") or tr("non dichiarato"))]
        v = lambda x: tr("sì") if x is True else tr("no") if x is False else tr("non rilevabile")
        ril = r.get("sola_lettura_rilevata")
        if ril:
            out += [tr("Sola lettura, RILEVATA DAL SISTEMA ({f}): alla preparazione del caso {a}; all'inizio della raccolta {b}; "
                       "alla fine {c}").format(f=ril.get("fonte") or "?", a=v(ril.get("alla_preparazione")), b=v(ril.get("all_inizio")),
                                               c=v(ril.get("alla_fine")))]
            if ril.get("volumi_montati"):
                out.append(tr("Volumi del dispositivo montati dal sistema durante la raccolta: {m}").format(m="; ".join(
                    f"{m_['volume']} ({tr('scrittura') if m_['scrittura'] else tr('sola lettura')})" for m_ in ril["volumi_montati"])))
        else:
            out.append(tr("Sola lettura, RILEVATA DAL SISTEMA: {v}").format(v=v(bool(s.get("sola_lettura")))))
        out += [tr("ATTENZIONE: {a}").format(a=a) for a in r.get("avvisi_dispositivo") or []]
        out.append(tr("Sono due dati distinti: il primo è una dichiarazione di chi ha fatto la raccolta, il secondo è quello che "
                      "riportava il sistema operativo. Un write blocker hardware può non risultare al sistema, e un disco che "
                      "il sistema vede in sola lettura non dice quale blocco c'è."))
    out += ["", tr("File: {n} ({b} byte); con avvisi: {a}").format(n=r["file"], b=r["byte"], a=r["con_avvisi"]), "",
            tr("- file/: i file, col percorso che avevano nella sorgente (partizione_<offset in settori>)."),
            tr("- manifest.csv e manifest.json: per ogni file percorso originale, offset della partizione, inode, se era "
               "cancellato, dimensione, date di modifica, accesso, modifica dei metadati e creazione (UTC, come le riporta il "
               "file system) e SHA-256 calcolato durante la lettura dalla sorgente."), "",
            tr("Le date che fanno fede sono quelle del manifest: quelle delle voci dell'archivio sono una comodità."),
            tr("Non è una copia forense: non contiene lo spazio non allocato né i file non scelti; di un file cancellato c'è "
               "il contenuto solo se era ancora leggibile. I flussi alternativi NTFS dei file scelti sono voci a sé "
               "(nome del file, due punti, nome del flusso)."),
            tr("L'impronta dell'archivio intero è nel file .sha256.txt accanto e nel registro del caso.")]
    return out


def manifest_di(percorso_zip):
    """Se lo zip è una raccolta di RepertIA: {voce_archivio: riga del manifest} e i dati della raccolta; altrimenti None."""
    try:
        with zipfile.ZipFile(percorso_zip) as zf:
            if "manifest.json" not in zf.namelist():
                return None
            m = json.loads(zf.read("manifest.json").decode("utf-8"))
    except (OSError, ValueError, zipfile.BadZipFile, KeyError):
        return None
    if not isinstance(m, dict) or not isinstance(m.get("raccolta"), dict) or m["raccolta"].get("formato") != FORMATO:
        return None
    righe = [r for r in (m.get("file") or []) if isinstance(r, dict) and isinstance(r.get("voce_archivio"), str)]
    racc = _pulita(m["raccolta"])
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ?", str(racc.get("data_utc") or "")):
        racc["data_utc"] = ""                 # una data, non un testo qualsiasi
    return {"raccolta": racc, "file": {r["voce_archivio"]: r for r in righe}}


def _pulita(v, liv=0):
    """Il riepilogo di una raccolta riaperta viene da un archivio che può aver scritto chiunque: testi su una riga sola
    e corti, niente strutture profonde o enormi (finiscono nel caso, nel report e nelle istruzioni dell'agente)."""
    if isinstance(v, str):
        return " ".join(v.split())[:300]
    if isinstance(v, (bool, int, float)) or v is None:
        return v
    if liv >= 4:
        return None
    if isinstance(v, dict):
        return {_pulita(str(k))[:60]: _pulita(x, liv + 1) for k, x in list(v.items())[:40]}
    if isinstance(v, list):
        return [_pulita(x, liv + 1) for x in v[:40]]
    return None
