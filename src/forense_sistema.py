#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""(3.0.8) Sistema operativo installato sulle memorie di massa: tipo, versione e data di installazione.

Dopo l'elenco dei file e la timeline, per ogni partizione leggibile che contiene un sistema si legge che cosa è, in che
versione e, dove il dato esiste, quando è stato installato, sempre con la fonte da cui viene:
- Windows: alveare SOFTWARE, chiave Microsoft\\Windows NT\\CurrentVersion (nome, versione, build, edizione,
  InstallDate); alveare SYSTEM, chiavi Setup\\Source OS (...), che conservano le versioni da cui il sistema è stato
  aggiornato. Dopo un aggiornamento di versione InstallDate è la data dell'aggiornamento, non della prima
  installazione: quando ci sono versioni precedenti lo si dice e si riporta la più vecchia.
- macOS: SystemVersion.plist (nome, versione, build); la data è un indizio: creazione di
  /private/var/db/.AppleSetupDone, che macOS scrive alla fine della prima configurazione (sta sul volume Dati).
- Linux: os-release (nome e versione); la data è un indizio: creazione di /etc/machine-id, di /var/log/installer o
  di /root/anaconda-ks.cfg, la più vecchia che si trova.
Le date sono UTC. Dove il dato non c'è resta «non rilevabile». Il risultato va in p["os_info"] di ogni partizione del
caso e nel registro (evento `sistema_operativo`); p["os"], la descrizione breve, non cambia."""
import datetime as dt
import plistlib
import re

import forense_agent as fa
from forense_lingua import tr

EVENTO = "sistema_operativo"
HIVE_MAX = 600 << 20


def _iso_unix(n):
    try:
        n = int(n)
        if n <= 0:
            return None
        return (dt.datetime(1970, 1, 1) + dt.timedelta(seconds=n)).isoformat(timespec="seconds")
    except (ValueError, OverflowError, TypeError):
        return None


def _hive(case, off, ino, nome):
    """(file aperto, chiave radice, percorso temporaneo) dell'alveare letto dalla copia."""
    import forense_estesa as fe
    tmp = case.root / f"tmp_sistema_{nome}.hive"
    tmp.write_bytes(fa.icat_read(case, off, ino, HIVE_MAX))
    hv, root = fe.open_hive(tmp)
    return hv, root, tmp


def _chiudi(hv, tmp):
    try:
        hv.close()
    except Exception:
        pass
    try:
        tmp.unlink()
    except OSError:
        pass


def _windows(case, off, con):
    import forense_estesa as fe
    ino = fa.lookup(con, off, "windows/system32/config/software")
    if not ino:
        return None
    info = {"tipo": "Windows", "fonte": "software"}
    hv, root, tmp = _hive(case, off, ino, "software")
    try:
        cv = fe.rk(root, "Microsoft\\Windows NT\\CurrentVersion")
        s = lambda n: (fe.sz(fe.rv(cv, n)) or "").strip()           # noqa: E731
        # Windows XP ha in CurrentBuild un testo («Obsolete data - do not use»): il numero è in CurrentBuildNumber
        prod, build = s("ProductName"), next((x for x in (s("CurrentBuild"), s("CurrentBuildNumber")) if x.isdigit()), "")
        try:                                    # Windows 11 si dichiara ancora «Windows 10» nel registro
            if build and int(build) >= 22000 and "Windows 10" in prod:
                prod = prod.replace("Windows 10", "Windows 11")
        except ValueError:
            pass
        ubr = fe.rv(cv, "UBR")
        info.update({"nome": prod or "Windows",
                     "versione": " ".join(x for x in (s("DisplayVersion") or s("ReleaseId") or s("CurrentVersion"), s("CSDVersion")) if x),
                     "build": (build + (f".{ubr}" if isinstance(ubr, int) else "")) if build else "",
                     "edizione": s("EditionID")})
        d = fe.rv(cv, "InstallDate")
        info["installato"] = _iso_unix(d) if isinstance(d, int) else None
        if info["installato"]:
            info["installato_fonte"] = "installdate"
    finally:
        _chiudi(hv, tmp)
    # versioni da cui il sistema è stato aggiornato (Windows 10 e 11)
    ino = fa.lookup(con, off, "windows/system32/config/system")
    prec = []
    if ino:
        try:
            hv, root, tmp = _hive(case, off, ino, "system")
            try:
                for k in fe.subkeys(fe.rk(root, "Setup")):
                    nome = str(getattr(k, "name", "") or "")
                    if not nome.startswith("Source OS"):
                        continue
                    d = fe.rv(k, "InstallDate")
                    b = (fe.sz(fe.rv(k, "CurrentBuild")) or fe.sz(fe.rv(k, "CurrentBuildNumber")) or "").strip()
                    prec.append({"nome": (fe.sz(fe.rv(k, "ProductName")) or "").strip() or "Windows", "build": b,
                                 "versione": (fe.sz(fe.rv(k, "DisplayVersion")) or fe.sz(fe.rv(k, "ReleaseId")) or "").strip(),
                                 "installato": _iso_unix(d) if isinstance(d, int) else None})
            finally:
                _chiudi(hv, tmp)
        except Exception as e:                  # il SYSTEM non si legge: restano i dati del SOFTWARE
            case.log("sistema_operativo_errore", f"SYSTEM: {type(e).__name__}: {e}"[:300])
    prec = sorted((x for x in prec if x["installato"]), key=lambda x: x["installato"])
    if prec:
        info["precedenti"] = prec
        info["prima_installazione"] = prec[0]["installato"]
        info["nota"] = "aggiornato"
    return info


def _nascita(con, off, percorsi):
    """(data, percorso) della creazione più vecchia fra i percorsi dati, dalla timeline del file system; (None, None)."""
    meglio = (None, None)
    for p in percorsi:
        r = con.execute("SELECT MIN(ts) FROM events WHERE part=? AND kind='B' AND origin IN ('tsk', 'apfs') AND lower(path)=?",
                        (off, "/" + p.lower())).fetchone()
        if r and r[0] and not str(r[0]).startswith(("1970", "1601", "0000")) and (meglio[0] is None or r[0] < meglio[0]):
            meglio = (str(r[0])[:19], "/" + p)
    return meglio


def _macos(case, off, con):
    ino = fa.lookup(con, off, "system/library/coreservices/systemversion.plist")
    info = None
    if ino:
        info = {"tipo": "macOS", "nome": "macOS", "fonte": "systemversion"}
        try:
            d = plistlib.loads(fa.icat_read(case, off, ino, 1 << 20))
            info.update({"nome": d.get("ProductName") or "macOS", "versione": d.get("ProductVersion") or "",
                         "build": d.get("ProductBuildVersion") or ""})
        except Exception:
            pass
    quando, dove = _nascita(con, off, ("private/var/db/.AppleSetupDone",))
    if quando:
        info = info or {"tipo": "macOS", "volume_dati": True, "fonte": "dati_mac"}
        info.update({"installato": quando, "indizio": True, "installato_fonte": "setupdone", "installato_percorso": dove})
    return info


def _linux(case, off, con):
    ino = next((i for i in (fa.lookup(con, off, p) for p in ("usr/lib/os-release", "etc/os-release")) if i), None)
    if not ino:
        return None
    txt = fa.dec(fa.icat_read(case, off, ino, 65536))
    v = lambda k: (re.search(r'^%s="?([^"\n]*)' % k, txt, re.M) or [None, ""])[1].strip()        # noqa: E731
    info = {"tipo": "Linux", "nome": v("NAME") or v("PRETTY_NAME") or "Linux", "versione": v("VERSION") or v("VERSION_ID"),
            "build": v("BUILD_ID"), "fonte": "os-release"}
    quando, dove = _nascita(con, off, ("etc/machine-id", "var/log/installer", "root/anaconda-ks.cfg"))
    if quando:
        info.update({"installato": quando, "indizio": True, "installato_fonte": "nascita", "installato_percorso": dove})
    return info


def os_info(case, off, con):
    """Dati del sistema installato nella partizione `off`, o None se non c'è un sistema riconosciuto."""
    for f in (_windows, _macos, _linux):
        r = f(case, off, con)
        if r:
            return {k: v for k, v in r.items() if v not in ("", None)}
    return None


def rileva(case, partizioni, con):
    """Per ogni partizione leggibile scrive p["os_info"] (se c'è un sistema) e annota nel registro ciò che ha trovato.
    Rende il numero di sistemi trovati. Un errore su una partizione non ferma le altre."""
    trovati = []
    for p in partizioni:
        if p.get("mobile"):                     # estrazioni e cartelle: il sistema lo descrivono le loro analisi
            continue
        try:
            r = os_info(case, p["offset"], con)
        except Exception as e:
            case.log("sistema_operativo_errore", f"{p.get('offset')}: {type(e).__name__}: {e}"[:300])
            r = None
        if r:
            p["os_info"] = r
            trovati.append({"partizione": p["offset"], **r})
        else:
            p.pop("os_info", None)
    if trovati:
        case.log(EVENTO, trovati)
    return len(trovati)


def completa(case):
    """Casi preparati prima della 3.0.8: all'apertura, una volta sola, si leggono i dati del sistema dalle partizioni che
    ne hanno uno (serve la copia raggiungibile). Rende True se ha scritto qualcosa nel caso."""
    import sqlite3
    from pathlib import Path
    m = case.meta
    parti = [p for p in m.get("partitions", []) if p.get("readable") and not p.get("mobile")]
    if m.get("os_info_cercato") or not any(p.get("os") for p in parti) or fa.is_mobile(case):
        return False
    if not (m.get("dispositivo") or Path(str(m.get("image") or "")).exists()):
        return False                            # copia scollegata: si riprova alla prossima apertura
    con = sqlite3.connect(case.db_path)
    try:
        rileva(case, parti, con)
    finally:
        con.close()
    m["os_info_cercato"] = True
    case.save()
    return True


def testi(i):
    """I dati del sistema con le frasi composte nella lingua corrente (nome del volume Dati, fonte della data, nota):
    nel caso restano le sigle, così un caso si legge in ogni lingua."""
    o = dict(i)
    if i.get("volume_dati"):
        o["nome"] = tr("macOS (volume Dati)")
    p = i.get("installato_percorso") or "?"
    o["installato_fonte"] = {"installdate": tr("registro di Windows, valore InstallDate"),
                             "setupdone": tr("creazione di {p}, scritto alla fine della prima configurazione").format(p=p),
                             "nascita": tr("creazione di {p}").format(p=p)}.get(i.get("installato_fonte"), i.get("installato_fonte"))
    if i.get("nota") == "aggiornato":
        o["nota"] = tr("Il sistema è stato aggiornato da versioni precedenti: InstallDate è la data dell'ultimo aggiornamento di "
                       "versione; la prima installazione registrata è quella della versione più vecchia (registro SYSTEM, Setup, "
                       "Source OS).")
    return {k: v for k, v in o.items() if v not in ("", None)}


def riga(i, utc=True):
    """Una riga di testo per report e riepilogo: «Windows 7 Ultimate, versione 6.1 Service Pack 1, build 7601; installato
    il … UTC (fonte)»."""
    i = testi(i)
    nome = " ".join(x for x in (i.get("nome"),) if x)
    pezzi = [nome]
    if i.get("versione"):
        pezzi.append(tr("versione {v}").format(v=i["versione"]))
    if i.get("build"):
        pezzi.append(tr("build {v}").format(v=i["build"]))
    if i.get("edizione"):
        pezzi.append(tr("edizione {v}").format(v=i["edizione"]))
    testa = ", ".join(pezzi)
    if i.get("installato"):
        q = i["installato"].replace("T", " ") + " UTC"
        data = (tr("installazione, come indizio: {q} ({f})") if i.get("indizio") else tr("installato il {q} ({f})")).format(
            q=q, f=i.get("installato_fonte") or "?")
    else:
        data = tr("data di installazione non rilevabile")
    out = f"{testa}; {data}"
    if i.get("prima_installazione"):
        out += "; " + tr("prima installazione registrata: {q} UTC").format(q=i["prima_installazione"].replace("T", " "))
    return out
