#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - lettura diretta di dischi e pendrive collegati (3.0.7).

Oltre alle copie forensi, un caso di tipo «memorie di massa» può avere come sorgente un dispositivo fisico collegato
al computer (\\\\.\\PhysicalDriveN su Windows, /dev/rdiskN su macOS, /dev/sdX su Linux): serve per guardare subito che
cosa c'è su un supporto (triage) quando non c'è ancora una copia.

Limiti, da dire sempre a chi lo usa (`AVVERTENZA`):
- RepertIA apre il dispositivo in sola lettura, ma il sistema operativo può scrivere su un disco appena lo collega
  (montaggio dei volumi, registri dei file system, indici): serve un write blocker.
- Non è una copia forense: i risultati valgono per il contenuto del dispositivo in quel momento e non si possono
  ripetere se il dispositivo cambia o non è più disponibile. L'hash dell'intero dispositivo è facoltativo.
- Il percorso di un dispositivo (PhysicalDrive3, sdb) passa da un disco all'altro: un caso si riapre solo se modello,
  numero di serie e dimensione del dispositivo collegato sono quelli registrati (`stesso`).

Permessi: per leggere un dispositivo servono i diritti di amministratore. Windows: RepertIA va avviato come
amministratore (`riavvia_come_amministratore`). macOS e Linux: basta la sola lettura su quel dispositivo, data con un
comando che chiede la password (`dai_permesso`: su macOS in una finestra del Terminale, su Linux con pkexec); il
programma resta senza privilegi.

I dischi interni e quello del sistema non si propongono.
"""
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from forense_lingua import tr, N_, lingua as lg_lingua

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
SETTORE = 4096                 # le letture si allineano a questo passo (copre i dischi a 512 e a 4096 byte)
ASSENTE = "dispositivo-non-collegato"     # percorso che non esiste: usato al posto di un dispositivo che non è quello del caso

AVVERTENZA = N_("Lettura diretta di un dispositivo collegato, non di una copia forense. RepertIA lo apre in sola lettura, "
                "ma il sistema operativo può scrivere sul disco appena viene collegato: usa un write blocker. I risultati "
                "valgono per il contenuto del dispositivo in questo momento e non si possono ripetere se il dispositivo "
                "cambia o non è più disponibile: appena possibile fai la copia forense.")

NOTA_CIFRATI = N_("Se il disco è cifrato (BitLocker, FileVault, LUKS) scegli il volume montato: è da lì che i file si leggono in "
                  "chiaro. Il disco intero di un sistema cifrato non mostra file.")
NOTA_CIFRATI_MAC = N_("Su macOS i volumi APFS di questo computer si leggono attraverso il sistema, dal volume montato: è "
                      "l'unico punto in cui i file sono in chiaro, anche con FileVault. Si vedono i file presenti, non "
                      "quelli cancellati né lo spazio libero; alcune cartelle protette da macOS si leggono solo se "
                      "RepertIA ha «Accesso completo al disco» (Impostazioni di Sistema, Privacy e sicurezza).")
MOTIVO_CIFRATO_MAC = N_("non si legge dal dispositivo: su questo Mac i dati del disco interno sono cifrati (FileVault o chip Apple). Usa la voce del volume, qui sotto.")
# (3.0.8) l'avviso è composto (avvertenza_montato): la parte sull'ultimo accesso dipende dal sistema e da come è montato il volume
AVVERTENZA_MONTATO = N_("Lettura di un volume MONTATO attraverso il sistema operativo di un computer acceso, non di una copia "
                        "forense. Si vedono solo i file presenti: niente file cancellati né spazio non allocato.")
AVVERTENZA_MONTATO_FINE = N_("L'avvio di RepertIA lascia tracce sul sistema. I risultati valgono per questo momento e non "
                             "si possono ripetere. La cartella del caso deve stare su un altro disco.")
ACCESSO_SOLA_LETTURA = N_("Il volume risulta montato in sola lettura: la lettura non ne cambia i file né le date.")
ACCESSO_PROTETTO = N_("Il sistema può scrivere sul volume mentre lo si legge. RepertIA apre i file chiedendo al sistema di non "
                      "aggiornarne la data di ultimo accesso; se per un file il sistema non lo consente, quella data può cambiare.")
ACCESSO_NON_PROTETTO = N_("Il sistema può scrivere sul volume mentre lo si legge. macOS non permette di aprire un file senza che "
                          "il sistema possa aggiornarne la data di ultimo accesso: sui volumi APFS la aggiorna quando è "
                          "precedente all'ultima modifica del file.")
ACCESSO_LINUX_UTENTE = N_("Linux lo consente per i file e le cartelle dell'utente che ha avviato RepertIA (per tutti, se è "
                          "avviato come amministratore): per i file e le cartelle di altri utenti e del sistema la data può "
                          "cambiare.")
ACCESSO_LINUX_CARTELLE = N_("Su Linux lo stesso vale per le cartelle che RepertIA elenca.")
ACCESSO_WIN_CARTELLE = N_("Su Windows lo stesso vale per le cartelle che RepertIA elenca.")
ACCESSO_SENZA_AGGIORNAMENTO = N_("Il sistema può scrivere sul volume mentre lo si legge. Il volume risulta montato senza "
                                 "aggiornamento della data di ultimo accesso (opzione «noatime»): la lettura di file e "
                                 "cartelle non la cambia.")
ACCESSO_ANNOTATO = N_("La data di ultimo accesso letta prima di aprire ogni file viene annotata nel registro del caso.")
# (3.0.8) provato su Windows: con l'antivirus attivo i file scaricati da internet cambiano data appena vengono aperti
ACCESSO_ALTRI = N_("Altri programmi del sistema, come un antivirus con protezione in tempo reale, possono riaprire i file che RepertIA apre e aggiornarne la data: RepertIA la rilegge dopo la lettura e annota nel registro i file per cui è cambiata. Per non aprire i file attraverso il sistema, scegli il disco fra i dischi di questo computer: RepertIA lo legge direttamente.")


def protezione_accesso():
    """(3.0.8) Come questo sistema lascia aprire un file senza aggiornarne la data di ultimo accesso: il nome del metodo
    usato da forense_mobile.apri_senza_accesso, oppure None dove un metodo non c'è (macOS)."""
    return "SetFileTime" if os.name == "nt" else "O_NOATIME" if hasattr(os, "O_NOATIME") else None


def montaggio_sola_lettura(cartella):
    """(3.0.8) True se il volume che contiene la cartella è montato in sola lettura, False se è montato in scrittura,
    None se il sistema non lo dice. Solo domande al sistema: non scrive e non apre file."""
    try:
        if os.name == "nt":
            import ctypes
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            radice = ctypes.create_unicode_buffer(1024)
            if not k.GetVolumePathNameW(ctypes.c_wchar_p(os.path.abspath(str(cartella))), radice, 1024):
                return None
            flag = ctypes.c_uint32(0)
            if not k.GetVolumeInformationW(ctypes.c_wchar_p(radice.value), None, 0, None, None, ctypes.byref(flag), None, 0):
                return None
            return bool(flag.value & 0x00080000)          # FILE_READ_ONLY_VOLUME
        return bool(os.statvfs(str(cartella)).f_flag & os.ST_RDONLY)
    except (OSError, AttributeError, ValueError):
        return None


def montaggio_senza_accesso(cartella):
    """(3.0.8) True se il volume che contiene la cartella è montato senza aggiornamento della data di ultimo accesso
    (Linux, opzione «noatime»), False se la aggiorna, None se il sistema non lo dice (Windows, macOS). Non apre file."""
    try:
        if not sys.platform.startswith("linux") or not hasattr(os, "ST_NOATIME"):
            return None
        return bool(os.statvfs(str(cartella)).f_flag & os.ST_NOATIME)
    except (OSError, AttributeError, ValueError):
        return None


def avvertenza_montato(sola_lettura=None, senza_accesso=None):
    """(3.0.8) L'avviso del triage di un volume montato, nella lingua corrente. Sull'ultimo accesso dice ciò che vale qui:
    volume in sola lettura (nulla cambia), volume montato «noatime» (le date di accesso non cambiano), apertura protetta
    (Windows, Linux) oppure no (macOS), e l'annotazione nel registro."""
    # (3.0.8) Linux: O_NOATIME è concesso solo al proprietario del file o della cartella, o all'amministratore
    linux = sys.platform.startswith("linux") and hasattr(os, "geteuid")
    mezzo = [ACCESSO_SOLA_LETTURA] if sola_lettura is True else [ACCESSO_SENZA_AGGIORNAMENTO] if senza_accesso is True else \
        [ACCESSO_PROTETTO if protezione_accesso() else ACCESSO_NON_PROTETTO,
         *([ACCESSO_LINUX_UTENTE if os.geteuid() != 0 else ACCESSO_LINUX_CARTELLE] if linux else []),
         *([ACCESSO_WIN_CARTELLE] if os.name == "nt" else []), ACCESSO_ANNOTATO, ACCESSO_ALTRI]
    return " ".join(tr(x) for x in [AVVERTENZA_MONTATO, *mezzo, AVVERTENZA_MONTATO_FINE])

_RE_WIN = re.compile(r"\\\\\.\\PhysicalDrive(\d+)", re.I)
_RE_MAC = re.compile(r"/dev/r?disk(\d+)")
_RE_LIN = re.compile(r"/dev/(sd[a-z]+|nvme\d+n\d+|mmcblk\d+|vd[a-z]+|xvd[a-z]+)")
# (3.0.7) volumi montati, per il triage sul computer acceso: è da qui che un disco cifrato e sbloccato si legge in chiaro
_RE_WIN_VOL = re.compile(r"\\\\\.\\([A-Za-z]):")
_RE_MAC_VOL = re.compile(r"/dev/r?(disk\d+s\d+)")
_RE_LIN_VOL = re.compile(r"/dev/(sd[a-z]+\d+|nvme\d+n\d+p\d+|mmcblk\d+p\d+|vd[a-z]+\d+|xvd[a-z]+\d+|dm-\d+|mapper/[\w.+\-]+)")
AVVERTENZA_LIVE = N_("Lettura di un disco di QUESTO computer mentre è acceso. Il sistema sta scrivendo sul disco: l'elenco dei file "
                     "può non essere coerente e un file può cambiare tra una lettura e l'altra; non esiste write blocker. Anche "
                     "l'avvio di RepertIA lascia tracce sul sistema (memoria, registro, file temporanei). I risultati valgono per "
                     "questo momento e non si possono ripetere. La cartella del caso deve stare su un altro disco.")


def is_dispositivo(path):
    """True se il percorso è quello di un disco fisico intero (non una partizione, non un file)."""
    p = str(path or "").strip()
    return bool(_RE_WIN.fullmatch(p) or _RE_MAC.fullmatch(p) or _RE_LIN.fullmatch(p)) or is_volume(p)


def is_volume(path):
    """(3.0.7) True se il percorso è quello di un volume o di una partizione (es. «\\\\.\\C:», «/dev/rdisk3s1», «/dev/sda2»,
    «/dev/mapper/nome»): si legge come un dispositivo, ma contiene direttamente un file system."""
    p = str(path or "").strip()
    return bool(_RE_WIN_VOL.fullmatch(p) or _RE_MAC_VOL.fullmatch(p) or _RE_LIN_VOL.fullmatch(p))


def normale(path):
    """Il percorso scritto in un solo modo: «\\\\.\\PhysicalDrive3», «/dev/rdisk4» (su macOS il dispositivo grezzo)."""
    p = str(path).strip()
    m = _RE_WIN.fullmatch(p)
    if m:
        return "\\\\.\\PhysicalDrive" + m.group(1)
    m = _RE_MAC.fullmatch(p)
    if m:
        return "/dev/rdisk" + m.group(1)
    m = _RE_WIN_VOL.fullmatch(p)
    if m:
        return "\\\\.\\" + m.group(1).upper() + ":"
    m = _RE_MAC_VOL.fullmatch(p)
    if m:
        return "/dev/r" + m.group(1)
    return p


def nome(path):
    """Nome breve per cartelle ed etichette: «PhysicalDrive3», «rdisk4», «sdb»."""
    m = _RE_WIN_VOL.fullmatch(normale(path))
    if m:
        return "volume_" + m.group(1)
    return re.split(r"[\\/]", normale(path))[-1] or "dispositivo"


def _run(cmd, timeout=30):
    try:
        kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if IS_WIN else {}
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, **kw)
        return r.stdout if r.returncode == 0 else b""
    except (OSError, subprocess.SubprocessError):
        return b""


def _powershell():
    """PowerShell di Windows con il percorso completo: quando RepertIA gira come amministratore non si deve prendere
    un «powershell» qualsiasi trovato nel PATH."""
    radice = os.environ.get("SystemRoot") or os.environ.get("windir") or "C:/Windows"
    f = Path(radice) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(f) if f.is_file() else "powershell"


def _elenco_win():
    ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
          "@(Get-Disk | Select-Object Number,FriendlyName,SerialNumber,BusType,Size,IsBoot,IsSystem,IsReadOnly,IsOffline) "
          "| ConvertTo-Json -Compress")
    out = _run([_powershell(), "-NoProfile", "-Command", ps], 40)
    try:
        dati = json.loads(out.decode("utf-8", "replace") or "[]")
    except ValueError:
        return []
    if isinstance(dati, dict):
        dati = [dati]
    res = []
    for d in dati:
        bus = str(d.get("BusType") or "")
        if isinstance(d.get("BusType"), int):           # PowerShell 5 può dare il numero: 7 = USB, 12 = SD, 13 = MMC
            bus = {7: "USB", 12: "SD", 13: "MMC", 11: "SATA", 17: "NVMe", 8: "RAID", 10: "SAS", 3: "ATA", 4: "1394"}.get(d["BusType"], str(d["BusType"]))
        res.append({"percorso": f"\\\\.\\PhysicalDrive{int(d['Number'])}", "modello": str(d.get("FriendlyName") or "").strip(),
                    "seriale": str(d.get("SerialNumber") or "").strip(), "bus": bus, "size": int(d.get("Size") or 0),
                    "sistema": bool(d.get("IsBoot") or d.get("IsSystem")),
                    "esterno": bus.upper() in ("USB", "SD", "MMC", "1394"),
                    "sola_lettura": bool(d.get("IsReadOnly")), "non_in_linea": bool(d.get("IsOffline"))})
    return res


def _elenco_mac():
    import plistlib
    try:
        interi = plistlib.loads(_run(["diskutil", "list", "-plist", "physical"])).get("WholeDisks") or []
    except Exception:
        return []
    res = []
    for d in interi:
        try:
            i = plistlib.loads(_run(["diskutil", "info", "-plist", "/dev/" + d]))
        except Exception:
            continue
        res.append({"percorso": "/dev/r" + d, "modello": str(i.get("MediaName") or i.get("IORegistryEntryName") or "").strip(),
                    "seriale": "", "bus": str(i.get("BusProtocol") or ""), "size": int(i.get("TotalSize") or i.get("Size") or 0),
                    "sistema": bool(i.get("Internal")) and d == "disk0", "esterno": not i.get("Internal"),
                    "sola_lettura": not i.get("WritableMedia", True), "non_in_linea": False})
    return res


def _elenco_linux():
    try:
        dati = json.loads(_run(["lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SERIAL,SIZE,TRAN,RO,RM,TYPE,HOTPLUG"]) or b"{}")
    except ValueError:
        return []
    radice = ""
    try:                       # il disco su cui sta il sistema: quello che contiene «/»
        src = _run(["findmnt", "-n", "-o", "SOURCE", "/"]).decode().strip()
        radice = _run(["lsblk", "-n", "-o", "PKNAME", src]).decode().split()[0] if src else ""
    except (IndexError, UnicodeDecodeError):
        pass
    res = []
    vero = lambda v: str(v).strip().lower() in ("1", "true")
    for d in dati.get("blockdevices") or []:
        if d.get("type") != "disk" or not _RE_LIN.fullmatch("/dev/" + str(d.get("name"))):
            continue
        res.append({"percorso": "/dev/" + d["name"], "modello": str(d.get("model") or "").strip(),
                    "seriale": str(d.get("serial") or "").strip(), "bus": str(d.get("tran") or "").upper(),
                    "size": int(d.get("size") or 0), "sistema": d["name"] == radice,
                    "esterno": vero(d.get("rm")) or vero(d.get("hotplug")) or str(d.get("tran") or "").lower() == "usb",
                    "sola_lettura": vero(d.get("ro")), "non_in_linea": False})
    return res


def _volumi_win(dischi):
    """Volumi con una lettera, col disco che li contiene; BitLocker se il sistema lo dice (serve l'amministratore)."""
    ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8;$bl=@{};"
          "try{Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {$bl[$_.MountPoint.TrimEnd('\\')]=\"$($_.VolumeStatus)|$($_.ProtectionStatus)|$($_.LockStatus)\"}}catch{};"
          "@(Get-Partition | Where-Object {\"$($_.DriveLetter)\" -match '^[A-Za-z]$'} | ForEach-Object {"
          "$v=Get-Volume -Partition $_ -ErrorAction SilentlyContinue;"
          "[pscustomobject]@{Lettera=\"$($_.DriveLetter)\";Disco=$_.DiskNumber;Size=$_.Size;FS=\"$($v.FileSystem)\";"
          "Nome=\"$($v.FileSystemLabel)\";Id=\"$($v.UniqueId)\";BL=$bl[\"$($_.DriveLetter):\"]}}) | ConvertTo-Json -Compress")
    out = _run([_powershell(), "-NoProfile", "-Command", ps], 60)
    try:
        dati = json.loads(out.decode("utf-8", "replace") or "[]")
    except ValueError:
        return []
    if isinstance(dati, dict):
        dati = [dati]
    per_disco = {d["percorso"].lower(): d for d in dischi}
    sis = (os.environ.get("SystemDrive") or "C:")[:1].upper()
    res = []
    for v in dati:
        lettera = str(v.get("Lettera") or "").upper()
        if len(lettera) != 1:
            continue
        padre = per_disco.get(f"\\\\.\\physicaldrive{int(v.get('Disco') or 0)}") or {}
        bl = str(v.get("BL") or "").split("|")
        cifrato = None if len(bl) < 3 else "bloccato" if bl[2] == "Locked" else \
            "no" if bl[0] == "FullyDecrypted" else "sbloccato"
        ident = re.sub(r"[^0-9a-fA-F\-]", "", str(v.get("Id") or "").split("{")[-1].split("}")[0])
        res.append({"percorso": f"\\\\.\\{lettera}:", "modello": " ".join(x for x in (f"Volume {lettera}:", str(v.get("Nome") or "").strip()) if x),
                    "seriale": ident, "bus": padre.get("bus") or "", "size": int(v.get("Size") or 0),
                    "sistema": lettera == sis, "esterno": bool(padre.get("esterno")), "sola_lettura": bool(padre.get("sola_lettura")),
                    "non_in_linea": False, "volume": True, "disco": padre.get("percorso") or "", "fs": str(v.get("FS") or ""),
                    "cifrato": cifrato, "montato": lettera + ":\\"})
    return res


# (3.0.7) volumi APFS di servizio: non contengono i file dell'utente e non si propongono
_APFS_SERVIZIO = {"preboot", "recovery", "vm", "update", "xart", "hardware", "installer", "baseband", "sidecar", "enterprise",
                  "prelogin", "backup"}


def _volumi_mac(dischi):
    """Volumi montati di macOS. Le partizioni con un file system proprio (exFAT, FAT, HFS+) si leggono dal loro
    dispositivo. I volumi APFS no: macOS non lascia leggere il dispositivo di un volume e, con FileVault o sui Mac con
    chip Apple, dal contenitore escono solo dati cifrati. L'unico punto in cui i file sono in chiaro è il volume
    MONTATO: i volumi APFS con dati si propongono quindi con il loro punto di montaggio (`montato_logico`) e si leggono
    attraverso il sistema, come una sorgente logica con le cartelle su richiesta. Saltati i volumi di servizio e quello
    sigillato del sistema. Il disco fisico è quello della partizione che ospita il contenitore."""
    import plistlib
    try:
        tutti = plistlib.loads(_run(["diskutil", "list", "-plist"])).get("AllDisksAndPartitions") or []
    except Exception:
        return []
    per_disco = {d["percorso"]: d for d in dischi}

    def fisico(ident):
        return per_disco.get("/dev/r" + re.sub(r"s\d+$", "", str(ident or ""))) or {}
    res, monti = [], {}
    for d in tutti:
        for v in d.get("Partitions") or []:
            if not v.get("MountPoint") or not v.get("DeviceIdentifier"):
                continue
            padre = fisico(v["DeviceIdentifier"])
            res.append({"percorso": "/dev/r" + v["DeviceIdentifier"], "modello": "Volume " + str(v.get("VolumeName") or v["DeviceIdentifier"]),
                        "seriale": str(v.get("VolumeUUID") or v.get("DiskUUID") or ""), "bus": padre.get("bus") or "",
                        "size": int(v.get("Size") or 0), "sistema": v["MountPoint"] in ("/", "/System/Volumes/Data"),
                        "esterno": bool(padre.get("esterno")), "sola_lettura": bool(padre.get("sola_lettura")), "non_in_linea": False,
                        "volume": True, "disco": padre.get("percorso") or "", "fs": str(v.get("Content") or ""), "cifrato": None,
                        "montato": v["MountPoint"]})
        for v in d.get("APFSVolumes") or []:        # dove è montato ogni volume APFS (il sistema anche come istantanea)
            dove = v.get("MountPoint") or next((x.get("SnapshotMountPoint") for x in v.get("MountedSnapshots") or []
                                                if x.get("SnapshotMountPoint")), None)
            if dove and v.get("DeviceIdentifier"):
                monti[re.sub(r"(disk\d+s\d+)s\d+$", r"\1", str(v["DeviceIdentifier"]))] = str(dove)
    try:
        contenitori = plistlib.loads(_run(["diskutil", "apfs", "list", "-plist"])).get("Containers") or []
    except Exception:
        contenitori = []
    for c in contenitori:
        ref = str(c.get("ContainerReference") or "")
        if not re.fullmatch(r"disk\d+", ref):
            continue
        ruoli = lambda v: {str(r).lower() for r in v.get("Roles") or []}       # noqa: E731
        depositi = c.get("PhysicalStores") or []
        padre = fisico((depositi[0].get("DeviceIdentifier") if depositi else "") or c.get("DesignatedPhysicalStore"))
        sistema = next((str(v.get("Name") or "") for v in c.get("Volumes") or [] if "system" in ruoli(v)), "")
        for v in c.get("Volumes") or []:
            dove = monti.get(str(v.get("DeviceIdentifier") or ""))
            if not dove or ruoli(v) & (_APFS_SERVIZIO | {"system"}):
                continue                    # non montato, di servizio, o il volume sigillato del sistema (uguale su ogni Mac)
            nome_v = str(v.get("Name") or v.get("DeviceIdentifier") or "?")
            if padre and not padre.get("esterno") and (v.get("Encryption") or v.get("Locked") or platform.machine() == "arm64"):
                # il disco fisico interno darebbe solo dati cifrati (FileVault; sui Mac con chip Apple sempre): lo si
                # mostra, ma non si può scegliere, e si rimanda alla voce del volume montato
                padre["non_leggibile"], padre["motivo"] = True, MOTIVO_CIFRATO_MAC
            res.append({"percorso": dove, "modello": "Volume " + (sistema + " - " if sistema and "data" in ruoli(v) else "") + nome_v,
                        "seriale": str(v.get("APFSVolumeUUID") or ""), "bus": padre.get("bus") or "",
                        "size": int(c.get("CapacityCeiling") or 0), "sistema": dove in ("/", "/System/Volumes/Data"),
                        "esterno": bool(padre.get("esterno")), "sola_lettura": bool(padre.get("sola_lettura")), "non_in_linea": False,
                        "volume": True, "montato_logico": True, "disco": padre.get("percorso") or "", "fs": "APFS",
                        "cifrato": "bloccato" if v.get("Locked") else "filevault" if v.get("Encryption") else "no",
                        "montato": dove})
    return res


def _volumi_linux(dischi):
    try:
        dati = json.loads(_run(["lsblk", "-J", "-b", "-l", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINT,PKNAME,UUID,LABEL"]) or b"{}")
    except ValueError:
        return []
    righe = dati.get("blockdevices") or []
    genitore = {str(r.get("name")): str(r.get("pkname") or "") for r in righe}
    tipo = {str(r.get("name")): str(r.get("type") or "") for r in righe}
    per_disco = {d["percorso"]: d for d in dischi}
    res = []
    for r in righe:
        perc = str(r.get("path") or "")
        if r.get("type") not in ("part", "crypt", "lvm") or not r.get("mountpoint") or not _RE_LIN_VOL.fullmatch(perc):
            continue
        n, cif = str(r.get("name")), r.get("type") == "crypt"
        for _ in range(6):                           # risale fino al disco (volume cifrato o logico sopra una partizione)
            if tipo.get(n) == "disk" or not genitore.get(n):
                break
            n = genitore[n]
            cif = cif or tipo.get(n) == "crypt"
        padre = per_disco.get("/dev/" + n) or {}
        res.append({"percorso": perc, "modello": "Volume " + str(r.get("label") or r.get("name")), "seriale": str(r.get("uuid") or ""),
                    "bus": padre.get("bus") or "", "size": int(r.get("size") or 0), "sistema": r["mountpoint"] == "/",
                    "esterno": bool(padre.get("esterno")), "sola_lettura": bool(padre.get("sola_lettura")), "non_in_linea": False,
                    "volume": True, "disco": padre.get("percorso") or "", "fs": str(r.get("fstype") or ""),
                    "cifrato": "sbloccato" if cif else None, "montato": r["mountpoint"]})
    return res


_CACHE = {"t": 0.0, "v": []}


def elenco(fresco=False):
    """Dischi fisici collegati (anche quelli interni, segnati): lista di dizionari con percorso, modello, seriale, bus,
    size, sistema, esterno, sola_lettura. Conservato per 20 secondi."""
    if not fresco and time.time() - _CACHE["t"] < 20:
        return _CACHE["v"]
    v = _elenco_win() if IS_WIN else _elenco_mac() if IS_MAC else _elenco_linux()
    v = [d for d in v if d["size"] > 0]
    try:                           # (3.0.7) anche i volumi montati (chiave «volume»): servono al triage sul computer acceso
        v += [x for x in (_volumi_win(v) if IS_WIN else _volumi_mac(v) if IS_MAC else _volumi_linux(v)) if x["size"] > 0]
    except Exception:
        pass
    _CACHE.update(t=time.time(), v=v)
    return v


def info(path, fresco=False):
    """Dati del dispositivo indicato, o None se non è fra quelli collegati."""
    p = normale(path).lower()
    return next((dict(d) for d in elenco(fresco) if d["percorso"].lower() == p), None)


def voce_montata(cartella):
    """(3.0.7) Triage di un volume montato o di una cartella scelti a mano: la voce che lo descrive, come quelle di
    `elenco` (se il percorso è un volume già elencato si usa quella). Vale su tutti i sistemi."""
    p = str(Path(cartella).expanduser().resolve())
    for d in elenco():
        if d.get("montato_logico") and os.path.normcase(str(d.get("percorso"))) == os.path.normcase(p):
            return dict(d)
    try:
        totale = shutil.disk_usage(p).total
    except OSError:
        totale = 0
    disco = disco_di(p) or ""
    padre = next((d for d in elenco() if not d.get("volume") and d["percorso"].lower() == disco.lower()), {})
    return {"percorso": p, "modello": Path(p).name or p, "seriale": "", "bus": padre.get("bus") or "", "size": int(totale),
            "sistema": bool(padre.get("sistema")), "esterno": bool(padre.get("esterno")), "sola_lettura": bool(padre.get("sola_lettura")),
            "non_in_linea": False, "volume": True, "montato_logico": True, "disco": disco, "fs": "", "cifrato": None, "montato": p}


def proponibile(d):
    """Tra i dischi COLLEGATI si propone solo un disco esterno intero che non è quello del sistema."""
    return bool(d.get("esterno")) and not d.get("sistema") and not d.get("volume")


def di_questo_computer(d):
    """(3.0.7) Per il triage sul computer acceso: i dischi interni (anche quello del sistema) e i volumi montati che
    stanno su un disco interno. I volumi dei dischi esterni non servono: quei dischi si leggono interi."""
    return not d.get("esterno")


def live(d):
    """True se leggere questo dispositivo vuol dire leggere un disco in uso da questo computer."""
    return bool(d) and (bool(d.get("sistema")) or not d.get("esterno"))


def disco_esaminato(d):
    """Percorso del disco fisico a cui appartiene il dispositivo (per un volume, il disco che lo contiene)."""
    return ((d or {}).get("disco") or (d or {}).get("percorso") or "")


def dimensione(path):
    d = info(path)
    return d["size"] if d else 0


def stesso(registrato, path):
    """True se il dispositivo collegato a `path` è quello registrato nel caso (modello, seriale, dimensione)."""
    d = info(path)
    if not d or not registrato:
        return False
    return all((d.get(k) or "") == (registrato.get(k) or "") for k in ("modello", "seriale")) and \
        int(d.get("size") or 0) == int(registrato.get("size") or 0)


def _protezione_linux(nome_disco, sysfs="/sys", mounts="/proc/self/mounts"):
    """Linux: quello che dice il kernel adesso, senza passare da lsblk. `/sys/block/<disco>/ro` vale 1 se il disco è in
    sola lettura (write blocker hardware che lo dichiara, `blockdev --setro`, regole delle distribuzioni forensi); lo
    stesso file c'è per ogni partizione. Da `mounts` i volumi del disco montati e con quali opzioni.
    Non vede i volumi aperti sopra il disco con un altro nome (LUKS, LVM): restano fuori dall'elenco dei montati."""
    base = Path(sysfs) / "block" / nome_disco

    def flag(p):
        try:
            return p.read_text(encoding="ascii", errors="replace").strip() == "1"
        except OSError:
            return None
    disco = flag(base / "ro")
    parti = {}
    try:
        for d in sorted(base.iterdir()):
            if d.name.startswith(nome_disco) and (d / "ro").exists():
                parti[d.name] = flag(d / "ro")
    except OSError:
        pass
    montati = []
    try:
        for riga in Path(mounts).read_text(encoding="utf-8", errors="replace").splitlines():
            c = riga.split()
            if len(c) >= 4 and c[0].startswith("/dev/") and (c[0][5:] == nome_disco or c[0][5:] in parti):
                montati.append({"volume": c[0], "dove": c[1].replace("\\040", " "), "scrittura": "rw" in c[3].split(",")})
    except OSError:
        pass
    scrivibili = sorted(n for n, v in parti.items() if v is False)
    return {"sola_lettura": None if disco is None else bool(disco and not scrivibili), "fonte": f"/sys/block/{nome_disco}/ro",
            "disco": disco, "partizioni_scrivibili": ["/dev/" + n for n in scrivibili], "montati": montati,
            "montati_in_scrittura": [m["volume"] for m in montati if m["scrittura"]]}


def protezione(path, fresco=True, sysfs="/sys", mounts="/proc/self/mounts"):
    """Che cosa RILEVA IL SISTEMA sulla scrittura del dispositivo, adesso: {sola_lettura: True/False/None (non
    rilevabile), fonte, quando (UTC), e su Linux partizioni_scrivibili, montati, montati_in_scrittura}.
    È un dato diverso dalla dichiarazione dell'operatore: un write blocker hardware spesso non si presenta al sistema
    come disco in sola lettura, e un disco in sola lettura per il sistema non dice quale blocco c'è."""
    quando = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if not IS_WIN and not IS_MAC:
        return {**_protezione_linux(nome(path), sysfs, mounts), "quando": quando}
    d = info(path, fresco)
    return {"sola_lettura": bool(d["sola_lettura"]) if d else None, "fonte": "Get-Disk IsReadOnly" if IS_WIN else "diskutil WritableMedia",
            "partizioni_scrivibili": [], "montati": [], "montati_in_scrittura": [], "quando": quando}


def testo_protezione(v):
    return tr("sì") if v is True else tr("no") if v is False else tr("non rilevabile")


def avvisi_protezione(prima, ora, quando_prima=""):
    """Avvisi da dare confrontando due rilevazioni (`prima` può essere il solo valore registrato alla preparazione)."""
    out = []
    p = prima.get("sola_lettura") if isinstance(prima, dict) else prima
    o = ora.get("sola_lettura")
    if p is not None and o is not None and bool(p) != bool(o):
        out.append(tr("Lo stato di sola lettura rilevato dal sistema è cambiato: {q} era «{a}», ora è «{b}».").format(
            q=quando_prima or tr("prima"), a=testo_protezione(bool(p)), b=testo_protezione(bool(o))))
    if ora.get("montati_in_scrittura"):
        out.append(tr("Volumi del dispositivo montati in scrittura dal sistema: {v}.").format(v=", ".join(ora["montati_in_scrittura"])))
    if ora.get("disco") and ora.get("partizioni_scrivibili"):
        out.append(tr("Il disco risulta in sola lettura ma queste partizioni no: {v}.").format(v=", ".join(ora["partizioni_scrivibili"])))
    return out


def copia_del_caso(meta):
    """Percorso da usare per leggere: quello registrato se il dispositivo collegato è lo stesso, altrimenti un
    percorso che non esiste (così ogni lettura si ferma con «copia non raggiungibile»)."""
    return meta["image"] if stesso(meta.get("dispositivo"), meta["image"]) else ASSENTE


def amministratore():
    if IS_WIN:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def leggibile(path):
    """True se il dispositivo si apre in lettura con i permessi attuali."""
    try:
        with open(normale(path), "rb", buffering=0) as f:
            f.read(SETTORE)
        return True
    except OSError:
        return False


def leggi(path, off, n, size=None):
    """n byte dall'offset off, con letture allineate al settore (richiesto dai dispositivi grezzi)."""
    if n <= 0:
        return b""
    size = size if size is not None else dimensione(path)
    if size:
        if off >= size:
            return b""
        n = min(n, size - off)
    a = off // SETTORE * SETTORE
    fine = -(-(off + n) // SETTORE) * SETTORE
    with open(normale(path), "rb", buffering=0) as f:
        f.seek(a)
        pezzi, resto = [], fine - a
        while resto > 0:
            try:
                b = f.read(min(resto, 4 << 20))
            except OSError:
                if size and a + sum(len(x) for x in pezzi) + SETTORE >= size:
                    break                         # ultimo tratto più corto di un passo: fine del dispositivo
                raise
            if not b:
                break
            pezzi.append(b)
            resto -= len(b)
    return b"".join(pezzi)[off - a:off - a + n]


def flusso(path, blocco=8 << 20):
    """Tutto il dispositivo a blocchi (per l'hash facoltativo)."""
    size = dimensione(path)
    pos = 0
    with open(normale(path), "rb", buffering=0) as f:
        while not size or pos < size:
            try:
                b = f.read(min(blocco, size - pos) if size else blocco)
            except OSError:
                if size and size - pos < blocco:
                    b = b""
                else:
                    raise
            if not b:
                break
            pos += len(b)
            yield b


def comando_permesso(path):
    """Comando che dà la sola lettura sul dispositivo a chi usa il computer (macOS, Linux), come lista."""
    p = normale(path)
    if IS_MAC:
        return ["/bin/chmod", "o+r", p]
    if shutil.which("setfacl"):
        import getpass
        return ["setfacl", "-m", f"u:{getpass.getuser()}:r", p]
    return ["chmod", "o+r", p]


def come_ottenere(path):
    """Testo per chi non ha i permessi: che cosa fare su questo sistema."""
    if IS_WIN:
        return tr("Per leggere un dispositivo collegato RepertIA deve essere avviato come amministratore: chiudilo e "
                  "riavvialo con il tasto destro su RepertIA → «Esegui come amministratore»") + \
            (tr(", oppure usa il pulsante «Riavvia RepertIA come amministratore».") if avvio_windows() else ".")
    return tr("Per leggere il dispositivo serve il permesso di sola lettura: usa il pulsante «Dai il permesso di sola "
              "lettura» (chiede la password di amministratore) oppure in Terminale esegui: {c}").format(
                  c="sudo " + " ".join(comando_permesso(path)))


def stato(meta):
    """Per un caso nato da un dispositivo: è collegato quello giusto? si legge? e se no, che cosa fare."""
    p = meta.get("image") or ""
    collegato = stesso(meta.get("dispositivo"), p)
    legge = collegato and leggibile(p)
    disp = meta.get("dispositivo") or {}
    prot = protezione(p, fresco=False) if collegato else None
    return {"collegato": collegato, "leggibile": legge, "protezione": prot,
            "avvisi": avvisi_protezione(disp.get("sola_lettura"), prot, tr("alla preparazione del caso")) if prot else [],
            "messaggio": "" if legge else come_ottenere(p) if collegato else
            tr("Il dispositivo di questo caso non è collegato (o a quel percorso ce n'è un altro): collegalo per leggere "
               "i file; elenco, timeline e risultati già salvati restano disponibili."),
            "pulsante": bool(collegato and not legge and (not IS_WIN or avvio_windows())),
            "sistema_operativo": "win" if IS_WIN else "mac" if IS_MAC else "linux"}


def dai_permesso(path):
    """macOS e Linux: dà la sola lettura sul dispositivo chiedendo la password (macOS: nel Terminale; Linux: pkexec).
    Il permesso vale finché il dispositivo resta collegato. True se dopo il comando il dispositivo si legge."""
    if IS_WIN or not is_dispositivo(path):
        return False
    cmd = comando_permesso(path)
    if IS_MAC:
        return _permesso_dal_terminale(path, cmd)
    elif shutil.which("pkexec"):
        _run(["pkexec", *cmd], 120)
    else:
        return False
    return leggibile(path)


def _permesso_dal_terminale(path, cmd, attesa=120):
    """macOS: il comando si lancia con sudo in una finestra del Terminale (un file .command creato per l'occasione e
    aperto con «open»), dove macOS chiede la password. Lo stesso comando dato con osascript «with administrator
    privileges» su macOS 27 è rifiutato («Operation not permitted»), dal Terminale no. Si aspetta, per `attesa`
    secondi, che il dispositivo diventi leggibile."""
    import shlex
    import tempfile
    p = normale(path)
    if not re.fullmatch(r"/dev/rdisk\d+", p):
        return False
    try:
        d = Path(tempfile.mkdtemp(prefix="repertia_permesso_"))
        f = d / "RepertIA_permesso.command"
        righe = ["#!/bin/sh", "clear",
                 "echo " + shlex.quote(tr("RepertIA: permesso di sola lettura sul dispositivo {p}").format(p=p)),
                 "echo " + shlex.quote(tr("Comando: {c}").format(c="sudo " + " ".join(cmd))),
                 "echo " + shlex.quote(tr("Scrivi la password di amministratore del Mac e premi Invio (mentre scrivi non si vede nulla).")),
                 "/usr/bin/sudo " + " ".join(shlex.quote(x) for x in cmd) + " && echo " +
                 shlex.quote(tr("Fatto: puoi chiudere questa finestra e tornare a RepertIA.")),
                 '/bin/rm -f "$0"; /bin/rmdir "$(/usr/bin/dirname "$0")" 2>/dev/null', ""]
        f.write_text("\n".join(righe), encoding="utf-8")
        os.chmod(f, 0o700)
        r = subprocess.run(["/usr/bin/open", str(f)], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            return False
    except (OSError, subprocess.SubprocessError):
        return False
    fine = time.time() + attesa
    while time.time() < fine:
        if leggibile(p):
            return True
        time.sleep(1)
    return False


def avvio_windows():
    """Il file che avvia RepertIA su Windows (RepertIA.bat accanto alla cartella del programma), o None."""
    for d in (Path(__file__).resolve().parent.parent, Path(__file__).resolve().parent.parent.parent):
        f = d / "RepertIA.bat"
        if f.exists():
            return f
    return None


def riavvia_come_amministratore():
    """Windows: avvia un altro RepertIA come amministratore (Windows chiede la conferma). True se la richiesta è
    partita; chi chiama deve poi chiudere questo."""
    if not IS_WIN:
        return False
    bat = avvio_windows()
    if not bat:
        return False
    import ctypes
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", str(bat), None, str(bat.parent), 1) > 32


def _disco_di_mac(p):
    """macOS: una cartella su un volume APFS sta su un disco «sintetizzato» (il contenitore); il disco fisico è quello
    della partizione che ospita il contenitore, ed è quello che va confrontato col disco esaminato."""
    import plistlib
    dev = _run(["df", str(p)]).decode().splitlines()[-1].split()[0]
    i = plistlib.loads(_run(["diskutil", "info", "-plist", dev]))
    intero = str(i.get("ParentWholeDisk") or "")
    depositi = i.get("APFSPhysicalStores") or []
    if depositi:
        intero = re.sub(r"s\d+$", "", str(depositi[0].get("APFSPhysicalStore") or "")) or intero
    return "/dev/r" + intero if intero else None


def disco_di(cartella):
    """Percorso del disco fisico su cui sta una cartella (come in `elenco`), o None se non si riesce a dirlo."""
    try:
        p = Path(cartella).resolve()
        if IS_WIN:
            lettera = p.drive.rstrip(":")
            if len(lettera) != 1 or not ("A" <= lettera.upper() <= "Z"):      # finisce in un comando: solo una lettera
                return None
            out = _run([_powershell(), "-NoProfile", "-Command", f"(Get-Partition -DriveLetter {lettera}).DiskNumber"], 30)
            n = out.decode("ascii", "replace").strip().splitlines()
            return f"\\\\.\\PhysicalDrive{int(n[0])}" if n else None
        if IS_MAC:
            return _disco_di_mac(p)
        src = _run(["findmnt", "-n", "-o", "SOURCE", "-T", str(p)]).decode().strip()
        pk = _run(["lsblk", "-n", "-o", "PKNAME", src]).decode().split()
        return "/dev/" + pk[0] if pk else None
    except Exception:
        return None


def etichetta(d):
    gb = d["size"] / 1e9
    virgola = (lambda t: t.replace(".", ",")) if lg_lingua() == "it" else (lambda t: t)
    if d.get("volume"):            # (3.0.7) volume montato: nome, file system, dimensione, cifratura se il sistema la dice
        cif = {"sbloccato": tr("cifrato, sbloccato"), "bloccato": tr("cifrato, BLOCCATO"), "no": tr("non cifrato"),
               "filevault": tr("cifrato con FileVault")}.get(d.get("cifrato"), "")
        parti = [d.get("modello") or nome(d["percorso"]), d.get("fs") or "", virgola(f"{gb:.1f} GB") if gb else "", cif,
                 tr("letto dal volume montato {m}").format(m=d.get("montato") or d["percorso"]) if d.get("montato_logico") else "",
                 tr("sistema in uso") if d.get("sistema") else ""]
        return " · ".join(x for x in parti if x)
    parti = [nome(d["percorso"]), d.get("bus") or "", d.get("modello") or "", virgola(f"{gb:.1f} GB")]
    if d.get("sistema"):
        parti.append(tr("disco del sistema in uso"))
    return " · ".join(x for x in parti if x)


if __name__ == "__main__":      # elenco di servizio: python forense_dispositivi.py
    for x in elenco(True):
        pr = protezione(x["percorso"], fresco=False)
        print(("* " if proponibile(x) else "  ") + etichetta(x) + f" | sola lettura rilevata dal sistema: {testo_protezione(pr['sola_lettura'])} ({pr['fonte']})"
              + (" | montati in scrittura: " + ", ".join(pr["montati_in_scrittura"]) if pr["montati_in_scrittura"] else ""))
