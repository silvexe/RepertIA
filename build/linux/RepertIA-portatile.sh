#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
# RepertIA - By silvexe: avvio PORTATILE (Linux), per il triage di un computer acceso da un disco esterno.
# Si lancia dalla cartella RepertIA copiata su una pendrive o su un disco esterno, accanto a RepertIA.sh:
#     bash RepertIA-portatile.sh
# Non installa nulla e non usa la rete: niente apt, niente installa.sh, nessuna voce di menu. Impostazioni, casi,
# registri e file temporanei restano nella cartella «RepertIA-dati» accanto a questo file, non nella cartella
# dell'utente del computer in esame.
# (3.0.8) Il pacchetto contiene Python e le librerie per Intel/AMD a 64 bit (cartella python/): basta copiare la
# cartella, senza installa.sh. Sul computer in esame si usa, nell'ordine:
#   1) il Python incluso in python/ (il file vero python3.NN: regge anche i dischi senza collegamenti simbolici,
#      come exFAT); serve glibc 2.28 o successiva;
#   2) se quello non parte (altra architettura, sistema vecchio, disco montato senza permesso di esecuzione):
#      il Python del sistema della stessa versione, con le librerie di python/;
#   3) il Python del sistema (3.12 o successivo) senza librerie: interfaccia e triage del volume montato,
#      senza le funzioni che le richiedono.
# Disco esterno: exFAT o NTFS (o un file system di Linux). Una pendrive FAT32 il sistema la monta di solito con
# «showexec»: lì i programmi della cartella non sono eseguibili e si ricade sul punto 3, senza strumenti inclusi.
# Tracce lasciate sul computer in esame (provato su Ubuntu 26.04 con MATE): nessun file di RepertIA, ma nella cartella
# dell'utente il comando in ~/.bash_history, l'indirizzo locale nella cronologia del browser, e per la finestra di
# scelta ~/.local/share/recently-used.xbel, ~/.local/share/gvfs-metadata e le impostazioni del desktop (dconf).
QUI="$(cd "$(dirname "$0")" && pwd)"
printf '\033]0;RepertIA portatile\007'
echo "== RepertIA portatile - By silvexe =="
echo "Avvio da disco esterno: non installa nulla e non usa la rete."
echo "Lascia aperta questa finestra mentre usi RepertIA. Per uscire: pulsante Chiudi in alto a destra nella pagina."
echo

chiudi() { echo; read -r -p "Premi Invio per chiudere..." _; exit 1; }

if [ ! -f "$QUI/RepertIA/forense_gui.py" ]; then
  echo "RepertIA non trovato accanto a questo file: $QUI"
  echo "Copia sul disco esterno l'intera cartella RepertIA del pacchetto."
  chiudi
fi

# solo i programmi del sistema, prima quelli della distribuzione e poi quelli installati dall'amministratore in
# /usr/local: niente programmi nella cartella dell'utente del computer in esame (gli strumenti inclusi, tra cui
# dalla 3.0.8 Sleuth Kit e bulk_extractor, li aggiunge RepertIA e vengono prima di quelli del sistema)
export PATH="/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
# prima di ogni avvio di Python (anche le prove qui sotto): niente file .pyc scritti nella cartella del programma
export PYTHONDONTWRITEBYTECODE=1

# Python: vedi l'ordine in testa al file
va() { [ -x "$1" ] && "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; }
PY=""; LIB=""; MODO=""
for p in "$QUI/python/bin/python3" "$QUI"/python/bin/python3.[0-9]*; do
  case "$p" in *-config) continue ;; esac
  if va "$p"; then PY="$p"; MODO="incluso"; break; fi
done
if [ -z "$PY" ]; then
  [ -d "$QUI/python/bin" ] && INCLUSO_FERMO=1
  for d in "$QUI"/python/lib/python3.*/site-packages; do
    [ -d "$d" ] || continue
    v="$(basename "$(dirname "$d")")"
    for b in /usr/bin /bin; do
      if va "$b/$v"; then PY="$b/$v"; LIB="$d"; MODO="sistema"; break 2; fi
    done
  done
  if [ -z "$PY" ]; then
    for p in /usr/bin/python3 /bin/python3; do
      if va "$p"; then PY="$p"; MODO="senza"; break; fi
    done
  fi
fi
if [ -z "$PY" ]; then
  TROVATO="nessuno"
  command -v python3 >/dev/null 2>&1 && TROVATO="$(python3 --version 2>&1)"
  echo "Python 3.12 o successivo non trovato su questo computer (trovato: $TROVATO)."
  echo "RepertIA per Linux usa il Python del sistema: da qui non può partire."
  chiudi
fi

# dati sul disco esterno
DATI="$QUI/RepertIA-dati"
if ! mkdir -p "$DATI/casi" "$DATI/impostazioni" "$DATI/tmp" 2>/dev/null || ! touch "$DATI/tmp/.prova" 2>/dev/null; then
  echo "Non riesco a scrivere in $DATI"
  echo "Il disco esterno deve essere scrivibile: casi e registri vanno lì, non sul computer in esame."
  case ",$(findmnt -no OPTIONS -T "$QUI" 2>/dev/null)," in
    *,ro,*) echo "Qui è montato in sola lettura (alcune distribuzioni forensi montano così ogni disco, o lo bloccano in"
            echo "scrittura): va sbloccato e rimontato in scrittura." ;;
    *) echo "Qui è montato in scrittura, ma non per l'utente $(id -un): va rimontato per questo utente (per exFAT, FAT32"
       echo "e NTFS con le opzioni uid= e gid= di mount)." ;;
  esac
  chiudi
fi
rm -f "$DATI/tmp/.prova"

# avviato dal disco del computer in esame? Si avvisa: i casi finirebbero sul disco da esaminare
DQ="$(stat -c %d "$QUI" 2>/dev/null)"
if [ -n "$DQ" ] && { [ "$DQ" = "$(stat -c %d / 2>/dev/null)" ] || [ "$DQ" = "$(stat -c %d "$HOME" 2>/dev/null)" ]; }; then
  echo "ATTENZIONE: questa cartella sta sul disco di questo computer, non su un disco esterno."
  echo "Per il triage di questo computer RepertIA va avviato da una pendrive o da un disco esterno."
  read -r -p "Premi Invio per continuare comunque (prove), Ctrl+C per uscire..." _
  echo
fi

export FORENSE_IMPOSTAZIONI="$DATI/impostazioni/impostazioni.json"
export FORENSE_CASI="$DATI/casi"
export TMPDIR="$DATI/tmp"
export PYTHONNOUSERSITE=1
export REPERTIA_PORTATILE=1
[ -n "$LIB" ] && export PYTHONPATH="$LIB"

echo "Dati (casi, impostazioni, registri): $DATI"
echo "Python: $("$PY" --version 2>&1) ($PY)"
case "$MODO" in
  sistema) echo "  Python del sistema con le librerie di python/." ;;
  senza) echo "  Python del sistema SENZA le librerie di RepertIA." ;;
esac
if [ -n "$INCLUSO_FERMO" ]; then
  # il motivo si legge da come è montato il disco esterno: con «showexec» (FAT32 montata dal sistema) sono eseguibili
  # solo i file .exe, .com e .bat; con «noexec» nessuno
  case ",$(findmnt -no OPTIONS -T "$QUI" 2>/dev/null)," in
    *,showexec,*|*,noexec,*)
      echo "  Il Python incluso nella cartella qui non parte: il disco esterno è montato senza permesso di esecuzione"
      echo "  (opzione «showexec», come fa il sistema con le pendrive FAT32, oppure «noexec»). Per lo stesso motivo non"
      echo "  partono gli strumenti inclusi (Sleuth Kit, bulk_extractor, 7-Zip, FFmpeg, trascrizione, MemProcFS)."
      echo "  Rimedio: una pendrive exFAT o NTFS, oppure rimontare il disco a mano senza quell'opzione." ;;
    *)
      echo "  Il Python incluso nella cartella qui non parte: processore non Intel/AMD a 64 bit oppure sistema con glibc"
      echo "  precedente alla 2.28." ;;
  esac
fi
# librerie preparate: si caricano su questo computer? (versione di Python, architettura, disco montato «noexec»)
MANCA=""
for m in PIL:Pillow pytsk3:pytsk3 pyewf:libewf plaso:plaso; do
  "$PY" -c "import ${m%%:*}" 2>/dev/null || MANCA="$MANCA ${m##*:}"
done
if [ -n "$MANCA" ]; then
  echo "  Librerie non disponibili qui:$MANCA"
  echo "  Mancano le funzioni che le usano (copie forensi e dischi letti dal dispositivo, timeline di plaso,"
  echo "  anteprime ridotte delle immagini)."
fi
# (3.0.8) strumenti inclusi nel pacchetto: contano come presenti (RepertIA li mette comunque davanti a quelli del sistema)
for d in sleuthkit/bin bulk_extractor exiftool testdisk poppler/bin tesseract/bin; do
  [ -d "$QUI/strumenti/$d" ] && PATH="$QUI/strumenti/$d:$PATH"
done
# strumenti che mancano (né inclusi né del sistema): solo l'elenco, qui non si installa nulla
need=""
for pair in fls:"Sleuth Kit" perl:"Perl (per ExifTool)" exiftool:ExifTool pdftotext:Poppler \
            photorec:PhotoRec tesseract:Tesseract zenity:zenity; do
  command -v "${pair%%:*}" >/dev/null 2>&1 || need="$need, ${pair##*:}"
done
if [ -n "$need" ]; then
  echo "Strumenti che questo computer non ha: ${need#, }"
  echo "  Le funzioni che li usano non ci sono; senza zenity la cartella da esaminare si indica incollando il percorso."
fi
echo
echo "Per esaminare questo computer: Triage dei dischi > Cartella o volume montato..."
echo "RepertIA legge i file che questo utente può leggere."
echo "Sul computer restano tracce di questo avvio nella cartella dell'utente: comando nella cronologia del terminale,"
echo "indirizzo locale nella cronologia del browser, file recenti e impostazioni del desktop (finestra di scelta)."
if [ "$(id -u)" = 0 ]; then
  echo "Avviato come amministratore: RepertIA legge anche i file degli altri utenti. Il browser viene aperto come"
  echo "l'utente ${SUDO_USER:-che ha avviato la sessione}; se non si apre, copia nel browser l'indirizzo che compare qui sotto."
  echo "La finestra di scelta lascia tracce anche nella cartella dell'amministratore (/root)."
fi
echo "Non sospendere il computer e non scollegare il disco esterno mentre RepertIA è aperto."
echo

cd "$QUI" || chiudi
# systemd-inhibit (del sistema): niente sospensione per inattività finché RepertIA è aperto; si usa solo se risponde
if command -v systemd-inhibit >/dev/null 2>&1 && \
   systemd-inhibit --what=idle:sleep --who=RepertIA --why="RepertIA portatile" true >/dev/null 2>&1; then
  systemd-inhibit --what=idle:sleep --who=RepertIA --why="RepertIA portatile" "$PY" "$QUI/RepertIA/forense_gui.py"
else
  "$PY" "$QUI/RepertIA/forense_gui.py"
fi
rc=$?
if [ $rc -ne 0 ]; then
  echo
  read -r -p "RepertIA si è chiuso con un errore ($rc). Premi Invio per chiudere..." _
fi
exit $rc
