#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
# RepertIA - By silvexe: avvio PORTATILE (Mac Apple Silicon), per il triage di un computer acceso da un disco esterno.
# Si lancia dalla cartella RepertIA copiata su una pendrive o su un disco esterno, accanto a RepertIA.app.
# Non installa nulla e non usa la rete: niente Homebrew. Impostazioni, casi, registri e file temporanei restano
# nella cartella «RepertIA-dati» accanto a questo file, non nella cartella dell'utente del computer in esame.
# Usa solo Python e gli strumenti inclusi nell'app (dalla 3.0.8 anche ExifTool, PhotoRec, Poppler, Tesseract,
# Sleuth Kit con libewf dentro e bulk_extractor): tutte le funzioni, senza Homebrew.
QUI="$(cd "$(dirname "$0")" && pwd)"
RES="$QUI/RepertIA.app/Contents/Resources"
printf '\033]0;RepertIA portatile\007'
clear
echo "== RepertIA portatile - By silvexe =="
echo "Avvio da disco esterno: non installa nulla e non usa la rete."
echo "Lascia aperta questa finestra mentre usi RepertIA. Per uscire: pulsante Chiudi in alto a destra nella pagina."
echo

chiudi() { echo; read -r -p "Premi Invio per chiudere..." _; exit 1; }

if [ "$(uname -m)" != "arm64" ]; then
  echo "Questa versione di RepertIA è per Mac Apple Silicon (M1 o successivi)."
  chiudi
fi
if [ ! -f "$RES/RepertIA/forense_gui.py" ]; then
  echo "RepertIA.app non trovata accanto a questo file: $QUI"
  echo "Copia sul disco esterno l'intera cartella RepertIA del pacchetto."
  chiudi
fi

# Python incluso: il file vero (python3.NN), non il collegamento python3, che su exFAT non esiste
PY=""
for p in "$RES"/python/bin/python3.[0-9]*; do
  case "$p" in *-config) continue ;; esac
  [ -f "$p" ] && [ ! -L "$p" ] && PY="$p" && break
done
if [ -z "$PY" ]; then
  echo "Python incluso non trovato in $RES/python/bin"
  chiudi
fi
# file copiati o scaricati: macOS li mette in quarantena e bloccherebbe il Python incluso (si scrive solo qui, sul disco esterno)
xattr -dr com.apple.quarantine "$QUI/RepertIA.app" 2>/dev/null
chmod +x "$PY" 2>/dev/null

# dati sul disco esterno
DATI="$QUI/RepertIA-dati"
if ! mkdir -p "$DATI/casi" "$DATI/impostazioni" "$DATI/tmp" 2>/dev/null || ! touch "$DATI/tmp/.prova" 2>/dev/null; then
  echo "Non riesco a scrivere in $DATI"
  echo "Il disco esterno deve essere scrivibile: casi e registri vanno lì, non sul computer in esame."
  chiudi
fi
rm -f "$DATI/tmp/.prova"

# avviato dal disco del computer in esame? Si avvisa: i casi finirebbero sul disco da esaminare
if [ "$(stat -f %d "$QUI" 2>/dev/null)" = "$(stat -f %d "$HOME" 2>/dev/null)" ]; then
  echo "ATTENZIONE: questa cartella sta sul disco di questo computer, non su un disco esterno."
  echo "Per il triage di questo computer RepertIA va avviato da una pendrive o da un disco esterno."
  read -r -p "Premi Invio per continuare comunque (prove), Ctrl+C per uscire..." _
  echo
fi

export FORENSE_IMPOSTAZIONI="$DATI/impostazioni/impostazioni.json"
export FORENSE_CASI="$DATI/casi"
export TMPDIR="$DATI/tmp/"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONNOUSERSITE=1
export REPERTIA_PORTATILE=1
# solo i programmi di macOS: niente Homebrew del computer in esame (gli strumenti inclusi li aggiunge RepertIA)
export PATH="/usr/bin:/bin:/usr/sbin:/sbin"

echo "Dati (casi, impostazioni, registri): $DATI"
echo "Per esaminare questo Mac: Triage dei dischi > Cartella o volume montato..."
echo "Perché RepertIA legga anche le cartelle protette, il Terminale deve avere «Accesso completo al disco»"
echo "(Impostazioni di Sistema > Privacy e sicurezza): è una modifica al computer in esame, da annotare."
echo
if [ -x "$RES/strumenti/sleuthkit/bin/fls" ]; then
  echo "Gli strumenti sono inclusi: copie forensi e dischi letti dal dispositivo (Sleuth Kit), ricerca nei dati grezzi"
  echo "  (bulk_extractor), metadati (ExifTool), testo dei PDF (Poppler), OCR (Tesseract), recupero dei file (PhotoRec)."
else
  echo "In questa copia mancano Sleuth Kit e bulk_extractor: niente copie forensi, dischi letti dal dispositivo"
  echo "  e ricerca nei dati grezzi. Metadati, testo dei PDF, OCR e recupero dei file sono inclusi."
fi
echo

echo "Non mandare il Mac in stop e non scollegare il disco esterno mentre RepertIA è aperto: il programma"
echo "si chiuderebbe. Finché resta aperto lo stop automatico è sospeso; a batteria non chiudere il coperchio."
echo

cd "$RES" || chiudi
# caffeinate (di macOS): niente stop per inattività finché RepertIA è aperto; dopo uno stop il programma non
# riesce più a rileggersi dal disco esterno e cade (SIGBUS, provato il 04/12/2026 da una chiavetta exFAT)
if [ -x /usr/bin/caffeinate ]; then
  /usr/bin/caffeinate -i -s "$PY" "$RES/RepertIA/forense_gui.py"
else
  "$PY" "$RES/RepertIA/forense_gui.py"
fi
rc=$?
# uscita pulita (pulsante «Chiudi» o Ctrl+C): si chiude anche questa finestra del Terminale (come avvia.command)
if [ $rc -eq 0 ] && T=$(tty 2>/dev/null); then
  nohup /bin/sh -c "sleep 1; /usr/bin/osascript -e 'tell application \"Terminal\"' \
    -e 'repeat with w in windows' -e 'if tty of selected tab of w is \"$T\" then' -e 'close w' -e 'exit repeat' \
    -e 'end if' -e 'end repeat' -e 'end tell'" >/dev/null 2>&1 &
fi
exit $rc
