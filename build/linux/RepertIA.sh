#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
# RepertIA - By silvexe (Linux). Avvia l'interfaccia nel browser.
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1
export PYTHONDONTWRITEBYTECODE=1
# (3.0.8) solo le librerie di RepertIA: non quelle che l'utente ha in ~/.local/lib/python3.NN
export PYTHONNOUSERSITE=1
printf '\033]0;RepertIA\007'
echo "== RepertIA - By silvexe =="
echo "Analisi forense con IA locale: i dati restano su questo computer."
echo "Lascia aperta questa finestra mentre usi RepertIA. Per uscire: pulsante Chiudi in alto a destra nella pagina (oppure chiudi questa finestra)."
echo
# (3.0.8) python/ è già nel pacchetto (Intel/AMD): il primo avvio si riconosce dalle librerie di iLEAPP, che installa.sh
# mette in strumenti/ileapp/site; l'installazione serve anche se il Python incluso qui non parte (altra architettura)
if ! "$DIR/python/bin/python3" -c 'import sys' 2>/dev/null || [ ! -d "$DIR/strumenti/ileapp/site" ]; then
  echo "Primo avvio: eseguo l'installazione (installa.sh)."
  bash "$DIR/installa.sh"; rc=$?
  # 2 = installazione incompleta (lo ha già detto installa.sh): RepertIA parte lo stesso, senza quelle funzioni
  [ "$rc" = 0 ] || [ "$rc" = 2 ] || exit 1
fi
# (3.0.8) strumenti inclusi nel pacchetto: contano come presenti (RepertIA li mette comunque davanti a quelli del sistema)
for d in sleuthkit/bin bulk_extractor exiftool testdisk poppler/bin tesseract/bin; do
  [ -d "$DIR/strumenti/$d" ] && PATH="$DIR/strumenti/$d:$PATH"
done
# (3.0.8) ewfexport (ewf-tools) non è più richiesto: le copie E01 si leggono con lo Sleuth Kit incluso
need=""
for pair in fls:sleuthkit exiftool:libimage-exiftool-perl pdftotext:poppler-utils \
            photorec:testdisk tesseract:tesseract-ocr zenity:zenity; do
  command -v "${pair%%:*}" >/dev/null 2>&1 || need="$need ${pair##*:}"
done
if [ -n "$need" ]; then
  echo "Mancano alcuni strumenti:$need"
  echo "Su Intel/AMD a 64 bit sono nel pacchetto: scarica di nuovo il pacchetto completo."
  echo "In alternativa:  sudo apt install$need   (oppure rilancia installa.sh)"
  command -v fls >/dev/null 2>&1 || echo "(Senza Sleuth Kit RepertIA non può analizzare le copie.)"
  read -r -p "Premi Invio per continuare comunque..." _
fi
exec "$DIR/python/bin/python3" "$DIR/RepertIA/forense_gui.py"
