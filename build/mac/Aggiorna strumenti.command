#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
# RepertIA - Strumenti (Mac Apple Silicon): mostra le versioni in uso e, solo se lo si chiede, usa Homebrew.
# Dalla 3.0.8 Sleuth Kit (con libewf dentro), exiftool, poppler, PhotoRec, bulk_extractor e Tesseract sono inclusi
# nell'app, come Python, openai e plaso: si aggiornano installando una nuova versione di RepertIA, e RepertIA usa
# sempre quelli inclusi. Homebrew è facoltativo: serve per i programmi di libewf (ewfexport, ewfinfo, ewfverify), che
# l'app non contiene, e per gli strumenti che in una copia incompleta dovessero mancare. Serve internet solo per quello.
cd "$(dirname "$0")" || exit 1
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
APP=""
BREW="$(command -v brew 2>/dev/null)"
for a in "$(pwd)/RepertIA.app" "/Applications/RepertIA.app" "$HOME/Applications/RepertIA.app"; do
  [ -x "$a/Contents/Resources/python/bin/python3" ] && APP="$a" && break
done

# gli strumenti inclusi nell'app vengono prima di quelli del sistema, come quando RepertIA è aperto
S="/RepertIA.app-non-trovata"
[ -n "$APP" ] && S="$APP/Contents/Resources/strumenti"
if [ -d "$S" ]; then
  for d in sleuthkit/bin bulk_extractor exiftool testdisk poppler/bin tesseract/bin; do
    [ -d "$S/$d" ] && PATH="$S/$d:$PATH"
  done
fi

origine() {   # (incluso) se il programma è quello dell'app, (Homebrew o sistema) altrimenti
  local p; p="$(command -v "$1" 2>/dev/null)"
  case "$p" in "") ;; "$S"/*) echo " (incluso)" ;; *) echo " (Homebrew o sistema)" ;; esac
}
versioni() {
  echo "  Sleuth Kit: $(fls -V 2>/dev/null || echo 'non presente')$(origine fls)"
  echo "  exiftool:   $(exiftool -ver 2>/dev/null || echo 'non presente')$(origine exiftool)"
  echo "  pdftotext:  $(if command -v pdftotext >/dev/null 2>&1; then pdftotext -v 2>&1 | head -1; else echo 'non presente'; fi)$(origine pdftotext)"
  echo "  PhotoRec:   $(photorec /version 2>/dev/null | grep -m1 'PhotoRec' || echo 'non presente')$(origine photorec)"
  echo "  bulk_extr.: $(bulk_extractor -V 2>/dev/null || echo 'non presente')$(origine bulk_extractor)"
  echo "  tesseract:  $(tesseract --version 2>/dev/null | head -1 || echo 'non presente')$(origine tesseract)"
  echo "  libewf:     $(if command -v ewfexport >/dev/null 2>&1; then ewfexport -V 2>&1 | head -1; else echo 'ewfexport non presente (facoltativo: le copie E01 si leggono con Sleuth Kit)'; fi)"
  if [ -n "$APP" ]; then
    echo "  plaso:      $("$APP/Contents/Resources/python/bin/python3" -m plaso.scripts.log2timeline --version 2>&1 | tail -1) (incluso)"
  else
    echo "  plaso:      (RepertIA.app non trovata)"
  fi
}

echo "== RepertIA - Strumenti =="
echo "Versioni in uso:"
versioni
echo
echo "Gli strumenti segnati (incluso) fanno parte di RepertIA: si aggiornano installando una nuova versione."
# con Homebrew: libewf (sempre facoltativo) e gli strumenti che in questa copia non sono inclusi
lista="libewf"
for pair in fls:sleuthkit exiftool:exiftool pdftotext:poppler photorec:testdisk bulk_extractor:bulk_extractor tesseract:tesseract; do
  case "$(command -v "${pair%%:*}" 2>/dev/null)" in "$S"/*) ;; *) lista="$lista ${pair##*:}" ;; esac
done
if [ -z "$BREW" ]; then
  echo "Homebrew non è installato: non serve. Chi vuole anche i programmi di libewf (ewfexport, ewfinfo, ewfverify)"
  echo "può installarlo da https://brew.sh e riaprire questo file."
else
  echo "Homebrew è installato. Facoltativo: installare o aggiornare con Homebrew: $lista (serve internet)."
  read -r -p "Procedo? [s/N] " r
  case "$r" in
    s|S|si|sì|SI|Si|y|Y)
      "$BREW" update
      for f in $lista; do
        if "$BREW" list "$f" >/dev/null 2>&1; then "$BREW" upgrade "$f" 2>/dev/null; else "$BREW" install "$f"; fi
      done
      echo
      echo "Versioni dopo l'aggiornamento:"
      versioni ;;
    *) echo "Nessuna modifica." ;;
  esac
fi
echo
read -r -p "Premi Invio per chiudere..." _
