#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
# RepertIA - Versioni e aggiornamento degli strumenti (Linux). Serve internet.
# (3.0.8) Su Intel/AMD a 64 bit Sleuth Kit (con libewf dentro), bulk_extractor, ExifTool, Poppler, PhotoRec e Tesseract
# sono nel pacchetto (strumenti/) e RepertIA usa quelli: si aggiornano installando una nuova versione di RepertIA, come
# plaso e i moduli Python di python/. Con apt si aggiornano solo gli strumenti della distribuzione che sono installati.
# I programmi di libewf (ewfexport, ewfinfo, ewfverify) sono facoltativi: il pacchetto non li contiene.
DIR="$(cd "$(dirname "$0")" && pwd)"
S="$DIR/strumenti"
# gli strumenti inclusi vengono prima di quelli del sistema, come quando RepertIA è aperto
for d in sleuthkit/bin bulk_extractor exiftool testdisk poppler/bin tesseract/bin; do
  [ -d "$S/$d" ] && PATH="$S/$d:$PATH"
done
origine() {   # (incluso) se il programma è quello del pacchetto, (sistema) altrimenti
  local p; p="$(command -v "$1" 2>/dev/null)"
  case "$p" in "") ;; "$S"/*) echo " (incluso)" ;; *) echo " (sistema)" ;; esac
}
versioni() {
  echo "  Sleuth Kit: $(fls -V 2>/dev/null || echo 'non presente')$(origine fls)"
  echo "  libewf:     $(if command -v ewfexport >/dev/null 2>&1; then ewfexport -V 2>&1 | head -1; else echo 'ewfexport non presente (facoltativo: le copie E01 si leggono con Sleuth Kit)'; fi)"
  echo "  exiftool:   $(exiftool -ver 2>/dev/null || echo 'non presente')$(origine exiftool)"
  echo "  pdftotext:  $(pdftotext -v 2>&1 | head -1 || echo 'non presente')$(origine pdftotext)"
  echo "  PhotoRec:   $(photorec /version 2>/dev/null | grep -m1 '^Version' || echo 'non presente')$(origine photorec)"
  echo "  bulk_extr.: $(if command -v bulk_extractor >/dev/null 2>&1; then bulk_extractor -V 2>/dev/null | head -1; else echo 'non presente (vedi LEGGIMI.txt)'; fi)$(origine bulk_extractor)"
  echo "  tesseract:  $(tesseract --version 2>/dev/null | head -1 || echo 'non presente')$(origine tesseract)"
  echo "  7-Zip:      $("$DIR/strumenti/7zip/7zz" 2>/dev/null | grep -m1 7-Zip || echo 'non incluso')"
  echo "  plaso:      $("$DIR/python/bin/python3" -m plaso.scripts.log2timeline --version 2>&1 | tail -1) (incluso)"
}
echo "== RepertIA - Aggiornamento strumenti =="
echo "Versioni attuali:"; versioni; echo
echo "Gli strumenti segnati (incluso) fanno parte di RepertIA: si aggiornano installando una nuova versione."
echo "Facoltativo: i programmi di libewf (ewfexport, ewfinfo, ewfverify) si installano con: sudo apt install ewf-tools"
echo
if command -v apt-get >/dev/null 2>&1; then
  # (3.0.2) solo i pacchetti installati: uno assente o con un altro nome non deve bloccare gli altri
  sudo apt-get update
  SU=""
  for p in sleuthkit ewf-tools testdisk poppler-utils libimage-exiftool-perl tesseract-ocr tesseract-ocr-ita bulk-extractor; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "ok installed" && SU="$SU $p"
  done
  [ -n "$SU" ] && sudo apt-get install --only-upgrade -y $SU
  echo; echo "Versioni dopo l'aggiornamento:"; versioni
fi
echo
read -r -p "Fatto. Premi Invio per chiudere..." _
