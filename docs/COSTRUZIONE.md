# Costruire i pacchetti

*English: [BUILDING.md](BUILDING.md).*

I pacchetti si costruiscono partendo dai sorgenti di `src/` e dai file di `build/`. I componenti di terze parti
(Python, plaso, librerie, strumenti) **non sono nel repository**: si scaricano dai progetti originali, alle versioni
indicate in [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md).

## Prima di ogni versione

1. Numero di versione in: `src/forense_agent.py` (`APP_VERSION`), `build/windows/repertia.nsi` (`VER`),
   `build/windows/LEGGIMI.txt`, `build/mac/LEGGIMI.txt` e `build/linux/LEGGIMI.txt` (prima riga), i README_EN.txt, `build/mac/Info.plist`, `src/README.md`
   (intestazione e nomi dei pacchetti), voce in `CHANGELOG.md`; le traduzioni inglesi (`README.md`, `CHANGELOG.en.md`,
   `VALIDATION.md`, `docs/MANUAL.md`) allineate agli originali italiani.
2. `python3 -m py_compile src/*.py` (Python 3.12) e controllo del JavaScript dei due HTML
   (estrarre `<script>` e `node --check`). `python3 tools/lingua_controlla.py`: nessun testo senza traduzione in
   `src/lingua_en.json` e nessun segnaposto diverso.
3. Collaudo su Mac, Windows e Linux, in italiano e in inglese (`--lingua en`; vedi `collaudo/README.md`): tutti i controlli superati.
4. `python3 tools/controlla_pubblicazione.py . --parole <elenco privato>`: nessun dato sensibile.
5. **I pacchetti contengono `VALIDAZIONE.md`, `THIRD_PARTY_LICENSES.md` e il manuale**: dopo ogni modifica a questi
   documenti i pacchetti vanno ricostruiti, anche se il programma non cambia.
6. Tabella «Scarica» / «Download» in alto in `README.it.md` e `README.md`: aggiornare il numero di versione nei link
   diretti ai file della Release (`releases/download/v<versione>/RepertIA-<versione>-…`), uguali a quelli del testo della Release.

## iLEAPP e ALEAPP (dalla 2.20)

I casi smartphone usano iLEAPP e ALEAPP, inclusi nei pacchetti in `strumenti/ileapp` e `strumenti/aleapp`, ciascuno con
le sue librerie in `site/` (separate da quelle di RepertIA e di plaso). Sul Mac, con il Python dell'app:

    build/leapp/prepara_leapp.sh RepertIA.app/Contents/Resources/python/bin/python3 <cartella di lavoro>

produce `strum_mac` (librerie arm64), `strum_win` (librerie win_amd64 per Python 3.12, scaricate da PyPI) e `strum_linux`
(solo i programmi, gli elenchi `requirements-repertia.txt` e la cartella `wheels`: le librerie le installa `installa.sh`).
Le versioni sono fissate nello script e negli elenchi `build/leapp/requirements-*.txt`. Il collaudo smartphone
(`atteso_smartphone.json`) controlla anche le righe importate da iLEAPP e ALEAPP.

## Mac (Apple Silicon)

Struttura e componenti in [build/mac/COME_RICOSTRUIRE.txt](../build/mac/COME_RICOSTRUIRE.txt). In breve:
`RepertIA.app/Contents/` con `Info.plist`, `MacOS/RepertIA` (= `RepertIA_eseguibile`), `Resources/avvia.command`,
`Resources/repertia.icns`, `Resources/RepertIA/` (i file di `src/`, compresi `forense_lingua.py` e `lingua_en.json`), `Resources/python/` (python-build-standalone
3.12 aarch64 con plaso e i moduli libyal), `Resources/strumenti/` (7-Zip `7zz`, tessdata con `LICENSE.txt` e, dalla 3.0.8, ExifTool, PhotoRec, Poppler, Tesseract,
Sleuth Kit e bulk_extractor); accanto all'app
`Aggiorna strumenti.command`, `Avvia RepertIA portatile.command`, `Collaudo RepertIA.command`, `LEGGIMI.txt`, `README_EN.txt`, `VALIDAZIONE.md`.

```
zip -qry -X RepertIA-<versione>-Mac.zip RepertIA      # -y conserva i link simbolici di Python
```

Sleuth Kit 4.15.0 e bulk_extractor 2.2.0 (dalla 3.0.8) si compilano dai sorgenti con la ricetta
[build/ricette/compila_tsk_be.sh](../build/ricette/compila_tsk_be.sh): le librerie (libewf, libvhdi, libvmdk; abseil, re2, expat)
sono collegate dentro i programmi, che sul Mac usano solo librerie di macOS e su Linux sono collegati in modo statico.
Sorgenti, strumenti richiesti e che cosa si prende dall'uscita sono scritti in testa alla ricetta, in
`build/mac/COME_RICOSTRUIRE.txt` e in `build/linux/COME_RICOSTRUIRE.txt`.

Dopo lo zip si controlla il permesso di esecuzione di `MacOS/RepertIA`, `Resources/avvia.command` e dei due `.command` accanto all'app, poi si avvia il programma dall'app estratta: il collaudo da riga di comando non passa da questi file.

Per una nuova versione basta estrarre lo zip precedente, sostituire i file di `Resources/RepertIA/`, aggiornare
`Info.plist` e `LEGGIMI.txt` e ricomprimere.

## Linux

Struttura in [build/linux/COME_RICOSTRUIRE.txt](../build/linux/COME_RICOSTRUIRE.txt): cartella `RepertIA/` con gli script
di `build/linux/` (`installa.sh`, `RepertIA.sh`, `collaudo.sh`, `aggiorna-strumenti.sh`, `requirements-linux.txt`,
`repertia.png`, `LEGGIMI.txt`, `README_EN.txt`), `LICENSE`, `THIRD_PARTY_LICENSES.md`, `VALIDAZIONE.md`, `RepertIA/`
(i file di `src/`), `strumenti/7zip/7zz` (7z2606-linux-x64.tar.xz) e `strumenti/tessdata` (come nel pacchetto Mac, con `LICENSE.txt`).
Dalla 3.0.8 l'archivio contiene anche `python/`: Python (python-build-standalone, la stessa versione dei pacchetti Mac
e Windows) con plaso e le librerie di `requirements-linux.txt` per Intel/AMD a 64 bit, prese dai pacchetti binari di
PyPI, senza collegamenti simbolici. Sulle altre architetture Python, plaso e le librerie li prepara `installa.sh` sul
computer di destinazione.
Dalla 3.0.8 l'archivio contiene anche, in `strumenti/` e per Intel/AMD a 64 bit, gli strumenti forensi: ExifTool,
PhotoRec, Poppler, Tesseract, Sleuth Kit 4.15.0 e bulk_extractor 2.2.0. Gli ultimi due si compilano su Linux con
`build/ricette/compila_tsk_be.sh` (collegamento statico; per bulk_extractor con `build/ricette/utenti_da_file.c`):
pacchetti richiesti e spiegazioni in `build/linux/COME_RICOSTRUIRE.txt`.

```
tar --owner=0 --group=0 -czf RepertIA-<versione>-Linux.tar.gz RepertIA     # script e 7zz eseguibili
```

## Windows

Struttura dell'installazione e ricette dei componenti (Python, plaso, Sleuth Kit, ExifTool, Poppler, PhotoRec,
7-Zip, Tesseract, bulk_extractor compilato con MinGW-w64) in
[build/windows/COME_RICOSTRUIRE.txt](../build/windows/COME_RICOSTRUIRE.txt). La cartella `app\` dell'installer
contiene `RepertIA.bat`, `Aggiorna strumenti.bat`, `Collaudo.bat`, `LEGGIMI.txt`, `README_EN.txt`, `repertia.ico`, `RepertIA\`
(i file di `src/`, compresi `forense_lingua.py` e `lingua_en.json`), `python\`, `strumenti\`. Mettere in `app\` anche `LICENSE`, `THIRD_PARTY_LICENSES.md` e `VALIDAZIONE.md`: `File /r app\*.*` li
include nell'installer. L'installer è bilingue: accanto a `repertia.nsi` servono `LEGGIMI.txt` e `README_EN.txt`
(pagina «Licenza» in italiano o in inglese). Il `LEGGIMI.txt` di Windows contiene in fondo il testo completo dell'AGPL (pagina «Licenza»
dell'installer).

**Installer** (con NSIS):

```
LC_ALL=en_US.UTF-8 makensis -DVER=<versione> repertia.nsi        # -> RepertIA-<versione>-Setup.exe
```

Su macOS (makensis di Homebrew) `LC_ALL` va impostato: con una shell senza lingua (`LANG` vuoto) makensis 3.13 si interrompe subito con `std::bad_alloc`. La cartella `app\` si ottiene estraendo lo zip portatile della stessa versione e rinominando `RepertIA\` in `app\`.

**Versione portatile:** lo zip della cartella `app\` rinominata `RepertIA\` (si avvia con `RepertIA.bat`).

### Senza NSIS: aggiornare un installer esistente

`build/windows/nsis_x.py` estrae un installer NSIS 3 (Unicode, LZMA solido) senza 7-Zip;
`build/windows/nsis_patch.py` ne crea uno nuovo sostituendo alcuni file:

```
python3 nsis_patch.py RepertIA-<vecchia>-Setup.exe RepertIA-<nuova>-Setup.exe <vecchia> <nuova> \
    RepertIA/forense_agent.py=src/forense_agent.py  RepertIA/README.md=src/README.md  LEGGIMI.txt=build/windows/LEGGIMI.txt ...
```

Limiti: può solo **sostituire** file già presenti (non aggiungerne); le due versioni devono avere lo stesso numero di
caratteri (es. 2.17.2 → 2.18.0); la risorsa di versione dell'eseguibile non cambia (cambiarla romperebbe il CRC del
disinstallatore). Lo script ricalcola il CRC di NSIS (dal byte 512) e gli offset dei dati. Verifica sempre il
risultato: `python3 nsis_x.py <nuovo>.exe prova/` e confronto con la cartella attesa.

## Pubblicare una versione

0. Controllo dei pacchetti finali: `python3 tools/controlla_pacchetti.py <cartella dei pacchetti>` (permessi, link, versione, file necessari, sorgenti uguali a `src/`, Setup uguale allo zip, impronte, avvio dallo zip Mac). Poi a mano: doppio clic sull'app dallo zip **scaricato**, Setup su Windows.
1. Collaudo su Mac, Windows e Linux e controllo dei dati: `python3 tools/controlla_pubblicazione.py .` (con `--parole` e un
   elenco privato, mai nel repository) deve dire «nessun dato sensibile».
2. `git commit -s`, `git tag v<versione>`, `git push origin main v<versione>`.
3. Release dal tag con: i pacchetti Mac, Windows e Linux, `RepertIA-collaudo.zip` (con `LEGGIMI.txt` e `LICENZE/`), gli
   archivi dei sorgenti dei componenti GPL/LGPL inclusi nei pacchetti (vedi THIRD_PARTY_LICENSES.md) e `SHA256SUMS.txt`
   (`shasum -a 256 *.zip *.exe *.tar.gz *.tar *.tar.xz > SHA256SUMS.txt`). GitHub elenca gli allegati in ordine
   alfabetico: l'ordine voluto si dà con una tabella di link nel testo della Release.
4. Nel testo della Release: le novità (dal CHANGELOG), cosa non è stato provato, il richiamo al collaudo.
