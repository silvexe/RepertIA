@echo off
rem SPDX-License-Identifier: AGPL-3.0-or-later
rem Copyright (C) 2026 silvexe
rem RepertIA - By silvexe: avvio PORTATILE (Windows), per il triage di un computer acceso da un disco esterno.
rem Si lancia dalla cartella RepertIA copiata su una pendrive o su un disco esterno, accanto a RepertIA.bat.
rem Non installa nulla e non usa la rete. Impostazioni, casi, registri e file temporanei restano nella cartella
rem "RepertIA-dati" accanto a questo file, non nella cartella dell'utente del computer in esame.
rem Usa solo Python e gli strumenti inclusi nel pacchetto, non i programmi installati sul computer.
rem Solo caratteri ASCII, niente etichette e niente goto: il file deve funzionare anche con gli a capo LF.
chcp 65001 >nul
title RepertIA portatile - By silvexe
cd /d "%~dp0"
echo == RepertIA portatile - By silvexe ==
echo Avvio da disco esterno: non installa nulla e non usa la rete.
echo Lascia aperta questa finestra mentre usi RepertIA. Per uscire: pulsante Chiudi in alto a destra nella pagina.
echo.

set "MANCA="
if not exist "%~dp0python\python.exe" set "MANCA=1"
if not exist "%~dp0RepertIA\forense_gui.py" set "MANCA=1"
if defined MANCA echo Python o RepertIA non trovati accanto a questo file: %~dp0
if defined MANCA echo Copia sul disco esterno l'intera cartella RepertIA del pacchetto.
if defined MANCA pause
if defined MANCA exit /b 1

rem dati sul disco esterno
set "DATI=%~dp0RepertIA-dati"
mkdir "%DATI%\casi" 2>nul
mkdir "%DATI%\impostazioni" 2>nul
mkdir "%DATI%\tmp" 2>nul
echo.>"%DATI%\tmp\.prova" 2>nul
set "SCRIVE="
if exist "%DATI%\tmp\.prova" set "SCRIVE=1"
del "%DATI%\tmp\.prova" >nul 2>&1
if not defined SCRIVE echo Non riesco a scrivere in %DATI%
if not defined SCRIVE echo Il disco esterno deve essere scrivibile: casi e registri vanno sul disco esterno, non sul computer in esame.
if not defined SCRIVE pause
if not defined SCRIVE exit /b 1

rem avviato dal disco del computer in esame? Si avvisa: i casi finirebbero sul disco da esaminare
set "INTERNO="
if /i "%~d0"=="%SystemDrive%" set "INTERNO=1"
if defined INTERNO echo ATTENZIONE: questa cartella sta sul disco di sistema di questo computer, %SystemDrive% e non su un disco esterno.
if defined INTERNO echo Per il triage di questo computer RepertIA va avviato da una pendrive o da un disco esterno.
if defined INTERNO echo Premi un tasto per continuare comunque, per le prove, oppure chiudi questa finestra per uscire.
if defined INTERNO pause >nul
if defined INTERNO echo.

set "FORENSE_IMPOSTAZIONI=%DATI%\impostazioni\impostazioni.json"
set "FORENSE_CASI=%DATI%\casi"
set "TEMP=%DATI%\tmp"
set "TMP=%DATI%\tmp"
set "TMPDIR=%DATI%\tmp"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
set PYTHONDONTWRITEBYTECODE=1
set PYTHONNOUSERSITE=1
set REPERTIA_PORTATILE=1
rem solo i programmi di Windows: niente strumenti installati sul computer in esame, quelli inclusi li aggiunge RepertIA
set "PATH=%SystemRoot%\System32;%SystemRoot%;%SystemRoot%\System32\Wbem;%SystemRoot%\System32\WindowsPowerShell\v1.0"

echo Dati, cioe' casi, impostazioni e registri: %DATI%
echo Per esaminare questo computer: Triage dei dischi, poi "Cartella o volume montato...".
echo Per leggere anche le cartelle degli altri utenti e i dischi come dispositivo, questo file va avviato
echo con "Esegui come amministratore" dal clic destro: va annotato nel verbale.
echo.
echo Non sospendere il computer e non scollegare il disco esterno mentre usi RepertIA.
echo.

"%~dp0python\python.exe" "%~dp0RepertIA\forense_gui.py"
if errorlevel 1 pause
