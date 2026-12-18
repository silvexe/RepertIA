<p align="center">
  <img src="docs/media/repertia-icon.png" alt="RepertIA icon" width="128" height="128">
</p>

<h1 align="center">RepertIA</h1>

<p align="center"><b>Forensic analysis of disk and USB drive images, smartphone extractions and drone flight logs, with a local, offline AI assistant.</b></p>

<p align="center">
  <a href="https://github.com/silvexe/RepertIA/releases/latest"><img src="https://img.shields.io/github/v/release/silvexe/RepertIA?label=download&color=0e6b6b" alt="download"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="license: AGPL-3.0-or-later"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey" alt="platform: Windows, macOS, Linux">
  <img src="https://img.shields.io/badge/AI-local%20%26%20offline-0e6b6b" alt="AI">
  <a href="#tested-against-public-reference-data"><img src="https://img.shields.io/badge/tested%20on-NIST%20%26%20public%20reference%20data-2e7d32" alt="tested on NIST and public reference data"></a>
</p>

🇮🇹 **Versione italiana: [README.it.md](README.it.md)**

![RepertIA: a simulated demo flight animated on the local map](docs/media/repertia-demo.gif)

🎬 **Watch the demo** (test data from a public image by Josh Hickman and a simulated flight, declared in the video). Download: [English](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-demo-3.0.8-en.mp4) · [Italian](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-demo-3.0.8-it.mp4)




https://github.com/user-attachments/assets/9b5ff179-04fd-4637-8819-86fdb45491a7




📘 **Illustrated guide:** [Italian and English, one page](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-guida-3.0.8.html)

RepertIA analyses forensic images (E01, raw/dd, dmg), from 2.20 full file system extractions of iPhones and Android
phones, from 3.0 drone flight logs and, from 3.0.2, logical sources (zip, tar, 7z and rar archives, FTK Imager AD1
logical images, ISO and UDF CD/DVD images or a folder) and, from 3.0.4, RAM memory dumps of Windows computers and, from 3.0.6, chats exported from WhatsApp and, from 3.0.7, disks and pen drives connected to the computer (read-only triage; from 3.0.8 also with RepertIA started from an external disk), from a
single local web interface, on Apple Silicon Macs, Windows or Linux. It uses established forensic tools (The Sleuth Kit, libewf, plaso, PhotoRec, bulk_extractor,
ExifTool, libyal) and gathers their results into a case you can browse with filters, timelines and previews. An optional
language model running on the analyst's own computer answers questions in English or Italian, citing files, offsets and
inodes.
**No data leaves the computer**: no cloud, no accounts, no telemetry; the interface listens only on 127.0.0.1.

**RepertIA works completely WITHOUT artificial intelligence.** The local AI model is **not included** in the packages:
it is an optional choice of the user (LM Studio, llama-server or Ollama), which can be used or not. Without a model all
analyses, searches and reports work just the same.

## Tested against public reference data

RepertIA has been tested on public images prepared by others, with the expected answers written by their authors. We ran
the tests ourselves and publish data, method and [scripts](tools/prove/) so that anyone can repeat them.

| Test | Reference data | Result |
|---|---|---|
| **Deleted file recovery** | 90 NIST CFTT "Deleted File Recovery" images | Complete and correct files: **first or tied for first** against the published reports, on FAT, exFAT, NTFS and ext. On exFAT **all of them** (273/273 and 376/376) → [details](docs/prove/nist-dfr-carving.md) |
| **Image carving** | 26 NIST CFTT "Graphic File Carving" images (2014 and 2023) | Whole files, also not aligned to sectors: **equal to the best published result**, zero false positives. Fragmented files (2014): **below** the best → [details](docs/prove/nist-dfr-carving.md) |
| **Full case** | NIST CFReDS "Data Leakage" (PC, USB stick, CD-R), 60 questions with official answers | **53 questions checked on the images: answers identical to NIST's**, except a few explained differences between the data in the images and the NIST answers (and one e-mail in the unused space of the OST, which RepertIA does not read); the other 7 are analyst reasoning. Seven defects found and fixed → [details](docs/prove/nist-data-leakage.md) |
| **Smartphones** | Joshua Hickman's Android 14 and iOS 17, with the diary of actions | **All 262 actions present in the phones' data** found, with the right details even where the diary has the wrong direction, time or number (5 cases). The other 2 in the diary are not in the phone's log → [details](docs/prove/smartphone-hickman.md) |

This is not a certification: NIST and Joshua Hickman did not test RepertIA. We used their public data.

## Screenshots

*Real screenshots of RepertIA, made with public or constructed test data and fictional names.*

![File system tree with a deleted entry](docs/img/en/results.jpg)

### What you can load

| Mass storage | Smartphones |
|---|---|
| <img src="docs/img/en/load-mass-storage.jpg" alt="Choosing a forensic copy of a disk" width="420"> | <img src="docs/img/en/load-smartphone.jpg" alt="Choosing a smartphone extraction" width="420"> |
| Forensic copies of disks, SSDs, pendrives and cards: E01, raw/dd, img, dmg | Full file system extractions of iPhone and Android (Cellebrite, GrayKey, others): zip, tar, tar.gz or folder. Optional: iOS keychain and sysdiagnose |

From 3.0.8 every package has a **portable start**: you extract it to a pen drive or an external disk and start it from the computer to be examined, with nothing installed and no network (`RepertIA portatile.bat`, `Avvia RepertIA portatile.command`, `RepertIA-portatile.sh`). Cases, settings and temporary files stay on the external disk, and the case and the report state that RepertIA was started this way. From there you can go deeper with the same functions as in normal use, because the Mac, Windows and Linux (64-bit Intel/AMD) packages contain the same tools. In the triage of a mounted volume RepertIA opens files and folders asking the system not to move their **last access** date (Windows and Linux; macOS has no equivalent), records in the log the starting date of every file it opens and, if it has changed after reading, writes that down.

From 3.0.7 also **disk triage**, without imaging first: external disks and pen drives and, to examine a running computer, the disks and volumes of that computer. From the start page, **Disk triage**: the case opens in a few seconds, the folders are read from the disk when you open them and, on NTFS volumes, a name index of the whole volume is ready in a couple of minutes; the other analyses are started by the analyst when needed. **Folder or mounted volume…** opens in the same way a volume read through the system (encrypted and unlocked, on the network, or the APFS volumes of a running Mac even with FileVault): only the files present. RepertIA opens the device read-only, but **it does not replace a write blocker** (and on a running computer none is possible): it says so in the selection window, in the case and in the report, where the read-only state detected by the system and the write blocker declared by the operator are kept apart. With **Selective acquisition** the chosen files, also from several sections, go into a zip with the original path, dates, state and SHA-256 of each file, which can be reopened as a logical source.

| Choosing the device | Selective acquisition |
|---|---|
| <img src="docs/img/en/device.jpg" alt="Choosing a connected disk or pen drive" width="420"> | <img src="docs/img/en/selective-acquisition.jpg" alt="Selective acquisition of the chosen files" width="420"> |
| External devices only, with model, size and the write blocker warning (test device) | The chosen files in an archive with manifest and hashes |

From 3.0.6 also **chats exported from WhatsApp** (iPhone and Android “Export chat”, zip or folder, with or without media): as a logical source or, in every type of case, with an additional analysis that also looks inside zips. In disk and smartphone images a notice when the case opens says how many there are and opens the selection window. Times stay as the phone's time until you choose to adjust them to the case time zone.

From 3.0.4 also **RAM memory dumps** of Windows computers (raw, mem, vmem, crash dump), from the same page as mass storage: processes, network connections, modules, drivers, scheduled tasks, services and users read with MemProcFS, plus the Windows artifacts from the registry still in memory. Nothing is downloaded from the internet while a case is open.

| Choosing the dump | Processes in memory |
|---|---|
| <img src="docs/img/en/load-ram.jpg" alt="Choosing a RAM memory dump" width="420"> | <img src="docs/img/en/ram.jpg" alt="Processes read from a RAM memory dump" width="420"> |
| The dump is chosen like a forensic copy, with the box "It is a RAM memory dump" | Every process with PID, command line, parent process and user (public test dump) |

From 3.0.2 also **🗂️ Logical source**: files already collected by others (zip, tar, tar.gz, 7z, rar, FTK Imager AD1 logical images with FTK's hashes checked file by file, ISO 9660 and UDF CD/DVD images, a folder).

<details>
<summary><b>More screenshots</b></summary>

<br>

**Timeline**: from 3.0.4 on a page of its own, from the button in the top bar; activity chart and events, with filters by date, event and source.

<img src="docs/img/en/timeline.jpg" alt="Timeline" width="800">

**Search**: words, regular expressions or hashes, down to the raw bytes of the copy.

<img src="docs/img/en/search.jpg" alt="Search" width="800">

**Chats**: conversations with database, table and row of each message. Here iMessage from a public test image.

<img src="docs/img/en/chat.jpg" alt="Chat view" width="800">
**Chats exported from WhatsApp** (3.0.6): chats saved with “Export chat”, with attachments, who exported them and the declared time zone. Here a made-up chat.

<img src="docs/img/en/exported-chats.jpg" alt="Chat exported from WhatsApp" width="800">

**Electronic invoices and signed files** (3.0.7): Italian XML invoices are shown as tables, also inside a `.p7m`; for signed files you see the document with signer and date (the signature is not verified, and RepertIA says so). Here a made-up invoice.

<img src="docs/img/en/invoice.jpg" alt="Electronic invoice shown as tables" width="800">

**Video mosaic** (3.0.7): 16 frames at regular intervals, each with its time, to get an idea of the footage without playing it.

<img src="docs/img/en/mosaic.jpg" alt="Mosaic of a video" width="800">

**iOS sysdiagnose**: acquired separately and read with iLEAPP.

<img src="docs/img/en/sysdiagnose.jpg" alt="Sysdiagnose rows" width="800">

**Keychain**: passwords, keys and tokens stay hidden; showing one is recorded in the log (fake keychain).

<img src="docs/img/en/secret-values.jpg" alt="Hidden secret values" width="800">

**Operating system highlighted** (3.0.8): for each partition with a system, type, version and installation date with their source, in the case panel, in the Summary and in the report. Here the public M57-Jean image.

<img src="docs/img/en/operating-system.jpg" alt="Operating system box in the case panel" width="800">

**Exported conversation** (3.0.8): questions and AI answers in an HTML, PDF or Word document to attach to a report, with the case data, the model used and the warning that the answers must be verified.

<img src="docs/img/en/export-conversation.jpg" alt="Window for exporting the conversation" width="800">

**AI findings**: every finding starts as "to be checked" until the analyst confirms it. No. 1 here contains a real model error, a local time labelled as UTC: that is why it must be checked.

<img src="docs/img/en/findings.jpg" alt="AI findings to be checked and verified" width="320">

</details>

## Download

| System | File |
|---|---|
| Windows (installer) | [RepertIA-3.0.8-Setup.exe](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-3.0.8-Setup.exe) |
| Windows (portable) | [RepertIA-3.0.8-Windows.zip](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-3.0.8-Windows.zip) |
| Mac (Apple Silicon) | [RepertIA-3.0.8-Mac.zip](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-3.0.8-Mac.zip) |
| Linux x86_64 | [RepertIA-3.0.8-Linux.tar.gz](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-3.0.8-Linux.tar.gz) |
| Acceptance test (*collaudo*) | [RepertIA-collaudo.zip](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-collaudo.zip) |
| SHA-256 checksums | [SHA256SUMS.txt](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/SHA256SUMS.txt) |
| Checksum signature | [SHA256SUMS.txt.minisig](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/SHA256SUMS.txt.minisig) |
| Illustrated guide (HTML) | [Italian and English](https://github.com/silvexe/RepertIA/releases/download/v3.0.8/RepertIA-guida-3.0.8.html) |

All versions: <https://github.com/silvexe/RepertIA/releases>

**If you do not use GitHub:** download the ready-to-use program from this table. The green **Code › Download ZIP**
button downloads only the source code, not the program to install.

> **Disclaimer.** RepertIA is a personal project. It is not certified or validated by any third party and is not
> affiliated with any office or public administration. We tested it against public reference data (see
> [Tested against public reference data](#tested-against-public-reference-data)). Results must be confirmed with a second tool or on the original
> data before being used in official reports or proceedings. The software is provided "as is", without any warranty
> (see [LICENSE](LICENSE)). The language model's answers are investigative leads, not conclusions.

## What it does

| Area | Features |
|---|---|
| File systems | NTFS, FAT/exFAT (from 3.0.7 faster file list and timeline), ext, HFS+, APFS (FileVault too, with the key); deleted and orphan files, ADS; unallocated space; Volume Shadow Copies and APFS snapshots |
| Encrypted volumes | Detection of BitLocker, LUKS, FileVault, VeraCrypt (high entropy); decryption of BitLocker, LUKS1 and APFS with the key (never stored) |
| Windows artifacts | For every installation on the disk (including Windows.old): accounts and logons (SAM and event logs), Prefetch, Amcache, UserAssist, ShimCache, BAM, SRUM, LNK files and jump lists, ShellBags, Activity History, NTFS journal `$UsnJrnl`, events (services, power on/off, Remote Desktop, Defender, USB), networks, Recycle Bin, browsers; from 3.0.2 Windows Search index (`Windows.edb`), Internet Explorer history (`WebCacheV01.dat`), Sticky Notes, Google Drive |
| Decoded (3.0.5) | Preview tab for Windows `.lnk` shortcuts, jump lists, Prefetch files and Recycle Bin indexes (`$I`): the whole content of the file, with one entry for each folder of the path (names, dates, NTFS reference), volume and path, computer name and MAC address from the tracker data; it can be saved as text. In Metadata the NTFS dates of `$STANDARD_INFORMATION` and `$FILE_NAME` side by side |
| macOS artifacts | Data volume, quarantine, launch items, TCC, iMessage, recent documents, Safari, KnowledgeC, Bluetooth, Time Machine |
| RAM memory (3.0.4) | Memory dumps of Windows computers (raw, mem, vmem, crash dump) read with MemProcFS, the same engine on Mac, Windows and Linux: processes, network connections, loaded modules, drivers, scheduled tasks, services, users and the memory timeline; Windows artifacts from the registry hives still in memory; files still in memory copied into the case as derived copies. Debug symbols on request, with no case open and after consent, for the running state of services; no network request while a case is open |
| Exported chats (3.0.6) | WhatsApp exports (“Export chat”) from iPhone and Android, in Italian and English, read in the chat viewer with attachments, locations and calls, in a category of their own; also zips inside disks and phones, flagged by a notice when the case opens, and exports taken from outside the case (SHA-256 recorded and checked again); phone time without time zone until it is adjusted to the case time zone, repeated and non-existent hours of the clock change flagged |
| Connected disks (3.0.7) | External disks and pen drives connected to the computer opened as a source for a triage, without a forensic image, and disks and volumes of the running computer: read-only access, folders read when opened, on NTFS a name index of the whole volume from the MFT, full list and other analyses on request, limits stated in the case and in the report; model, serial number and size in the case, hash of the whole device on request; read-only state detected by the system and write blocker declared by the operator kept apart in the case and in the report. On Windows RepertIA must be started as administrator, on Mac and Linux a read-only permission on the device is needed. Tested on real devices on Windows (pen drive, 500 GB system volume, 2 TB internal disk); on Mac and Linux simulated |
| Selective acquisition (3.0.7) | The chosen files (also from several sections, NTFS alternate data streams included) in a zip with `manifest.csv` and `manifest.json`: original path, offset, inode, state, four dates in UTC and SHA-256 of each file, read back from the archive as a check; hash of the zip next to it and in the log. Reopened as a logical source it gets paths, dates and state back |
| Signed files and invoices (3.0.7) | `.p7m` files (CAdES): contained document in the preview, signer, issuer and declared date, comparison of the document's hash with the one written in the signature; signature and certificates **not** verified, and declared so. Italian electronic invoices (FatturaPA, also inside a `.p7m`) as tables, with attachments extracted and a PDF export declared as a reconstruction |
| Portable start (3.0.8) | The package extracted to a pen drive or an external disk is started from the computer to be examined with its portable file, with nothing installed and no network: cases, settings, logs and temporary files in the `RepertIA-dati` folder next to the file; the start file says which traces the start leaves; the case log and the report state the portable start |
| Last access (3.0.8) | In the triage of a mounted volume files and folders are opened asking the system not to update their last access date (Windows; Linux for the user's files or as administrator; macOS has no equivalent); starting date recorded in the log for every file opened, read again after reading and recorded if it has changed; the warning, the case panel and the report say what applies to that case |
| Operating system (3.0.8) | For each partition that holds a system: type, version, build and edition and installation date, always with the source (Windows from the registry, with the earlier versions after an upgrade; macOS and Linux with the date as an indication, declared as such), highlighted in the case panel, in the Summary, in the report and in the log |
| Conversation with the AI (3.0.8) | Export to HTML, PDF and Word: the analyst's questions and the model's answers, case data, model used, warning about verification; SHA-256 hashes in the log; the agent's steps remain in the conversation file. While the model is working you can scroll back to the earlier messages; the agent's errors are recorded in the case log |
| Included tools (3.0.8) | The Mac and Linux (64-bit Intel/AMD) packages too contain The Sleuth Kit with libewf, bulk_extractor, ExifTool, PhotoRec, Poppler and Tesseract, in the same versions as the Windows package; the Linux package also contains Python and the libraries. Homebrew on the Mac and `ewf-tools` on Linux become optional |
| Logical source (3.0.2) | zip, tar, tar.gz, 7z, rar, FTK Imager AD1 (also segmented; FTK's MD5/SHA-1 recalculated for every file), ISO 9660 and UDF CD/DVD images including multi-session CD-Rs with VAT (files only in previous VATs shown as deleted), or a folder; phone databases recognised by name, KML/GPX as map layers |
| Smartphones (2.20) | iPhone and Android full file system extractions (zip from Cellebrite, GrayKey and others, tar, tar.gz, folder) read without copying; WhatsApp, iMessage/SMS and SMS/MMS chats with a bubble view (also in the portable report), address books, attachments linked to the files and previewed over the chat, chat export (HTML/CSV with SHA-256); iLEAPP and ALEAPP included, with the chats of the other apps and a Calls view derived from their results; optional iOS keychain acquired separately (e.g. GrayKey) passed to iLEAPP, secret values hidden by default; iOS sysdiagnoses (one or more) read with a second iLEAPP run |
| Cited files (2.20) | File paths and names cited by artifacts, chat attachments, timeline rows and agent answers found in the image or extraction (phone, Windows and macOS paths; folder and name fields joined; by path, hash or name and size), one box per file with the result in three levels (✅ found with certainty, ⚠️ probable with the candidates, ❌ not present) and a preview, also in the Word/PDF report; WhatsApp attachments verified with their SHA-256, thumbnail from the database when the file is missing |
| Timeline | File system + plaso, from 3.0.4 on a page of its own; dates in UTC, Italian time or the device's time zone (detected), with the time zone label next to every value; FAT/exFAT converted correctly |
| Content | Document text with full-text search, OCR (Tesseract), EXIF/GPS metadata, archives, PST/OST/MBOX/EML mail (from 3.0.6 sender and recipients, Bcc too, as recorded in the file; export as `.eml`: original for EML and mbox, reconstructed and declared for PST/OST and MSG with the original headers next to it); camcorder `.ts` videos recognised from their content and shown in the preview; from 3.0.7 mbox mailboxes recognised from their content rather than their name, and the **video mosaic** (16 frames with their time, declared as a RepertIA elaboration) |
| Recovery | Carving with PhotoRec, bulk_extractor features, File Explorer thumbnail cache |
| Anomalies | Fake extensions and disguised executables (deleted files are verified to avoid false positives), encrypted files and containers |
| Images and hash sets | Perceptual hashes (similar images), NSRL hash sets, Project VIC / CAID, folders of reference images |
| Safeguards | The image is never modified; data hashes compared with the acquisition hashes; hash-chained audit log with entries and final hash in the report and *Verify log* (also from the terminal, `tools/verifica_registro.py`); tool versions and program fingerprint in the report; exports split by type of evidence, with the hash manifest and a `README.txt` saying what is original and what is reconstructed |
| Reports | Case report (Markdown, Word, PDF) and a portable HTML report for readers who do not have the forensic image |
| Closing (3.0.6) | “⏻ Close” button: asks for confirmation and first lists the jobs in progress |

User interface, reports and case texts are **in English or Italian** (each case's language is chosen when it is
created). From 3.0.7 the interface is in English on first start: Italian is chosen from the language menu, top right, and is remembered.

Full documentation: [docs/MANUAL.md](docs/MANUAL.md) (Italian original: [src/README.md](src/README.md)). Method, tests
and known limitations: [VALIDATION.md](VALIDATION.md) (Italian original: [VALIDAZIONE.md](VALIDAZIONE.md)).

## Download and installation

After downloading the package for your system (see [Download](#download)):

| | Mac (Apple Silicon) | Windows 10/11 64-bit | Linux x86_64 |
|---|---|---|---|
| Installation | unzip and move `RepertIA.app` (with Python, plaso and libraries) where you like; first start: see [First start on a Mac](#first-start-on-a-mac) | run the Setup.exe (no administrator rights needed) or unzip the portable zip | extract and run `./installa.sh` (Ubuntu 24.04+, Debian 13) |
| External tools | included (from 3.0.8; Homebrew optional) | included | included on 64-bit Intel/AMD (from 3.0.8, with Python, plaso and the libraries; `ewf-tools` optional); on other architectures installed with apt by `installa.sh` |
| Acceptance test | `RepertIA-collaudo.zip` + *Collaudo RepertIA.command* | same zip, Start menu › RepertIA › Collaudo | same zip, `./collaudo.sh` |
| AI model (optional) | LM Studio, llama-server or Ollama, on the same computer or on the internal network | as Mac | as Mac |

**Tip:** right after installing, run the acceptance test (*collaudo*) and keep the `collaudo_<date>.md` report: it shows
that on that computer, with those versions, the program gives the expected results.

### Verifying the downloaded files

Every release contains `SHA256SUMS.txt` (the checksums of all files) and `SHA256SUMS.txt.minisig`, the signature of those
checksums made with the author's key. The signature proves that the checksums come from the author and were not replaced
together with the files. With [minisign](https://jedisct1.github.io/minisign/) (`brew install minisign` on a Mac; for Windows
and Linux the zip files on [minisign's release page](https://github.com/jedisct1/minisign/releases)), in the folder with the
downloaded files:

```bash
minisign -Vm SHA256SUMS.txt -P RWRcYbYmv6AKnsFJMmI0szUorQooceqz0AZ3/9nGrdigNZ4hC6F9KJia
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

The first line must say `Signature and comment signature verified`, the second `OK` for each downloaded file. On Windows:
`minisign.exe` for the signature and `certutil -hashfile <file> SHA256` for the checksum. The public key is also in
[SECURITY.md](SECURITY.md). Releases up to 3.0.0 are not signed.

### First start on a Mac

RepertIA is not signed with a paid Apple certificate, so the first time macOS says it "could not verify" the app and only
offers *Done* or *Move to Trash*. This is not a fault of the package: first check that the zip's hash matches the one in
`SHA256SUMS.txt` (`shasum -a 256 RepertIA-<version>-Mac.zip` in Terminal). Then, once only:

1. Unzip the file and move `RepertIA.app` where you like (for example to *Applications*).
2. Double-click `RepertIA.app`. The warning appears: press **Done** (not *Move to Trash*).
3. Open **System Settings › Privacy & Security** and scroll down to the *Security* section: there is the line
   “"RepertIA" was blocked to protect your Mac”. Press **Open Anyway** and confirm with your Mac password or Touch ID.
4. Double-click `RepertIA.app` again and press **Open Anyway** in the window that appears.

From then on the app opens normally, also after a restart. The *Open Anyway* button stays available for about an hour
after the attempt in step 2: if you can't find it, double-click the app again. On macOS 15 and later the old
"right-click › Open" method is no longer enough. The same procedure applies to *Collaudo RepertIA.command* and
*Aggiorna strumenti.command* the first time you open them.

Alternatively, if you use Terminal you can remove the block from the whole app with one command (adapt the path):

```bash
xattr -dr com.apple.quarantine /Applications/RepertIA.app
```

### Requirements

**Computer (without AI)**
- **System**: Mac with Apple Silicon (M1 or later), Windows 10/11 64-bit, or Linux x86_64 with Ubuntu 24.04 or later.
- **Memory (RAM)**: 8 GB is enough for USB drives and small disks; 16 GB is comfortable.
- **Disk**: an SSD is better. The case is not a copy of the disk but a database with the indexes; add space for exported
  files, carving and the preview cache (at most about 5 GB per case). The forensic image can also be on an external disk,
  preferably USB 3 or Thunderbolt, because computing the hashes reads it entirely.
- **Processor**: more cores mainly shorten the plaso timeline, which can take hours on large disks.

**Local AI model (optional)**: the model must support *tool calling*, with a context of at least 16k tokens (32k is
better). As a guide:

| Memory for the model | Models | Result |
|---|---|---|
| 16 GB of RAM (or 8 GB GPU) | Qwen3.5-9B | simple questions only |
| 32 GB (or 16 GB GPU) | gpt-oss-20b | already acceptable |
| 48–64 GB (or 24–32 GB GPU) | Qwen3.8-27B, Qwen3.6-35B-A3B, Gemma 4 31B | recommended |
| 128 GB | gpt-oss-120b | the best you can run locally |

Load the model (LM Studio, llama-server or Ollama) with a context of about 32768, start the server and RepertIA finds it
automatically. On a Mac memory is shared: leave about ten GB free for the system. Without a graphics card the model runs
on the processor, but slowly; with *Network server* a single powerful computer on the internal network can serve several
workstations. Without a model RepertIA still works: all data can be browsed. The model suggestions come from public
rankings (October 2026): check them on your own cases.

### From source

```
git clone https://github.com/silvexe/RepertIA.git
cd RepertIA/src
python3 forense_gui.py          # Python 3.12+; requires The Sleuth Kit, libewf and the libyal modules (see docs/MANUAL.md)
```

Building the packages: [docs/BUILDING.md](docs/BUILDING.md).

## AI, traceability and regulation

- **No third-party APIs.** The language model is open-weight and runs on the analyst's computer (LM Studio, llama-server
  or Ollama) or, if chosen, on a server of the internal network, which is stated in the report. RepertIA talks to it with
  the OpenAI-compatible protocol but only to that server: no cloud, accounts or telemetry. Internet is needed only to
  install or update the tools, never during the analysis. For a fully open-source chain use llama-server.
- **Everything is logged.** The case log (`audit_log.jsonl`, chained with SHA-256 and verifiable with *Verify hashes*)
  contains every question, every model answer (with its "reasoning", if the model exposes it), every tool called with its
  parameters and result, and the model, server and context used. The chain question → searches → data read → answer can
  be reconstructed. The model's internal weights cannot be explained, as with any LLM, and answers are not literally
  reproducible.
- **The AI does not decide.** It uses read-only tools only (at most 40 steps per question), cites files, offsets and
  inodes to be verified and proposes investigative leads; conclusions stay with the analyst. Without a model the program
  still works. RepertIA does **no biometric recognition** (perceptual hashes find similar images, not people).
- **Permissions.** RepertIA needs no administrator rights (they are needed only to install the system tools
  with apt on Linux, and, from 3.0.7, to read a connected disk or pen drive directly: on Windows RepertIA must be
  restarted as administrator, on Mac and Linux a read-only permission is given on that device). The forensic image is opened read-only; the interface listens only on 127.0.0.1 with a random
  code at every start (from 3.0.7 the page opens only with that start key).
- **Regulation.** The use of AI systems by police forces and judicial offices is regulated by the EU AI Act (Regulation
  (EU) 2024/1689) and, in Italy, by Law 132/2025 and its implementing decrees. RepertIA is a personal, uncertified
  project: **anyone using it for official work must assess its compliance and have it authorised under their own
  organisation's rules** (for example impact assessment and human oversight). This section is not legal advice.
- **AI Act (2.20.1).** Intended purpose, excluded uses, the Article 6(3) assessment, how the Article 50 transparency
  obligations are met (AI-generated findings marked "to be checked" until the analyst confirms them, label under every
  answer, AI metadata in Word/PDF reports, warning before using an external LLM server) and a note for adopting offices:
  **[AI_ACT.en.md](AI_ACT.en.md)**.

## Acceptance test

`src/forense_collaudo.py` prepares a case for each test image and compares the results with the expected values in
[`collaudo/`](collaudo/): public images with results published by third parties (DFTT) and images built for the test.
The images are in the `RepertIA-collaudo.zip` archive in the Releases. Details in
[collaudo/README.en.md](collaudo/README.en.md) and [VALIDATION.md](VALIDATION.md).

## License

Copyright (C) 2026 silvexe - Antonio Silvestre.

RepertIA is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public
License** as published by the Free Software Foundation, **either version 3 of the License, or (at your option) any
later version** (SPDX: `AGPL-3.0-or-later`). It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY. Full text in [LICENSE](LICENSE).

This license applies from 3.0.0; versions up to 2.21.0 remain under GPL-3.0-or-later.

**What this means in practice.** Anyone may use RepertIA for free, including for paid professional work. Anyone who
builds it into software they distribute or offer over a network must release that software's source code under the same
license: it cannot be turned into a closed product.

**Additional permission (AGPL, section 7).** RepertIA loads `pytsk3`, which contains The Sleuth Kit, whose CPL-1.0 and IPL-1.0
parts are not compatible with the GPL. The author additionally permits combining RepertIA with `pytsk3` and The Sleuth Kit and
distributing the result, complying with those components' licenses for them. Anyone modifying RepertIA may remove this permission
from their version. It permits nothing else: all the rest of the program stays under the AGPL.

The packages in the Releases include third-party components under their own licenses: list, versions and sources in
[THIRD_PARTY_LICENSES.en.md](THIRD_PARTY_LICENSES.en.md).

## Who works on the project

- **Author and maintainer:** [silvexe](https://github.com/silvexe).
- **Contributor:** [nannib](https://github.com/nannib) — ideas and advice to improve the tool.

## How it was developed

The code was written with the help of Claude, an artificial intelligence model by Anthropic. Design choices,
verifications and tests are the author's. Every version is described in [CHANGELOG.en.md](CHANGELOG.en.md) with what
changes, how it was tested and what was not tested.

## Translations

The Italian documents are the originals; the English ones are translations. If they differ, the Italian text prevails
(in particular [VALIDAZIONE.md](VALIDAZIONE.md) and the manual [src/README.md](src/README.md)).

## Contributing and reporting issues

- Bugs and proposals: **Issues** section, or by email to <repertia@protonmail.com>. **Never attach data from real cases** (images, extracts, screenshots with
  names or paths): use public or purpose-built test images.
- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
- Vulnerabilities: [SECURITY.md](SECURITY.md) (private reporting).
