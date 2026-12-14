# RepertIA — By silvexe — User manual

*Translation of the Italian manual [src/README.md](../src/README.md); the Italian text prevails. The version history
("Aggiornamenti") is in [CHANGELOG.en.md](../CHANGELOG.en.md) and the validation section in
[VALIDATION.md](../VALIDATION.md). Names of buttons and menus are given as they appear in the English interface; file
and folder names created by the program (`estratti`, `export`, `CasiForensi`…) are in Italian whatever the language.*

**Forensic analysis of disk and USB drive images, smartphone extractions and drone flight logs, with local artificial intelligence.**
Version 3.0.8 · macOS, Windows and Linux · interface in English or Italian

RepertIA takes a forensic image (raw, dd, img or E01), indexes it with established forensic tools and lets you examine
it in two complementary ways:

- **without a model**, by browsing the indexed data directly: file-system tree, list of files including deleted ones,
  timeline with a chart per day, document text, photo metadata, recovered files and items of interest;
- **with an AI agent running on your computer** (LM Studio, llama-server or Ollama), to which you ask questions in
  English or Italian: it uses read-only tools only, cites offsets, inodes and paths and records findings for the
  report.

---

**Reset interface.** **↺ Reset interface**, in the case bar, puts columns, panes, views, tree, filters and displayed time back as they were at first opening and reopens the case. Case data is not touched: findings, bookmarks, searches, log and analyses remain, as do theme, language and operator. Widths and views are shared by all cases.

**Guide.** On the start page, **📖 Guide** opens the illustrated guide, a single page in Italian and English with contents and search, at the language of the interface. It does not use the network.

## Privacy: everything stays on your computer

RepertIA is designed to work **only locally**. Case data are **never sent to third parties**.

- **No external services.** There are no accounts, cloud, telemetry, usage statistics or automatic updates. The program
  contacts no website during the analysis.
- **Downloads only on request and with no case open (3.0).** Background maps and transcription models are downloaded only with a click of the analyst and with no case open (models also when starting a new analysis, before the case exists): with a case open the program refuses. Only the chosen map or model is requested and no case data is sent.
- **Optional new version notice (3.0.1).** On first opening you choose whether to check “Only when I ask” (recommended),
  “At start-up, at most once a day” or “Never”. The check only reads from GitHub (`api.github.com`) which is the latest
  published version: no case data, nothing downloaded or installed, never with a case open (see *Updates*).
- **The AI model is local.** The agent talks only to the LLM server started on your computer (`localhost`: LM Studio
  port 1234, llama-server 8080, Ollama 11434). Questions, answers and content read from the evidence stay on the
  machine.
- **The interface cannot be reached from the network.** The web server listens only on `127.0.0.1`, accepts only
  requests with a local address and with a random code generated at every start. Other computers on the network cannot
  connect.
- **Launch key (3.0.7).** The page, which contains that code, is delivered only to whoever presents the key generated
  at startup: the browser that RepertIA opens by itself receives it in the address, and the same full address (ending
  with "?k=…") is written in the program window for those who want to open it in another browser. Another program or
  another user of the same computer asking for the page gets only an explanation. Reloading the page and opening other
  tabs in the same browser work as before; the key changes at every start. It matters most when RepertIA runs as
  administrator to read a connected device. It does not protect from a program running as the same user that reads
  the browser's data.
- **The page loads nothing from the internet**: no external fonts, libraries or scripts.
- **plaso is included** in the Mac app and in the Windows installation and works locally; if you use the Docker
  alternative, it runs without network (`docker run --network none`).
- **Previews do not run content from the evidence.** Pages of PDFs and documents reach the browser as images; text as
  plain text; HTML/SVG are never opened as pages; converted Word documents are in an isolated frame that blocks scripts
  and any loading from the network.
- **The forensic image is never modified**: it is read with The Sleuth Kit read-only, its SHA-256 is recorded when it is
  opened (or later, in the quick analysis) and can be re-verified at any time.

The internet is needed only, and only when you ask, to **install or update the tools** (on Linux apt and PyPI; on the
Mac Homebrew, optional from 3.0.8, only if you use it from *Aggiorna strumenti.command*). At those times no case data is
transmitted. Note: Homebrew may send anonymous installation statistics on its own; they are disabled with `brew analytics off`.

> The only intended exception: if you choose **Network server** in the *AI model* menu (or the `FORENSE_URL`
> variable / the `--url` option), the questions and the content read by the agent go to that server on the internal
> network; the report states it, with its address. The connection to the LLM server is always direct, never through a
> proxy. By default RepertIA uses only servers on this computer (`localhost`).

---

## Requirements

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

---

## Quick start

1. **LLM server.** Open LM Studio, load a model with a large context (e.g. 32768) and start the server in the
   *Developer* tab. llama-server or Ollama are fine too.
   *RepertIA works without an LLM server as well*: you can browse all the indexed data.
2. **Start RepertIA.** Mac: double-click the app (or `Avvia RepertIA.command`); the first time macOS blocks it because it
   is not signed: *Done* at the warning, then *System Settings › Privacy & Security* → **Open Anyway**, and double-click
   again → **Open Anyway** (on macOS 15 and later «right-click → *Open*» is no longer enough; full procedure in the
   repository README, «First start on a Mac»). From 3.0.8 the tools (Sleuth Kit, bulk_extractor, ExifTool, Poppler,
   PhotoRec, Tesseract) are included in the app: nothing is installed at start. Windows: Start menu → RepertIA. Linux:
   `./RepertIA.sh` (after `./installa.sh`).
3. The browser opens: **Choose the forensic image…**, select the image (for E01 files the first segment) and press
   **Start the analysis**. Hashes, partitions, file list, timeline, document text and metadata are done automatically.

Keep the Terminal (or command) window open while you work: closing it stops the interface.

---

## How to use it

### Cases
Every forensic image becomes a case in `~/CasiForensi/<image name>`. Choosing the same image again, or clicking the
case on the start page, **reopens the case without redoing anything**: indexing, additional analyses, findings and
conversations are already there.

**Preparation: progress (2.20).** During the preparation the page lists the chosen steps (the spinning dot is the one in
progress, the green ones are finished) and, below the *Technical details* and before **Stop**, a box with two bars:
**Overall progress** (step N of M, percentage, how long it has been running) and the bar of the **current step**, with
the numbers when the step knows them (e.g. "412,000 of 1,640,000 files", the image hash in GB) and an estimate of the time
left; for the steps that cannot know in advance how much work is left (plaso, file listing, PhotoRec) the bar keeps moving
while the program works. The line **Last signal from the program** says how many seconds have passed since the last
message; if the program writes nothing for more than 20 minutes a warning appears: some steps (plaso, PhotoRec, shadow
copies on large disks) work for a long time without messages; if it stays like that for hours you can stop and redo the
case without that step, running it later from the *Additional analyses*. Before 2.20 the list could show all the steps in
green and "FAT/exFAT dates with the device time zone" in progress right after the file listing, while the real work was
still halfway (for example in the shadow copies): now the steps come from the program itself, the same in Italian and in
English.

### Reopening a case
- All indexed data can be browsed immediately in the **Results** tab, even without an LLM server and without running
  the tools again.
- **Conversations with the agent are saved** in the case folder. When reopened, the last one resumes, with questions,
  steps and answers: the agent remembers the context and you can continue where you left off.
- **New conversation** opens a clean one; earlier ones stay in **Conversations**, from where you can reopen or delete
  them (they remain in the `audit_log.jsonl` log anyway).
- **Export** (3.0.8), next to each conversation in the list, and **Export conversation** at the top for the open one, writes it as a lean document to attach to a report, in
  HTML, PDF and Word: the analyst's questions and the answers of the model, with the case data, the model used, the
  dates and the warning that the answers are text generated by an AI model and must be verified. The agent's steps
  (tools called and their results) are not reported: they remain in the conversation file and in the case log. The
  files go in `export/conversazione_<id>/` and their SHA-256 hashes in the case log. Conversations still do not enter
  the report.
- If the LLM server is not running, RepertIA opens the Results directly; when you start it, **Retry** in the *AI model* menu reconnects the agent without losing the conversation.

### LLM server on another computer
In the *AI model* menu choose **This computer** (default: the server is looked for automatically on ports 8080, 1234
and 11434) or **Network server**: enter the server's address (e.g. `192.168.1.20`, or with the port
`http://192.168.1.20:8080`), the API key if needed, and press **Connect**. Without a port, 8080, 1234 and 11434 are
tried. The choice is saved (`impostazioni.json` in `~/Library/Application Support/RepertIA` on the Mac,
`%APPDATA%\RepertIA` on Windows, `~/.config/RepertIA` on Linux from 3.0.6) and applies to all
cases; you go back to the local server with a click on *This computer*. The server must accept connections from the
network: llama-server with `--host 0.0.0.0`, LM Studio with *Serve on Local Network*, Ollama with
`OLLAMA_HOST=0.0.0.0`, and the port open in the firewall. To test: from your computer open
`http://ADDRESS:PORT/v1/models` in the browser; the list of models must appear.

**Choosing the model and the context (3.0.4).** When RepertIA is connected to **Ollama** or **LM Studio**, the *AI model*
menu lists the models installed in that program: choose one, set **Context to load** (pick a value from the list or type
the number of tokens; default 32,768) and press **Reconnect**. RepertIA asks the program to load the model with that
context, without opening the program by hand; a model already loaded with another context is reloaded. Models that are
not installed are never downloaded, and models already loaded are left alone (a note says which ones stay in memory).
With llama-server the model is the one it was started with. If no server answers and Ollama or LM Studio are installed, a
**Start** button starts their server on this computer. The choice of the model and the start are recorded in the case log.
**Turns per question** (10 to 200, default 40) sets how many times the agent can consult the model for one question: while
it works the indicator shows the tools used and the turn ("3 tools · turn 4 of 40"); when the turns run out the agent
answers with what it has found and says so. A call identical to one already made in the same question is not executed
again (the agent is told the result is already among those it has); after three turns of repetitions only, the agent is
asked for the answer and a notice says the search was closed for this reason.

**External server (2.20.1).** If the address is neither on this computer nor on the local network (not a private IP
10.x, 172.16–31.x, 192.168.x nor a local name without dots or with `.local`, `.lan`, `.internal`…), RepertIA shows an
**explicit warning** before using it: questions and case content read by the agent would leave the local network. If the
analyst confirms, the use is recorded in the case log (`server_llm_esterno_confermato`, `server_llm_esterno`), the box
shows *(external server)* and the report says "external server indicated by the analyst: *address*" instead of
"internal network, without external services". When a case opens, an unconfirmed external server is not used. See
[AI_ACT.en.md](../AI_ACT.en.md).

### Timeline page and dates (3.0.4)
The **Timeline** has a page of its own: it opens from the **Timeline** button in the top bar, next to *Additional tools*,
or from the **Timeline** tab next to *Conversation* and *Results*, and it is no longer an entry of the Results tree. The
sources that used to be sub-entries (file system, Plaso, RAM memory, evidence with a date, Bookmarks) are chosen from the
page's **Source** selector; the *Results* tab goes back to the section you were in.

**Every date carries its time zone label** next to the value, also in UTC: `2026-08-06 12:42:52 CEST`, `… UTC`,
`… UTC-05:00` (CET/CEST for Italian time; the offset for the other zones, because zone abbreviations are ambiguous).
File tables have four date columns, **Modified, Metadata changed, Accessed, Created**; a date the source does not have is
written as zeros. In system artifacts the times written in the **Details** carry the UTC label when the case is prepared
and are shown in the chosen time zone like the Date column, in the tables, in the preview, in the report and in exports.
Times the source gives in local time stay as they are and say so. In cases prepared before 3.0.4 the Details have no
label until the *System artifacts* analysis is run again. The case log and the agent keep working in UTC.

### Results tab

| Section | What it shows |
|---|---|
| **File System** | Tree of the image on the left, folder content on the right, with size and dates (modified, created, accessed). At the top the **disk layout** as in the partition table (volumes, unallocated areas, table area). Deleted files and folders are marked in red; files without a folder are in `$OrphanFiles`; the file system's **unallocated space** is in `$Unalloc` (see below). Filter by name, search in all subfolders, deleted only. |
| **🔎 Search** | Search by **keywords** or by **hash** (single or a list) in all files of the image, with options and filters; each result opens in its own tab and stays saved (see below). |
| **Files** | Complete list of files, deleted ones too, with search in path and extension. |
| **Timeline** | **Activity bar chart** and table of events (modified, accessed, metadata changed, created; file system and plaso). |
| **Documents** | Search for words and phrases *inside* documents (Word, Excel, PowerPoint, PDF, OpenDocument, RTF, text, email). In the tree view the entry is split **by extension** (`.docx · Word`, `.xlsx · Excel`, `.pdf · PDF`…, plus *E-mail* and *No extension*, with the number of documents): a click shows only that family; the same filter is the section's *Extension* field. |
| **Photos/Videos/Audio** | File size and dates (can be filtered and sorted, as in Documents); device, date taken, GPS and authors read with exiftool (photos, videos and documents); sub-items **Photos**, **Videos** and **Audio** (audio files from the case file list, also in cases already prepared). |
| **Recovered files** | Files recovered from free space with PhotoRec (if run). |
| **Items of interest** | Emails, websites, searches, phone numbers, GPS found by bulk_extractor (if run). |
| **⭐ Favourites** | File categories created by the analyst (see *Favourites*). |

**Unallocated space (`$Unalloc`).** In every readable volume (not APFS) there is the virtual folder `$Unalloc`: one item
for every contiguous run of blocks the file system marks as free (Sleuth Kit, `blkls`), named
`Unalloc_<partition>_<start sector>_<end sector>`, with sectors and bytes in the image. They are not files: they may
contain remains of deleted files. They open like the other items in **Text** (readable ASCII and UTF-16 strings, first
50 MB) and **Hex** (the whole run, with search), they can be **exported** with SHA-256 to `export/non_allocato/` (also
as a selection, with `manifest.csv`) and added to **Favourites**: in the report they appear with their byte position and
SHA-256. The bytes are read from the forensic image only when needed; nothing is copied into the case. The first opening
of `$Unalloc` computes the runs (on a 1 TB disk a couple of minutes), then they stay in the case. The **Unallocated**
rows of the disk layout and volumes Sleuth Kit cannot read open the same way (Hex, Text, Export, Favourites). In the
portable report `$Unalloc` shows the list of runs already computed (position and size).

**Tree view (default).** The sections are a side tree, with indented sub-entries: deleted files, file-system and plaso
timeline (with plaso's individual sources), photos with GPS, types of recovered files, types of items of interest,
saved searches, favourite categories and open tabs. A sub-entry opens the section with the filter already set. Each opened item stays as a tab in a bar above the table: the 6 most recent are in view, all of them under **Open tabs (N)**, most recent first, with ✕ to close them; **✕ Close all**, next to it, closes them in one go. They stay for that case in this browser and remind you what you have already looked at. Clicking a row opens the preview, also for calls and events without a direct file; changing item closes the previous preview.
**☰ Tab view** switches to horizontal tabs, **🌲 Tree view** goes back to the tree; the choice is remembered.
At the top of the tree the **Filter the entries** box (2.20) keeps only the entries that contain the typed words,
ignoring case and accents (e.g. «whatsapp», «biome», «whatsapp group»), with the parent entries open; **Esc** clears it.

**Windows (3.0.1).** Preview, chats, database manager, map, guide and full-screen Timeline are windows: they move by the title bar and resize from edges and corners; **—** minimises them to the **Open windows** bar at the bottom (one click reopens them, a click on the front window minimises it), **⤢** or a double-click on the title makes them full screen, **✕** closes them. You can work on the case with the windows open; several databases open together, each in its own window. The preview normally stays in the right-hand pane: **⧉** opens it in a window (the choice stays for the next previews) and **⧉** in the window docks it back; **📌** copies the current preview into a separate window, to compare several files. Esc closes only the window in use. Position and size are remembered per kind of window. Windows stay inside the browser page (they cannot be moved to a second screen).

**Date format (3.0.1).** Next to the time zone, the **📅** menu chooses how dates are shown: day/month/year (default in Italian), ISO year-month-day (default in English), month/day/year or with the month in letters. It applies to tables, previews, chats and the portable report; data, log, CSV files, filters and sorting stay in ISO format.

**Time zone.** At the top, next to *Summary*, the **🕒 UTC / Italian time / Detected zone** selector shows dates and
times in UTC or in Italian time (Europe/Rome, with daylight saving time): lists, timeline
(also the *From/To* filters and the chart per day), previews and date interpretations in the hex view. Case data, the
log and `report.md` stay in UTC; the PDF and Word report can be saved with times in Italian time (stated at the
top). The same selector is in the portable report (there the months of the timeline bar stay in UTC). (3.0) When the case opens, if the device has a recorded time zone different from the one chosen here, a notice says so and offers **🕒 Use** that zone (with “Don't ask again for this case”).

**Plaso and bulk_extractor.** Plaso events have the **Preview**, **⭐ Favourites**, **Hex**, **Tree** and **Show in file
manager** (Finder on the Mac) buttons: the file is derived from the event's path (registry, evtx, prefetch, browser
history...), *Show in file manager* exports it to the case's export folder and shows it. In **items of interest**, under
each value there is the **Path** of the file containing it (click it to open it in the tree; otherwise it says whether
it is unallocated space or outside the partitions); the buttons are **Preview** (the file, already positioned on the
item's byte in hex), **⭐ Favourites**, **Hex** (the forensic image exactly at that offset, also in free space),
**Tree** and **Export** (exports the file to the case's export folder and shows it).

**Search by keywords or hash.** In the **🔎 Search** section:
- **Keywords**: one or more words or phrases (one per line). Choose **where to search**:
  - *file name* and/or *full path* (folder names too);
  - *text of indexed documents* (Word, Excel, PDF, email, text: fast);
  - *metadata* (author, device, software, GPS);
  - *raw content of every file, byte by byte*, as plain text and/or **UTF-16** (Windows strings): it finds the word
    also in non-indexed files, databases and binaries, but reads all files matching the filters, so it is slow on
    large disks.

  **How to compare**: *contains*, *whole word*, *starts with*, *equals* (exact name or path) or *regular expression*
  (e.g. an IBAN `IT\d{2}[A-Z]\d{10}`); case sensitivity optional; *any of the words* or *all in the same file*.
- **Hash**: MD5, SHA-1 or SHA-256, even mixed, pasted or loaded from a file (`.txt`, `.csv`, `.md5`, known-hash
  lists...): hashes are recognised automatically in any line format. The result also says **which hashes of the list
  were not found**.
- **Filters** (for both): existing only or deleted only, extensions, folder, size, modification date, partition, files
  recovered by carving.

**What each type of search covers (read before concluding that a word "is not there").**
The three choices do not search in the same way:

| Where you search | What it reads | What may be missed |
|---|---|---|
| *text of documents* | the text index, prepared with *Document text and media*: fast, reads inside PDF, Word, Excel, PowerPoint, OpenDocument, RTF, email, archives | files **not indexed or only partly indexed** (list below) |
| *raw content of every file* | the bytes of every file, non-indexed ones too, in UTF-8 and UTF-16 | text inside compressed formats: PDF, Word, Excel, PowerPoint and archives are **not** read this way; it is slow |
| *whole image* | all bytes of the image, including unallocated space and overwritten files | compressed text, fragmented files |

Limitations of the text index, all **stated** and not silent:
- **Long texts**: a file is indexed **in full, in blocks** (of 200,000 characters, with a short overlap so that a phrase
  spanning two blocks is not lost), up to **20 million characters** per file. Beyond this limit the file is reported as
  *partly indexed*.
- **PDF**: read in blocks of 500 pages, up to 20,000 pages. **Image-only** PDFs (scans) have no text to read: they are
  reported and handled with the *OCR* analysis.
- **Large files** (over 50 MB): text files and logs are read **as a stream**, without loading them into memory; PDFs are
  copied to disk and read in blocks of pages, up to **1 GB** (changed with the environment variable
  `REPERTIA_MAX_FILE_MB`, for example `2048`). Office documents and other formats over 50 MB, and PDFs over the limit,
  **are not indexed** and are reported.
- **System folders** (Windows, Program Files, ProgramData, `/usr`, `/Library`...) are deliberately excluded from the
  text index; they remain in names, metadata and content search.

**Non-indexed files.** At the end of indexing RepertIA writes `non_indicizzati.csv` in the case folder: one file per
line, with the reason (file too large, partial text, PDF without text, extraction failed, metadata read only from the
beginning). The number appears in the analysis summary, in the report and **above the results of every text search**
(⚠ N non-indexed files); the agent knows it (`list_not_indexed`) and, if a search finds nothing, says so. The program
also runs a **consistency check** and warns, for example, if none of the case's PDFs has extracted text (a sign that a
tool is not working), or if no metadata were extracted.

**To be sure not to miss anything** in a case with non-indexed files: search the *text of documents*, then repeat the
search also with *raw content* (filtering by extension or folder to limit the time); for excluded PDFs and Office
documents open the file and read it, or raise the limit with `REPERTIA_MAX_FILE_MB` and prepare *Document text and
metadata* again.

The search runs in the background with progress and can be **stopped**, keeping the results found so far. **The result
opens in a new 🔎 tab** with one file per line, where it was found (name, content, hash…), the terms, an excerpt of the
text around the word (or the offset in the file) and the hashes: there you work only on those files with all the
functions (list or thumbnails, preview and hex, selection, *Export files* with manifest, CSV, finding, *Show in File System*),
with internal filters (found in, term, deleted only). Searches stay in **Saved searches**, also when the case is
reopened: *Open*, *Reuse* (reloads the parameters), *Delete*. Every search is recorded in the case log.

**File hashes: when to compute them.** Computing MD5, SHA-1 and SHA-256 of all files means reading every file of the
image: a few minutes on a USB drive, even hours on a disk of hundreds of GB (it depends mainly on the speed of the disk
holding the image). That is why it is a choice:
- **before the analysis**: tick *Compute the hashes of all files* on the start page;
- **later**: *File hashes → Run* in the *Additional analyses* menu (or from the hash search form). If interrupted,
  *Update* resumes from the missing files;
- **only when needed**: a hash search without computed hashes computes them on the fly only for the files matching the
  filters (e.g. only `jpg` in one folder) and keeps them for later searches.

With computed hashes the summary also reports **files with identical content** and the agent can search by hash.

**Column filters.** In File System, Files, Timeline, Documents, Photos/Videos/Audio, Recovered files, Archives and
attachments, Shadow copies, Anomalies, Mail, Artifacts, Favourites and in search results, under the header there is a
row of filters, one per column:
- **text** (names, paths, types, devices, hashes, subjects…): contains, case-insensitive; several words = all must be
  present; `-word` = must not be present; phrases go in quotes (e.g. `smith -jones "main street"`);
- **size**: *min* and *max* with unit (`500KB`, `2MB`, `1.5GB`; a plain number = bytes);
- **date**: *from* and *to* (inclusive), in the zone chosen at the top (UTC or Italian time); for the timeline it also
  applies to the chart.

Filters apply together with each other and with those of the bar above; **Select all**, *Export files* and *Export CSV
list* respect them. Each section remembers its own; **✕ Clear** removes them. In File System the filters act on the open
folder: to search the whole subtree tick *Include subfolders*. The **Files** section also shows size and dates (from the
navigation index). In thumbnail view the filters stay active but are edited from the *List* view.

**View: list or thumbnails.** In File System, Files, Documents, Photos and Recovered files the **View** menu switches
between **☰ List**, **▦ Thumbnails** and **▣ Large thumbnails** (the choice is remembered for each section). Thumbnails
show photos, the first page of PDFs and Office documents and a frame of videos; other files have an icon by type.
Selection with the check boxes, Shift+click and "select the page" work here too.

**Preview pane.** A click on a file (row or thumbnail) opens the preview pane on the right; drag its edge to widen or
narrow it, close it with ✕ or Esc, and use the keyboard arrows to move to the next or previous file. It has four tabs:
- **Preview**: the file as it looks.
  - photos (HEIC, TIFF, RAW too, converted): click to switch between fitted and actual size;
  - PDF: all pages, one below the other;
  - Word, Excel, PowerPoint, OpenDocument: the laid-out pages if LibreOffice is installed (optional, recommended);
    otherwise on the Mac the Word document converted with textutil or the first page with the system preview (Quick
    Look);
  - text, logs, CSV, email, code: the text;
  - video and audio the browser can play (mp4, mov, mp3, m4a, wav…);
  - (3.0.6) H.264 videos in containers the browser does not open (`.ts` from camcorders and microSD, `.mts`/`.m2ts`,
    `.mkv`, `.avi`): rewritten as MP4 without re-encoding the pictures (audio as AAC) in a working copy in the case
    cache, which the preview declares; the evidence file does not change. With other codecs (MPEG-2, HEVC) a frame
    with the reason. `.ts` files are recognised from their content, not from the extension (`.ts` is also TypeScript);
- **Text**: the extracted text (from documents and binary files too), **in full** up to two million characters; beyond
  that, the end says how many characters are missing. For binary files these are the readable strings;
- **Hex**: the content byte by byte (see below);
- **Metadata**: the file's SHA-256, file-system dates and attributes (istat), exiftool metadata.
- **Decoded** (only for `.lnk` shortcuts, jump lists, `.pf` Prefetch files and `$I` Recycle Bin indexes): the full analysis of the file (header, folders of the target, volume, strings, tracking with MAC address, DestList entries, runs and loaded files, original path and deletion date), with dates in UTC; **Save as text** writes it in `export/decodifica`. For files on NTFS the Metadata tab shows the `$STANDARD_INFORMATION` and `$FILE_NAME` dates side by side. The AI agent reads the same analysis with the `decode_file` tool.

The pane also offers *Show in File System*, *Export*, *Finding* and *Ask the agent*.

**Hex view.** Offset, bytes in hex and ASCII column, in 4 KB pages (◀ ▶ or *Go to offset*: decimal, `0x…` or relative
`+16`). You can search for **text**, **UTF-16 text** (Windows strings) or a **byte sequence** (e.g. `FF D8 FF`,
`50 4B 03 04`), moving between occurrences. Clicking a byte (Shift+click for a range, arrows to move) the inspector
shows: offset, value and **bits**, 8/16/32/64-bit little- and big-endian integers, floats, and the reading as a Unix,
Windows FILETIME, DOS/FAT, HFS+ or Apple **date**; plus ASCII, UTF-8 and UTF-16 text. *Copy hex* and *Copy offset* put
the values on the clipboard.

**Show in File System, in a separate tab.** In Files, Timeline, Documents and Photos the **path is clickable** (in thumbnails
the 📁 icon): a **new tab** opens with the tree already open on the folder and the file highlighted. The section you came
from stays as it was (filters, page, scroll position, selection): go back with the **↩** tab at the top left. Tabs are
closed with ×; at most eight stay open. The same applies to paths cited by the agent in its answers and to *Show in
tree* in the preview.

**Timeline chart.** Each bar is a day (or a month / year if the period is long; you can choose with *Day · Month ·
Year*). Hovering over a bar shows how many events and of what type; **clicking it, the table below shows only the events
of that period**. Clicking a month the chart goes down to its days; *← Whole period* returns to the full view. *Most
active periods* are shortcuts to the peaks. Text, event-type and source filters apply both to the chart and the table. (3.0) The **Bookmarks** source shows dated bookmarks in the chart and table, with the text and period filters: undated ones are only counted, and column filters do not apply. It is also reached from **Bookmark timeline → 📊 View in the Timeline chart**. The date means what the Event column states.

**Selection and export.** Every table has a column of check boxes:
- click a box for one item; **Shift+click** for a range;
- the box in the header selects the whole page, then *Select all N results* extends the selection to all results of the
  current filters (you can remove single items);
- in File System you can select files from different folders and whole folders too.

With the selection bar:
- **Export files** extracts the files (folders with all their content) to `export/selezione_<date>/`, read-only, with
  `manifest.csv`: original path, offset, inode, deleted yes/no, bytes and SHA-256 of each file. From 3.0.6 there is one
  subfolder per type of evidence: `file/` (from the forensic image, **keeping the original folder tree** under
  `partizione_N`), `carving/`, `estratti/`, `chat/`, `posta/`; `README.txt` says what each one contains, how many files
  and, for mail, how many messages are original and how many reconstructed. Exports appear in the report.
- **Exported mail (3.0.6).** The files of one mail share the same name start (sending date and time, subject, number)
  and a suffix saying what they are: `…_ORIGINAL.eml` are the bytes of the mail file (EML, EMLX, mbox);
  `…_RECONSTRUCTED.eml` is reconstructed from the data of a PST/OST or MSG, which do not contain the mail as a file; next to
  it, `…_ORIGINAL_headers.txt` carries the transport headers (Received, Message-ID, DKIM…) exactly as recorded in the
  file, read again in full from the PST if they were truncated in the case, and the `.eml` cites it with its SHA-256;
  for MSG there is also `…_ORIGINAL.msg`. Sent items and drafts have no transport headers: the manifest and the
  on-screen message say so. The AI agent knows this difference: to cite IP addresses and the Received chain it points to
  the original headers file and the mail file, not the reconstructed `.eml`; mails are exported by the analyst, not by
  the agent.
- **Export CSV list** saves the selected rows in `export/elenchi/` (separator `;`, opens with Excel or Numbers).
- **Finding** records a finding with the references of the chosen items.
- **Ask the agent** prepares a question about the selected items.

From every row *Preview*, *Export*, *Finding*, *Ask* and, for traces, *Where is it* also remain available (in File
System: *Preview* and *Export*; findings and questions are made from the selection bar or from the preview pane).

### Interface
- **Light / dark theme**: ☾ / ☀ button at the top right (the choice is remembered).
- **⏻ Close** (3.0.6), at the top right: closes RepertIA. It asks for confirmation and, if work is in progress
  (preparation or analysis, agent answer, reports and exports, computing the unallocated space), lists it first; then
  it stops the program and closes its window (the prompt on Windows, the Terminal on the Mac, the terminal of the menu
  entry on Linux). Cases stay saved.
- **◧** next to the case name hides or shows the side panel, for more space.
- **Resizable panes** (2.20): a thin divider separates case panel, Results tree, folder tree of the File System, list,
  preview/details on the right and, in the chat view, the list of conversations. Drag it with the mouse; a
  **double-click** on the divider restores the default width. The sizes are kept in the browser memory (if available);
  **↔ Reset columns** also puts the panes back as they were. The same in the portable report (folder tree, Bookmark
  categories, preview, chat list).
- **Horizontal dividers** (2.20): where one part is above another, the boundary can also be moved up and down with the
  mouse — «Activity» chart of the Timeline and table, header and filters above the tables (search summary, File System
  path and filters, filter panel; a separate size for each section), filters and list of conversations and header and
  messages of the chat view; in the portable report the months/days chart of the Timeline and the list. A
  **double-click** restores the default height; **▾ / ▸** on the left of the divider (and ▾ next to the chart title)
  collapses the pane above into a thin line and reopens it. Sizes and collapsed panes are kept in the browser memory;
  **↔ Reset columns** also restores these.
- **External tools** (3.0): a single label, on every page, with the number of tools ready (**✓**) or missing (**!**),
  that opens the full list by group when clicked: programs found and libraries actually loaded, including iLEAPP and ALEAPP.
  **?** next to it explains what each one is for. LibreOffice is optional and is not counted. Versions are in the diagnostic
  log and the report.
- **Compact top bar** (2.20): if it does not fit on one line, the two
  most recent searches remain with **«all (N)»**, which opens the Search panel (all searches are also under *🔎 Search*
  in the tree), and the subtitle moves to the hint of the name.
- **🔎 Search** (2.20), top right below the theme selector, opens the search panel (disk and smartphone cases). After a
  search a **label** with the words and the number of files found appears next to it (e.g. «🔎 “bitcoin” · 37»): a
  click reopens its results, like the entry in the tree; ✕ removes only the label (the search stays saved). The last four
  searches of the case are shown; opening the panel or a label is a *Back / Forward* step. The *🔎 Search* entry also
  stays in the Results tree.
- **⚡ Case search** (2.20, extended in 3.0), first tab of the search panel and the default in all cases: it is the single place
  to search from. It searches **as you type** through everything the case has already read — system artifacts, iLEAPP/ALEAPP
  artifacts, calls, chat messages and conversations with attachment names, contacts, mail, file names and paths, document text,
  metadata, recovered and extracted files, bulk_extractor traces — and answers in a few milliseconds even on a phone with 500,000 iLEAPP rows. The results
  are grouped as in the tree (*Contacts*, *Conversations*, *Chat › WhatsApp*, *Calls*, *iLEAPP/ALEAPP artifacts › category
  › artifact*…) and **collapsed**: the total is at the top, each group shows how many results it holds and opens with a
  click, so you pick the one you need. Every row has date, highlighted text and source; a click opens the item in the
  preview (for messages *💬 Open chat*), a conversation opens in the chat view, a **contact entry** opens in the preview
  with name, number, source database (*Source* button to see it in the tree), the other entries with the same number and
  the conversations with that number; *🔎 Search this number* starts a new search only when you ask for it. **Phone numbers in any format**: a
  search made of digits (at least 6, with or without +, spaces, brackets, dashes) compares the last 9 digits, so
  «+1 (919) 928-2177», «9199282177» and «19199282177@s.whatsapp.net» find each other. **Save as search** keeps all the results as a case search (tab, *🔎 Search* entry,
  Bookmarks, CSV, log). (3.0) **↗ Open in a tab**, next to each group (Contacts, Conversations, Chats › app, Calls…), saves and opens only that group in the same way. Next to the modes, **📂 Saved searches (N)** opens the list of saved searches with a field to filter them: click or Enter opens one in its tab. The index is the file `ricerca_veloce.sqlite` in the case folder: it is built at the first search
  (only once, with progress: about 1 minute and 1 GB for an iPhone with 500,000 iLEAPP rows), rebuilt by itself when the
  results change, can be deleted without losing anything, and its building goes into the log. Secret keychain values do
  not enter the index. **What it covers.** Each answer states what it did not search: the bytes of the files (unread databases, unindexed files, binaries), free space and the timeline, plus document text if indexing was not run. If it finds nothing it says so explicitly, because that does not mean the data is missing, and **Also search the bytes of the files** starts the advanced search with the same words. File hash search is done in the **Hash (single or list)** tab: a hash typed here is only compared with text already read; if the text looks like a hash, a notice says so and leads to that tab with the value already entered. Upper and lower case, accents, typographic apostrophes, spaces and line breaks do not matter. 2 characters are enough, or just one if it is an emoji or ideogram; under 3 characters parts of words are found too. In document text whole words and word beginnings are found, not inner parts. File names and metadata distinguish accents.
- **Column filters** (2.20): the value box (▾) never goes outside the window, not even on 13" laptops: it opens below or
  above the button depending on the space, its height depends on the window height, the list of values scrolls inside it
  and sorting, search field and the *OK / Clear column / Cancel* buttons are always visible.
  The box can be **widened** by dragging the handle on its left edge, to read long file names (double click: default
  width; the size is kept in the browser's memory); the full name also appears when hovering over it.
  **Searching the values**: typing in *Search the values…* leaves visible only the values that contain the text; with
  **OK** (or Enter in the field) the filter keeps **only the values found and ticked**, as in Excel. Before 2.20 the values
  hidden by the search stayed ticked, and "Select all found" + OK meant "all": the filter was not applied. The same in the
  portable report.
- **Opening the case and heavy sections** (2.20): when a case opens, the window with the progress bar appears **at once,
  from the click**, and follows the opening of the case and the connection to the LLM server, then prepares the Results
  tree, the counts and the Timeline chart; the case is used when everything is ready. The **case summary** shown on
  opening stays in the case cache until the case and its databases change (test iPhone with 830,000 files: reopening
  from about 14 s to under a second). After opening, in the background, the first page of every section with data is
  prepared and the program remembers the last page seen in each section: the first click on *System artifacts*, *Timeline*,
  *Files*… no longer waits for the database query (same case: from 0.7–4.9 s to under 0.2 s) and going back to a section
  shows the table at once (it refreshes by itself if something changed meanwhile). After *Start the analysis* too the
  preparation page appears at once. The program keeps these answers in memory until the case databases change: moving
  between sections is immediate. The **Timeline chart** in the phone's time or in Italian time is computed much faster (test
  iPhone with 2.5 million events: from about 40 s to 2-7 s, same numbers as before) and, while it is being prepared, a
  waiting message is shown in its place.
- **Search the text** (2.20): in the *Text* tab of the preview, next to *Preview*, a search box like the Hex one: it
  highlights every occurrence (up to 5,000), **◀ ▶** or **Enter / Shift+Enter** move to the previous or next one, *match
  case* distinguishes upper and lower case.
- When you open the preview, the case panel hides itself to make room and reappears when you close it.
- **Resizable columns** (2.20) in every Results table, as in Excel: drag the right edge of the header; a **double click** on
  the edge fits the column to its text. Widths are remembered per section (browser storage) as long as the columns are the
  same; **↔ Reset columns** in the last header goes back to the automatic layout. The frozen header always stays on top,
  also above the «field: value» Details.
- **← Back / → Forward** (2.20), below the case bar: every opening (section or sub-item, file in the panel, *Show in File System*,
  search or bookmark tab, path quoted by the agent, *Open in Results* of the Summary, chat, conversation, attachment) is a
  step. Back returns to the previous state: tab, section, filters and search, sort order, page, scroll, row, open panel
  and, for chats, conversation, message and attachment. The browser Back button, **Alt+←** / **Alt+→** and **Cmd+[** /
  **Cmd+]** work too. Next to them, **breadcrumbs** (e.g. *System artifacts › Chat messages › Telegram › Josh Hickman ›
  📎 photo.jpg*, *🔎 Search › Words: …*, *Timeline › File system*): every item is clickable. The breadcrumbs always match
  what is shown: when the section or sub-item changes the table immediately shows «Loading…» and, if the data of an item
  clicked earlier arrive late, they are discarded. Every click is a step even if the previous loading has not finished
  (on large cases it takes a few seconds). Panels and previews close with **Esc** without reloading the table.

### Language (Italian / English)
- **Interface**: selector at the top right (*Italiano* / *English*); the choice is remembered in the settings and the
  page reloads. On first start, until a choice is made, the interface is in **English** (since 3.0.7; it used to be
  Italian); on Windows the language chosen during installation applies the first time. A language already chosen is kept.
- **Case texts**: artifacts, summaries, reports (Markdown, Word, PDF) and the portable report are in the **case
  language**, chosen in the new-case form (*Language of the case texts*) and saved in `case.json`. Changing the
  interface language does not change texts already produced; cases from earlier versions are in Italian. The case
  language is shown in the case list and in the *Analysis environment* section of the report.
- Only the **text** changes: data, hashes, paths, file names, dates and values read from the disk stay identical.
- The acceptance test runs in both languages: `forense_collaudo.py <folder> --lingua it` or `--lingua en`
  (without the option it uses the interface language).
- From the terminal: `prepara ... --lingua en`; the `REPERTIA_LINGUA` variable sets the process language.
- Translations: `src/lingua_en.json` (Italian text → translation), included in the program fingerprint;
  `python3 tools/lingua_controlla.py` reports texts without a translation or with mismatched placeholders.

### Case panel and menu bar
The **case panel** (on the left) shows the case details, media, hash and last verification, partitions and the recorded **Findings**. The LLM server is in the **AI model** menu of the bar, whose dot shows its status even when closed, along with an "external server" notice if the server is outside the local network.

**Menu bar (2.20).** Below the RepertIA name, in the case view, four drop-down menus (they used to be the *Actions* and
*Additional analyses* boxes of the panel):
- **Case**: *Edit case details*, **Case folder**, **Exported files**, **Cache and location**;
- **Report**: **Report** (illustrated report, see below; “Text only (report.md)” for the previous report, also as **PDF**
  and **Word** in the case folder with the SHA-256 in the log) and **Portable report**;
  The agent's lists state the rows shown out of how many and continue in pages; if it runs out of steps “Analysis NOT complete” appears and “continue” resumes. References cited by the model must be verified.
  The **🎤** button dictates the prompt: local transcription with whisper.cpp, audio deleted at once, text to check and send by hand.
  RepertIA works on **one case at a time**: if you open another in a second tab, the first stops with a notice.
  The **Timeline** can show, with its chart, a single type of evidence or a bookmark group: choose it from the Source menu or the tree, in the portable report too.  **⤢ Full screen** enlarges it, and ✕ Close or Esc return to the normal view.
  The portable report has the case's sections, with tree and subsections, an entry filter and Size, Modified and Created columns in Documents, Photos/Videos/Audio and Included files (list or thumbnails);
- **Checks**: **Verify hashes** (or **Compute image hash** if the hash has not been computed yet), **🔗 Verify log**,
  **Cross-check with another tool**, **Hash sets**;
- **Additional analyses**: each analysis with its status (✓ and the numbers, or "not performed") and **Run** / **Redo**
  (for smartphones also chats, iLEAPP/ALEAPP and WhatsApp backups).

On the right **← All cases**. A click opens the menu; with a menu open, hovering opens the others; a click on an item,
outside the menu or Esc closes it.

**Findings and verification (2.20.1, AI Act).** Every finding carries a label with its origin: **"Generated by AI model
(*name*) – to be checked"** for those recorded by the agent (in `findings.json`: `"origine": "modello IA"`, model,
server, `"stato": "da verificare"`), **"Entered by the analyst"** for those written with *Record finding*, "Origin not
recorded – to be checked" for those of cases prepared with earlier versions. After checking it on the forensic tools,
**✓ I confirm, verified** asks for the operator (the one in the case details is proposed) and records operator and date
in the case and in the log (`finding_verificato`): the label becomes "Verified by *operator* on *date*". The box title
shows how many findings are still to be checked. In the reports (Markdown, Word, PDF, portable) every finding carries
its label; the sentence "Every finding was verified by the analyst on the forensic tools" appears **only** if all of
them are, otherwise the report states how many are verified and how many are not; the Word and PDF metadata state that
the document contains AI-generated text. Under every answer of the agent there is the fixed label "Answer generated by
an AI model (*name*): hint to be checked". Automatic texts are marked as such: "Automatic transcription" for audio,
"automatic OCR text" in the document list and in the report. See [AI_ACT.en.md](../AI_ACT.en.md).

---

## Favourites (file categories)

**Bookmarked chats and timeline (2.21).** Opening a chat's record from ⭐ Bookmarks shows **💬 Open chat**. **Export files** from ⭐ Bookmarks saves the whole chat (HTML, CSV, attachments, SHA-256 in the manifest), which can be limited to a period; single messages go to `chat/messaggi_preferiti.csv`. The report contains the chat text (first 2,000 messages; complete in the portable report). **🕒 Bookmark timeline** lists all items by event date, with an *Event* column saying what the date refers to; it is also in the report and can be exported to CSV. The report only covers categories marked «in the report». A modification date alone does not prove when something happened.

In the Results select files with the check boxes on the left (whole folders too, with all their content) and press
**⭐ Favourites**, or **⭐ Favourites** on a file's row (after *Preview*) or in the preview pane: choose an existing
category or type a new name, with an optional note. The **⭐ Favourites** section lists the categories (rename,
description, delete) and each opens in a separate tab, with preview, export, finding and *Remove from category*.
Categories with **"in the report"** ticked go into the report (table per category with offset, inode, status, dates,
SHA-256 and note) and into the portable report, with the content and full previews of their files. Favourites are
stored in the case (`ricerche.sqlite`) and every operation is recorded in `audit_log.jsonl`.

## Database manager (3.0)

In the preview of an SQLite database, **🗄 Open in the database manager** lists tables and views with their row counts and lets you write SQL queries. It works on a
**working copy** in the case folder, with the `-wal`, `-shm` and `-journal` files next to it if present, deleted on closing: the original is not touched and rows still in the `-wal` are visible.

- **Read-only.** An internal SQLite check refuses writes, `ATTACH`, extensions and modifying `PRAGMA`s, whatever the text of the query. 30-second limit per query.
- **💬 Ask the agent.** On each row and each deleted record it prepares the question with database, query or position and values, up to 300 characters per field; the manager closes and the question waits to be sent. The values go to the chosen model: a network server receives them.
- **Back and Forward.** **←** and **→** next to the search step through tables, queries, searches and deleted records: after opening a result you return to the list without repeating the search, and reopening a query adds no log entries. Drag the divider to the right of the tables to widen them; double-click for the default width.
- **Log.** The case log keeps the opening with the SHA-256 hashes and every query written by the analyst or the AI agent, even when refused. Clicking a table and changing page are not logged.
- **CSV.** **Export CSV** saves the result in `export/database/` with its SHA-256 (at most 1,000,000 rows). Values stay identical to the original: a text starting with `=` may be read as a formula if the file is opened in a spreadsheet.
- **★ and 📌.** From each row you can add the database to Bookmarks, with the query and values in the note, or record a finding of «analyst» origin with references to file, hashes, query and row.
- **Dates and numbers** are shown as they are in the database, unconverted: write the conversion in the query, stating unit and time zone.
- **Search.** The box at the top searches a value in all columns of all tables, shows tables and columns with the number of rows and opens the rows with one click; on request it also searches deleted records: each table is a button that opens its deleted records already filtered on the value, highlighted (3.0.1), and the deleted-records view has a search box. BLOBs are compared as text. The search stays in the log.
- **Where to open it.** From the file preview or from the menu **Additional tools → Database manager**, which lists files with a database extension or name (a database without an extension opens from its preview). The list does not read file contents: many `.db` files are not SQLite, such as Windows thumbnail caches or Firefox Berkeley DB files. Opening one shows a notice with the format, when recognised, and the hex view.
- **AI agent.** The `query_database` tool runs one read-only query and receives the first 200 rows.

Queries show only what SQLite reads; deleted records have a separate view. The manager is not available in the portable report.

### Deleted records (3.0)

In the manager, **🧩 Deleted records** reads the bytes of the database looking for records no longer reachable. They are **always to be verified**, stay separate from the rows of the database and do not enter chats, searches or reports until the analyst records them as findings.

| Level | When | What is known |
|---|---|---|
| **Intact cell** | Free page, WAL or complete cell in free space, with the length calculations matching | Values read from the file and ROWID |
| **Reconstructed head** | First record of a free space: its first 4 bytes are overwritten | ROWID «not available»; lost columns are marked «lost», never filled in |
| **Ambiguous** | Several possible readings or table not established | All shown, does not count as a recovery |

A row written before an `ALTER TABLE ADD COLUMN` has fewer columns: the missing ones come from `DEFAULT` and are marked. Even an intact cell may be the old copy of an updated or moved row, and many records are internal housekeeping of the apps (counters, queues, caches): «no longer present» does not mean deleted by a person.

**How to check.** **View in hex** shows the bytes of the working copy at that point. The record also says where to look with an optional external tool, for example FQLite. **Cross-check with the FQLite CSV** imports the CSV of one table exported by the analyst: matching is by table, status and position (same offset or up to 5 bytes further). It does not confirm the values, and absence is not contrary evidence. FQLite is neither included nor started by RepertIA. Use it on copies: it may write files next to what it opens, and opening a `-wal` file on its own makes it ask for a password and leaves a `_forensic.db` file.

**I confirm, verified** records the record as an analyst finding, with table, offset, values and hashes. Every analysis, cross-check and export is also written in the case log. The AI agent's `deleted_records` tool receives the records declared as to be verified.

**Limits.** The tests use built databases and public copies with deletions made by us with SQLite, not by an app: on those tests about 55% of the rows were recovered, with no wrong value detected. Recovery is far lower or nil after `VACUUM`, with `secure_delete` (which cannot be read from the file) or with `auto_vacuum`. Old versions of a row after `UPDATE` and long texts with reused overflow often cannot be recovered. `-journal` files are not read by the recovery; if the journal is active, SQLite applies it to the working copy on opening, so the copy read may differ from the acquired file (the original does not change and the hashes are computed first). Zero records does not mean nothing was deleted. Limit of 120 seconds and 20,000 records per database, with a notice.

## Map (3.0)

**Additional tools → 🗺 Map** shows the points of the case. Everything is local: the background is in the program and no network request leaves an open case.

- **Sources.** Coordinates in photo and video metadata, locations in chat attachments, Latitude/Longitude field pairs of iLEAPP/ALEAPP artifacts. The same position may appear from several sources. Each category is switched on separately and **Open the source** leads to the row or file. Nearby points are grouped: a click zooms in.
- **Sizes.** The left column, the height of map and table and the width of the table columns change with the mouse; double-click returns to the default size. **Reset interface** clears them.
- **From the photo to the map.** The preview of a photo or video with coordinates has **🗺 View on map**, which opens the map at that position; the same from its row in the metadata list.
- **What a point means.** It is data from the source, to be verified: the device was not necessarily there. For example iOS «Cache Locations» are positions held by the system, including nearby cells and networks.
- **Dates.** They are those of the source, with no time zone conversion. The From/To filter compares the written date: points with no readable date drop out when the filter is on.
- **Excluded.** Points at 0,0 (almost always no position) and invalid coordinates are not drawn and are counted. At most 300,000 points, with a notice.
- **Controls.** Background, **Add map**, **Import KML**, **Export KML** and **Export GPX** sit in the top bar, always visible; imported layers appear above the categories.
- **Background.** Natural Earth 1:50m, suited to countries and regions. For roads there is **Add map**: it explains the available maps and leads to the start page, where **🗺 Download maps** downloads a country, or the world at low detail, showing size and address first. **Downloading happens only with the case closed**: the server refuses it with a case open or being prepared. When done, **Reopen the case** goes back to the case. Only areas of the list are requested, never a precise place. Maps are valid for all cases and the case log keeps which background was used, with the data date. They are data © OpenStreetMap contributors (ODbL), from Protomaps, separate from the program. A selected map shows roads by type, buildings, green areas, water and names of places and streets, with fonts included in the program and no external request: names of minor streets need maximum detail and a close zoom. Outside its area the base background remains; if the view is outside it, selecting the map moves there and ⌂ returns to the points. **Download** reads the size by itself if it was not calculated, shows it with the address and starts, with Cancel.
- **Favourite points.** With ★ in the Positions table you mark the points of interest, also from different apps; **★ Favourite points only** shows only those, from any item, with the From/To filters, the animation and the KML/GPX export. They are the analyst's choice: they stay in the case (`mappa/livelli.json`), each addition or removal goes into the log and the item they come from (photo, message, artifact) enters the Bookmarks, category “GPS positions (map)”, with the date of the position: in the bookmarks Timeline they act as a timeline of movements. Indicative sizes, October 2026: Italy at reduced detail 114 MB, cities and roads 574 MB, maximum 4.5 GB.
- **Isolated computer.** Download with RepertIA on another computer, copy the `.pmtiles` file and point to it with **I already have a file**, which does not use the network. Alternatively, with the Protomaps `pmtiles` program: `pmtiles extract https://build.protomaps.com/YYYYMMDD.pmtiles italy.pmtiles --bbox=6.6,36.6,18.6,47.1 --maxzoom=12`. The requested area reaches the Protomaps server: never the exact place of an investigation.
- **Portable report.** It contains the points (up to 100,000) on a Natural Earth 1:110m background, with a simple drawing and no network: no roads, KML layers or link to the source.
- **AI agent.** The `location_points` tool receives categories and points (the first 200), with the warning that a position does not prove the device was there; from the point's source `read_artifact` and `read_message` read the item. `list_bookmarks` lists the bookmarks.
- **KML.** **Import KML** adds an analyst layer, separate from the evidence, with name and SHA-256 in the log. KMZ is not supported and files with `DOCTYPE` are refused.
- **Export.** **Export KML** and **Export GPX** save the chosen points in `export/mappa/`, with SHA-256 and a log entry.

## Drones (3.0)

On the start page, **🚁 Drones** opens a case from a folder, zip or tar with the files of the drone's card or app. Files, photos and videos are indexed as in an extraction, then flight logs are searched for. A forensic image of the card (E01, dd) is opened from **Mass storage**: flight logs are searched for automatically at the end of preparation, including deleted files that are still listed, and appear in the same way (in cases prepared before 3.0, with **Search flights in the case** in the map). On an image, CSV files are considered only if their path mentions a drone, Litchi, Airdata or a flight, so as not to read every CSV on a computer. In the results tree, **🗺 Locations and flights** opens the same map on the chosen item.

| Source | Reader | Notes |
|---|---|---|
| `DJIFlightRecord*.txt` logs (DJI apps) | ALEAPP | Versions 1-12. **From 13 the telemetry is encrypted and is not read:** RepertIA does not contact DJI and does not touch the encryption; «encrypted telemetry: not read» remains |
| `.SRT` subtitles of DJI videos | RepertIA | Position, height and date reported in the subtitle. In `GPS(a, b, height)` the file does not state the order: this is flagged |
| Litchi and Airdata CSV | RepertIA | Only CSV with `latitude` and `longitude` columns |
| Autel logs (`AUTEL_FR`, versions 1-3; `autel_*` or `FlightLog` folder) | RepertIA | Written from the public format documentation. **Not yet tested on real logs: each flight says so.** Coordinates are 32-bit floats in the file (precision of about a metre) |
| PX4 ULog (`.ulg`) | RepertIA | GPS topics, instance 0, fix ≥ 2 |
| ArduPilot/MAVLink `.tlog` | RepertIA | `GLOBAL_POSITION_INT` or `GPS_RAW_INT`, CRC checked; dates from the telemetry recorder |
| ArduPilot DataFlash `.BIN` | RepertIA | `GPS` messages, first instance, fix ≥ 2; GPS time converted to UTC with 18 leap seconds, which is an assumption for old logs |
| Betaflight (`.bbl`, `.bfl`, `.bbs`), DJI `.DAT` | Not read | Listed with SHA-256 and «format recognised: not read» |

Flights appear in the **Map**, in the portable report and in the AI agent's `flights` tool, with format, SHA-256 of the file, dates as in the source, length calculated on the points and, if the log reports them, model and serial number. Below the map, **Positions** lists the positions of the items ticked on the left, in date order, 200 per page (undated last). Clicking a row shows that position alone, with its popup and **Open source**; **Show all** returns to the full view. The ↑ ↓ arrow keys move between rows, or step one position at a time during an animation. **▶** in a row starts the animation from that date onwards, including the selected flights. During an animation the current row is highlighted in the table and pages follow it. Next to it, **Flights** lists flights in a table in date order (undated flights last; click a heading to sort), with **All** and **None**; clicking a row zooms to that flight. **▶ Animate positions** moves through the selected points and flights one position at a time in date order, with pause, speed and a slider; **▶** in a row animates that flight alone, in file order. The animation does not show real speed, and sources with different time zones may be out of order. Undated positions are excluded and counted. Tracks are exported to KML and GPX. In smartphone cases, **Search flights in the case** in the map does the same search. A track says what the file reports, not who was flying.

**Limits.** Parrot and Yuneec native logs are not read. DJI logs are tested on two public DF020 logs (versions 9 and 11, few positions) and on a public encrypted log (version 14). tlog, ULog and DataFlash readers gave the same positions, heights and dates as pymavlink 2.4.50 and pyulog 1.3.0 on public sample files (6,304 tlog positions, 469 ULog positions, only 5 DataFlash positions). No public Autel log was found: that reader is tested only on files built to the documented layout, where version 3 matches autel-logger; versions 1 and 2 follow only the published record sizes. SRT and CSV are tested only on built examples, not on real drone files.

## Logical source (3.0.2)

On the start page, **🗂️ Logical source** opens a case from files already collected by others: zip, tar, tar.gz, 7z and rar archives, FTK Imager **AD1** logical images (also in several segments .ad1, .ad2…), **CD and DVD** images (ISO 9660 and UDF, also BIN/CUE with 2352-byte sectors) or a folder. The case has files, photos and videos, Timeline, search, map and report as an extraction does, without the items specific to a phone.

| Format | Reader | Integrity |
|---|---|---|
| zip, tar, tar.gz, folder | RepertIA | SHA-256 of the source in the log |
| 7z, rar | the program's 7-Zip, in a derived copy `estratta/` | dates from 7-Zip in UTC; RAR 4 records local time: it is converted with the «Time zone of local dates» chosen for the case, which is stated |
| FTK Imager AD1 | `dissect.evidence` (Fox-IT) | the MD5 and SHA-1 that FTK wrote for each file are recalculated and compared; FTK's overall hash cannot be recalculated and is not checked |
| ISO 9660, UDF | 7-Zip; UDF with **VAT** (CD-Rs written in several sessions) with a RepertIA reader (ECMA-167, UDF 1.02-2.60) | 2352-byte BINs become a derived 2048-byte copy; files present only in previous VATs are under «[files only in previous VATs]» and counted as deleted |

If the source contains phone databases (for example WhatsApp `msgstore.db` and `wa.db`), they are recognised by name even outside the phone folder structure: chats and contacts enter the case, and the **Logical source** panel warns that the phone structure is missing. iLEAPP and ALEAPP (not for AD1) and WhatsApp backups are among the additional analyses. KML and GPX files in the source become map layers, with path and SHA-256 in the log.

**Limits.** EnCase L01 files are not read: there is no public sample to test them with. AD1 is tested on the public files of the dissect.evidence tests and on a public segmented AD1; UDF with VAT on the «RM#3» CD-R of the NIST CFReDS «Data Leakage» case (final files, 17 files of the previous VATs and burning time equal to the NIST answers), which is in the test data.

## Chats exported from WhatsApp (3.0.6)

Chats saved with WhatsApp's **Export chat** (on iPhone `_chat.txt`, on Android `WhatsApp Chat with ….txt`, with or
without media, often in a zip) are read and shown in the chat viewer, with bubbles, attachments, locations and calls,
kept apart from the chats read from the phone's databases: artifact category **Chats exported from WhatsApp**.

- **Where.** Opening the zip or folder as a **Logical source** reads the chats during preparation. In every type of case
  (mass storage, smartphone, logical source) **Additional analyses → 📤 Chats exported from WhatsApp** looks for them in
  the case, also inside zips, and lets you add an export taken from outside the case (for example from a USB stick): it
  records path, size and SHA-256 and checks them again before reading. Zips and added exports are copied to
  `estratti/chat_esportate` as a derived copy, with their hashes. In copies of disks and smartphones exported chats are
  not read automatically: when the case is opened a notice says how many are in the file list and opens the selection
  window; it comes back at every opening until the chats are read or you tick “Don't ask again for this case”.
- **Formats.** iPhone and Android, system texts in Italian and English, day/month or month/day order worked out from the
  dates, 12- or 24-hour times. Whoever exported is “this device” (from the file name or from the messages they deleted);
  in groups it often cannot be worked out.
- **Times.** The export does not state the time zone. At first the times stay as the phone's time, marked “(local time,
  time zone n/a)”; RepertIA asks whether to adjust them to the device time zone set for the case, and only then do they
  become instants comparable with the rest of the Timeline. Repeated or non-existent hours of the clock change are
  flagged with ⚠. Every message keeps the time written in the file visible (📱).
- **Period.** First and last message ignore WhatsApp's notices: on Android the encryption notice has the date the chat
  was created, not the date of the export (which neither format writes).
- **AI agent.** The agent reads exported chats in every type of case and treats them as a copy made by whoever uses the
  phone: whoever exported decides which messages are sent; numbers, delivery and read status and deleted messages are
  missing, so to questions such as “did they read it?” it answers that it cannot be said. Every row it reads gives the
  phone's time (“phone time, time zone not indicated (not UTC)”) or, after the adjustment, the UTC instant with the phone's time next to
  it, and the file and line the message comes from.
- **Export chat** writes the HTML and the CSV, with the attachments copied and their hashes.

**Limits.** On Android calls appear in the export as lines without text. Tested on test exports and on zips inside a
folder, not yet on a real disk containing an export.

## RAM memory dumps (3.0.4)

On the start page, **Mass storage and RAM** also accepts a dump of the memory of a **Windows** computer (raw, `.mem`, `.vmem`, `.dmp`, `.lime`). The option **It is a RAM memory dump** turns on by itself for the known extensions; for other names tick it by hand. The dump is read with **MemProcFS** (Ulf Frisk, AGPL-3.0), which is in the list of tools at the top of the window.

**Packages.** The MemProcFS component is version 5.19.5, from the same release, in the Mac, Windows and Linux packages. RepertIA calls the library directly through its own adapter (`forense_vmm.py`), because the official Python module does not exist for macOS. Tested on Windows (adapter compared with the official module on the same public dump); tested on Mac on the same dump (same counts); on Linux it has not been tested in execution.

What the case contains:

| Item | Where | Notes |
|---|---|---|
| Files still in memory | File System, File, Documents, Photos | a derived copy in `estratta/memoria`; they are **often incomplete** (the pages no longer in memory are missing). A file the Windows cache rounds up to whole blocks is brought back to the size written in its MFT record |
| MFT records found in memory | the same lists | name, dates (UTC) and size of files and folders. Small files have their content (it is inside the record); the others are listed with 0 bytes read and the recorded size: the content cannot be recovered from the dump |
| Registry hives loaded in memory | `Windows/System32/config`, user profiles | SYSTEM, SOFTWARE, SECURITY, DEFAULT, NTUSER.DAT, UsrClass.dat, Amcache as Windows held them in memory; they replace the copy left in the file cache. **System artifacts** (programs run, USB devices, installed programs, networks, opened folders…) are read from the registry key by key, directly from memory, skipping the missing parts. The SAM is usually not in memory: accounts and logon counters are missing |
| Processes, network connections, loaded modules, drivers, scheduled tasks, users, system data | System artifacts | a terminated process is marked; the parent is not given when its PID was reused by a later process |
| Memory timeline | Timeline, source **RAM memory** | registry keys, event logs, processes, network, web history, Prefetch, Amcache; threads are not imported |
| Time zone | case panel | read from memory |

**No network during the analysis.** When a case is prepared or analysed MemProcFS is always started without the symbol server. On Mac and Linux MemProcFS up to 5.19.3 asked Microsoft for missing symbols anyway (fixed in 5.19.4, which RepertIA includes from 3.0.6); as a second safeguard, before loading the library RepertIA pins the proxy of its symbol library to a closed local address for the whole analysis process, so that request cannot leave the computer; if this cannot be done the library is not loaded. With the symbols already in the local folder (downloaded from the start page), the running state of the services is shown: on Windows from the MemProcFS list, on Mac and Linux read by RepertIA from the memory of `services.exe` (`forense_ram_servizi.py`; 64-bit Windows from build 15063). Without the Windows debug symbols the list of running services is not available: **services** are read from their configuration in the registry (name, program, start type, account), with the last write of the key as date, and the result of the analysis says so.

**Symbols on request, for the running state of services.** On the start page, with no case open, **🧩 Symbols for RAM** downloads from Microsoft's symbol server the debug symbols of the Windows version of the dump you indicate, after you accept Microsoft's license terms (the button *Open the terms* shows the file). Microsoft receives only the name and identifier of the requested symbol files, which say which Windows version it is, not the content of the dump; the dump is however opened read-only while the network is in use: if the case does not allow it, do not download them. The symbols stay in a local folder (`Symbols`, next to the engine; names, sizes and SHA-256 of what was downloaded are recorded there) and are never part of the packages. After that, a case prepared from a dump of that Windows version lists the services with their **running state and PID** at acquisition time, still with no network. When you press **Start the analysis** on a dump for which no download is recorded, a window explains the difference and offers **Download the symbols** (no case is open yet at that point) or **Start without symbols**.

**How to read the results.** The data come from system structures still present in memory when the dump was taken: a process or a connection may be the remains of structures already freed, and acquiring the memory of a running computer is not instantaneous. They are leads to be verified, and the report says so.

**Limits.** Only Windows memory, and only recent versions (a Windows Server 2003 dump is not opened). If MemProcFS does not recognise the dump the case is not created and the reason is shown. Carving, shadow copies, plaso and OCR do not apply to a dump. On the Mac the component is not included yet. Tested on the public 13Cubed memory image (Windows 11).

## Connected disks and pen drives (3.0.7)

Besides forensic images, a **Mass storage and RAM** case can have as its source an external disk or a pen drive
connected to the computer: it is meant for a first examination (triage) when there is no image yet.

> **A write blocker is needed.** RepertIA opens the device read-only, but the operating system may write to a disk as
> soon as it is connected (mounting volumes, file system journals, indexes). **It is not a forensic image**: the results
> apply to the content of the device at that moment and cannot be repeated if the device changes or is no longer
> available. Make the forensic image as soon as possible.

- **How to open it.** On the start page press **Disk triage** (the wide button above the boxes): the window opens at
  once and shows a bar while it looks for the disks (it may take a few seconds). The first group lists the external
  disks (USB, SD cards) with model, serial number, size and whether the system sees them as read-only. The warning
  above appears at the choice, in the case panel and in the report.
- **Disks of this computer (running computer).** The second group lists the disks and volumes of the computer RepertIA
  is running on, to examine a running computer by starting RepertIA from a pen drive. For an encrypted disk (BitLocker,
  LUKS) choose the mounted volume: the whole disk shows no files. On macOS the APFS volumes of the computer are read through the
  system, from their mount point (also with FileVault); **Folder or mounted volume…** opens a volume or a folder the
  same way on every system: folders read when opened, only the files present (no deleted files, no unallocated
  space), protected folders reported. Last access of the files (3.0.8): on Windows and Linux RepertIA opens the files
  asking the system not to update it; macOS does not allow this, and on APFS volumes the date changes when it is earlier
  than the last modification of the file. If the volume is mounted read-write, the date read before each file is opened
  is recorded in the case log (event `ultimo_accesso_sorgente`) and the report gives the count; after reading, RepertIA reads the date again and records the files for which it changed (event `ultimo_accesso_cambiato`): other programs, such as an antivirus with real-time protection, may reopen the files opened by RepertIA; if it is mounted
  read-only reading changes nothing, and the notice says so. Here no write blocker is possible: the
  system writes to the disk while it is being read, the file list may not be consistent and starting RepertIA leaves
  traces on that system; the report says so. The case folder must be on another disk: RepertIA refuses one on the
  examined disk.
- **What you see at once.** The preparation reads only the partitions and the case opens in a few seconds. In the
  Results the **File System** tree reads each folder from the disk when you open it, with the list and the previews of
  the files. The **Files** entry says that the list is partial (“opened folders only”).
- **Name index (NTFS).** On NTFS volumes RepertIA obtains in the background from the file table (MFT) the names, sizes
  and dates of all the files: a bar above the Results shows the progress, and meanwhile the folders open. When it is
  ready (less than three minutes on a 500 GB volume with 2.4 million names) the tree and the search by name cover the
  whole volume, including the deleted files whose record still exists; it takes about 2 GB in the case for that volume.
  It is not the full list: the timeline, the alternate data streams and the deleted names left only inside the folders
  are missing, and on a disk in use it applies to the moment it was read.
- **Analyses.** On first opening a window lists the analyses you can start, none ticked in advance: **Full file list
  and timeline**, text search, text in images, archives and mail. They can also be started later from **Additional
  analyses**. The full list, made with The Sleuth Kit, replaces the partial one.
- **Searches on a partial list.** Until the full list exists, the quick search and the advanced search show the
  **Partial file list** notice with the **Start the full file list** button; the saved searches, the log and the report
  state that they were run on a partial list: data not found is not therefore absent.
- **Folders read from the NTFS index.** In this first phase, on NTFS disks, RepertIA reads the folders from their name
  index, without opening each file: it does not show deleted files (they come with the name index or with the full
  list) and reports the size and dates written in the folder, which NTFS updates with a delay. The full list, the
  forensic images and the content of the files are always read with The Sleuth Kit.
- **Permissions.** On Windows RepertIA must be started as administrator: if it is not, the page says so and offers
  **Restart RepertIA as administrator** (Windows asks for confirmation). On Mac and Linux read-only access to that
  device is enough: **Grant read-only permission** asks for the administrator password and runs a single command
  (`chmod o+r` or `setfacl`), also shown on screen (on Mac a Terminal window opens: the password is typed
  there); the program stays without privileges and the permission lasts as
  long as the device stays connected.
- **FAT and exFAT: ready in a few seconds, orphan files separately.** On FAT and exFAT Sleuth Kit finds the deleted
  files whose folder no longer exists (`$OrphanFiles`) only by reading all the free space of the volume: minutes on an
  almost empty pen drive. For a connected device this search is not run with the full file list: the list (deleted files
  with their folder included) and the timeline come first, the preparation window says so and **Additional
  analyses** shows **Orphan files (FAT/exFAT)**, which reads the volume once and adds them to the list and the timeline.
  The report says whether the search was run. For forensic images the search stays in the preparation, with one read of
  the volume instead of two; the result is the same as before.
- **What is recorded.** Model, serial number, connection type and size, when it was detected and what the system
  reported about read-only. The case reads **only that device**: if another disk is at the same path
  (`PhysicalDrive3`, `sdb`), or nothing is, the files are not read; the file list, the timeline and the results already
  saved remain available.
- **Hash.** The hash of the whole device is optional (**Compute image hash**): without a hash and without a forensic image
  there is no way to show later that the examined content has stayed the same, and the report says so.
- **Detected read-only state and declared write blocker.** These are two separate pieces of data. *Detected by the
  system*: what the operating system reports (Windows `Get-Disk`, macOS `diskutil`, Linux `/sys/block/<disk>/ro` for the
  disk and for each partition, plus the mounted volumes of the device and whether read-write); it is the flag set by
  forensic distributions with a software block and by `blockdev --setro`. *Declared by the operator*: the answer given
  at each archive collection (yes, no, not declared). A hardware write blocker may not be visible to the system, and a
  disk the system sees as read-only does not tell which blocker is in place: this is why RepertIA reports both and does
  not infer one from the other. If the detected state changes since preparation, if a volume is mounted read-write or if
  the disk is read-only but a partition is not, a warning appears in red.
- **Limits.** The name index and the reading of folders from the index apply only to NTFS: on the other file systems
  the folders are read with The Sleuth Kit when you open them. The disks of the running computer, the on-demand reading
  and the name index are tested on Windows. On Linux, volumes opened on top of the disk under another
  name (LUKS, LVM) are not in the list of mounted volumes; on Mac mounted volumes are not detected. Tested on Windows
  with a pen drive; on Mac and Linux in simulation only.

### Portable start from an external disk (3.0.8)

For the triage of a running computer the same package can be started from a pen drive or an external disk, without
installing anything on the computer under examination: extract the package of that system to the disk and start its
portable file.

| System | File to start | Disk |
|---|---|---|
| Windows | `RepertIA portatile.bat` | exFAT or NTFS |
| Mac (Apple Silicon) | `Avvia RepertIA portatile.command` | APFS or exFAT |
| Linux | `bash RepertIA-portatile.sh` | exFAT, NTFS or a Linux file system |

- **Where the data go.** Cases, settings, logs and temporary files stay in the `RepertIA-dati` folder next to the start
  file, not in the user folder of the computer. Nothing is installed and the network is not used. If the folder is on
  the disk of the computer itself, the start file warns you.
- **What it uses.** Windows: only Python and the tools included in the package. Mac: Python and the tools included in
  the app, without Homebrew: forensic images, disks read as devices and search in raw data included. Linux: on 64-bit Intel/AMD
  the Python, libraries and forensic tools included in the package (Sleuth Kit with support for E01 images,
  bulk_extractor, ExifTool with the Perl of the computer, Poppler, PhotoRec, Tesseract); otherwise the system Python and
  the tools the computer already has. The script lists the missing ones.
- **Examining the computer.** *Disk triage → Folder or mounted volume…*; from there the case can be deepened with the
  same functions as in normal use. RepertIA reads what the user can read: other users' folders and the disks as devices
  need administrator rights (Windows: *Run as administrator*; Linux: `sudo`; Mac: *Full Disk Access* for Terminal),
  which is to be noted in the report of the operations. For the last access dates of the files see the warning shown by
  the triage of a mounted volume.
- **Traces left on the computer.** The start is not invisible: the local address stays in the browser history and, on
  Mac and Linux, the command in the terminal history; on Linux also the recent files and desktop settings of the chooser
  window. The start file says so.
- **In the case.** The log (preparation event) and the report (*Analysis environment*) record that RepertIA was started
  in portable mode.
- **Limits.** Do not suspend the computer or unplug the disk while RepertIA is open. On Linux a FAT32 pen drive is
  usually mounted without execute permission and the included programs do not start. Tested on Windows 11 (NTFS pen
  drive), on Mac (APFS and exFAT pen drives) and on Linux (Ubuntu 26.04, ext4 and exFAT pen drives).

### Selective acquisition: collecting files into an archive (3.0.7)

**Selective acquisition** (in the selection bar and in the file preview) puts the chosen files in a zip that keeps what a
copy into a folder loses. It is meant above all for triage, where later there may be nothing left to read again; it
works the same way with forensic images.
The selection is kept section by section: the acquisition collects in a single archive the files selected in all
sections (the window lists them; the same file chosen in two sections goes in once), while the other buttons of the
bar work on the open section.

- **What is inside.** `file/partizione_<offset>/<path>` with the files; `manifest.csv` and `manifest.json` with, for
  each file, original path, partition offset, inode, whether it was deleted, size, dates of modification, access,
  metadata change and creation (UTC, as reported by the file system), SHA-256 computed while the file is read and the
  outcome; `LEGGIMI.txt` saying what is there and what is not. The NTFS alternate data streams of the chosen files (for
  example `Zone.Identifier`, which Windows adds to files that came from outside) go in as entries of their own.
- **Checks.** Each file is read back from the archive and compared with the digest computed during reading; the digest
  of the whole archive is written next to it (`<name>.zip.sha256.txt`) and in the case log; the archive is read-only. A
  file that cannot be read does not stop the collection: it stays in the manifest with the warning and the bytes read.
- **Where it goes and what it is called.** In the `export` folder of the case or in a chosen folder; never on the
  device being examined. The analyst can give the name (without slashes or characters not allowed in file names); left
  empty it is `raccolta_<date>_<time>.zip`. An archive with the same name is not overwritten: the new one gets `_2`, `_3`…
- **From a connected device.** The window shows what the system detects about read-only and asks whether the device is
  connected through a write blocker. The manifest and LEGGIMI record the declaration, the state detected at
  preparation, at the start and at the end of the collection with its source, the mounted volumes and the warnings.
- **The authoritative dates** are those of the manifest; those written in the zip entries are a convenience for whoever
  opens it with another program.
- **What it is not.** It is not a forensic image: it does not contain unallocated space or the files not chosen; of a
  deleted file there is the content only if it was still readable.
- **Reopening it.** Opened as a **Logical source**, the archive is recognised: the files get back path, state (deleted
  or not) and the four dates of the original source; inode, offset and SHA-256 of the collection are in the
  **Metadata** tab; `manifest.csv`, `manifest.json` and `LEGGIMI.txt` stay in the archive and are not listed among the
  files. The digests of the manifest are not recomputed on reopening.

## Signed files and electronic invoices (3.0.7)

**Signed `.p7m` files (CAdES).** The preview shows the contained document as if it were an ordinary file (PDF, text,
image…), with above it signer, code (usually the tax code), organisation, certificate issuer, date written in the
signature and digest of the document. Envelopes in DER, chunked BER and base64 are read, as are double signatures (a
`.p7m` inside a `.p7m`: it goes down to the document and lists all the signatures), detached signatures (no document)
and signed files with another name. With the **Archives and e-mail** analysis the document becomes a contained file,
with searchable text and digests, and the signatures are in the report and in the agent's tools.

> **Signature and certificate are not verified.** RepertIA reads the data written in the file and compares the digest of
> the document with the one written in the signature: if they differ (document changed after signing) it says so in the
> preview and among the anomalies. Validity of the signature, certificate chain, revocation and timestamps must be
> checked with a signature verification tool. The date is the one declared by the signer.

**Italian electronic invoices (FatturaPA).** The XML files of ordinary and simplified invoices are recognised by
content, also without an extension or inside a `.p7m`, and the preview shows them as tables: seller and buyer,
transmission, document, lines, VAT summary, payments (with the IBAN), attachments. The **Text** tab remains the original
XML. **Export** saves in `export/fatture/` the PDF of the rendering (declared as a reconstruction), a copy of the XML
read and the decoded attachments, with a `LEGGIMI.txt` and the digests. With **Archives and e-mail** the attachments
become contained files and each document goes into a table of the case, shown in the report. It is RepertIA's rendering
of the data written in the file: totals, parties and signatures are not verified; an XML with `DOCTYPE` declarations or
entities is not read.

## Audio transcription (2.20)

RepertIA transcribes the speech in audio files (chat voice notes, recordings, voicemail…) with **Whisper** (whisper.cpp
1.9.5 engine), **on this computer**: the audio is not sent to anyone and the LLM is not used. The text becomes
searchable and is always marked as **«automatic transcription, to be checked by listening to the audio»**: it does not
replace a certified transcription.

- **When**: when the case is created, with the **Transcribe the audio** box (forensic image page and smartphone page),
  as the last step of the preparation; or later, from the case: **Additional analyses → Audio transcription → Run**. It
  never starts by itself; for a single file, from its preview: **📝 Transcribe this audio** (or **🔁 Transcribe this audio
  again**, e.g. with another model). At the end you go back to the Results (or to the audio preview) with a notice of the
  outcome, without messages in the Conversation.
- **Which audio**: only audio attached to chats, all audio in the case, or only the selected files (e.g. from
  *Photos/Videos/Audio → Audio*). **Options**: language (detected automatically or fixed), maximum length per file
  (default 30 minutes), redo files already transcribed with the same model.
- **Model**: three models, *Fast (base, 60 MB)*, *Balanced (small, 190 MB, recommended)* and *Accurate
  (large-v3-turbo, 574 MB)*. They are **not in the packages** and are **not downloaded automatically**: the first time
  a window shows source (official whisper.cpp repository, pinned version), license (MIT), size and expected SHA-256; the
  download happens only with **I accept, download**, then the fingerprint is checked again (a different file is
  deleted). On an offline computer **I already have the model file…** accepts a file only if its SHA-256 is the listed
  one or (3.0.1) the one typed in the *Expected SHA-256* box, taken from the source (the file's page on Hugging Face): the
  comparison stays in the record and in the log. (3.0.1) Before downloading RepertIA reads from Hugging Face the SHA-256
  declared for the file (also on request, **Read the declared hash from Hugging Face now**) and compares the file with
  it. Models stay next to the settings (`modelli_trascrizione/`, with `modelli.json`: who, when, from where) and serve
  all cases: the window shows the folder (**Open the folder**) and, next to each installed model, **Remove** (logged). When creating a case the window appears before starting; cancelling prepares the case without
  transcription.
- **Transcription reviewed by the analyst (3.0.1)**: under the automatic transcription (audio preview and chat)
  **✏️ Correct the transcription** (or **Write the transcription** when there is none) opens the text; **Save as draft**
  or **Save and confirm** (operator and explicit confirmation: “I listened to the audio”). The automatic one does not
  change; each save is a version with operator, date and SHA-256 of the text, in the log. The text is searchable
  («Transcription verified by the analyst»); confirmed audio files are in Photos/Videos/Audio › Audio › **✅ Confirmed
  transcriptions** (the others in **📝 Transcribed, to be confirmed**), in the **Confirmed transcriptions** Bookmarks and
  in the chat export.
- **Where the text appears**: text search (type «Automatic transcription»); preview of each audio file (tab with the
  sentences and their times: a click plays the audio from there); chat view, under the voice note; *Export chat* (HTML
  and CSV); portable report (chats and search); case report (section with numbers, model and SHA-256, engine and
  SHA-256, language).
- **Log**: the installation of each model and each transcription (model and fingerprint, engine version and
  fingerprint, options, outcome). The original audio is not touched: ffmpeg converts a working copy to 16 kHz WAV,
  removed afterwards.
- **Speed** (Apple Silicon Mac, small model): an 8-second audio in about 1.5 seconds. On Windows and Linux the engine
  runs on the processor, more slowly.

## Illustrated report (3.0.1)

**Report** opens a window where you choose what goes into the report: the sections (case and image data, analyses
performed, findings, bookmarks timeline, methodological notes, environment and log, full text), the Favourites
categories (**Choose items…** removes single items) and **whole types** (all chats, all photos, all videos, all audio,
all email, the artifacts of a category or of an iLEAPP/ALEAPP section, all map locations). Whoever receives the report
sees the items as in the case: photo thumbnails (a click opens the original copied next to it, with its SHA-256; for
HEIC, TIFF and RAW also a large JPEG), videos with a frame, documents with their first page, chats with bubbles, sender,
time, source (table and row) and attachments, artifacts and email with all their fields. The output in
`export/report/report_<date>/` is **report.html** (split into pages), **report.pdf** and, if chosen, **report.docx** with the
same content, plus `impronte.csv` with the SHA-256 of every file; everything is recorded in the case log. Hand over the
whole folder. The PDF embeds a Unicode system font (Arial on Mac and Windows, DejaVu on Linux) with only the glyphs used;
Arabic and Hebrew appear there with unjoined letters (they are correct in the HTML). PDF and Word carry at most 5,000
previews and 20,000 table rows: the rest is in the HTML. Options: chat period; copy of the originals of photos,
documents and audio (default) and, if chosen, also of videos and other attachments.

## Portable report (for those who do not have the forensic image)

From the **Report → Portable report** menu, RepertIA creates in `export/report/report_portatile_<date>/` a folder with
`index.html` to hand over (zipped too): it opens with a double-click in any browser, **offline**, without RepertIA,
without the forensic image and without AI.

- **It contains the whole catalogue**: file-system tree with deleted files, dates, sizes, hashes (if computed),
  metadata (device, date, GPS, author), extracted document text, timeline (file system and plaso), recovered files and
  traces, findings and report.
- **File content**, as you choose: only the files of findings and of selections exported with *Export*; also all
  documents and images up to a size; or **all files of the media** (deleted ones too, optionally), so the recipient can
  browse everything as if they had the forensic image. The dialog first shows number of files, size, free space and
  the **space the report will really take on the disk** (2.20): every file takes at least one cluster (128 KB on a 1 TB
  exFAT disk, so with many small files the report takes much more than the sum of the files), plus folders, previews,
  data and indexes. If it is not enough, keeping at least 2 GB free, *Create the report* stays disabled; during the
  creation the space is checked again and, if the disk is filling up, the report stops and removes the half-written
  folder (recorded in the case log). On a Mac, on exFAT/FAT disks, the hidden «._name» files that macOS creates next to
  every file are removed as it goes; a file of the media already named «._…» is saved as «_._…» (the original name
  stays in the catalogue).
  Files are in the `file/` folder with the original tree. For findings and selections: pages of PDFs and Office
  documents (with LibreOffice) as images, hex, exiftool and istat; for other files lighter previews (first pages of
  PDFs, first 4 KB in hex, metadata already indexed) and the *Open the original PDF* button.
- **Extended analyses**, if run: *System artifacts*, *Mail* (messages with attachments), *Archives and attachments* and
  *Anomalies* sections, with CSV export. Files extracted from archives and mail are included according to the same file
  content choice.
- Creation shows a **progress bar** with percentage, phase and estimated time. While the report is being created the
  dialog **stays open** (a click outside it or *Close* no longer hide it while the work goes on): it closes by itself at
  the end or with **Stop**, which stops the creation and removes the half-written folder (the stop is recorded in the
  case log). The report opens faster: the catalogue files are downloaded together and the tree indexes are lighter
  (test iPhone with 830,000 entries: from about 19 s to 5 s).
- **Content search** covers the text of indexed documents and, for all other included files, the readable strings
  (ASCII and UTF-16) extracted at creation; photos, video and audio are searched in their metadata. In the browser the
  search scans the index in blocks, with progress and a *Stop* button.
- **⚡ Case results** (2.20), first entry of the Search: as in the program, it searches as you type in the artifacts
  (also from iLEAPP/ALEAPP), calls, chats and conversations included in the report; results grouped and collapsed, a
  click opens the artifact or the message in the chat; phone numbers are found in any format (last 9 digits). Contacts
  tables are not in the portable report: contacts are found in the iLEAPP/ALEAPP artifacts. As you type it searches
  everything at once except the iLEAPP/ALEAPP rows; with **Enter** or *Search* it scans those too, one file at a time,
  with progress and *Stop* (iPhone with 500,000 rows: 1-4 s).
- **iLEAPP/ALEAPP artifacts on demand** (2.20): their rows are in files per artifact (at most 20,000 rows each) and are
  loaded by choosing the entry in the second menu of the *iLEAPP/ALEAPP artifacts* category; the total stays in the menu.
  Before, they were all in a single file loaded at start (test iPhone: 618 MB, too much for the browser); now that file
  is a few KB.
- **Timeline per day** (2.20): events are in files per day (in parts of 50,000 on very busy days) and the table appears as
  soon as the first one arrives; in months with more than 150,000 events the busiest day opens, the other days with a
  click and the whole month with *Load the whole month*. Test: iPhone with 2.5 million events (1.07 million in one day),
  table in 0.4 s instead of loading a file of hundreds of MB.
- **Browser Back and breadcrumbs** (2.20): every view, artifact category and open conversation is a step of the browser
  history; breadcrumbs at the top show where you are (every item is clickable), with ← →. In the chat view of smartphone
  cases: ⭐ for the whole conversation and **⬇ Export chat** (HTML and CSV downloaded by the browser; the SHA-256 of the two
  files is shown on screen and must be written down, because the portable report does not write to the case log).
- **Favourites in the portable report too**: the recipient sees the categories created in RepertIA and can create their
  own, selecting files in any list (check boxes, Shift for ranges) or with ⭐ in the preview; they stay in their
  browser. **Export favourites** saves them to a JSON file that another analyst loads with **Import** in the same
  report.
- **Export CSV** in every list (folder, search, timeline, metadata, included files, recovered, items of interest,
  favourites, selection) and **📄 New report** as **PDF** (browser print dialog), **Word** (.docx) or **HTML**: case data,
  findings, chosen favourite categories (with thumbnails, dates, SHA-256 and notes; chats as conversations with their
  attachments, 3.0.1), notes and, optionally, the full report.
- Every list (File system, search, timeline, metadata, recovered files, traces, mail, anomalies, favourites) has the
  same **row of column filters** as the program (text, min/max size, from/to dates); "✕ filters" clears them.
- The recipient can **browse, search** (name, content, metadata, hash also from a list), scroll the **timeline** by
  month and day and add **notes** to files (they stay in their browser; they can be exported as JSON or CSV and
  re-imported).
- **Security**: evidence content is never executed or interpreted as a web page; HTML, scripts and active documents are
  shown as text or images.
- **Integrity**: `impronte.csv` has the SHA-256 of every file in the report; the fingerprint of `impronte.csv` (in
  `IMPRONTA_REPORT.txt` and in the final dialog) must be communicated to the recipient and is recorded in
  `audit_log.jsonl`.

## Additional analyses

- **File hashes** (optional): MD5, SHA-1 and SHA-256 of every file, deleted ones too, for comparison with known-hash
  lists and to find duplicates. It resumes where it stopped.
- **Text and media** (always, automatically): text of documents, deleted ones too if still readable; metadata of
  photos, videos and documents with exiftool; photos, videos and audio recognised by content (in app and browser caches
  too) and assigned to their app or folder. For text, system folders are excluded.
- **plaso timeline** (optional): registry, prefetch, logs, browsers; on Macs also FSEvents and other macOS artifacts.
  Useful for system disks. It is included in the app (Mac) and the installation (Windows); on Linux `installa.sh`
  installs it: Docker is needed only if RepertIA is started from source without plaso. It can take hours. Since 2.14, if
  the case has an unlocked encrypted APFS volume, plaso receives the same key (in memory only, never in the log: there
  it appears as `password:***`) and analyses that volume too.
- **Carving** (optional): PhotoRec recovers files from free space into `<case>/carving`; bulk_extractor looks for
  traces on the whole disk and can tell which file they belong to. If the installed PhotoRec does not read NTFS (it
  happens with Homebrew's), the unallocated space is first extracted with Sleuth Kit (`blkls`) and PhotoRec works only on
  that: so files still present are not recovered as well. The offsets reported are always those of the image.
- **Video mosaic** (optional, 3.0.7): for each video of the case (files of the source, extracted, recovered by carving)
  it prepares an image with 16 frames taken at regular intervals, each with its time, in `<case>/estratti/mosaici`. The
  same mosaic is available for a single video with **Mosaic** in the preview, also without the analysis. It is a
  browsing aid produced by RepertIA with ffmpeg: the evidence is the video, and what happens between one frame and the
  next is not shown.

### Extended analyses (new in 2.5)

- **Archives and e-mail** (on by default): opens ZIP, RAR, 7z, tar/gz and nested archives with 7-Zip; reads PST/OST
  (Outlook), MSG, EML/EMLX and mbox mailboxes (Thunderbird without extension too). Messages and attachments appear in
  the *Mail* and *Archives and attachments* sections, and enter the search and the chat. Extracted files go to
  `<case>/estratti/` read-only, with MD5, SHA-1 and SHA-256, and with their origin path (archive → inner file).
  Password-protected archives are reported. From 3.0.6, for PST/OST the sender and recipients are those recorded in
  the file: recipient table split into To, Cc and **Bcc**, or the “Display To/Cc/Bcc” fields when the table is missing
  (sent items, drafts), sender address also in the Exchange X.500 form; the transport headers stay the first source
  when present. A name containing @ , ; < > is quoted, so it is not taken for the address. **Export .eml** (rows of
  Mail, search and documents, mail preview) saves the mail in `export/posta/` (see “Exported mail” in the Results
  tab).
- **Anomalies** (on by default): extension that does not match the content (e.g. a JPEG named `.txt`), encrypted Office
  documents, PDFs and ZIPs, high-entropy containers (possible VeraCrypt/TrueCrypt volumes), BitLocker, LUKS, FileVault
  and encrypted APFS volumes. Since 2.17.2 **deleted files** are reported only if the content read is still theirs: if
  the record (inode, MFT) has been given to another file or the clusters overwritten, the entry is not an anomaly (this
  was the case of the "PNGs that are executables") and the analysis summary says how many entries were excluded and
  why. Since 2.17.3 the check is stricter: on NTFS a pass over the MFT checks that the deleted file's clusters do not
  appear in the runlists of any other record, not even of another file deleted later; and the content must be
  consistent with the file's size and ending (a JPEG ends with FF D9, a PDF with `%%EOF`, a ZIP with the central
  directory, the boxes of an MP4 reach exactly the end, an executable ends where its sections or its digital signature
  say). Not anomalies: program modules with their own extension (Office `.odf`, Adobe `.mpp`/`.api`, `.8bf` filters…),
  executables in program and Windows folders with non-"user" extensions, installer icons
  (`Windows\Installer\{…}\*.ico`) and registry logs (`BCD.LOG`). An executable inside a photo, video, PDF or document
  stays high severity. A different format in a file with a generic extension (`.dat`, `.bin`, `.db`, `.tmp`…) is not an
  anomaly; a swap between image formats (JPEG/PNG/WebP…) or between photo and video is a low-severity note.
- **System artifacts** (on by default), in summary cards:
  Windows — computer name, time zone, last shutdown, users (SAM, with the registry log files applied: see 2.17.2 in the
  change log; logons also counted from the `Security.evtx` and `System.evtx` event logs, 2.17.3), installed programs and
  autostart, connected USB devices (with times), known Wi-Fi networks, UserAssist, recent documents, typed paths, File
  Explorer searches, Prefetch, Amcache, `.lnk` shortcuts and jump lists, Recycle Bin; since 2.18 also **opened folders
  (ShellBags** from NTUSER.DAT and UsrClass.dat, including USB sticks and disks no longer connected), **ShimCache** and
  **BAM/DAM** (programs seen and run), **SRUM** (app usage and network traffic per app and user), **Activity History**
  (ActivitiesCache.db, including text copied to the clipboard if synchronised), **NTFS journal** `$UsnJrnl` (files
  created, deleted and renamed with date, even if the MFT record has been reused), **event logs** (installed services,
  power on and off, sessions and Remote Desktop with address, Defender detections and deactivations, connected USB
  drives, cleared logs) and **thumbnails** from the File Explorer cache (`thumbcache_*.db`, extracted among the
  extracted files: they remain even after the images are deleted). All **Windows installations** on the disk (including
  `Windows.old`) are analysed separately: their artifacts have the folder name in square brackets; from 3.0.2 also the
  **Windows Search index** (`Windows.edb` of Windows 7, 8 and 10: indexed files, Internet Explorer pages, mail with
  summary and attachments, Sticky Notes; the Windows 11 `Windows.db` is not read), the **Internet Explorer history**
  (`WebCacheV01.dat`, times in UTC), **Sticky Notes** (`StickyNotes.snt` and `plum.sqlite`), **Google Drive**
  (`sync_config.db`, `snapshot.db` including deleted records and from shadow copies, `sync_log.log`) and more events
  (system start and event log shutdown, logoffs, device driver installation, CD/DVD inserted); Chrome, Edge,
  Firefox and Safari browsers (history, downloads, searches); Linux (users, network, shell history); macOS (see *Macs
  with APFS*: since 2.14 also the Data volume and the main artifacts).
- **Shadow copies (VSS) and APFS snapshots** (optional): lists Windows shadow copies and, since 2.14, **APFS volume
  snapshots** (for example local Time Machine snapshots and Time Machine backups on APFS disks) and recovers files
  present in a copy but deleted or different on the current disk. Snapshots are read with Sleuth Kit
  (`fsstat`/`fls`/`icat -S`); the sealed system volume is skipped (its snapshot is macOS itself); an encrypted volume
  needs the user's password.
- **OCR** (optional): with Tesseract (Italian and English) reads the text of photos, scans and PDFs without text, which
  becomes searchable.
- **Perceptual hashes** (optional, since 2.18): computes a "perceptual" hash (64-bit dHash) of every image (files of the
  image, deleted ones too, extracted files, thumbnails, carving). In an image's preview, *Similar images* finds the other
  images in the case that look the same even if resized or recompressed (not cropped or rotated): they are leads to be
  checked visually.
- **Hash sets / NSRL**: from the *Checks* menu, *Hash sets* loads lists of known hashes (text files, CSV, NSRL RDS SQLite
  databases, **Project VIC (VICS) / CAID JSON** with the category, since 2.18). *Known good* files can be hidden in the
  File System; those in a *to flag* list appear among the anomalies. It needs the file hashes. Since 2.18 a list can
  also be a **folder of reference images**: similar images in the case (perceptual hash) are reported with the
  distance, high severity if almost identical (*Perceptual hashes* must be run first).
- **Encrypted volumes**: if the disk is BitLocker, LUKS1 or FileVault and the password or recovery key is known,
  *Decrypt the volume* creates a decrypted copy in the `<case>/decifrata/` folder (with SHA-256 and the reference to the
  original image) and a new case on it. The original is not touched. LUKS2 is recognised but not decrypted. **Encrypted
  APFS** volumes (FileVault on recent Macs) are unlocked differently, without copies: see *Macs with APFS* below.
- **Raw byte search**: in the search, the *Whole image* option searches the text on the whole disk, unallocated space
  and slack included, and says which file each result belongs to when possible.

They are enabled when the case is created or later, from the *Additional analyses* menu, without losing the
conversation. **An E01 is no longer converted to raw** (since 2.10): Sleuth Kit, bulk_extractor and plaso read it
directly, and for carving PhotoRec receives only the unallocated space in a *compact* temporary file.

**plaso** is already included in the Mac app and in the Windows installer. Only if RepertIA is used from source without
plaso installed is Docker Desktop with the `log2timeline/plaso` image needed (`docker pull log2timeline/plaso`); with the
image on an external disk: *Docker Desktop → Settings → Resources → File sharing* must contain `/Volumes`.

---

### Macs with APFS (new in 2.13)

The Sleuth Kit does not read APFS, the file system of recent Macs. Since this version RepertIA reads **APFS
containers** with **libfsapfs** (`forense_apfs.py`), always read-only and directly from the image (raw or E01), without
creating copies.

- **One APFS volume = one "partition" of the case** (Macintosh HD, Data, Preboot, Recovery, VM…). In the tree it appears
  as *APFS volume "name"*; file list, filters, timeline, hashes, text index, previews, portable report and extended
  analyses work as for other file systems. The internal partition number (offset) is synthetic: container offset +
  (volume no. + 1) × 2⁴⁰ sectors.
- **inode** = APFS identifier of the file (unique within the volume). The *Metadata* tab shows the dates with
  **nanoseconds** (creation, modification, metadata change, access, added to folder), permissions, uid/gid, links,
  symbolic link targets, **physical position of the data** in the container and in the image and the **extended
  attributes** (e.g. `com.apple.quarantine`, `com.apple.metadata:kMDItemWhereFroms`).
- **Encrypted volumes (FileVault)**: they are unlocked with the **user's password** or the **recovery key**
  (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX). If the case starts with an encrypted volume, preparation stops with "ENCRYPTED
  VOLUME": press *Decrypt / unlock the volume…*, type the key and preparation restarts. If only some volumes are
  encrypted, the case is prepared with the others and the encrypted volume is added later from *Decrypt…* (it is listed
  at that point). Opening a case with an encrypted volume already listed, a warning asks to unlock it to read its
  **contents** (the file list is already in the case).
  **The key is never written** to the case, the logs or the disk: it stays in memory only while RepertIA is open (from
  the terminal: `REPERTIA_APFS_SECRETS` variable, or it is asked without being shown). The log only shows the type of
  credential used.
- **Limitations to be aware of**:
  - **Macs with a T2 chip or Apple Silicon**: the Data volume of a *physical* image is protected by hardware-bound keys;
    the password alone is not enough and it cannot be decrypted outside the Mac. A logical acquisition of the Data volume
    made on the running, unlocked Mac is needed.
  - **Deleted files**: libfsapfs does not recover them: all entries appear as not deleted. Carving (PhotoRec /
    bulk_extractor) works on the whole image, not on the APFS unallocated space. Since 2.14 files deleted but still
    present in a **snapshot** are recovered with *Shadow copies and snapshots*.
  - *Fusion* volumes are not explored.
  - **Locating a file from a byte offset** (traces, carving) is not available for APFS.
  - **macOS artifacts (2.14)**, in *Artifacts*, read from the Data volume (or from the single volume of older Macs):
    accounts, computer name, last user, guest user, chosen time zone; Wi-Fi networks; installed programs and
    installation history; **quarantined downloads** (every downloaded or received file with URL, page and program);
    **launch items** (non-Apple LaunchAgents/LaunchDaemons, login items of macOS 13+); **TCC permissions** (full disk
    access, camera, microphone, screen…); **iMessage/SMS** from `chat.db`, including messages still only in the `-wal`
    file and text stored as `attributedBody` (macOS 13+), with contact, direction and attachments; **recent documents,
    folders and apps** (`.sfl2/.sfl3` and the Finder's recent folders); Safari downloads; **app usage** (knowledgeC.db, up
    to macOS 13); Bluetooth devices and external volumes seen by the Finder; **Time Machine** (backup disks and dates);
    shell history; browser history.
    Not read directly: **FSEvents** and the **unified log** (plaso reads them, if run), Biome (macOS 14+), keychain; USB
    connections of Macs are only in the unified log.
  - **Mac time zone (2.14)**: read from `/private/etc/localtime` or `.GlobalPreferences.plist`, for the "Detected zone"
    mode.
  - **Tests**: tested on APFS test images (unencrypted and encrypted with a password, raw and E01) and on a synthetic
    Data volume structure; not yet on a real E01 of a recent Mac (sealed system volume, Data volume, FileVault). The
    merged "firmlink" path of macOS is not rebuilt: Data and System stay separate volumes (in the Data volume the paths
    are the real ones: `Users/…`, `private/var/…`).

---

### Smartphones (new in 2.20)

From the start page, **📱 Smartphone** opens the analysis of a **full file system extraction** of an iPhone or an Android
phone, with the same interface, reports and log as for disks. **💽 Mass storage** is the usual path for E01, dd/raw and
dmg. In the list of cases the icon shows the type.

- **Formats**: the zip produced by acquisition tools (Cellebrite «Full File System», GrayKey, others), a tar (Magnet
  ACQUIRE, Android extractions), a **tar.gz** or an already extracted **folder**. **XRY** extractions can be opened if
  exported as a file system (folder, zip or tar); the proprietary `.xry` format is not read. A **UFDR** report is not a file
  system extraction: it will come in a later version.
- **No copies**: files are read from the extraction when needed (the zip's internal directory is read and each file is
  decompressed on its own). The extraction's SHA-256 is computed as for disk images and compared with the acquisition hash
  if there is a log next to it. A **tar.gz** does not allow reading a file without decompressing everything before it:
  RepertIA creates a **decompressed derived copy** in the case folder (`decompressa/`), with the SHA-256 of the original and
  of the copy and the reference to the original, which is not modified.
- **Tree, file list, timeline, search, document text, photo metadata, file hashes, previews, report and portable report**
  work as for disks; the extraction appears in the tree as «Extraction «name»». System and version (SystemVersion.plist,
  build.prop) and the **phone time zone** are read from the extraction.
- **Dates**: zip files with extended fields and tar files record dates in UTC. Zip entries with only the DOS date (local
  time without time zone, often the time of the extraction rather than of the phone) are converted with the device time
  zone and the case declares it. An already extracted folder has the dates of the computer it was copied to: declared.
- **Chats**: RepertIA's own readers for **WhatsApp** (iPhone and Android), **iMessage/SMS** (iPhone) and **SMS/MMS**
  (Android), with names from the phone's and WhatsApp's address books. Each database is read from a working copy with its
  `-wal`/`-shm` files, so messages not yet written back to the database also appear. The **💬 Open the chats** button in the
  case panel opens the **chat view**: conversations with filters by app, name or number, text and period; messages as
  bubbles with sender, time, status (delivered, read), attachments with thumbnail (*Preview*, *Show in File System*) and locations;
  each message shows the source database, table and row (click to copy the reference). Messages also go into the timeline
  and, one per conversation, into the Artifacts: the **Chat messages** entry is split by app in the tree; each row shows
  both parties (📱 *this device*, with the number or account if it is written in the extraction: sms.db, CommCenter,
  telephony.db, WhatsApp preferences; 👤 the other party with the address book name and the number or ID, *short
  code/service number* for 3-6 digit numbers such as 32665; 👥 for groups the name and participants) and, in the Details,
  the period in the chosen time zone, sent and received messages, attachments and a preview of the last message. The
  **💬 Open chat** button of the row opens the chat view on that conversation. In the chat view each message can be added
  to **⭐ Bookmarks** or recorded as a **📌 Finding** (reference with database, table and row); the «deleted message»
  placeholders left by the apps are highlighted. The **portable report** has the same chat view (*💬 Chats* entry), with
  the attachments that can be opened if their content is included in the report, ⭐ on single messages and *💬 Open chat*
  from the Artifacts.
- **iLEAPP and ALEAPP** (Alexis Brignoni and contributors, MIT licence): with the option *Artifacts with iLEAPP/ALEAPP*
  RepertIA runs the included version on the extraction; their tables become artifacts (category «iLEAPP/ALEAPP artifacts»),
  split in the tree by **iLEAPP/ALEAPP category** and then by **artifact**, each with its number of rows (a click filters the
  section; also in the portable report, with the second menu next to the category). The Details column shows the fields as
  a «field: value» table, with the dates in the time zone chosen at the top. Their HTML report stays in the case folder
  (`leapp/`): open it from the Finder or File Explorer, not inside RepertIA, because it contains evidence data. Version and
  fingerprint are in the case and in the report.
- **Chats and calls from iLEAPP/ALEAPP** (2.20): the chat apps RepertIA does not read with its own readers (Telegram,
  Discord, Instagram, Facebook Messenger, Google Messages, Snapchat on Android, LINE, Viber, Kik, TikTok, X, Zoom, Wire,
  TextNow, Burner, IMO, MeWe, Skout, Houseparty, CoverMe; Wickr metadata only) also appear in **Chat messages**, one
  sub-item per app, and in the chat view («direction not stated» when the source does not say whether a message was sent
  or received). The new **Calls** section has one row per call: date, direction (incoming, outgoing, missed, rejected,
  voicemail), number, address-book name, duration, answered, app (phone, FaceTime, WhatsApp, Duo, Instagram, LINE,
  Viber…), and all its sources. (3.0) In the table **Direction**, **Contact** (name and number), **App**, **Duration** and
  **Answered** are separate columns, each with its own filter (e.g. only the missed calls of a number; for the duration
  “from”/“to” accept 90, 1:30, 2m, 1h). Equal rows from different sources are merged: same call if same number within 5 seconds
  (30 for *interactionC*, which records the start of the interaction a few seconds earlier); same message if same
  identifier, or same conversation, time, direction and text (e.g. database copies in the Magisk mirror). Values that
  differ between sources are flagged. The original rows stay in the *iLEAPP/ALEAPP artifacts*. The mapping between columns
  and fields is in `forense_mobile_leapp_mappa.json` (it can be extended without touching the code); artifacts that
  iLEAPP/ALEAPP declare as a conversation and that are not in the map are read with their declaration. WhatsApp,
  iMessage/SMS and SMS/MMS conversations remain those of RepertIA's readers (the corresponding iLEAPP/ALEAPP artifacts are
  not duplicated).
- **Chat buttons** (2.20): **💬 Open chat** in the table (icon) and in the details panel of a conversation, next to Source,
  Finding, Ask the agent and Bookmarks. In the chat view: ⭐ **Bookmarks** and 📌 **Finding** for a single message and for
  the **whole conversation**; **⬇ Export chat** writes to `export/chat/` a readable HTML (bubbles, image thumbnails,
  attachments copied alongside with their SHA-256) and a CSV, with a header giving case, app, parties, period, time zone
  used, extraction with SHA-256, source database with offset, inode and SHA-256 (also of the `-wal`/`-shm` files); the
  SHA-256 of the exported files go into the hash-chained log.
- **Attachment preview** (2.20): thumbnails in the bubbles already show the image; **videos** have a thumbnail too (a
  frame: Quick Look on Mac, ffmpeg on Windows and Linux), even when the file in the extraction has no extension (e.g.
  Telegram): the type is recognised from the attachment name or from the file header (MP4/MOV). In the Results thumbnails, if
  the program cannot make the thumbnail of a video, the browser takes the frame (it reads only the start of the file,
  when the tile is visible) and saves it as the thumbnail; thumbnails that failed with an earlier version are tried
  again. Thumbnails load in a queue, three at a time and only for visible tiles, so the page does not freeze even with
  hundreds of videos. A click opens the preview **over the
  chat**, which stays behind in the same position. Images (click to enlarge), video, audio, PDF and text as in the usual
  panel, with the Text, Hex and Metadata tabs and the buttons Show in tree, Export, Finding, Bookmarks and Ask the agent;
  the **← →** arrows (also on the keyboard) move to the previous or next attachment of the same chat, with date, sender and
  text of the message; **Esc** or ✕ close it and the message stays highlighted. Attachments of chats derived from
  iLEAPP/ALEAPP that their report copied (`media/…`) are shown as a declared working copy of that tool.
- **Attachments: file found, verified or thumbnail only** (2.20): attachments are looked up with the same search as the
  *Cited files* (below). WhatsApp records `file_hash` (base64 of the SHA-256): it finds the file even if it was moved or
  renamed and **verifies** it («SHA-256 equal to the one recorded by the app»; a different hash is flagged). If the file
  is not in the extraction, the **thumbnail stored in the database** is shown (WhatsApp Android: `message_thumbnail`,
  `message_thumbnails`, `raw_data`; WhatsApp iOS: the `.thumb` file named by the database) labelled «thumbnail from the
  database – file not present in the extraction», also in *Export chat* and in the portable report. Attachments of chats
  derived from iLEAPP/ALEAPP are linked to the original file of the extraction when it exists.
- **iOS keychain** (2.20): an iPhone's keychain is acquired separately (e.g. GrayKey). In the new smartphone case form (or in
  the case panel, *Choose the keychain…*) you give the file: RepertIA computes its SHA-256 (in the hash-chained log),
  **does not copy it into the case** (it is used from its path; if it changes after being recorded it is not used) and
  passes it to **iLEAPP with `--keychain`**; after choosing it in an existing case, run iLEAPP again. **Decryption and
  reading are done by iLEAPP.** The supplied keychain serves the artifacts that look up an app's key (Signal, Session,
  SimpleX, Snapchat, Wickr); the keychain artifacts (*Keychain Wifi Credentials*, *Keychain Web Passwords*, Bluetooth, mail
  accounts) are derived by iLEAPP from the keychain it finds inside the extraction (e.g. Cellebrite
  `extra/KeychainDump/backup_keychain_v2.plist`). The case panel and report state which keychain was used: *supplied by the
  examiner*, *found in the extraction* or *none*, with the entries read by iLEAPP. **Secret values** (passwords, keys,
  tokens): hidden («••••••») in tables, details, search, reports and agent; in the details panel **🔒 Secret values** →
  **Show** reveals one value at a time and the reading goes into the log (without the value); in the portable report only
  if *Include the keychain secret values* is ticked (choice logged). The iLEAPP report in the case folder contains them in
  clear text. Chats that iLEAPP decrypts with the keychain (Signal, Session, SimpleX) appear in the chat view with «🔑
  decrypted by iLEAPP with the keychain». Tested only with **fake** keychains; not tested on real GrayKey or Cellebrite
  keychains.
- **iOS sysdiagnose** (2.20): the archive `sysdiagnose_<date>_<time><offset>_<system>_<device>_<build>.tar.gz` that the
  iPhone produces on request (running processes, shutdowns, Wi-Fi, Bluetooth, battery, managed settings, logs…) is usually
  acquired separately. In the new smartphone case form the optional field **Sysdiagnose (.tar.gz)** accepts one or more
  (*Add* / *Choose…*: every file is checked at once and shows date and device); in an existing case *Add a sysdiagnose…*
  in the case panel. RepertIA computes its SHA-256 (in the hash-chained log), **does not copy it into the case** (if it
  changes after registration it is not read) and runs **iLEAPP a second time on the archive** (iLEAPP extracts into its
  report only the files it reads: modules *Sysdiagnose Process*, *Shutdown Log*, *sdl_…* (Wi-Fi, Bluetooth, disks,
  preferences, accounts…), *Battery UI*, *ManagedSettings*, *Container Manager* and the others that find their files). The
  rows go to the Artifacts, iLEAPP **Sysdiagnose** sub-entry, with the field *Origin* «from sysdiagnose <file name>» (also
  in the title). **Creation date** (UTC and phone time) and **device** (type, system, build; the model if
  `remotectl_dumpstate.txt` is there) come from the name of the archive folder, written by the iPhone: they are stated in
  the panel, in the report (*Sysdiagnose* section) and in the log. In the panel ↻ reads a sysdiagnose again and ✕ removes
  it from the case with its rows (the iLEAPP report stays in the case folder). *Source* on one of these rows explains that
  the file is inside the sysdiagnose, outside the extraction. Validation: archives in the form of a sysdiagnose built with
  the **public** excerpts of the iLEAPP tests (not complete sysdiagnoses); not tested on complete sysdiagnoses of a case.
- **Report of smartphone cases** (2.20): it lists only the tools actually used in that case, with their version —
  RepertIA (reading of the extraction), chat readers, iLEAPP/ALEAPP with the fingerprint, exiftool and pdftotext if
  indexed, 7-Zip and Tesseract if used, keychain and sysdiagnoses with their SHA-256 — at the top of the report, in
  *Analysis environment* and in the portable report; the method is described as reading of the file system extraction
  (no Sleuth Kit, partitions, unallocated space). The disk report does not change.
- **AI agent**: for smartphone cases it also has the tools `list_chats`, `read_chat`, `search_messages` and `find_contact`,
  and always cites the database, table and row of the messages; (3.0.1) under the messages the time they were read on this
  phone and the delivery and read receipts, with their source. On phones and disks `count_media` and `list_media` for photos,
  videos and audio recognised by content, by app or folder.
- From the terminal: `python3 forense_mobile.py prepara --image EXTRACTION --case CASE [--leapp] [--decomprimi]
  [--keychain FILE] [--sysdiagnose FILE …]` and `python3 forense_mobile.py aggiungi --case CASE chat leapp`
  (`leapp-import` reads again the tables of the last iLEAPP/ALEAPP report without running it again; `sysdiagnose --file
  FILE` adds and reads a sysdiagnose, `sysdiagnose` alone reads them all again).
- **WhatsApp message types** (2.20): every message has its type (text, image, video, audio, document, GIF, sticker,
  location, contact, link, poll, call, notice, deleted message), taken from the database value (`ZWAMESSAGE.ZMESSAGETYPE`
  on iPhone, `message.message_type` or `messages.media_wa_type` on Android). WhatsApp does not publish the meaning of these
  values: those checked on Josh Hickman's public images are marked as verified, the others show «⚠ type not verified». An
  unknown value appears as **«[type N not handled]»** with the database number, never as a generic «attachment».
- **Delivery and read status** (2.20), only for **sent** messages: ✓ sent, ✓✓ delivered, blue ✓✓ read, ▶ played, with
  date and time when the database has them. Clicking the ticks opens the table with the status, the recipient (one per
  person in groups), the date, the **source** (table and column) and whether the meaning is verified. Verified: Android,
  older schema (Android 10) and schema from 2022 (Android 14: `receipt_user`, status 13 = read, 5 = delivered). **The
  absence of «read» does not prove that the message was not read**: read receipts can be turned off, and in the test data
  the first message sent on Android 14 is delivered but without a read time, although the other person replied.
  **iPhone**: the read status of sent messages cannot be read in this version (`ZMESSAGESTATUS` is 8 on all messages, sent
  and received); the grey tick does NOT mean that the message was not read. In the test data read receipts were on for
  both phones of the same conversation (the Android 14 received the receipts from the iPhone). For messages **received** on
  iPhone, instead, RepertIA shows **«read …»: the time this phone read the message** (`ZWAMESSAGE.ZSENTDATE`, which for
  received messages is not the sending time): on Hickman's two phones writing to each other it matches within 1 second the
  read receipt recorded by the other phone in 8 cases out of 10 (in the other two: 1 min 46 s during a call, and the first
  message from a number not in the contacts).
- **WhatsApp notices** (2.20): the notices WhatsApp inserts by itself into the conversation (group created, people added
  or left, end-to-end encryption…) are **«notice generated by WhatsApp (not written by a person)»**, never sent or
  received and without ticks (on Android the database marks them `from_me = 1`: in 2.20.0 before this fix they appeared
  as «sent»). Below the notice: the code as stored, the people named by the database (with the contact name) and the
  details (previous value, old and new number). The **?** explains what these values are. **Android**
  (`message_system.action_type`): where public sources explain the code, RepertIA also shows the sentence with its level:
  «**agreed by 2 public sources**» (WAInsight, `backend/app/models/enums.py`, derived from the decompiled app, and
  WhatsApp-Chat-Exporter, `utility.py`, both MIT licensed) or «**probable, 1 source**»; «and consistent with the test
  data» when Hickman's Android 14 image confirms it (11 group created, 12 people added, 67 encryption notice). No code is
  «verified»: that would need a test phone with documented actions. Agreed: 1, 5, 6, 10, 11, 12, 13, 14, 18, 20, 27, 28,
  56, 58; probable: 15, 21, 59, 67, 83, 84, 92; the others are shown only as a number. **iPhone** (`ZMESSAGETYPE` 6 and
  10, `ZGROUPEVENTTYPE`): **no public source** explains these numbers (iLEAPP says so too, module *WhatsApp - Group
  Events*; commercial programs use unpublished internal research). RepertIA reports the values as stored and only
  **facts derived from the database**: «recorded in the same second as the group creation» (`ZWAGROUPINFO.ZCREATIONDATE`),
  «first message of the conversation in WhatsApp's order» (`ZSORT`) and the position in WhatsApp's order when it differs
  from the one by time; «group name changed to …» (text of the notice; probable, 1 source: WhatsApp-Chat-Exporter,
  `ios_handler.py`). Note: `ZGROUPEVENTTYPE = 2` appears on **all** received messages, including ordinary ones, and on its
  own does not indicate an event. An interpretation needs public images with documented group actions or a controlled
  test on a test iPhone.
- **Calls** (2.20): besides those of iLEAPP/ALEAPP, RepertIA reads by itself the calls of **WhatsApp** (iPhone: the app's
  `CallHistory.sqlite` and type-59 chat messages; Android: `call_log` in `msgstore.db` and type-90 messages), **Skype**
  (`s4l-*.db`, table `calllogs`) and **imo** Android (`imofriends.db`, list in `imdata`, without duration). The same call
  found in several sources becomes **one row** with all the sources (table and row) and the discrepancies flagged (the
  time of a call also found in *interactionC*, which records the start of the interaction a few seconds earlier, is the
  one of the system log *Call History*). **Limit**: an interactionC row **without a number** is not merged with any call,
  because a number the source does not contain is not attributed: it appears as a call of its own with «(not stated)».
  It may therefore be the same call as a row of the system log (Hickman's iOS 17, 22/02/2024: interactionC incoming from
  14:59:45 to 15:00:03 without a number, Call History incoming rejected at 15:00:03 from +19787752806): check the sources
  before counting calls; in the
  chat the call appears only once. From iLEAPP/ALEAPP also Signal (when ALEAPP decrypts the database), Google Voice, Teams,
  Facebook Messenger and TeleGuard are read: for **Messenger** (msys) and **TeleGuard** the time written by
  ALEAPP/iLEAPP is the **end** of the call, so RepertIA computes the start by subtracting the duration (verified 4 of 4
  and 4 of 4 against the documentation). In the test images no VoIP app appears in the system call log: matching app ↔
  system log cannot be verified and is not done. **Coverage** (Hickman's public images; ✅ = compared with the documented
  calls):

  | App | iPhone | Android |
  |---|---|---|
  | Phone, FaceTime | ✅ CallHistory.storedata | ✅ calllog.db (Android 14: 2,655 = rows of `calls`) |
  | WhatsApp | ✅ own reader (iOS 17: 8 = documentation) | ✅ own reader (Android 14: 4 = documentation) |
  | Skype | ✅ own reader (iOS 17: 8) | ✅ own reader (Android 14: 4) |
  | imo | — | ✅ own reader (Android 14: 4) |
  | Signal | iLEAPP, if decrypted with the keychain | ✅ ALEAPP (Android 14: 4 of 4) |
  | Google Voice | iLEAPP | ✅ ALEAPP (2 of 2) |
  | Facebook Messenger | iLEAPP (without direction) | ✅ ALEAPP msys, start computed (8 of 8) |
  | TeleGuard | iLEAPP, start computed | ✅ ALEAPP, start computed (4 of 4) |
  | Teams | iLEAPP | — |
  | Instagram, Viber, LINE, Telegram, Zoom | iLEAPP | ALEAPP |

- **Chats of other apps from iLEAPP/ALEAPP: direction and reliability** (2.20): for each app the rule saying whether a
  message is sent or received is written in `forense_mobile_leapp_mappa.json`. Where the iLEAPP/ALEAPP column was wrong,
  the rule was derived by comparing the messages with those documented by Hickman (same text, time within 3 minutes):
  **LINE** (Android) from the presence of «From ID» (the «Direction» column is always 3), **imo** «0» = sent, **Life360**
  and **Slack** from the owner's account (Life360's «Message Sent» is not the direction). ALEAPP's WhatsApp messages
  (*Group Messages*, *One To One Messages*) are not added: they are the same ones read by RepertIA. Result on the public
  images: **iOS 17.3**, 1,167 documented messages, 766 found, **all with the right direction**; **Android 14**, 656
  documented, 272 found, **all with the right direction**. Seven messages (6 on iOS 17, 1 on Android 14) have a direction
  different from the one written in the documentation, but the error is in the documentation: the same message is marked
  «Sent» there for **both** phones, and where the app is also read on the other phone its database says that phone sent
  it (as RepertIA shows); an eighth was a wrong match of the comparison script. The ones not found are apps that neither iLEAPP nor
  ALEAPP read (Zoom, Wickr metadata only, Life360 on iPhone, Telegram and Teams on Android, Threema, Session, Truth
  Social, Mastodon, MEGA on Android, X) or messages deleted on purpose. Other limits found: Signal Android, the
  documented July 2024 conversations are not in ALEAPP's output; Snapchat iPhone, only 27/07/2024 is left in the database;
  Messenger Android, the «secret chat» messages are not in ALEAPP's output. These checks concern **the method** (the rules
  per app, on the app versions used by Hickman in 2024), not the messages of a case: in a real case there is nothing to
  compare with, and the interface shows no verification marks. The detail per artifact is in the `verifiche` section of
  the map.
- **Limit of 2,000,000 iLEAPP/ALEAPP rows** (2.21; variable `FORENSIA_LEAPP_MAX_RIGHE`; then the other tables start from the smallest, because on a test iOS 17 phone 20 of 21 million rows are FSEvents): if the iLEAPP/ALEAPP tables exceed the limit, RepertIA imports **first**
  the chat, message and call tables (those in the map, those iLEAPP/ALEAPP declare as conversations and those with
  *call*, *messag*, *chat*, *conversation*, *voicemail* in the name), then the others. The tables left out are listed in
  the case (`leapp.omesse`, with the rows imported and those in the report) and remain in the iLEAPP/ALEAPP report in the
  case folder. Below the limit the order does not change. In 2.20.0 before this fix, on iOS 17 the limit was filled by
  FSEvents (325,922 rows) and the chats of 23 apps were not imported.
- **Decrypted WhatsApp backups** (2.20, Android): every night WhatsApp saves an encrypted copy of the messages
  (`WhatsApp/Databases/msgstore*.db.crypt14`); a full extraction often contains the key too (`com.whatsapp/files/key`).
  With the box *Decrypt the WhatsApp backups (Android), if the key is in the extraction* (new case) or the additional
  analysis *Decrypted WhatsApp backups*, RepertIA decrypts the `.crypt14` files and reads them with its own reader. The
  chat view shows the app **🗄 WhatsApp (decrypted backup)**, with the backup name on each conversation; messages that
  are in the backup but not in the current database (same identifier missing) show **«⚠ only in the backup»**: they may
  have been deleted after the backup. Only a result with the correct AES-GCM authentication tag that is an SQLite
  database is accepted; the decrypted copies stay in the case (`backup_whatsapp/`, read only) and the SHA-256 of backup,
  key and decrypted copy go into the log. Outcomes declared: *encrypted with another key* (the backup signature is not the
  key's: typical of backups made before a new login), *incremental backup* (archive in an undocumented format: listed,
  not read), *format not handled* (crypt12), *not decrypted* (key missing or wrong, tag not verified). crypt14 format verified on
  Hickman's Android 14 image (offsets from WhatsApp-Chat-Exporter, `android_crypt.py`, MIT). From the terminal: `prepara
  … --wa-backup` or `aggiungi --case CASE wa-backup`.
  **crypt15 (end-to-end encrypted backups, 2.20.3)**: the key is `com.whatsapp/files/encrypted_backup.key`, if it is in the
  extraction, or the **64-digit hexadecimal key** saved by the owner, entered in the *crypt15 backup key* field of the new case
  or when starting the additional analysis. It stays in memory only: it is not saved and the log records only that it was given,
  so it must be entered again to re-read the backups. The backup password alone is not enough. Format verified on a real public
  `msgstore.db.crypt15` (wa-crypt-tools tests, GPL-3.0) with its key: that file contains no messages.
- **Photos and videos ↔ chats** (2.20): in Results, under **Photos/Videos/Audio**, the sub-items **🖼 Photos**, **🎞 Videos** and **🎵 Audio** and the
  filters **Photos only**, **Videos only** and **Audio only**; in smartphone cases the item **💬 From chats** (one sub-item
  per app), also under each of Photos, Videos and Audio, lists the files attached to a message and the *Origin* filter chooses the app. Opening an attached photo or video, the **Origin**
  box says in which chat it was sent or received, by whom, when, with database, table and row, whether the file is
  certain or probable and whether the SHA-256 matches the one recorded by the app; **💬 Open in the chat** goes to the
  message. The CSV has the column `origine_chat`. Also in the portable report.
- **Photos, videos and audio by content and by app** (3.0.1): in smartphone cases indexing recognises photos, videos and
  audio from the first bytes of each file, also in app caches (names without an extension or “.0”, “.cnt”, “.exo”…), and
  assigns each file to its app (Android package, iOS container) or folder (Camera/DCIM, Download, System…). Under Photos,
  Videos and Audio there is an entry for each app or folder, with **of which in caches**; the filters **App or folder** and
  **Only from app caches**; under the file name, the app, cache and recognised format. Cases already prepared are updated
  with the additional analysis “Text and media”. **Storage media** (disks, pen drives, E01/raw images): the same
  recognition on the file-system files, read as in the anomaly check; a deleted file goes in by content alone only if the
  content is still its own (with the extension of a photo, video or audio file it goes in anyway, as before). Each file
  has its program or folder: browsers and programs from the user's data folders (AppData, Library, .cache: Chrome, Edge,
  Firefox, Safari, Telegram…), user folders (Pictures, Desktop, Downloads, Documents, OneDrive…), Temporary files, Recycle
  bin, Programs, System, and **Recovered by carving**; filters **Program or folder** and **Only from caches**. Time: about
  half a millisecond per file (40,000 files in 21 seconds).
- **Photos and videos inside browser caches** (3.0.1, phones and storage media): the entries of Chromium's “Simple
  Cache” (`Cache_Data/<hash>_0` of Chrome, Samsung Internet, Edge, Opera, Brave, DuckDuckGo and app WebViews) have a
  header and the web address before the content. “Text and media” reads them according to Chromium's format and, if the
  content is a photo or a video, extracts it (only those bytes, read-only, with MD5/SHA-1/SHA-256) among the extracted
  files, named after the address with the extension of the real format. The photos are in Photos/Videos under the browser
  or app (“· cache”), with the entry's date; the preview shows the web address and the offset in the source file,
  **Container** opens the cache entry; full list in Archives and attachments › **Browser caches**; in the illustrated and
  the portable report with origin, offset and hashes. A new indexing keeps the same numbers for the extracted files
  (Bookmarks and perceptual hashes stay valid). Deleted entries on disks go in only if the content is still theirs;
  videos downloaded in pieces (`_s` files) are not reassembled.
- **Preview of phone databases** (2.20): an SQLite database of the phone is previewed with its `-wal`, `-shm` and
  `-journal` files (on a working copy), as the chat readers do, and the note says so. Before, only the main file was
  read: on Android 14, 383 of the 508 databases with a `-wal` showed incomplete data.
- **Import notices** (2.20): the notices of the chat import (encrypted databases, keys found, backups) are in the button
  **⚠ Import notices (N)** of the panel, which opens a resizable window.
- **Limits**: only what is in the extraction can be seen (a logical extraction or a backup does not contain the app
  databases); encrypted databases (Signal if ALEAPP/iLEAPP does not decrypt it, WhatsApp backups without their key or made with
  another key) cannot be read; deleted messages still present in the database bytes are recovered (3.0.1) only for WhatsApp
  Android, messages and calls, marked “deleted, recovered: to be verified”; extractions have no deleted files of the file system.
- **Validation**: two test extractions in `RepertIA-collaudo/smartphone/` built with excerpts of the public images of Josh
  Hickman (iOS 15) and «anne_a15» (Android 15) used in the iLEAPP and ALEAPP tests: the times of all messages must match the
  results published by those projects; plus an Android WhatsApp built with known content. From 2.20 also fake keychains,
  cited files and two **sysdiagnoses** in the form of a real archive built with the public excerpts of the iLEAPP tests
  (the number of processes in `ps.txt` is counted without iLEAPP and must match).

### Cited files (new in 2.20)

Many rows name a file without being one: Google Photos «File Path /storage/emulated/0/Pictures/…», the document a LNK
shortcut or a jump list points to, the file downloaded by the browser, the content in the Recycle Bin, the Prefetch and
Amcache program, iLEAPP/ALEAPP «media/…», a chat attachment, a path written by the agent. RepertIA recognises these
fields and looks for the file in the forensic image or in the extraction, with the same function across the program
(`forense_percorsi.py`):

1. **by path**, with the mapping table `forense_percorsi.json`: Android `/storage/emulated/0`, `/sdcard`, `/mnt/sdcard` →
   `data/media/0`, `/data/user/0` → `data/data`; iOS `/var/mobile` ↔ `/private/var/mobile` (and `filesystem2/mobile` of
   Cellebrite-style extractions), `~/`, `file://` and paths relative to app containers; Windows drive letters, `\\?\Volume{…}`, `\Device\HarddiskVolumeN`, `%USERPROFILE%`,
   `%APPDATA%`, `%SystemRoot%`…; macOS `/Users`, `/Volumes/<name>`, `/private/var`. The final part of the path is
   compared regardless of case and, on a tie, the partition the row comes from wins (useful with several Windows
   installations). For iLEAPP/ALEAPP «media/…» the original path comes from their database (`_lava_media_items`). The
   table is extended by adding rows to the JSON file.
2. **by hash**, if the row gives one (SHA-256, SHA-1, MD5, also base64): in the case's hash table or among the files of
   the same size;
3. **by name and size**, or **by name only**: when several files have the same name, all of them are listed as candidates.

**Folder and name in the same row.** Many artifacts write the folder and the name in two fields (e.g. iLEAPP *Photos.sqlite
EXIF Analysis*: «Directory: DCIM/100APPLE», «Filename: IMG_0059.PNG»): RepertIA joins them into a full path
(`DCIM/100APPLE/IMG_0059.PNG`) and looks it up **by path**, not by name only. If the joined path does not lead to a file
(e.g. «Original Filename», the name the photo had before, in another folder) the name stays on its own. A field that only
gives a folder is not a cited file: it becomes the **📁 folder** link in the file's box (the folder that contains the file
found).

**One box for each different file.** If several fields of the same row lead to the same file (e.g. iLEAPP «Media», the copy
in its report linked to the original, and «Directory + Filename») there is a single **📎 Cited file**, with «given in the
fields: Media, Directory + Filename» below it.

**The result, in three levels** (the **?** button next to the result explains them):

| Result | When | What to do |
|---|---|---|
| ✅ **found with certainty** | full path, hash, or link recorded by iLEAPP/ALEAPP; if the row gives a hash and it matches: «**hash verified**» | nothing: the file is the one the row points to |
| ⚠️ **probable, to be verified** | name only, or name and size; also a file found by path whose hash is **different** from the row's | check the list of **candidates** (all the files with that name, with size, preview and tree): the row does not say which one |
| ❌ **not present in the extraction** (on disks «in the forensic image») | no matching file; if iLEAPP/ALEAPP only has a copy in its report or derived it from inside a database, this is stated and that copy is shown | the file was deleted, not acquired or never saved on the device |

If several fields point to the same file, the strongest method applies (a name-only result whose candidate is already the
file found with certainty by another field is merged into it). The method, field by field, is always written.

- **Details panel** of an artifact (also opened from Search, Favourites or Calls): above the table of fields, one
  **📎 Cited file** box for each different file with the path found (click = tree), the colour-coded result (green,
  orange, red) and the method, the fields that give it, the 📁 folder link, the **preview** (image, video, audio, first
  page of the PDF, text) and the buttons *Preview*, *Show in tree*, *Export*, *⭐ Favourites*; for a «probable» result
  with several files, the list of candidates. **▸ Technical details** (closed) holds the method for each field, the value
  written in the row, the SHA-256 if already computed and, if the same final part of the path exists in several places of
  the image/extraction, the **other copies with the same final path** (path, size, SHA-256 if computed) with the
  explanation: the row gives the final part of the path, the file shown is the one with the closest path, the SHA-256
  values tell whether the content is the same. Below, separate, the **Source**: the database or file the row comes from
  (e.g. `gphotos-1.db`) with its full path in the extraction and its button.
- **Artifacts table**: one thumbnail per row (the first image found), outlined in orange or red if the result is not
  certain; 📎 for other files (grey if none was found); hovering shows the result of each cited file.
- **Timeline**: *Preview*, *Tree* and *Export* on plaso rows use the same search. **AI agent**: the artifact tool reports
  the cited file found; paths written in the answers (also Windows or phone paths) open with one click (preview and tree).
  **Favourites, Finding and log**: the reference of an artifact lists the cited files with result and method per field.
  **Case report (Markdown, Word, PDF)**: after the Favourites tables, «Files cited by the artifacts in Bookmarks» writes
  for each cited file the result (found with certainty / probable, to be verified / not present), the path and the
  method per field; for probable results also the candidates.
- **Portable report**: for every artifact one box per different file with the colour-coded result, the «?», the fields,
  the folder, the candidates, the *Technical details* with the copies, the resolved source, a thumbnail of the images
  found (at most 3,000 per report) and *Open the cited file* if the content of the file is included in the report; the CSV
  has the result in words in the `file_citati` column.
- The search uses the tree index (`navigazione.sqlite`), to which it adds a name and size index the first time; tables
  and the portable report use the fast search (path and name; the row's hash is checked only when there is a single file
  of up to 16 MB, so that the result is the same as in the panel), the panel the full one. `tools/file_citati_conta.py <case>`
  counts per section the rows with a cited file and the files found and not found.
- **Limits**: a path on the phone's system partition (`/system/…`) or on another disk is not in the extraction or the
  image; Android `content://` references are not resolved; a file found by name only may be another file with the same
  name: it must be verified.

---

## What it uses

| Component | What it is for |
|---|---|
| **The Sleuth Kit** (`mmls`, `fsstat`, `fls`, `icat`, `istat`, `img_stat`) | partitions, file systems, list of files including deleted ones, read-only file reading, file-system timeline |
| **libewf** (`ewfexport`) | reading and converting E01 images |
| **exiftool** | metadata of photos, videos and documents (device, date taken, GPS, authors) |
| **poppler** (`pdftotext`, `pdftoppm`, `pdfinfo`) | PDF text; PDF pages and thumbnails as images |
| **sips**, **Quick Look** (`qlmanage`), **textutil** — part of macOS | thumbnails and conversion of photos (HEIC, TIFF, RAW), previews of Office/Pages/video, Word to HTML |
| **LibreOffice** (optional) | page previews of Word, Excel, PowerPoint and OpenDocument |
| **ImageMagick**, **ffmpeg** (optional) | alternatives for images and video frames (used if present, useful on Linux) |
| **PhotoRec** (testdisk) | recovery of files from unallocated space |
| **bulk_extractor** | traces (emails, URLs, searches, phone numbers, GPS, cards) across the whole image |
| **plaso** (`log2timeline`, `psort`), included (Docker only as an alternative) | timeline of system artifacts |
| **7-Zip** (`7zz` / `7z.exe`) | opening archives (ZIP, RAR, 7z, tar, gz, …) |
| **libyal** (libpff, libolecf, libregf, libscca, liblnk, libvshadow, libbde, libluksde, libfvde, **libfsapfs**) | Outlook mail, Windows registry, Prefetch, shortcuts, shadow copies, encrypted volumes, **Mac APFS volumes (encrypted too)** |
| **Tesseract OCR** | text of photos and scans |
| **Python 3** (standard library) + **SQLite** with FTS5 full-text search | the program's engine, indexes and searches |
| **`openai`** client for Python | only as a client towards the *local* LLM server (same protocol) |
| **LM Studio / llama-server / Ollama** | the language model, run on your computer |
| **iLEAPP / ALEAPP** (2.20, MIT licence) | iPhone and Android app artifacts, in smartphone cases |
| **whisper.cpp** 1.9.5 (2.20, MIT licence; in the packages) + Whisper models (downloaded only with consent) | automatic transcription of audio, on the computer |
| **ffmpeg** (in the packages; on the Mac a minimal LGPL build from 2.20) | audio conversion for transcription and video frames |

The interface is an HTML/JavaScript page without external libraries, served by the program itself. The main files are:

- `forense_agent.py` — case preparation, agent, terminal commands. Since 3.0.4 parts of its code live in shorter modules
  that it loads and re-exports: `forense_triage.py` (partitions, file listing, timeline), `forense_indice.py` (text and
  metadata), `forense_carving.py`, `forense_fuso.py` (time zone), `forense_hash_dati.py`, `forense_exfat.py`,
  `forense_catena.py` (hash-chained log), `forense_strumenti_agente.py` (agent tools), `forense_agent_report.py`;
- `forense_gui.py` — local server of the interface, state, session, saved conversations; since 3.0.4 the rest is in
  `forense_gui_filtri.py`, `forense_gui_fuso.py`, `forense_gui_albero.py`, `forense_gui_esporta.py`,
  `forense_gui_anteprime.py`, `forense_gui_segnalibri.py`, `forense_gui_immagine.py`, `forense_gui_report.py`,
  `forense_gui_estese.py`;
- `forense_gui.html` — the interface;
- `forense_estesa.py` — extended analyses: anomalies, OCR, perceptual hashes, encrypted volumes, execution; since 3.0.4
  the rest is in `forense_archivi.py`, `forense_posta.py` (mail), `forense_mft.py`, `forense_art_windows.py`,
  `forense_art_windows_altri.py`, `forense_art_mac_linux.py`, `forense_snapshot.py` (VSS and APFS snapshots),
  `forense_liste_hash.py` (hash sets);
- `forense_apfs.py` — Mac APFS volumes (libfsapfs), encrypted ones too;
- `forense_collaudo.py` — acceptance test with the reference images (2.14);
- `forense_riscontro.py` — cross-check with the file/hash list of another tool (2.15);
- `forense_mobile.py`, `forense_mobile_chat.py`, `forense_mobile_leapp.py`, `forense_mobile_gui.py`, `forense_mobile.html` —
  smartphone cases (2.20): extractions, chats, iLEAPP/ALEAPP, interface; loaded only for smartphone cases;
- `forense_lingua.py`, `lingua_en.json` — language of the texts and English dictionary (2.19);
- `forense_artefatto.py` — the “Decoded” tab (3.0.5): LNK shortcuts, jump lists, Prefetch, recycle bin index files, NTFS
  dates of the two attributes;
- `forense_p7m.py`, `forense_fattura.py`, `forense_mosaico.py` — signed .p7m files, Italian electronic invoices, video
  mosaics (3.0.7);
- `forense_dispositivi.py`, `forense_raccolta.py` — direct reading of connected disks and USB drives, collection of files
  into an archive with its manifest (3.0.7);
- `Avvia RepertIA.command`, `Aggiorna strumenti.command` — launchers for macOS.

---

## Case folder

| File / folder | Content |
|---|---|
| `case.json` | image, hashes, partitions, tool versions, analyses run |
| `caso.sqlite` | file list, timeline, document text, metadata, traces, file hashes |
| `non_indicizzati.csv` | files whose text is not in the index or only partly, with the reason (updated at every indexing) |
| `ricerche.sqlite` | saved searches and their results |
| `ricerca_veloce.sqlite` | (2.20) index of the fast search in the case results; can be deleted, rebuilt at the first search |
| `navigazione.sqlite` | tree index for the File System section (recreated automatically if missing) |
| `cache/` | copies of files opened in preview or hex, thumbnails, pages and conversions; recreated automatically: you can delete it whenever you want to free space |
| `conversazioni/` | conversations with the agent, one per file |
| `findings.json` | recorded findings |
| `audit_log.jsonl` | complete log of commands run, questions, answers and tool results, hash-chained (2.14) |
| `export/` | exported files (single ones and `selezione_*/` with `manifest.csv`) and CSV `elenchi/` |
| `carving/` | files recovered with PhotoRec and bulk_extractor results |
| `report.md` | report generated with the *Report* button |

---

## Safeguards for forensic work

- The forensic image is always opened **read-only**; the SHA-256 hash of the original (of all E01 segments too) is
  computed when the case is created and re-verified with *Verify hashes*.
- **Hash of the acquired data (2.14).** Besides the SHA-256 of the image *files*, RepertIA computes MD5, SHA-1 and
  SHA-256 of the original media's *data* (for an E01 the decompressed content, read with libewf) and compares them with
  the hash recorded by the acquisition program: the one written **in the E01** (FTK Imager, EnCase, Guymager,
  ewfacquire…) or in the **acquisition log** next to the image (FTK Imager `.txt`, Guymager `.info`, `.log`,
  `.md5/.sha1/.sha256`). The result (*matches*, *DIFFERENT*, *no acquisition hash*) is in the case panel (*Acquisition*
  row), in the report, in the portable report and in the log; the report also shows the acquisition data recorded in
  the E01 (examiner, case and evidence number, program, dates, model and serial number of the media). *Verify hashes*
  re-checks files and data. Computing the data reads the whole image again (it can be skipped with
  `REPERTIA_VERIFICA_DATI=0`).
- **Tamper-evident log (2.14).** Every line of `audit_log.jsonl` contains a sequence number (`n`) and the SHA-256 of the
  previous line (`prev`): a modified, removed or inserted line breaks the chain. *Verify hashes* also checks the chain;
  the report gives the status and the hash of the last line, which binds the log to that report. Logs of cases
  earlier than 2.14 remain valid: the chain starts from the first line written with 2.14.
- **Later verification of the log (2.20).** The report (Markdown, Word, PDF, portable report) prints the **number of
  entries** and the **final hash** of the log (SHA-256 of the last line) at the time of the report. **🔗 Verify log** — on
  the home page for any `audit_log.jsonl` or case folder (also copied from another computer), in the *Checks* menu for the
  open case — recomputes the chain and tells: *intact*; or the **first altered line** (line and entry number, expected
  and current SHA-256, current content); **missing lines** in the middle (gap in the sequence numbers); inserted or
  out-of-order lines. With the optional field **expected final hash** (and the number of entries) copied from the report
  it also detects **lines removed at the end** and a **log rewritten in full**: if the hash is found, the log of that
  time is still all there and the following lines are operations done later (the first is usually the «report» entry).
  It also re-checks the **SHA-256 of the exported files** cited in the log (exports, exported chats, Word/PDF reports;
  for selections the `manifest.csv`) if they are in the case folder. The verification of the open case stays in its log.
  Same check from the terminal, also without RepertIA installed (only Python is needed): `python3
  tools/verifica_registro.py <audit_log.jsonl | case folder> [--hash-finale H] [--voci N] [--json] [--lingua en]` (or
  `python3 forense_registro.py …` from the package sources); exit code 0 if everything matches, 1 if not.
  **What it proves**: that the log (up to the given final hash) is the one written by RepertIA line after line, with no
  line changed, removed or inserted afterwards, and that the exported files are still the recorded ones. **What it does
  not prove**: who used the program, nor that the operations described are correct or complete (the log says what
  RepertIA did, not whether the result is right); without a final hash kept elsewhere (delivered report, minutes) a log
  rewritten in full with a recomputed chain appears intact; lines removed at the end are visible only with the final hash;
  the original content of an altered line cannot be reconstructed; exported files outside the case folder or deleted
  cannot be re-checked.
- **Analysis environment (2.14).** At preparation the case records, and the report shows, the RepertIA version, the
  **program fingerprint** (SHA-256 of its files) and the versions of all tools and libraries (Sleuth Kit, libewf,
  libfsapfs, exiftool, plaso, 7-Zip, Tesseract, Python…); if they changed between preparation and report, the report
  says so.
- **Acceptance test (2.14, public images since 2.15).** `Collaudo RepertIA.command` (Mac), *Collaudo* in the Start menu
  (Windows) or `./collaudo.sh` (Linux), with the `RepertIA-collaudo` folder (separate zip), prepares a case for each
  reference image and compares the results with the expected values. Two groups, kept separate in the report:
  - **public DFTT images** (Digital Forensics Tool Testing, dftt.sourceforge.net, GPL license, included in the zip): the
    expected values are **those published by the project**, not chosen by RepertIA, and each image is recognised by its
    published MD5. They test: FAT dates with daylight saving time (5), deleted files on FAT (6) and NTFS including
    resident, ADS and fragmented ones (7), JPEGs with a wrong extension, deleted, in ZIP and tar.gz archives and in an
    ADS (8), carving of a FAT32 with a damaged boot sector, checking the published MD5 **and offsets** (11). These are
    the tests to cite;
  - **images prepared for RepertIA** (intact and altered E01, raw with FTK log, structure of a Mac, dfvfs APFS and
    BitLocker): they check the features the public images do not cover; they count as internal checks.
  **"Measurement"** entries are known limits that no file-system-based tool overcomes completely (fragmented deleted
  files on FAT, carving of damaged files): they are reported with their result but do not count. The
  `collaudo_<date>.md` report (in `CasiForensi/_collaudo/`) with version, fingerprint and tools is attached as
  documentation. To add more images (e.g. NIST CFReDS): an `atteso_<name>.json` file in the folder with the published
  values and the image's MD5. From the terminal: `python3 forense_collaudo.py <test folder>`.
- **Cross-check with another tool (2.15).** *Cross-check with another tool* (*Checks* menu) compares the case's files
  with the list exported by a second tool on the **same image**: Autopsy (*Save table as CSV*), FTK Imager (*Export File
  Hash List* or *Export Directory Listing*), X-Ways, EnCase, AXIOM (CSV with path and hash), Sleuth Kit
  (`fls -r -m / -h`). The format is recognised automatically. Result: files with the same hash (independent
  confirmation: each tool read the image on its own), with a **different** hash, present in only one of the two,
  discordant "deleted" status or size. The result goes into the report (*Cross-check with other tools* section, with the
  SHA-256 of the external file) and the log; the line-by-line detail in `riscontri/` in the case. From the terminal:
  `forense_agent.py riscontro --case CASE --file list.csv --strumento "Autopsy 4.21"`. It is the recommended way to
  confirm findings before using them.
- **Quick analysis**: unticking *Compute the SHA-256 of the forensic image now* on the start page, the analysis starts
  without waiting for the hash, which is computed later from the *Checks* menu with **Compute image hash** (from the
  terminal `--no-hash`, then `--aggiungi immagine`). The report gives the date and time of the computation and that it
  happened after the analysis started; until it is computed, the report flags it as missing.
- Every command, question and answer is recorded in `audit_log.jsonl`.
- Passwords and recovery keys of encrypted volumes **are never saved** (neither in the case nor in the logs): they stay
  in memory during the session.
- Exported files are read-only, with SHA-256 computed during extraction.
- Previews and hex work on a copy of the file extracted with `icat` into `cache/` (read-only), never on the forensic
  image; the Metadata tab shows its SHA-256.
- Times are in **UTC**; on FAT/exFAT they are often the device's local time.
- The agent distinguishes facts and hypotheses, but **every finding must be verified by the analyst** with the forensic
  tools before being used.

---

## Updates

Nothing updates itself, on purpose: every case records the versions of the tools used. To update, between one case and
the next and with internet: Mac `Aggiorna strumenti.command`, Windows *Aggiorna strumenti* in the Start menu, Linux
`./aggiorna-strumenti.sh`; they show the versions before and after.

**New versions of RepertIA (3.0.1).** On the start page **🔄 Updates** shows the installed version (so does the ⓘ button),
the check choice and **Check now**. The program asks GitHub only for the latest published release (drafts and
pre-releases are discarded); if it is newer a notice appears with date, notes (plain text), the name of the package for
this computer and the SHA-256 to compare after downloading, with **Open the release page**, **Remind me later** (one day)
and **Skip this version**. If the notes contain “[sicurezza]” or “[security]” the notice is red. The package is
downloaded from the browser and installed as usual: the program downloads and installs nothing. With a case open or with
“Never” no request is made; the check goes into no case log (date and result stay in the settings). GitHub sees the
computer's IP address and the program version. Without network only “no connection” is shown.

The history of the versions is in [CHANGELOG.en.md](../CHANGELOG.en.md).

## Mac package (Apple Silicon)

`RepertIA-3.0.8-Mac.zip` contains **RepertIA.app** with Python 3.12, openai, Pillow and **plaso already included** (no
Docker). Drag the app into Applications; the first time: *Done* at the warning, then *System Settings → Privacy & Security
→ Open Anyway* and double-click again (right-click → *Open* is no longer enough on macOS 15 and later), because it is not signed with an Apple certificate. The app opens the Terminal and then the browser. From 3.0.8 the
forensic tools are included in the app and nothing is installed at start: Sleuth Kit 4.15.0 (with libewf, libvhdi and
libvmdk linked in), bulk_extractor 2.2.0, ExifTool, Poppler, PhotoRec and Tesseract, besides 7-Zip, libpff and the
Italian/English OCR data. They are updated by installing a new version of RepertIA. Homebrew is optional: *Aggiorna
strumenti.command*, in the zip, shows the versions in use and, on request, installs with Homebrew the libewf programs
(`ewfexport`, `ewfinfo`, `ewfverify`), which the app does not contain; without them E01 images are read with Sleuth Kit.
Only for Macs with M1 or later.

## Windows version

`RepertIA-3.0.8-Setup.exe` installs RepertIA for the current user (no administrator rights) in
`%LOCALAPPDATA%\Programs\RepertIA`, with Python and the tools already included: plaso, The Sleuth Kit (reads E01 files
directly), ExifTool, Poppler, PhotoRec, bulk_extractor, 7-Zip, Tesseract OCR (Italian and English) and the libraries for
Outlook mail, shadow copies and encrypted volumes. It is started from the Start menu → **RepertIA**: a black window opens,
to be kept open, and the browser. Cases are in `%USERPROFILE%\CasiForensi`, settings in `%APPDATA%\RepertIA`.

- **plaso** is included in the installer (native Python version, without Docker).
- **bulk_extractor** (v2.2.0) is included in the installer as a native Windows program (no Docker, no internet).
  *Aggiorna strumenti* in the Start menu shows its version; to update it, install a new version of RepertIA.
- **Office previews**: install LibreOffice, it is found automatically.
- **Differences from the Mac**: no disk acquisition (use a dedicated acquisition tool); image previews with Pillow
  instead of the macOS tools; for carving an E01 the conversion to raw is done with Sleuth Kit's `img_cat`.
- Windows SmartScreen may flag the installer as an "unrecognised app" because it is not digitally signed: *More info* →
  *Run anyway*.
- To rebuild the installer see `build/windows/COME_RICOSTRUIRE.txt` in the repository and `docs/BUILDING.md`.

## Linux version

`RepertIA-3.0.8-Linux.tar.gz` is for **Linux x86_64** with Python 3.12 or later (Ubuntu 24.04 or later, Debian 13).
The program is the same as the Mac and Windows versions (same source fingerprint).

```
tar -xzf RepertIA-3.0.8-Linux.tar.gz
cd RepertIA
./installa.sh          # once, with internet: asks for the administrator password
./RepertIA.sh          # or from the applications menu
```

- From 3.0.8, on 64-bit Intel/AMD, the forensic tools are in the archive (`strumenti/`): `installa.sh` installs with
  **apt** only Perl (for ExifTool), zenity (file selection dialogs), the system libraries for RAM analysis and the
  compiler for the iLEAPP libraries. On other architectures it also installs with apt Sleuth Kit, libewf (`ewf-tools`),
  PhotoRec, Poppler, ExifTool and Tesseract (with Italian); packages the distribution lacks are listed at the end and
  do not block the others. On 64-bit Intel/AMD it uses the
  Python included in the archive (`python/`), with **plaso, the libyal libraries, pytsk3, Pillow and openai at the same
  versions as the Mac and Windows packages** (`requirements-linux.txt`): these libraries are not downloaded or compiled.
  On other architectures, or if the included Python does not start (glibc 2.28 or later is needed), it creates in
  `python/` an environment with the system Python (the libyal libraries are compiled, 10-20 minutes). Then it installs
  the iLEAPP and ALEAPP libraries and adds RepertIA to the menu. The log is in `installa.log`; the script can be run
  again.
- Included in the archive, for 64-bit Intel/AMD: Python 3.12 with plaso and the libraries (`python/`) and, from 3.0.8,
  the forensic tools: The Sleuth Kit 4.15.0 (with libewf, libvhdi and libvmdk linked in), bulk_extractor 2.2.0,
  ExifTool, Poppler, PhotoRec and Tesseract; also 7-Zip 26.06 (`strumenti/7zip`) and the Italian/English OCR data
  (`strumenti/tessdata`). Sleuth Kit and bulk_extractor are built from the sources and statically linked: they ask the
  computer for no libraries. RepertIA uses the included tools even if the computer has others.
- The libewf programs (`ewfexport`, `ewfinfo`, `ewfverify`) are not included and RepertIA does not need them: E01
  images are read with the included Sleuth Kit, as on Windows and on the Mac. They are optional:
  `sudo apt install ewf-tools`.
- **Differences from Mac and Windows**: no disk acquisition. On architectures other than 64-bit Intel/AMD the forensic
  tools are those of the distribution, with its versions (reported as always in the report, *Analysis environment*
  section); there bulk_extractor is not packaged by Debian and Ubuntu: build it from
  https://github.com/simsong/bulk_extractor and RepertIA uses it if it is on the PATH or in `strumenti/bulk_extractor/`
  (see `README_EN.txt`; without it, carving uses PhotoRec). If a tool is missing, the program suggests downloading the
  package again or the `apt` command to run.
- `./collaudo.sh` runs the acceptance test with the `RepertIA-collaudo` folder (also `--lingua en`);
  `./aggiorna-strumenti.sh` shows the versions in use (included or of the system) and updates with apt the installed
  tools of the distribution.
- **Acceptance test**: run on the installed package (results in `VALIDATION.md`). Before using it in a case, run the
  acceptance test on your computer and keep the report.
- To rebuild the package see `build/linux/COME_RICOSTRUIRE.txt` in the repository.

## From the terminal

```
python3 forense_agent.py                 opens the graphical interface
python3 forense_agent.py avvia IMG       prepares if needed and opens the chat in the terminal
python3 forense_agent.py avvia IMG --no-hash   quick analysis: image hash postponed
python3 forense_agent.py prepara --case CASE --aggiungi immagine   computes the image SHA-256 later
python3 forense_agent.py prepara --case CASE --aggiungi indice hash plaso carving
python3 forense_agent.py prepara --case CASE --aggiungi archivi anomalie artefatti vss ocr
python3 forense_agent.py report  --case CASE
python3 forense_agent.py verifica --case CASE      SHA-256 of files, data hashes, log chain
python3 forense_collaudo.py TEST_FOLDER          acceptance test with the reference images
python3 forense_agent.py riscontro --case CASE --file LIST.csv --strumento "Autopsy 4.21"
```

The command names and options are in Italian (`avvia` = start, `prepara` = prepare, `aggiungi` = add, `verifica` =
verify, `riscontro` = cross-check); `--lingua en` sets the language of the case texts.
Useful variables: `FORENSE_CASI` (cases folder), `FORENSE_BACKEND`, `FORENSE_URL`, `FORENSE_MODEL`, `FORENSE_CTX`.

## Troubleshooting

- **"LLM server not connected"**: start the server in LM Studio (Developer tab) and press *Retry*. Meanwhile the Results
  work. With a network server the message shows the addresses tried: check address, port, listening on the network and
  firewall.
- **"Model context full"** (2.20; before, it appeared as a server error 500, e.g. with Qwen on Ollama "no user query
  found in messages"): after some searches by the agent the tool results exceed the model context (the *Context* value in
  the LLM server box) and the server cuts the beginning of the conversation, question included. Raise the context (Ollama:
  Settings → *Context length* or `OLLAMA_CONTEXT_LENGTH=32768`; LM Studio: load the model with a context of 32768 or
  more), press *Reconnect* and check the new value; or ask more targeted questions (one term, one source). RepertIA does
  not shorten the results further by itself, so as not to remove useful elements.
- **"The forensic image cannot be reached"**: connect the disk containing the image; lists, timeline and searches work
  without it, previews and exports do not.
  If the case was moved to another computer or the disk changed name, use **Case → Link forensic copy** (2.21): RepertIA recomputes the
  SHA-256 and accepts the copy only if it matches the case; the operation stays in the log. With no SHA-256 in the case a confirmation is
  required and the log states it. Do not use «Choose the forensic copy»: it creates a new case.
- **Something does not work**: **Checks → Export diagnostic logs** (also on the start page, 2.21) shows and saves a file with technical
  errors only, with no case data: paths, quoted names, emails, long numbers and hashes are removed. The working file is `diagnostica.log`
  next to the settings. It is not the case log (`audit_log.jsonl`), which contains case data and must not be handed over for this purpose.
- **No preview for Word/Excel/PowerPoint or a simplified preview**: install LibreOffice (free) and reopen the preview;
  meanwhile use the Text tab.
- **The video does not play**: the browser plays mp4/mov/webm; for other formats a frame is shown, or export the file.
- **Disk space**: the case's `cache/` folder grows with the files opened in preview; it can be deleted without losing
  anything. Files over 2 GB are not copied: the hex view reads them directly from the image (more slowly).
- **The text of a long file does not end in the preview, or the agent stops**: since 2.9.1 the preview shows up to two
  million characters and the agent continues in portions (`start`). With earlier versions the text was cut at about
  12,000 characters: update.
- **A word I know is in a file does not come up in the text search**: look at `non_indicizzati.csv` (and the ⚠ above
  the results): the file may be too large, an image-only PDF or in a system folder; try the search in the *raw content*
  (it does not read inside PDF and Office) or open the file. If the case was prepared with 2.7 or 2.8, redo *Document
  text and media*.
- **The raw content search is slow**: narrow it with extensions, folder or maximum size, or use *Text of indexed
  documents*, which is immediate. You can stop it and keep the results already found.
- **Hash search with few results**: if the hashes were not computed and you chose not to compute them on the fly, files
  without hashes are not compared (the result says so).
- **"ENCRYPTED VOLUME" on a Mac / the APFS volume does not open**: use *Decrypt / unlock the volume…* with the user's
  password or the recovery key. On a Mac with a T2 chip or Apple Silicon the password may not be enough (hardware-bound
  keys): a logical acquisition made on the running Mac is needed.
- **Tree being prepared**: when a case is first opened RepertIA builds the tree index (a few seconds; about 15 seconds
  per 500,000 files), then it stays ready.

---

RepertIA — conceived and developed by **silvexe**.

Personal project of silvexe, carried out privately and not connected with any office or administration.
Developed with the help of **Claude**, an artificial intelligence model by Anthropic; design choices, verifications and
tests are the author's.

---

## License

Copyright (C) 2026 silvexe - Antonio Silvestre. RepertIA is free software, released under the **GNU Affero General Public License
version 3 or later** (AGPL-3.0-or-later): it can be used, studied, modified and redistributed, modified too, provided it
is under the same license and with the source code. It is provided without any warranty. Versions up to 2.21.0 remain under GPL-3.0-or-later. The third-party components
included in the packages have their own licenses (THIRD_PARTY_LICENSES.en.md in the project repository).

## Validation

See [VALIDATION.md](../VALIDATION.md) (translation of the Italian section *Validazione*, identical to
[VALIDAZIONE.md](../VALIDAZIONE.md)).
