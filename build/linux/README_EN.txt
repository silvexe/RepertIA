RepertIA 3.0.8 - By silvexe (Linux x86_64)
Forensic analysis of disk images, smartphone extractions and drone flight logs with a local language model (LLM).

LINUX VERSION
Same program as the Mac and Windows versions (same source fingerprint). The acceptance test is
run on the installed package (results in VALIDATION.md). From 3.0.8, on 64-bit Intel/AMD, the
forensic tools are in the package (strumenti/ folder), as on Mac and Windows; on other architectures
they are those of the distribution. Before using it in a case run the acceptance test on your
computer (see below) and keep the report.
Systems: Ubuntu 24.04 or later, Debian 13 or other distributions with Python 3.12 or later,
64-bit Intel/AMD processor. On 64-bit ARM (aarch64) the program works with the tools of the
distribution (7-Zip and ffmpeg too); the package also contains, for ARM, the MemProcFS library for RAM
analysis and the audio transcription engine (whisper.cpp): installa.sh puts them in place, and must be
run again after every update of the program.

LANGUAGE
The interface is available in Italian and English: use the selector at the top right.
Each case keeps the language chosen when it is created (artifacts and reports).

SMARTPHONES (2.20)
On the start page "Smartphone" opens a full file system extraction of an iPhone or an Android phone
(zip from Cellebrite, GrayKey and others, tar, tar.gz or folder): chats (WhatsApp, iMessage/SMS,
SMS/MMS) with the bubble view, address books, timeline, searches and reports as for disks.
iLEAPP and ALEAPP (MIT licence) are included in strumenti/ileapp and strumenti/aleapp.
On Linux their libraries are installed by installa.sh.

INSTALLATION
1. Extract the archive wherever you prefer (for example in your home folder):
     tar -xzf RepertIA-3.0.8-Linux.tar.gz
2. Open a terminal in the RepertIA folder and run:
     ./installa.sh
   Internet access and the administrator password are required. The script:
   - on 64-bit Intel/AMD the forensic tools are already in the package: with apt it installs only Perl
     (for ExifTool), zenity (file selection dialogs), the system libraries for RAM analysis and the
     compiler for the iLEAPP libraries. On other architectures it also installs with apt Sleuth Kit,
     libewf (ewf-tools), PhotoRec, Poppler, ExifTool and Tesseract (OCR). Packages the distribution
     does not have are listed at the end and do not block the others;
   - on 64-bit Intel/AMD uses the Python already included in the archive (python/ folder), with plaso,
     the libyal libraries, pytsk3, Pillow and the openai client at the same versions as the Mac and
     Windows packages (requirements-linux.txt): it does not download or compile these libraries. On
     other architectures, or if the included Python does not start (glibc 2.28 or later is needed),
     it creates in python/ the environment with the system Python and the libyal libraries are
     compiled: it takes 10-20 minutes;
   - installs the iLEAPP and ALEAPP libraries (smartphones);
   - adds RepertIA to the applications menu.
   The installation log is in installa.log. The script can be run again.
3. Start RepertIA from the applications menu or with ./RepertIA.sh: the browser opens.

PORTABLE START FROM AN EXTERNAL DISK (3.0.8)
For the triage of a running computer, without installa.sh: extract the archive to a pen drive or an
external disk (exFAT, NTFS or a Linux file system) and, on the computer to examine, open a terminal in
the RepertIA folder and run:
     bash RepertIA-portatile.sh
Cases, settings, logs and temporary files stay in the RepertIA-dati folder next to the start file,
not in the user folder of the computer under examination. It installs nothing and does not use the network.
On 64-bit Intel/AMD (glibc 2.28 or later) it uses the Python and the libraries included in the package;
if they do not start there it uses the system Python (3.12 or later), and the script says which
functions are missing. The forensic tools (Sleuth Kit with support for E01 images, bulk_extractor,
ExifTool, Poppler, PhotoRec, Tesseract) are those included in the package, on 64-bit Intel/AMD;
ExifTool uses the Perl of the computer. The script lists the missing tools, whose functions are not
available. A FAT32 pen drive is usually mounted without execute permission: the included Python and
tools do not start; use exFAT or NTFS.
In the program: Disk triage > "Folder or mounted volume...". RepertIA reads the files the user can
read; started with sudo it also reads those of the other users (note it in the report of the operations).
A trace of the start stays in the user's folder: the command in the terminal history, the local address
in the browser history, the recent files and the desktop settings for the chooser window (with sudo
also in /root).
Do not suspend the computer and do not unplug the external disk while RepertIA is open. The case
(log and report, Analysis environment section) records that RepertIA was started this way.

UPDATING TO A NEW VERSION
1. Close RepertIA.
2. Extract the new archive over the existing folder, giving the folder that contains RepertIA
   (for example your home folder, ~):
     tar -xzf RepertIA-<version>-Linux.tar.gz -C ~
   Cases (~/CasiForensi) and settings are not touched.
3. Run ./installa.sh again. It updates the Python libraries only if the new version uses different
   ones (it recognises this from requirements-linux.txt and from the iLEAPP and ALEAPP lists) and, on
   64-bit ARM, puts the ARM tools back in place. Internet access is required. On ARM the new archive
   brings the Intel/AMD Python again: installa.sh removes it and creates the environment again
   (10-20 minutes).
Limit: files that a new version no longer has stay in the folder (they do no harm). For a clean
folder: rename the old one, extract the new one, run ./installa.sh, then delete the old one.

REMOVAL
- the program folder (RepertIA);
- the applications menu entry: ~/.local/share/applications/repertia.desktop;
- settings, diagnostic log and downloaded transcription models: ~/.config/RepertIA
  (up to 3.0.5: ~/Library/Application Support/RepertIA).
The cases in ~/CasiForensi stay (delete them yourself when no longer needed) and so do the packages
installed with apt, which other programs may also use (remove them with "sudo apt remove" if you wish).

INCLUDED FORENSIC TOOLS (3.0.8)
On 64-bit Intel/AMD the package contains, in strumenti/: The Sleuth Kit 4.15.0 (with libewf inside:
it reads E01 images), bulk_extractor 2.2.0, ExifTool 13.64, PhotoRec 7.2, Poppler 26.09.0 and
Tesseract 5.4.1. RepertIA uses the included ones, even if the computer has others. Sleuth Kit and
bulk_extractor are built from the sources and statically linked: they ask the computer for no
libraries (versions, sources and licences in strumenti/sleuthkit/LEGGIMI.txt and
strumenti/bulk_extractor/LEGGIMI.txt).
The libewf programs (ewfexport, ewfinfo, ewfverify) are not included and RepertIA does not need them:
E01 images are read with the included Sleuth Kit. They are optional: sudo apt install ewf-tools
On other architectures the tools are those of the distribution, installed by installa.sh.
Debian and Ubuntu do not package bulk_extractor: there, build it from
https://github.com/simsong/bulk_extractor (instructions in its README); RepertIA uses it if the
bulk_extractor command is in the PATH (for example in /usr/local/bin) or if the program is in the
strumenti/bulk_extractor/ folder of RepertIA. Tools are checked at startup.

Included in the archive: Python 3.12 with plaso and the libraries for 64-bit Intel/AMD (python/), the
forensic tools listed above, 7-Zip 26.06 (strumenti/7zip) and the Italian/English OCR data
(strumenti/tessdata).
./aggiorna-strumenti.sh shows the versions in use and updates with apt the installed tools of the
distribution; the included ones are updated by installing a new version of RepertIA. The versions
actually used are always listed in the case report (Analysis environment section).

PRIVACY
RepertIA works only on this computer: the forensic image is opened read-only and the case
data are not sent to third parties. The interface listens only on 127.0.0.1. The only intended
exception: if in the "LLM server" panel you choose "Network server", the questions and the
content read by the agent go to that internal network server (the report states it).

The cases are in ~/CasiForensi.

INTEGRITY AND ACCEPTANCE TEST
- The case compares the hash of the data with the acquisition hash recorded in the E01 or in
  the log of the acquisition tool (FTK Imager, Guymager...); the case log is hash-chained.
- ./collaudo.sh: with the RepertIA-collaudo folder (from the RepertIA-collaudo.zip archive, next
  to this file, on the Desktop or in Downloads) it checks that RepertIA gives the expected results
  on reference images (including the public DFTT ones, with the published values) and writes the
  report in ~/CasiForensi/_collaudo. With ./collaudo.sh --lingua en the test cases are in English.
- CROSS-CHECK: "Cross-check with another tool" button in the case: compares files and hashes
  with the list exported by Autopsy, FTK Imager, X-Ways... from the same image.

Personal project of silvexe, carried out privately and not connected with any office or administration. Developed with the help of Claude, an artificial intelligence model by Anthropic; design choices, verifications and tests are the author's.
