# Third-party components

*Translation of [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md); the Italian text prevails.*

**RepertIA's code** (folders `src/`, `build/`, `tools/`) is released under AGPL-3.0-or-later.
The **Release packages** (Mac zip, Windows installer and zip, Linux archive) also contain the components listed below,
each under its own license. The components are distributed unmodified and run as separate programs or libraries; the
license texts are in the component folders inside the packages (`strumenti/…`, `python/…/*.dist-info/`).

Versions refer to the **3.0.8** packages. Tesseract stays at 5.4.0 on Windows because UB Mannheim publishes no newer build; Python stays at 3.12.15.

## Map components (all packages)

| Component | Version | License | Sources / website |
|---|---|---|---|
| MapLibre GL JS | 6.16.0 (`src/mappa`, unmodified) | BSD-3-Clause (`mappa/LICENSE-maplibre.txt`) | https://github.com/maplibre/maplibre-gl-js |
| pmtiles (JavaScript) | 4.5.0 (`src/mappa`, unmodified) | BSD-3-Clause (`mappa/LICENSE-pmtiles.txt`) | https://github.com/protomaps/PMTiles |
| Noto Sans (Regular, Medium, Italic), PBF glyphs | protomaps/basemaps-assets, commit `028c18f` of 31/10/2025 (`src/mappa/fonts`, unmodified) | SIL OFL 1.1 (`mappa/fonts/OFL.txt`) | https://github.com/protomaps/basemaps-assets |
| Natural Earth, 1:50m and 1:110m boundaries | geometries in `src/mappa/ne_50m.geojson` and `ne_110m.geojson` (portable report), rounded coordinates | public domain | https://www.naturalearthdata.com/about/terms-of-use/ |

**Map data (not included).** Extracts are downloaded only at the analyst's request from Protomaps: © OpenStreetMap contributors, [ODbL](https://opendatacommons.org/licenses/odbl/1-0/) license, https://www.openstreetmap.org/copyright. Anyone publishing a map made from this data, including in a report, must credit OpenStreetMap and the address above; anyone publishing the extract or a modified version does so under the same license.

**Demo video and `docs/media/repertia-demo.gif`.** They show test data and a simulated flight over Malta; background © OpenStreetMap contributors, ODbL license (openstreetmap.org/copyright).

## Source code of GPL and LGPL components

For the GPL- or LGPL-licensed components distributed in executable form, the corresponding source code can be obtained
from the original projects at the addresses given, for the version given, and it is **attached to every Release**:
`RepertIA-2.19.0-sorgenti-terze-parti.tar` (Sleuth Kit with libewf/libvhdi/libvmdk, TestDisk/PhotoRec, bulk_extractor
with the linked libewf and its build recipe, 7-Zip, libyal libraries; list in the `LEGGIMI.txt` inside) and
`poppler-<version>.tar.xz`; from 3.0.8 also `libvhdi-alpha-20260901.tar.gz` and `libvmdk-alpha-20260714.tar.gz`, the versions linked into the Sleuth Kit programs for Mac and Linux (Sleuth Kit 4.15.0, libewf 20140814 and bulk_extractor 2.2.0 are already in the first archive); from 3.0.0 also `7z2606-src.tar.xz` and `Image-ExifTool-13.64.tar.gz` (from 3.0.7; up to 3.0.6 `7z2605-src.tar.xz` and `Image-ExifTool-13.61.tar.gz`, 13.60 in 3.0.0), for the included 7-Zip and ExifTool versions; from 2.20 also `ffmpeg-n9.0.2-36-g6882969ce9-sorgenti.tar.gz` (FFmpeg at commit
6882969ce9, from which BtbN's executable is built); from 3.0.4 also `MemProcFS-<version>-sorgenti.tar.gz` (from 3.0.7 `MemProcFS-5.19.5-sorgenti.tar.gz`, commit 1366a3cacb60, “Version 5.19.5”; 5.19.4 in 3.0.6, commit 6d30b27bcf32; 5.19.3 in 3.0.4 and in 3.0.5) and `LeechCore-2.23.5-sorgenti.tar.gz` (commit 23f1919853d4, “Version 2.23.5”), the sources of the included libraries. For the system libraries included in the original Windows distributions of TestDisk and
Poppler (Cygwin, Qt, GLib, cairo, libiconv, gettext) and for any other corresponding source not attached, the author
provides it on request, for at least three years from the publication of the package, through the repository's Issues.

## Tools included in the Windows package (`strumenti/`)

| Component | Version | License | Sources / website |
|---|---|---|---|
| The Sleuth Kit | 4.15.0 (win32) | CPL-1.0, IPL-1.0, GPL-2.0 for some parts, see `README.txt` | https://github.com/sleuthkit/sleuthkit |
| libewf (in Sleuth Kit and libewf-python) | see below | LGPL-3.0-or-later | https://github.com/libyal/libewf |
| TestDisk / PhotoRec | 7.2 | GPL-2.0-or-later | https://www.cgsecurity.org/wiki/TestDisk_Download — https://github.com/cgsecurity/testdisk |
| Poppler (pdftotext, pdftoppm) | 26.09.0 (Windows build) | GPL-2.0-or-later / GPL-3.0 | https://poppler.freedesktop.org — https://github.com/oschwartz10612/poppler-windows |
| ExifTool | 13.64 (64-bit, with Strawberry Perl) | Artistic-1.0-Perl OR GPL-1.0-or-later (Strawberry Perl licenses in `exiftool_files/`) | https://exiftool.org |
| bulk_extractor | 2.2.0, built by the author with MinGW-w64 (recipe in `build/windows/COME_RICOSTRUIRE.txt`) | public domain code + LGPL-2.1, LGPL-3.0, GPL-3.0, CPL-1.0, OpenSSL (see `strumenti/bulk_extractor/licenses/`) | https://github.com/simsong/bulk_extractor (tag v2.2.0) |
| 7-Zip (7z.exe, 7z.dll) | 26.06 | LGPL-2.1-or-later + BSD-3-Clause; **unRAR restriction**: the RAR decompression code may not be used to recreate the RAR compression algorithm (see `License.txt`) | https://www.7-zip.org |
| Tesseract OCR | 5.4.0 (UB Mannheim build) with the DLLs it uses (Leptonica, libtiff, libpng, libjpeg, libwebp, OpenJPEG, zlib, zstd, libarchive…) | Apache-2.0; libraries under their own licenses (BSD, MIT, libtiff, zlib, IJG, OpenSSL/Apache-2.0) | https://github.com/tesseract-ocr/tesseract — https://github.com/UB-Mannheim/tesseract |
| tessdata_fast (eng, ita, osd) | — | Apache-2.0 | https://github.com/tesseract-ocr/tessdata_fast |
| FFmpeg (`ffmpeg.exe` only, video previews) | 9.0.2-36-g6882969ce9 (BtbN LGPL build, autobuild-2026-10-27-18-38) | LGPL-3.0-or-later (`strumenti/ffmpeg/LICENSE.txt`); exact source attached to the Release: `ffmpeg-n9.0.2-36-g6882969ce9-sorgenti.tar.gz` | https://ffmpeg.org — https://github.com/BtbN/FFmpeg-Builds |
| MemProcFS (`strumenti/memprocfs`, analysis of RAM memory dumps; the library only, called by `forense_vmm.py`; `forense_ram_servizi.py` redoes in Python the service reading of `vmm/vmmwinsvc.c`, same AGPL-3.0 licence) | 5.19.5, from the author's GitHub release, the same for Mac, Windows and Linux (the Linux package also has the 64-bit ARM library, in `strumenti/memprocfs/memprocfs_aarch64`); the command-line program, the official Python module with its plugins and the developer files removed | AGPL-3.0 (`strumenti/memprocfs/LICENZE/`); includes, on Windows, Microsoft `dbghelp.dll` and `symsrv.dll` (redistributable, see `license_dbghelp.txt`) and, on Linux and Mac, libpdbcrust (`license_libpdbcrust.txt`) and MSCompression (`license_libmscompression.txt`); the debug symbols downloaded at the analyst's request stay on their computer and are not redistributed; vmmyara (YARA, BSD-3-Clause), LZ4 (BSD-2-Clause) and a symbol information database | https://github.com/ufrisk/MemProcFS |
| LeechCore (`strumenti/memprocfs`, reading of the dump file) | 2.23.5, the one included in the MemProcFS 5.19.5 release; FTDI drivers and the network, Hyper-V, driver, live-memory and virtual-machine acquisition modules removed, as RepertIA does not use them | GPL-3.0 (`strumenti/memprocfs/LICENZE/`) | https://github.com/ufrisk/LeechCore |
| Python | 3.12.15 (python-build-standalone, install_only_stripped) | PSF-2.0 (with BSD, MIT, OpenSSL, zlib, Tcl/Tk components) | https://github.com/astral-sh/python-build-standalone |

## Mac package

The app contains Python 3.12 (python-build-standalone), the Python modules listed below, 7-Zip (`7zz`, licenses as
above) the Tesseract data (license in `strumenti/tessdata/LICENSE.txt`) and, from 2.20, whisper.cpp and FFmpeg (see «Audio transcription»). From 3.0.8 the app also contains, in `strumenti/`: ExifTool 13.64 (Perl program, from the official archive; it uses the system Perl), PhotoRec 7.2 (TestDisk, GPL-2.0-or-later: program built by Homebrew, it uses only macOS libraries), Poppler 26.09.0 (`pdftotext`, `pdftoppm`, `pdfinfo`; GPL-2.0-or-later) and Tesseract 5.4.1 (Apache-2.0). Poppler and Tesseract are the conda-forge binary packages, with only the libraries they depend on; for each one `strumenti/<nome>/LEGGIMI.txt` lists packages, versions and licenses, and the texts are in `strumenti/<nome>/LICENZE/`. The sources of ExifTool, TestDisk and Poppler for these versions are attached to the Release, as for Windows.
From 3.0.8 the app also contains The Sleuth Kit 4.15.0 (`strumenti/sleuthkit`; CPL-1.0, IPL-1.0, GPL-2.0 for some parts) and
bulk_extractor 2.2.0 (`strumenti/bulk_extractor`), built in-house from the sources, unmodified, with the recipe
`build/ricette/compila_tsk_be.sh`: they use only macOS libraries. Linked inside the Sleuth Kit programs are libewf
20140814 (legacy), libvhdi 20260901 and libvmdk 20260714 (LGPL-3.0-or-later); inside bulk_extractor abseil 20260107.1
(Apache-2.0), re2 2025-11-05 (BSD-3-Clause), expat 2.8.2 (MIT) and libewf 20140814, the same libraries as the Windows
program. Versions, checksums of the sources used and license texts are in `strumenti/<nome>/LEGGIMI.txt` and
`strumenti/<nome>/licenze/`. The libewf programs (`ewfexport`, `ewfinfo`, `ewfverify`) are not included: those who want
them can install them with Homebrew, which is optional and is no longer used at start.

## Linux package

The archive contains RepertIA's files, 7-Zip 26.06 for Linux x64 (`strumenti/7zip/7zz`, licenses as above, with
`License.txt`), the Tesseract data (`strumenti/tessdata`, Apache-2.0, license in `LICENSE.txt`) and FFmpeg (from 2.20,
only `strumenti/ffmpeg/bin/ffmpeg`, BtbN LGPL build as for Windows, LGPL-3.0-or-later, license in
`strumenti/ffmpeg/LICENSE.txt`, exact source attached to the Release).
From 3.0.8 the archive also contains **Python 3.12 and the Python modules listed below, for 64-bit Intel/AMD**
(`python/` folder): Python is the python-build-standalone one, as in the Mac and Windows packages; the modules are the
“manylinux” binary packages published on PyPI, at the versions of `requirements-linux.txt` (plus `xattr`, MIT), with
their licenses in the `*.dist-info` folders. Three of these packages carry system libraries with them: Pillow
(`pillow.libs`: libavif, Brotli, FreeType, HarfBuzz, libjpeg-turbo, Little CMS, liblzma, OpenJPEG, libpng, libtiff,
libwebp, libXau, libxcb, Zstandard), pyzmq (`pyzmq.libs`: libzmq, MPL-2.0, and libsodium, ISC) and yara-python
(`yara_python.libs`: OpenSSL 1.1.1 libcrypto, dual OpenSSL and SSLeay license; the text is added in
`yara_python-*.dist-info/licenses/LICENSE.openssl.txt`). On other architectures Python is the system one and
`installa.sh` downloads the modules from PyPI on the user's computer. From 3.0.8 the archive also contains, in `strumenti/`, for 64-bit Intel/AMD: ExifTool 13.64 (Perl program, from the official archive; it uses the system Perl), PhotoRec 7.2 (TestDisk, GPL-2.0-or-later: static program published by the author), Poppler 26.09.0 (`pdftotext`, `pdftoppm`, `pdfinfo`; GPL-2.0-or-later) and Tesseract 5.4.1 (Apache-2.0). Poppler and Tesseract are the conda-forge binary packages, with only the libraries they depend on; for each one `strumenti/<nome>/LEGGIMI.txt` lists packages, versions and licenses, and the texts are in `strumenti/<nome>/LICENZE/`. The sources of ExifTool, TestDisk and Poppler for these versions are attached to the Release, as for Windows.
From 3.0.8 the archive also contains, for 64-bit Intel/AMD, The Sleuth Kit 4.15.0 (`strumenti/sleuthkit`; CPL-1.0,
IPL-1.0, GPL-2.0 for some parts) and bulk_extractor 2.2.0 (`strumenti/bulk_extractor`), built in-house on Linux from the
sources, unmodified, with the same recipe as the Mac (`build/ricette/compila_tsk_be.sh`) and with the same libraries
linked inside: libewf 20140814 (legacy), libvhdi 20260901 and libvmdk 20260714 (LGPL-3.0-or-later) in Sleuth Kit;
abseil 20260107.1 (Apache-2.0), re2 2025-11-05 (BSD-3-Clause), expat 2.8.2 (MIT) and libewf 20140814 in bulk_extractor.
Linking is static: the programs ask the computer for no libraries and therefore also contain libraries of the system
they were built on (Ubuntu 26.04), from the distribution packages: glibc 2.43 (LGPL-2.1-or-later), libstdc++ of GCC 15.2
(GPL-3.0-or-later with the GCC Runtime Library Exception), zlib 1.3.1 (Zlib) and, in the Sleuth Kit programs that write
a database, SQLite 3.46.1 (public domain); in bulk_extractor also libgcrypt 1.12.0 and libgpg-error 1.58
(LGPL-2.1-or-later) and ncurses 6.6 (tinfo; MIT/X11). The sources of these libraries are the Ubuntu source packages at
the versions written in the LEGGIMI files. `build/ricette/utenti_da_file.c` (RepertIA code) is added when linking
bulk_extractor: two functions, `getpwuid` and `getpwnam`, that read only `/etc/passwd`, because those of the static
glibc load the NSS libraries of the computer and with a glibc of another version the program stops at start. Versions,
checksums of the sources used, system packages and license texts are in `strumenti/<nome>/LEGGIMI.txt` and
`strumenti/<nome>/licenze/`. The libewf programs (`ewfexport`, `ewfinfo`, `ewfverify`) are not included: those who want
them install them from the distribution (`ewf-tools`), which is optional.
On other architectures Sleuth Kit, libewf, PhotoRec, Poppler and Tesseract come from the Linux distribution (apt), under
their own licenses; bulk_extractor is not packaged by Debian or Ubuntu: there, if wanted, the user builds it from
https://github.com/simsong/bulk_extractor (see `README_EN.txt`).

## Python modules included (Mac, Windows and, from 3.0.8, 64-bit Intel/AMD Linux)

| Module | Version | License |
|---|---|---|
| plaso | 20261027 | Apache-2.0 |
| dfvfs, dfdatetime, dfwinreg, dtfabric, artifacts, acstore | 20260924, 20260730, 20260411, 20260506, 20260421, 20260411 | Apache-2.0 |
| pytsk3 | 20260715 | Apache-2.0 (includes The Sleuth Kit: CPL/IPL) |
| libyal (libbde, libcaes, libcreg, libesedb, libevt, libevtx, libewf, libfcrypto, libfsapfs, libfsext, libfsfat, libfshfs, libfsntfs, libfsxfs, libfvde, libfwnt, libfwsi, liblnk, libluksde, libmodi, libmsiecf, libolecf, libpff, libphdi, libqcow, libregf, libscca, libsigscan, libsmdev, libsmraw, libvhdi, libvmdk, libvsapm, libvsgpt, libvshadow, libvslvm) -python | 2026xxxx (version in the name of the `*.dist-info` folder) | LGPL-3.0-or-later — https://github.com/libyal |
| yara-python | 4.5.4 | Apache-2.0 |
| pefile | 2024.8.26 | MIT |
| Pillow | 13.0.0 | MIT-CMU |
| openai (client) | 3.42.0 | Apache-2.0 |
| grpcio, protobuf, opensearch-py, opensearch-protobufs | 1.84.0, 7.36.2, 3.2.0, 1.2.0 | Apache-2.0 / BSD-3-Clause |
| pydantic, pydantic_core, annotated-types, typing-inspection, jiter, anyio, h11, sniffio | — | MIT (sniffio: MIT OR Apache-2.0) |
| httpx2, httpcore2, idna, psutil, pycparser, pyzmq | — | BSD-3-Clause |
| requests, tzdata | 2.34.2, 2026.5 | Apache-2.0 |
| urllib3, charset-normalizer, six, pytz, PyYAML, pyparsing, redis, truststore, pip | — | MIT |
| certifi | 2026.10.23 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| defusedxml, typing_extensions | 0.7.1, 4.16.0 | PSF-2.0 |
| python-dateutil | 2.9.0.post0 | Apache-2.0 OR BSD-3-Clause |
| lz4, zstd, Events, Flor | 4.4.5, 1.5.7.2, 0.5, 1.1.3 | BSD |
| XlsxWriter | 3.3.1 | BSD-2-Clause |
| bencode.py | 4.1.0 | BitTorrent Open Source License |
| dissect.evidence (from 3.0.2, reading FTK Imager AD1 logical images) | 3.13 | AGPL-3.0-or-later — https://github.com/fox-it/dissect.evidence |
| dissect.cstruct, dissect.util (used by dissect.evidence) | 4.7, 3.24 | Apache-2.0 — https://github.com/fox-it |

## iLEAPP and ALEAPP (smartphone cases, from 2.20)

Folders `strumenti/ileapp` and `strumenti/aleapp` of the packages, run as separate programs with their libraries in
`strumenti/<name>/site` (on Linux the libraries are installed by `installa.sh`; the readers without a binary package are in
`strumenti/wheels`). Recipe: `build/leapp/prepara_leapp.sh`.

| Component | Version | Licence | Source |
|---|---|---|---|
| iLEAPP (Alexis Brignoni and contributors) | 2026.5.0 | MIT | https://github.com/abrignoni/iLEAPP |
| ALEAPP (Alexis Brignoni and contributors) | 2026.5.0 | MIT | https://github.com/abrignoni/ALEAPP |

Python libraries of iLEAPP/ALEAPP (versions of the Mac and Windows packages; licences declared by the packages, texts in
`site/*.dist-info/`):

| Module | Version | Licence |
|---|---|---|
| astc_decomp_faster | 1.1.5 | zlib/libpng License |
| bcrypt | 5.0.0 | Apache Software License |
| beautifulsoup4 | 4.15.0, 4.8.2 | MIT License |
| bencoding | 0.2.6 | MIT |
| biplist | 1.0.3 | BSD License |
| branca | 0.8.2 | MIT License |
| brotli | 1.2.1 | MIT |
| bs4 | 0.0.2 | MIT License |
| ccl_chromium_reader | 0.3.18 | MIT License |
| ccl_mozilla_reader | 0.0.12 | MIT License |
| ccl_simplesnappy | 0.4 | MIT License |
| certifi | 2026.11.20 | Mozilla Public License 2.0 (MPL 2.0) |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.3 | MIT |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| dulwich | 1.2.21 | Apache-2.0 OR GPL-2.0-or-later |
| fitdecode | 0.10.0 | MIT License |
| folium | 0.14.0 | MIT License |
| heicreader | 0.1.0 | MIT AND BSD-3-Clause |
| idna | 3.20 | BSD-3-Clause |
| ijson | 3.6.0 | BSD-3-Clause AND ISC |
| Jinja2 | 3.1.6 | BSD License |
| lz4 | 4.3.3 | BSD License |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| mdplistlib | 0.1.3 | MIT License |
| mister_skinnylegs | 0.0.18 | MIT License |
| mmh3 | 5.3.1 | MIT License |
| msgpack | 1.2.3 | Apache-2.0 |
| nska_deserialize | 1.5.1 | MIT License |
| numpy | 1.26.4 | BSD License |
| numpy | 2.5.5 | BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0 |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pandas | 3.0.6 | BSD License |
| pathlib2 | 2.3.5 | MIT License |
| PGPy | 0.6.0 | BSD License |
| pillow | 13.0.0 | MIT-CMU |
| polyline | 2.0.0 | MIT |
| protobuf | 5.29.6 | 3-Clause BSD License |
| pyahocorasick | 2.3.1 | BSD-3-Clause and Public-Domain |
| pyasn1 | 0.6.5 | BSD-2-Clause |
| pycparser | 3.12 | BSD-3-Clause |
| pycryptodome | 4.6.0 | BSD-2-Clause AND Unlicense AND MIT |
| pyliblzfse | 0.4.1 | MIT |
| python-dateutil | 4.0.0 | BSD-3-Clause |
| pytypedstream | 0.1.0 | GNU Lesser General Public License v3 or later (LGPLv3+) |
| pytz | 2026.6 | MIT License |
| requests | 2.34.2 | Apache Software License |
| simplekml | 1.3.5 | GNU Lesser General Public License v3 or later (LGPLv3+) |
| six | 1.17.0 | MIT License |
| soupsieve | 4.1.3 | MIT |
| sqlcipher3 | 0.6.2 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzdata | 2026.6 | Apache-2.0 |
| urllib3 | 2.8.0 | MIT |
| wheel | 0.48.0 | MIT |
| XlsxWriter | 3.1.1 | BSD License |
| xmltodict | 1.0.4 | MIT |
| zstd | 1.5.7.2 | BSD |

`pytypedstream` and `simplekml` (LGPL-3.0-or-later) are pure Python: the source code is in the distributed files. `bencoding` and `bs4` declare the MIT license in their metadata without including its text. `heicreader` (reads HEIC images, replacing `pillow_heif` from iLEAPP 2026.4.7 and ALEAPP 2026.4.6) contains its own program (`site/heicreader/bin`, an HEVC decoder written in Go, with no GPL or LGPL code): the licenses of its components are in `site/heicreader-0.1.0.dist-info/licenses/`. `dulwich` is used under the Apache-2.0 license.

## Audio transcription (from 2.20)

`strumenti/whisper` folder of the packages: the transcription engine, run as a separate program. **The models are not
included**: they are downloaded only with the analyst's consent (window with source and SHA-256) or an already
downloaded file is chosen, and they stay next to the settings (`modelli_trascrizione/`).

| Component | Version | License | Source |
|---|---|---|---|
| whisper.cpp (`whisper-cli` and ggml libraries) – Mac | 1.9.5, built in-house for Apple Silicon with Metal (recipe in `build/mac/COME_RICOSTRUIRE.txt`) | MIT (`strumenti/whisper/LICENSE`) | https://github.com/ggml-org/whisper.cpp (tag v1.9.5) |
| whisper.cpp – Windows | 1.9.5, official binaries `whisper-bin-x64.zip` (release b5454, same commit d1be6fde) | MIT | as above |
| whisper.cpp – Linux | 1.9.5, official binaries `whisper-bin-ubuntu-x64.tar.gz` (release b5454) | MIT | as above |
| whisper.cpp – 64-bit ARM Linux (from 3.0.5) | 1.9.5, official binaries `whisper-bin-ubuntu-arm64.tar.gz` (release b5454), in `strumenti/whisper_aarch64` of the Linux package | MIT (`strumenti/whisper_aarch64/LICENSE`) | as above |
| Visual C++ libraries (`msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`) – Windows | Microsoft redistributables | Microsoft Visual Studio redistributable license | https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files |
| FFmpeg – Mac (`ffmpeg` only, audio conversion, video thumbnails and MP4 rewriting for video previews) | 9.0.2-36-g6882969ce9, built in-house as a minimal LGPL build (recipe in `build/mac/COME_RICOSTRUIRE.txt`) | LGPL-2.1-or-later (`strumenti/ffmpeg/LICENSE.LGPLv2.1`); exact source attached to the Release: `ffmpeg-n9.0.2-36-g6882969ce9-sorgenti.tar.gz` | https://ffmpeg.org |
| Whisper models (`ggml-base-q5_1.bin`, `ggml-small-q5_1.bin`, `ggml-large-v3-turbo-q5_0.bin`) – not included | `ggerganov/whisper.cpp` repository on Hugging Face, commit 5359861c | MIT (OpenAI Whisper models, whisper.cpp conversion) | https://huggingface.co/ggerganov/whisper.cpp |

## Test data (`RepertIA-collaudo.zip`)

Origin and licenses are also stated in the archive's `LEGGIMI.txt`, with the license texts in `LICENZE/`.

| Data | License | Source |
|---|---|---|
| DFTT (Digital Forensics Tool Testing) images 5, 6, 7, 8, 11 | GPL (as stated by the DFTT project) | https://dftt.sourceforge.net — https://sourceforge.net/projects/dftt/ |
| dfvfs test images (APFS, encrypted APFS, BitLocker To Go) | Apache-2.0 | https://github.com/log2timeline/dfvfs/tree/main/test_data |
| Images built for the test (ext4 in E01, altered E01, FAT USB drive, Mac Data volume) | AGPL-3.0-or-later, like RepertIA | this repository |
| NIST CFReDS «Data Leakage» case, CD-R RM#3 (`nist/`, from 3.0.2, unmodified, SHA-1 published by NIST) | public domain (work of the US government) | https://cfreds-archive.nist.gov/data_leakage_case/ |

Small test files embedded in `src/forense_collaudo.py` (from 3.0.2): the compressed AD1 from the dissect.evidence tests
(Fox-IT, AGPL-3.0-or-later), the RAR 4 and RAR 5 files from the libarchive tests (BSD-2-Clause) and the `StickyNotes.snt` of
the NIST «Data Leakage» PC (public domain).

## Tools used to build the packages (not included)

NSIS (zlib/libpng), python-build-standalone, Homebrew, MinGW-w64, CMake and the Autotools (for the recipe `build/ricette/compila_tsk_be.sh`). The scripts `build/windows/nsis_x.py` and
`build/windows/nsis_patch.py` (AGPL-3.0-or-later) rebuild the installer without NSIS.

## Flight log formats (from 3.0)

The Autel, PX4 ULog, ArduPilot tlog and DataFlash log readers are written in RepertIA: no third-party code is included. For the Autel format the documentation and parser of [autel-logger](https://github.com/MansfieldTX-MattR/autel-logger) (MIT, Copyright (c) 2024 Matt Reid) were used: they are not included in the program, but the record sizes are taken from the parser and the MIT copyright and licence notice is reproduced in `src/forense_droni.py`. autel-logger, pyulog (BSD-3) and pymavlink (LGPL-3) were run only to compare results during testing, outside the packages.
