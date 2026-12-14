#!/bin/bash
# (3.0.8, passo B) The Sleuth Kit con libewf, libvhdi e libvmdk dentro, e bulk_extractor, compilati dai sorgenti per i
# pacchetti Mac e Linux: programmi che non chiedono librerie fuori da quelle del sistema operativo.
#   Mac:   solo le librerie di macOS (/usr/lib, /System); versione minima di macOS in MACOSX_DEPLOYMENT_TARGET (11.0).
#   Linux: collegamento statico (STATICO=1, predefinito su Linux): servono le librerie statiche del sistema (libc,
#          libstdc++, zlib, sqlite, libuuid e, per bulk_extractor, libgcrypt, libgpg-error e termcap/tinfo). A bulk_extractor
#          si aggiunge utenti_da_file.c (accanto a questo script): getpwuid e getpwnam che leggono solo /etc/passwd,
#          perché quelle della glibc statica caricano le librerie NSS del computer e con una glibc diversa il programma si ferma.
# Uso: compila_tsk_be.sh <cartella dei sorgenti> <cartella di lavoro> [tsk] [be]
#   <cartella dei sorgenti>: contiene, anche in sottocartelle, gli archivi
#       sleuthkit-4.15.0.tar.gz  libewf-legacy-20140814.tar.gz  libvhdi-alpha-*.tar.gz  libvmdk-alpha-*.tar.gz
#       bulk_extractor-2.2.0.tar.gz  abseil-cpp-*.tar.gz  re2-*.tar.gz  expat-*.tar.xz
#     (i primi due e bulk_extractor sono nell'allegato «sorgenti-terze-parti» della release)
#   <cartella di lavoro>: va scelta con un percorso neutro (senza nomi di persone): alcuni percorsi restano nei programmi.
#     Dentro nascono src/ (sorgenti estratti), prefisso/ (librerie statiche) e uscita/{sleuthkit,bulk_extractor}.
#   tsk, be: che cosa compilare (senza, tutti e due).
# Strumenti richiesti: compilatore C/C++ (C++17), make, autoconf, automake, libtool, pkg-config, cmake, flex.
# Dall'uscita si prendono sleuthkit/bin (senza gli script in Perl mactime e sorter) e bulk_extractor/bulk_extractor, con le
# cartelle licenze: nei pacchetti vanno in strumenti/sleuthkit e strumenti/bulk_extractor.
set -euo pipefail
# (dentro «( ... ) || ...» bash ignora set -e: i blocchi tra parentesi qui sotto non hanno «||», cosi' un errore ferma tutto)
trap 'echo "FALLITO alla riga $LINENO: vedi i file .log nella cartella di lavoro" >&2' ERR
[ $# -ge 2 ] || { echo "uso: $0 <cartella dei sorgenti> <cartella di lavoro> [tsk] [be]"; exit 2; }
RICETTE=$(cd "$(dirname "$0")" && pwd)
SORG=$(cd "$1" && pwd); mkdir -p "$2"; W=$(cd "$2" && pwd); shift 2
COSA=${*:-tsk be}
SISTEMA=$(uname -s)
P=$W/prefisso; SRC=$W/src; U=$W/uscita
mkdir -p "$P/lib/pkgconfig" "$SRC" "$U"
N=$( (sysctl -n hw.ncpu || nproc) 2>/dev/null | head -1)

# niente librerie prese da Homebrew o da altre cartelle: pkg-config vede solo il prefisso
export PKG_CONFIG_LIBDIR=$P/lib/pkgconfig
unset PKG_CONFIG_PATH CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH || true
MAPPA="-ffile-prefix-map=$W=/compilazione"
export CFLAGS="-O2 $MAPPA" CXXFLAGS="-O2 $MAPPA" CPPFLAGS="-I$P/include" LDFLAGS="-L$P/lib"
CMAKE_EXTRA=()
if [ "$SISTEMA" = Darwin ]; then
  export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-11.0}
  CMAKE_EXTRA=(-DCMAKE_OSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET)
  STATICO=${STATICO:-0}
else
  STATICO=${STATICO:-1}
fi
LD_FINALE=""; [ "$STATICO" = 1 ] && LD_FINALE="-all-static"

archivio() {   # archivio <modello>: il file dei sorgenti che corrisponde, uno solo
  local f; f=$(find "$SORG" -type f -name "$1" | sort | tail -1)
  [ -n "$f" ] || { echo "manca $1 in $SORG" >&2; exit 1; }
  echo "$f"
}
estrai() {     # estrai <modello>: estrae da capo in $SRC e scrive il nome della cartella
  local f d; f=$(archivio "$1"); d=$(tar -tf "$f" | head -1 | cut -d/ -f1)
  rm -rf "$SRC/$d"; tar -xf "$f" -C "$SRC"; echo "$SRC/$d"
}
fatto() { [ -f "$P/.fatto_$1" ]; }
segna() { touch "$P/.fatto_$1"; }

libyal() {     # libewf, libvhdi, libvmdk: solo la libreria statica, senza OpenSSL (usano le loro funzioni di impronta)
  local nome=$1 modello=$2 d
  fatto "$nome" && return 0
  d=$(estrai "$modello"); echo "== $nome da ${d##*/}"
  # le librerie di appoggio (libbfio, libcerror...) sono quelle che l'archivio porta con sé, mai quelle del sistema:
  # su Linux una libbfio installata è di un'altra versione e la compilazione si ferma
  local interne=() l
  for l in "$d"/lib*/; do
    l=${l%/}; l=${l##*/}
    [ "$l" != "$nome" ] && [ -f "$d/$l/Makefile.in" ] && interne+=("--with-$l=no")
  done
  (cd "$d" && ./configure --prefix="$P" --enable-static --disable-shared --disable-nls --without-openssl \
      --without-libintl-prefix --without-libfuse --enable-python=no --without-bzip2 "${interne[@]}" > "$W/$nome.configure.log" 2>&1 \
    && make -j"$N" > "$W/$nome.make.log" 2>&1 && make install > "$W/$nome.install.log" 2>&1)
  segna "$nome"
}

sleuthkit() {
  local d
  libyal libewf "libewf-legacy-*.tar.gz"
  libyal libvhdi "libvhdi-*.tar.gz"
  libyal libvmdk "libvmdk-*.tar.gz"
  d=$(estrai "sleuthkit-*.tar.gz"); echo "== Sleuth Kit da ${d##*/}"
  (set -e; cd "$d"
   [ -f configure ] || ./bootstrap > "$W/tsk.bootstrap.log" 2>&1
   ./configure --prefix="$U/sleuthkit" --enable-static --disable-shared --disable-java --disable-cppunit \
       --without-afflib --without-libbfio --without-libvslvm \
       --with-libewf="$P" --with-libvhdi="$P" --with-libvmdk="$P" > "$W/tsk.configure.log" 2>&1
   grep -E "libewf|libvhdi|libvmdk|afflib|zlib|sqlite" "$W/tsk.configure.log" | grep -iE "support|which" || true
   make -j"$N" LDFLAGS="$LDFLAGS $LD_FINALE" > "$W/tsk.make.log" 2>&1
   make install > "$W/tsk.install.log" 2>&1)
  mkdir -p "$U/sleuthkit/licenze"
  cp "$d"/licenses/* "$U/sleuthkit/licenze/" 2>/dev/null || true
  for l in libewf libvhdi libvmdk; do
    for f in "$SRC"/$l-*/COPYING "$SRC"/$l-*/COPYING.LESSER; do [ -f "$f" ] && cp "$f" "$U/sleuthkit/licenze/$l-${f##*/}.txt"; done
  done
}

bulk() {
  local d
  if ! fatto abseil; then
    d=$(estrai "abseil-cpp-*.tar.gz"); echo "== abseil da ${d##*/}"
    cmake -S "$d" -B "$d/_b" -DCMAKE_INSTALL_PREFIX="$P" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_CXX_STANDARD=17 \
        -DABSL_PROPAGATE_CXX_STD=ON -DABSL_BUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib "${CMAKE_EXTRA[@]}" > "$W/abseil.cmake.log" 2>&1
    cmake --build "$d/_b" -j"$N" > "$W/abseil.make.log" 2>&1; cmake --install "$d/_b" > "$W/abseil.install.log" 2>&1
    segna abseil
  fi
  if ! fatto re2; then
    d=$(estrai "re2-*.tar.gz"); echo "== re2 da ${d##*/}"
    cmake -S "$d" -B "$d/_b" -DCMAKE_INSTALL_PREFIX="$P" -DCMAKE_PREFIX_PATH="$P" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_CXX_STANDARD=17 -DRE2_BUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib "${CMAKE_EXTRA[@]}" > "$W/re2.cmake.log" 2>&1
    cmake --build "$d/_b" -j"$N" > "$W/re2.make.log" 2>&1; cmake --install "$d/_b" > "$W/re2.install.log" 2>&1
    segna re2
  fi
  if ! fatto expat; then
    d=$(estrai "expat-*.tar.*"); echo "== expat da ${d##*/}"
    (cd "$d" && ./configure --prefix="$P" --enable-static --disable-shared --without-docbook --without-examples --without-tests \
        > "$W/expat.configure.log" 2>&1 && make -j"$N" > "$W/expat.make.log" 2>&1 && make install > "$W/expat.install.log" 2>&1)
    segna expat
  fi
  libyal libewf "libewf-legacy-*.tar.gz"
  d=$(estrai "bulk_extractor-*.tar.gz"); echo "== bulk_extractor da ${d##*/}"
  (set -e; cd "$d"
   # re2 dichiara abseil in re2.pc: le librerie statiche vanno elencate tutte, nell'ordine dato da pkg-config
   RE2_LIBS=$(pkg-config --static --libs re2)
   [ "$SISTEMA" = Darwin ] && RE2_LIBS="$RE2_LIBS -framework CoreFoundation"      # abseil legge il fuso orario del sistema
   ./configure --prefix="$U/bulk_extractor" LIBS="$RE2_LIBS" > "$W/be.configure.log" 2>&1
   AGGIUNTO=""
   if [ "$STATICO" = 1 ]; then          # vedi utenti_da_file.c: si compila da una copia nella cartella di lavoro
     cp "$RICETTE/utenti_da_file.c" "$W/src/utenti_da_file.c"
     ${CC:-cc} $CFLAGS -c "$W/src/utenti_da_file.c" -o "$P/utenti_da_file.o"
     AGGIUNTO="$P/utenti_da_file.o"
   fi
   make -j"$N" LDFLAGS="$LDFLAGS $LD_FINALE $AGGIUNTO" > "$W/be.make.log" 2>&1
   mkdir -p "$U/bulk_extractor/licenze"
   cp src/bulk_extractor "$U/bulk_extractor/bulk_extractor"
   cp LICENSE.md COPYING "$U/bulk_extractor/licenze/"
   cp src/be20_api/LICENSE.md "$U/bulk_extractor/licenze/be20_api-LICENSE.md"
   cp src/be20_api/utfcpp/LICENSE "$U/bulk_extractor/licenze/utfcpp-LICENSE.txt"
   cp src/be20_api/thread-pool/LICENSE.md "$U/bulk_extractor/licenze/thread-pool-LICENSE.md"
   cp src/be20_api/dfxml_cpp/LICENSE.md "$U/bulk_extractor/licenze/dfxml_cpp-LICENSE.md"
   cp src/third_party/spdlog/LICENSE "$U/bulk_extractor/licenze/spdlog-LICENSE.txt"
   cp src/rar/license.txt "$U/bulk_extractor/licenze/unrar-license.txt" 2>/dev/null || true
  )
  cp "$SRC"/abseil-cpp-*/LICENSE "$U/bulk_extractor/licenze/abseil-LICENSE.txt"
  cp "$SRC"/re2-*/LICENSE "$U/bulk_extractor/licenze/re2-LICENSE.txt"
  cp "$SRC"/expat-*/COPYING "$U/bulk_extractor/licenze/expat-COPYING.txt"
  for f in "$SRC"/libewf-*/COPYING "$SRC"/libewf-*/COPYING.LESSER; do cp "$f" "$U/bulk_extractor/licenze/libewf-${f##*/}.txt"; done
}

for c in $COSA; do
  case $c in tsk) sleuthkit ;; be) bulk ;; *) echo "non so che cosa sia «$c» (tsk, be)"; exit 2 ;; esac
done

# programmi senza simboli di debug; elenco delle librerie che chiedono
echo "== uscita in $U"
for f in "$U"/sleuthkit/bin/* "$U"/bulk_extractor/bulk_extractor; do
  [ -f "$f" ] || continue
  if head -c 2 "$f" | grep -q '#!'; then continue; fi          # script (mactime, sorter...): non si toccano
  if [ "$SISTEMA" = Darwin ]; then strip -S -x "$f" 2>/dev/null || true; codesign -s - -f "$f" 2>/dev/null
  else strip --strip-debug "$f"; fi
done
if [ "$SISTEMA" = Darwin ]; then
  otool -L "$U"/sleuthkit/bin/* "$U"/bulk_extractor/bulk_extractor 2>/dev/null | grep -v ":$" | awk '{print $1}' | sort | uniq -c
else
  for f in "$U"/sleuthkit/bin/* "$U"/bulk_extractor/bulk_extractor; do [ -f "$f" ] && { printf "%s: " "${f##*/}"; ( (ldd "$f" 2>&1 || true) | head -1); }; done     # ldd esce con errore se il programma è statico
fi
