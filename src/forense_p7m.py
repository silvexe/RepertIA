#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - file firmati .p7m (CAdES / PKCS#7 SignedData con il documento dentro).

(3.0.7) Legge la busta con la sola libreria standard: documento contenuto, firmatari (dal certificato indicato in
ogni firma), data di firma dichiarata, e confronta l'impronta del documento con quella scritta negli attributi
firmati. NON verifica la firma né il certificato (validità, revoca, catena fino all'ente): nei pacchetti non c'è una
libreria crittografica, e quel controllo va fatto con uno strumento di verifica delle firme. Chi usa questi dati deve
dirlo: `AVVERTENZA`.

Formato: DER o BER (lunghezze indefinite, OCTET STRING spezzate), anche in base64 o PEM.
"""
import base64
import binascii
import datetime as dt
import hashlib
import re
from pathlib import Path

from forense_lingua import tr, N_

AVVERTENZA = N_("Firma e certificato non verificati: RepertIA legge i dati scritti nel file e confronta l'impronta del "
                "documento con quella firmata; validità della firma, del certificato e dell'ente vanno controllate con "
                "uno strumento di verifica delle firme.")

OID_SIGNED = "1.2.840.113549.1.7.2"
OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
DIGEST = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
          "2.16.840.1.101.3.4.2.3": "sha512", "2.16.840.1.101.3.4.2.4": "sha224", "1.2.840.113549.2.5": "md5"}
NOME = {"2.5.4.3": "cn", "2.5.4.4": "cognome", "2.5.4.42": "nome", "2.5.4.5": "codice", "2.5.4.10": "organizzazione",
        "2.5.4.6": "paese", "2.5.4.11": "unita", "2.5.4.97": "codice_org"}
# i primi byte di una busta SignedData: SEQUENCE, poi l'OID 1.2.840.113549.1.7.2
_OID_SIGNED_DER = bytes.fromhex("06092a864886f70d010702")
MAX_P7M = 600 << 20
MAX_PROFONDITA = 64


class Errore(ValueError):
    pass


class Nodo:
    """Un elemento BER/DER: classe (0 universale, 2 contestuale…), costruito sì/no, numero, e dove sta nel buffer."""
    __slots__ = ("b", "cls", "costruito", "num", "inizio", "corpo", "fine", "indef", "_figli")

    def __init__(self, b, cls, costruito, num, inizio, corpo, fine, indef):
        self.b, self.cls, self.costruito, self.num = b, cls, costruito, num
        self.inizio, self.corpo, self.fine, self.indef = inizio, corpo, fine, indef
        self._figli = None

    @property
    def dati(self):
        """Contenuto di un elemento primitivo."""
        return bytes(self.b[self.corpo:self.fine - (2 if self.indef else 0)])

    @property
    def grezzo(self):
        return bytes(self.b[self.inizio:self.fine])

    @property
    def figli(self):
        if self._figli is None:
            self._figli = _figli(self.b, self.corpo, self.fine - (2 if self.indef else 0), 0) if self.costruito else []
        return self._figli

    def tipo(self, num, cls=0):
        return self.cls == cls and self.num == num


def _leggi(b, i, liv):
    """Elemento che comincia in i: Nodo. Con lunghezza indefinita cerca la fine scorrendo i figli."""
    if liv > MAX_PROFONDITA:
        raise Errore("struttura troppo annidata")
    n = len(b)
    if i + 2 > n:
        raise Errore("dati troncati")
    t = b[i]
    cls, costruito, num = t >> 6, bool(t & 0x20), t & 0x1F
    j = i + 1
    if num == 0x1F:
        num = 0
        while True:
            if j >= n:
                raise Errore("dati troncati")
            num = (num << 7) | (b[j] & 0x7F)
            j += 1
            if not b[j - 1] & 0x80:
                break
    if j >= n:
        raise Errore("dati troncati")
    ln = b[j]
    j += 1
    if ln == 0x80:                      # lunghezza indefinita: finisce con 00 00
        if not costruito:
            raise Errore("lunghezza indefinita su un elemento primitivo")
        k = j
        while True:
            if k + 2 > n:
                raise Errore("dati troncati")
            if b[k] == 0 and b[k + 1] == 0:
                return Nodo(b, cls, costruito, num, i, j, k + 2, True)
            k = _leggi(b, k, liv + 1).fine
    if ln & 0x80:
        q = ln & 0x7F
        if q > 8 or j + q > n:
            raise Errore("lunghezza non valida")
        ln = int.from_bytes(b[j:j + q], "big")
        j += q
    if j + ln > n:
        raise Errore("dati troncati")
    return Nodo(b, cls, costruito, num, i, j, j + ln, False)


def _figli(b, i, fine, liv):
    out = []
    while i < fine:
        x = _leggi(b, i, liv + 1)
        out.append(x)
        i = x.fine
    return out


def _oid(n):
    if n.fine - n.corpo > 64:           # un OID vero sta in pochi byte: uno smisurato costerebbe minuti di calcolo
        return ""
    d = n.dati
    if not d:
        return ""
    parti, v = [], 0
    for k, c in enumerate(d):
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            if not parti:
                parti += [min(v // 40, 2), v - 40 * min(v // 40, 2)]
            else:
                parti.append(v)
            v = 0
    return ".".join(str(x) for x in parti)


def _stringa(n):
    d = n.dati
    if n.num == 30:                      # BMPString
        return d.decode("utf-16-be", "replace")
    if n.num == 28:                      # UniversalString
        return d.decode("utf-32-be", "replace")
    try:
        return d.decode("utf-8")
    except UnicodeDecodeError:
        return d.decode("latin-1")


def _ora(n):
    """UTCTime o GeneralizedTime -> 'YYYY-MM-DDTHH:MM:SSZ' (UTC), None se non si legge."""
    s = n.dati.decode("ascii", "replace").strip()
    m = re.fullmatch(r"(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,]\d+)?(Z|[+-]\d{4})?", s)
    if not m or (n.num == 23) != (len(m.group(1)) == 2):
        return None
    a = int(m.group(1))
    if n.num == 23:
        a += 2000 if a < 50 else 1900
    try:
        t = dt.datetime(a, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
    except ValueError:
        return None
    z = m.group(7)
    if z and z != "Z":
        d = dt.timedelta(hours=int(z[1:3]), minutes=int(z[3:5]))
        t = t - d if z[0] == "+" else t + d
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _nome(n):
    """Name X.501 -> dizionario con le voci conosciute (cn, cognome, nome, codice, organizzazione, paese…)."""
    out = {}
    for rdn in n.figli:
        for av in rdn.figli:
            f = av.figli
            if len(f) >= 2 and f[0].tipo(6):
                k = NOME.get(_oid(f[0]))
                if k and k not in out:
                    out[k] = _stringa(f[1]).strip()
    return out


def _ottetti(n, liv=0):
    """Contenuto di una OCTET STRING, anche spezzata in più pezzi (BER costruito)."""
    if not n.costruito:
        return n.dati
    if liv > 16:
        raise Errore("OCTET STRING troppo annidata")
    return b"".join(_ottetti(x, liv + 1) for x in n.figli)


def _certificati(nodo):
    """[0] certificates -> lista di {seriale, emittente (grezzo), soggetto, ente, dal, al}."""
    out = []
    for c in nodo.figli:
        try:
            if not c.tipo(16):
                continue
            tbs = c.figli[0].figli
            k = 1 if tbs and tbs[0].cls == 2 and tbs[0].num == 0 else 0
            seriale, _alg, emitt, valid, sogg = tbs[k], tbs[k + 1], tbs[k + 2], tbs[k + 3], tbs[k + 4]
            v = valid.figli
            out.append({"seriale": seriale.dati, "emittente": emitt.grezzo, "soggetto": _nome(sogg),
                        "ente": _nome(emitt), "dal": _ora(v[0]) if v else None, "al": _ora(v[1]) if len(v) > 1 else None})
        except (IndexError, Errore):
            continue
    return out


def _firma(si, certs, contenuto):
    f = si.figli
    sid, alg = f[1], f[2]
    out = {"firmatario": "", "cognome": "", "nome": "", "codice": "", "organizzazione": "", "paese": "", "ente": "",
           "data_firma": None, "algoritmo": DIGEST.get(_oid(alg.figli[0]) if alg.figli else "", ""),
           "impronta_ok": None, "cert_dal": None, "cert_al": None, "cert_seriale": ""}
    cert = None
    if sid.tipo(16) and len(sid.figli) >= 2:
        emitt, ser = sid.figli[0].grezzo, sid.figli[1].dati
        out["cert_seriale"] = ser.hex()
        cert = next((c for c in certs if c["seriale"] == ser and c["emittente"] == emitt), None) or \
            next((c for c in certs if c["seriale"] == ser), None)
        if cert is None:
            out["ente"] = (_nome(sid.figli[0]).get("cn") or _nome(sid.figli[0]).get("organizzazione") or "")
    if cert:
        s = cert["soggetto"]
        out.update(firmatario=s.get("cn") or " ".join(x for x in (s.get("nome"), s.get("cognome")) if x),
                   cognome=s.get("cognome", ""), nome=s.get("nome", ""), codice=s.get("codice", ""),
                   organizzazione=s.get("organizzazione", ""), paese=s.get("paese", ""),
                   ente=cert["ente"].get("cn") or cert["ente"].get("organizzazione") or "",
                   cert_dal=cert["dal"], cert_al=cert["al"])
    attr = next((x for x in f[3:] if x.cls == 2 and x.num == 0), None)       # [0] signedAttrs
    if attr is not None:
        for a in attr.figli:
            p = a.figli
            if len(p) < 2 or not p[0].tipo(6) or not p[1].figli:
                continue
            o, v = _oid(p[0]), p[1].figli[0]
            if o == OID_SIGNING_TIME:
                out["data_firma"] = _ora(v)
            elif o == OID_MESSAGE_DIGEST and out["algoritmo"] and contenuto is not None:
                out["impronta_ok"] = hashlib.new(out["algoritmo"], contenuto).digest() == _ottetti(v)
    return out


def _binario(data):
    """La busta in binario: (bytes, in_base64). Accetta DER/BER, base64 e PEM."""
    if data[:1] == b"0":
        return data, False
    testo = data[:200].lstrip()
    if testo.startswith(b"-----BEGIN") or re.match(rb"[A-Za-z0-9+/=\r\n]{60}", testo):
        corpo = re.sub(rb"-----[A-Z0-9 ]+-----", b"", data)
        try:
            bin_ = base64.b64decode(re.sub(rb"\s+", b"", corpo), validate=True)
        except (binascii.Error, ValueError):
            return None, False
        return (bin_, True) if bin_[:1] == b"0" else (None, False)
    return None, False


def is_p7m_name(name):
    return str(name).lower().endswith(".p7m")


def is_p7m_head(head):
    """True se i primi byte sono una busta SignedData in binario (per i .p7m con un altro nome)."""
    return head[:1] == b"0" and _OID_SIGNED_DER in head[:24]


def nome_contenuto(name):
    """Nome del documento dentro «documento.pdf.p7m»: senza l'ultimo «.p7m»; «contenuto» se non resta niente."""
    n = Path(str(name)).name
    if n.lower().endswith(".p7m"):
        n = n[:-4]
    return n.strip(" .") or "contenuto"


def leggi(data):
    """Busta .p7m -> {"contenuto": bytes | None, "firme": [...], "base64": bool, "tipo": OID del contenuto}.
    None se non è una busta SignedData leggibile. contenuto None = firma senza documento dentro (firma separata)."""
    if not data or len(data) > MAX_P7M:
        return None
    bin_, b64 = _binario(data)
    if bin_ is None:
        return None
    b = memoryview(bin_)
    try:
        ci = _leggi(b, 0, 0)
        f = ci.figli
        if not ci.tipo(16) or len(f) < 2 or not f[0].tipo(6) or _oid(f[0]) != OID_SIGNED or not f[1].figli:
            return None
        sd = f[1].figli[0].figli                # SignedData
        if len(sd) < 4:
            return None
        eci = sd[2].figli
        tipo = _oid(eci[0]) if eci and eci[0].tipo(6) else ""
        contenuto = None
        if len(eci) > 1 and eci[1].cls == 2 and eci[1].num == 0 and eci[1].figli:
            contenuto = _ottetti(eci[1].figli[0])
        certs = []
        firme = []
        for x in sd[3:]:
            if x.cls == 2 and x.num == 0:
                certs = _certificati(x)
            elif x.tipo(17):                       # SET OF SignerInfo (l'ultimo SET)
                firme = [_firma(si, certs, contenuto) for si in x.figli if si.tipo(16) and len(si.figli) >= 5]
        return {"contenuto": contenuto, "firme": firme, "base64": b64, "tipo": tipo}
    except (Errore, IndexError, ValueError):
        return None


def riassunto(firme):
    """Una riga per l'elenco: «firmato da Anna Verdi il 2024-01-02T10:00:00Z (UTC)»; più firme separate da «; »."""
    out = []
    for f in firme:
        chi = f.get("firmatario") or tr("firmatario non indicato")
        quando = tr(" il {d} (UTC, ora dichiarata dal firmatario)").format(d=f["data_firma"]) if f.get("data_firma") else ""
        out.append(tr("firmato da {chi}{quando}").format(chi=chi, quando=quando))
    return "; ".join(out) or tr("nessuna firma leggibile")
