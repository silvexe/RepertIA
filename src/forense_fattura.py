#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""RepertIA - fatture elettroniche italiane (FatturaPA, XML).

(3.0.7) Legge il file XML (ordinaria FPA12/FPR12 e semplificata FSM10) e ne prepara una resa a blocchi (titoli,
coppie voce-valore, tabelle) da cui si ricavano la pagina per l'anteprima e un PDF. La resa è di RepertIA, non il
foglio di stile dell'Agenzia delle Entrate: l'originale resta il file XML. Gli allegati (base64 dentro il file) si
decodificano come file contenuti.

Non si verifica niente: né lo schema, né i totali, né la firma (per le fatture in .p7m vedi forense_p7m).
I documenti con DOCTYPE o ENTITY non si leggono.
"""
import base64
import binascii
import hashlib
import html as _html
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from forense_lingua import tr, N_

MAX_XML = 200 << 20
AVVERTENZA = N_("Resa grafica di RepertIA dei dati scritti nel file: l'originale è il file XML (scheda Testo). Totali e "
                "dati non sono verificati.")
_RADICE = re.compile(rb"<(?:[A-Za-z_][\w.\-]*:)?FatturaElettronica(?:Semplificata)?[\s>]")

TIPO_DOC = {"TD01": N_("fattura"), "TD02": N_("acconto/anticipo su fattura"), "TD03": N_("acconto/anticipo su parcella"),
            "TD04": N_("nota di credito"), "TD05": N_("nota di debito"), "TD06": N_("parcella"),
            "TD07": N_("fattura semplificata"), "TD08": N_("nota di credito semplificata"),
            "TD09": N_("nota di debito semplificata"), "TD16": N_("integrazione fattura reverse charge interno"),
            "TD17": N_("integrazione/autofattura per acquisto di servizi dall'estero"),
            "TD18": N_("integrazione per acquisto di beni intracomunitari"), "TD19": N_("integrazione/autofattura per acquisto di beni"),
            "TD20": N_("autofattura per regolarizzazione"), "TD24": N_("fattura differita"), "TD25": N_("fattura differita (triangolare)"),
            "TD26": N_("cessione di beni ammortizzabili"), "TD27": N_("fattura per autoconsumo o cessioni gratuite")}
MOD_PAG = {"MP01": N_("contanti"), "MP02": N_("assegno"), "MP03": N_("assegno circolare"), "MP05": N_("bonifico"),
           "MP08": N_("carta di pagamento"), "MP09": N_("RID"), "MP12": N_("RIBA"), "MP13": N_("MAV"),
           "MP16": N_("domiciliazione bancaria"), "MP19": N_("SEPA Direct Debit"), "MP23": N_("PagoPA")}


def is_fattura_head(head):
    """True se nei primi byte c'è l'elemento radice di una fattura elettronica (con o senza prefisso)."""
    return bool(head) and b"FatturaElettronica" in head and _RADICE.search(head) is not None


def _n(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _f(nodo, percorso):
    """Primo discendente lungo «A/B/C» (nomi senza spazio dei nomi), o None."""
    for nome in percorso.split("/"):
        if nodo is None:
            return None
        nodo = next((c for c in nodo if _n(c.tag) == nome), None)
    return nodo


def _t(nodo, percorso):
    x = _f(nodo, percorso)
    return (x.text or "").strip() if x is not None else ""


def _tutti(nodo, nome):
    return [c for c in nodo if _n(c.tag) == nome] if nodo is not None else []


def _soggetto(n):
    """Cedente o cessionario -> dizionario con nome, partita IVA, codice fiscale, indirizzo."""
    if n is None:
        return {}
    a = _f(n, "DatiAnagrafici")
    if a is None:                               # semplificata: IdentificativiFiscali / AltriDatiIdentificativi
        a = n
        iva = "".join((_t(n, "IdFiscaleIVA/IdPaese") or _t(n, "IdentificativiFiscali/IdFiscaleIVA/IdPaese"),
                       _t(n, "IdFiscaleIVA/IdCodice") or _t(n, "IdentificativiFiscali/IdFiscaleIVA/IdCodice")))
        cf = _t(n, "CodiceFiscale") or _t(n, "IdentificativiFiscali/CodiceFiscale")
        ana = _f(n, "AltriDatiIdentificativi") or n
        sede = _f(ana, "Sede")
        nome = _t(ana, "Denominazione") or " ".join(x for x in (_t(ana, "Nome"), _t(ana, "Cognome")) if x)
    else:
        iva = _t(a, "IdFiscaleIVA/IdPaese") + _t(a, "IdFiscaleIVA/IdCodice")
        cf = _t(a, "CodiceFiscale")
        nome = _t(a, "Anagrafica/Denominazione") or " ".join(x for x in (_t(a, "Anagrafica/Nome"), _t(a, "Anagrafica/Cognome")) if x)
        sede = _f(n, "Sede")
    ind = ""
    if sede is not None:
        via = " ".join(x for x in (_t(sede, "Indirizzo"), _t(sede, "NumeroCivico")) if x)
        citta = " ".join(x for x in (_t(sede, "CAP"), _t(sede, "Comune"), f"({_t(sede, 'Provincia')})" if _t(sede, "Provincia") else "",
                                     _t(sede, "Nazione")) if x)
        ind = ", ".join(x for x in (via, citta) if x)
    return {"nome": nome, "iva": iva, "cf": cf, "indirizzo": ind, "regime": _t(a, "RegimeFiscale")}


_RISERVATI = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def _allegato(n, k):
    nome = Path(_t(n, "NomeAttachment").replace("\\", "/")).name.strip().strip(". ")[:150]
    if not nome or nome.split(".")[0].upper() in _RISERVATI:
        nome = f"allegato_{k}" + (("_" + nome) if nome else "")
    out = {"nome": nome, "formato": _t(n, "FormatoAttachment"), "descrizione": _t(n, "DescrizioneAttachment"),
           "compressione": _t(n, "AlgoritmoCompressione"), "dati": None, "size": None, "sha256": None}
    try:
        dati = base64.b64decode(re.sub(r"\s+", "", _t(n, "Attachment")), validate=True)
    except (binascii.Error, ValueError):
        dati = None
    if dati:
        out.update(dati=dati, size=len(dati), sha256=hashlib.sha256(dati).hexdigest())
    return out


def leggi(data):
    """XML di una fattura elettronica -> dizionario; None se non lo è o non si legge."""
    if not data or len(data) > MAX_XML or not is_fattura_head(data[:65536]):
        return None
    alto = data[:65536].upper()
    if b"<!DOCTYPE" in alto or b"<!ENTITY" in data.upper():
        return None
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    if not _n(root.tag).startswith("FatturaElettronica"):
        return None
    h = _f(root, "FatturaElettronicaHeader")
    out = {"semplificata": _n(root.tag).endswith("Semplificata"), "versione": root.get("versione") or "",
           "trasmissione": {"trasmittente": _t(h, "DatiTrasmissione/IdTrasmittente/IdPaese") + _t(h, "DatiTrasmissione/IdTrasmittente/IdCodice"),
                            "progressivo": _t(h, "DatiTrasmissione/ProgressivoInvio"),
                            "formato": _t(h, "DatiTrasmissione/FormatoTrasmissione"),
                            "destinatario": _t(h, "DatiTrasmissione/CodiceDestinatario"),
                            "pec": _t(h, "DatiTrasmissione/PECDestinatario")},
           "cedente": _soggetto(_f(h, "CedentePrestatore")), "cessionario": _soggetto(_f(h, "CessionarioCommittente")),
           "documenti": []}
    k = 0
    for b in _tutti(root, "FatturaElettronicaBody"):
        g = _f(b, "DatiGenerali/DatiGeneraliDocumento")
        doc = {"tipo": _t(g, "TipoDocumento"), "divisa": _t(g, "Divisa"), "data": _t(g, "Data"), "numero": _t(g, "Numero"),
               "totale": _t(g, "ImportoTotaleDocumento"), "causale": [(c.text or "").strip() for c in _tutti(g, "Causale")],
               "linee": [], "riepilogo": [], "pagamenti": [], "allegati": []}
        bs = _f(b, "DatiBeniServizi")
        for ln in _tutti(bs, "DettaglioLinee"):
            doc["linee"].append({"n": _t(ln, "NumeroLinea"), "descrizione": _t(ln, "Descrizione"), "quantita": _t(ln, "Quantita"),
                                 "um": _t(ln, "UnitaMisura"), "prezzo": _t(ln, "PrezzoUnitario"), "totale": _t(ln, "PrezzoTotale"),
                                 "iva": _t(ln, "AliquotaIVA"), "natura": _t(ln, "Natura")})
        if out["semplificata"]:                 # righe con Descrizione, Importo e DatiIVA
            for n, ln in enumerate(_tutti(b, "DatiBeniServizi"), 1):
                doc["linee"].append({"n": str(n), "descrizione": _t(ln, "Descrizione"), "quantita": "", "um": "", "prezzo": "",
                                     "totale": _t(ln, "Importo"), "iva": _t(ln, "DatiIVA/Aliquota") or _t(ln, "DatiIVA/Imposta"),
                                     "natura": _t(ln, "Natura")})
        for r in _tutti(bs, "DatiRiepilogo"):
            doc["riepilogo"].append({"iva": _t(r, "AliquotaIVA"), "natura": _t(r, "Natura"), "imponibile": _t(r, "ImponibileImporto"),
                                     "imposta": _t(r, "Imposta"), "esigibilita": _t(r, "EsigibilitaIVA"),
                                     "norma": _t(r, "RiferimentoNormativo")})
        for p in _tutti(b, "DatiPagamento"):
            for d in _tutti(p, "DettaglioPagamento"):
                doc["pagamenti"].append({"modalita": _t(d, "ModalitaPagamento"), "scadenza": _t(d, "DataScadenzaPagamento"),
                                         "importo": _t(d, "ImportoPagamento"), "istituto": _t(d, "IstitutoFinanziario"),
                                         "iban": _t(d, "IBAN"), "beneficiario": _t(d, "Beneficiario")})
        for a in _tutti(b, "Allegati"):
            k += 1
            doc["allegati"].append(_allegato(a, k))
        out["documenti"].append(doc)
    return out


def allegati(fatt):
    return [a for d in fatt["documenti"] for a in d["allegati"]]


def _cod(tab, c):
    return f"{c} ({tr(tab[c])})" if c in tab else c


def titolo(fatt):
    d = fatt["documenti"][0] if fatt["documenti"] else {}
    return tr("Fattura elettronica n. {n} del {d}").format(n=d.get("numero") or "?", d=d.get("data") or "?")


def blocchi(fatt):
    """Resa neutra: lista di ("h", testo) | ("kv", [(voce, valore)]) | ("tab", [intestazione, riga, …]) | ("p", testo)."""
    out = [("h", titolo(fatt) + (tr(" (semplificata)") if fatt["semplificata"] else ""))]

    def sogg(tit, s):
        out.append(("h2", tit))
        out.append(("kv", [(k, v) for k, v in ((tr("Denominazione"), s.get("nome")), (tr("Partita IVA"), s.get("iva")),
                                              (tr("Codice fiscale"), s.get("cf")), (tr("Sede"), s.get("indirizzo")),
                                              (tr("Regime fiscale"), s.get("regime"))) if v]))
    sogg(tr("Cedente / prestatore"), fatt["cedente"])
    sogg(tr("Cessionario / committente"), fatt["cessionario"])
    t = fatt["trasmissione"]
    kv = [(k, v) for k, v in ((tr("Trasmittente"), t["trasmittente"]), (tr("Progressivo di invio"), t["progressivo"]),
                              (tr("Formato"), " ".join(x for x in (t["formato"], fatt["versione"]) if x and x != t["formato"]) or t["formato"]),
                              (tr("Codice destinatario"), t["destinatario"]), (tr("PEC destinatario"), t["pec"])) if v]
    if kv:
        out += [("h2", tr("Trasmissione")), ("kv", kv)]
    for i, d in enumerate(fatt["documenti"], 1):
        out.append(("h2", tr("Documento") + (f" {i}" if len(fatt["documenti"]) > 1 else "")))
        out.append(("kv", [(k, v) for k, v in ((tr("Tipo"), _cod(TIPO_DOC, d["tipo"])), (tr("Numero"), d["numero"]),
                                              (tr("Data"), d["data"]), (tr("Divisa"), d["divisa"]),
                                              (tr("Importo totale"), d["totale"]), (tr("Causale"), " ".join(d["causale"]))) if v]))
        if d["linee"]:
            out.append(("tab", [[tr("N."), tr("Descrizione"), tr("Quantità"), tr("U.M."), tr("Prezzo unitario"), tr("Totale"), tr("IVA %")]]
                        + [[x["n"], x["descrizione"], x["quantita"], x["um"], x["prezzo"], x["totale"],
                            x["iva"] + (f" {x['natura']}" if x["natura"] else "")] for x in d["linee"]]))
        if d["riepilogo"]:
            out.append(("h3", tr("Riepilogo IVA")))
            out.append(("tab", [[tr("IVA %"), tr("Natura"), tr("Imponibile"), tr("Imposta"), tr("Esigibilità"), tr("Riferimento normativo")]]
                        + [[x["iva"], x["natura"], x["imponibile"], x["imposta"], x["esigibilita"], x["norma"]] for x in d["riepilogo"]]))
        if d["pagamenti"]:
            out.append(("h3", tr("Pagamento")))
            out.append(("tab", [[tr("Modalità"), tr("Scadenza"), tr("Importo"), tr("Istituto"), "IBAN", tr("Beneficiario")]]
                        + [[_cod(MOD_PAG, x["modalita"]), x["scadenza"], x["importo"], x["istituto"], x["iban"], x["beneficiario"]]
                           for x in d["pagamenti"]]))
        if d["allegati"]:
            out.append(("h3", tr("Allegati")))
            out.append(("tab", [[tr("Nome"), tr("Formato"), tr("Descrizione"), tr("Byte"), "SHA-256"]]
                        + [[a["nome"], a["formato"], a["descrizione"],
                            str(a["size"]) if a["size"] is not None else tr("non decodificato"), a["sha256"] or ""] for a in d["allegati"]]))
    out.append(("p", tr(AVVERTENZA)))
    return out


def testo(fatt):
    """La stessa resa in testo semplice (per l'agente e per la ricerca)."""
    out = []
    for b in blocchi(fatt):
        if b[0] in ("h", "h2", "h3"):
            out += ["", b[1].upper() if b[0] == "h" else b[1], "-" * min(60, len(b[1]))]
        elif b[0] == "kv":
            out += [f"{k}: {v}" for k, v in b[1]]
        elif b[0] == "tab":
            out += [" | ".join(str(c) for c in r) for r in b[1]]
        else:
            out += ["", b[1]]
    return "\n".join(out).strip()


_CSS = ("body{font:13px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1c1c1e;margin:14px}"
        "h1{font-size:18px;margin:0 0 10px}h2{font-size:14px;margin:16px 0 6px;border-bottom:1px solid #ccc;padding-bottom:3px}"
        "h3{font-size:13px;margin:12px 0 4px}table{border-collapse:collapse;width:100%;margin:4px 0 8px}"
        "th,td{border:1px solid #c8c8cc;padding:4px 7px;text-align:left;vertical-align:top;word-break:break-word}"
        "th{background:#eeeef0}table.kv th{width:190px;font-weight:600}p.nota{color:#666;font-size:12px;margin-top:16px}"
        "td.n{text-align:right;white-space:nowrap}")
_CSP = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">")


def pagina(fatt):
    """Pagina HTML autonoma (nessuno script, nessuna risorsa esterna) per l'anteprima."""
    e = _html.escape
    corpo = []
    for b in blocchi(fatt):
        if b[0] in ("h", "h2", "h3"):
            tag = {"h": "h1", "h2": "h2", "h3": "h3"}[b[0]]
            corpo.append(f"<{tag}>{e(b[1])}</{tag}>")
        elif b[0] == "kv":
            corpo.append("<table class=\"kv\">" + "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in b[1]) + "</table>")
        elif b[0] == "tab":
            corpo.append("<table><tr>" + "".join(f"<th>{e(c)}</th>" for c in b[1][0]) + "</tr>"
                         + "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in b[1][1:]) + "</table>")
        else:
            corpo.append(f"<p class=\"nota\">{e(b[1])}</p>")
    return f"<!doctype html><html><head><meta charset=\"utf-8\">{_CSP}<style>{_CSS}</style></head><body>{''.join(corpo)}</body></html>"


def pdf(fatt, origine=""):
    """PDF della resa (stesso generatore dei report). `origine`: riga sul file da cui viene, scritta in fondo."""
    import forense_gui  # noqa: F401  (prima di forense_gui_report: importazione circolare)
    import forense_gui_report as gr

    def pulito(s):
        return str(s).replace("`", "'").replace("**", "* *")
    d = gr.PdfDoc(titolo(fatt))
    for b in blocchi(fatt):
        if b[0] in ("h", "h2", "h3"):
            sz = {"h": 16, "h2": 12, "h3": 10.5}[b[0]]
            d.need(sz * 3)
            d.para([(b[1], "b")], size=sz, before=sz * 0.6, after=sz * 0.35)
        elif b[0] == "kv":
            for k, v in b[1]:
                d.para([(k + ": ", "b"), (str(v), "")], size=9.5, after=1)
            d.y -= 4
        elif b[0] == "tab":
            d.table([[pulito(c) for c in r] for r in b[1]])
        else:
            d.para([(b[1], "")], size=8, before=8)
    if origine:
        d.para([(origine, "")], size=8)
    return d.render()
