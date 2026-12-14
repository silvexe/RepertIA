#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""(3.0.8) Esportazione di una conversazione con il modello IA come documento: HTML, PDF e Word.

La conversazione salvata nel caso (conversazioni/<id>.json) diventa un documento snello da allegare a una relazione:
le domande dell'analista e le risposte del modello, con i dati del caso, il modello usato, le date e l'avvertenza che
le risposte sono testo generato da un modello di IA, da verificare. Gli strumenti chiamati dall'agente e i loro esiti
non si riportano: restano per intero nel file della conversazione e nel registro del caso. Non entra nel report del
caso: è un documento a sé, scritto in export/conversazione_<id>/ con l'impronta SHA-256 di ogni file nel registro.

Il testo si compone in Markdown (lo stesso sottoinsieme del report: titoli, paragrafi, elenchi, tabelle, **grassetto**
e `codice`) e da lì si ottengono il PDF e il Word con le funzioni del report, e l'HTML con conv_html: una pagina sola,
senza risorse esterne. Nessun programma esterno."""
import hashlib
import html
import json
import re
from pathlib import Path

import forense_agent as fa
from forense_lingua import tr, lingua

FORMATI = ("html", "pdf", "docx")
# i segni con cui i modelli disegnano gli alberi di cartelle non ci sono nei caratteri del PDF: si scrivono in ASCII
_ALBERO = str.maketrans({"├": "+", "└": "+", "┌": "+", "┐": "+", "┘": "+", "┤": "+", "┬": "+", "┴": "+", "┼": "+", "│": "|", "─": "-"})


def _utc(iso):
    """Data ISO del caso -> «AAAA-MM-GG hh:mm:ss UTC» (se non si legge resta com'è)."""
    m = re.match(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", str(iso or ""))
    return f"{m.group(1)} {m.group(2)} UTC" if m else str(iso or "?")


def _codice(testo):
    """Testo letterale (blocchi di codice delle risposte): una riga per paragrafo, ognuna come `codice`, con i
    rientri conservati."""
    out = []
    for riga in str(testo).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        riga = riga.rstrip().replace("`", "'").expandtabs(4).translate(_ALBERO)
        n = len(riga) - len(riga.lstrip(" "))
        out += ["`" + " " * n + riga[n:] + "`" if riga.strip() else "` `", ""]
    return out


def _risposta(md, giu=2):
    """Markdown scritto dal modello, portato al sottoinsieme che gli esportatori capiscono: i titoli scendono di due
    livelli (restano sotto la domanda), i blocchi di codice diventano righe di `codice`, gli elenchi numerati voci
    di elenco con il loro numero."""
    out, blocco = [], None
    for riga in str(md or "").replace("\r\n", "\n").split("\n"):
        if riga.strip().startswith("```"):
            if blocco is None:
                blocco = []
            else:
                out += [""] + _codice("\n".join(blocco))
                blocco = None
            continue
        if blocco is not None:
            blocco.append(riga)
            continue
        m = re.match(r"(#{1,6})\s+(.*)", riga.strip())
        if m:
            out += ["", "#" * min(len(m.group(1)) + giu, 6) + " " + m.group(2), ""]
            continue
        m = re.match(r"(\s*)(\d+)[.)]\s+(.*)", riga)
        if m:
            out.append(f"{m.group(1)}- {m.group(2)}. {m.group(3)}")
            continue
        out.append(riga)
    if blocco is not None:                      # blocco di codice non chiuso
        out += [""] + _codice("\n".join(blocco))
    return out


def conv_md(case, d):
    """Il documento della conversazione `d` (contenuto di conversazioni/<id>.json), in Markdown: solo le domande
    dell'analista e le risposte del modello. Strumenti chiamati, loro esiti e riepilogo calcolato non si riportano:
    restano per intero nel file della conversazione e nel registro del caso."""
    eventi = d.get("events") or []
    modelli = sorted({e.get("model") for e in eventi if e.get("kind") == "answer" and e.get("model")})
    info = case.meta.get("info_caso") or {}
    righe = ["# " + tr("Conversazione con il modello IA – {name}").format(name=case.root.name), ""]
    righe += ["- " + tr("**Caso:** {v}").format(v=info.get("nome") or case.root.name),
              *(["- " + tr("**Operatore:** {v}").format(v=info["operatore"])] if info.get("operatore") else []),
              *(["- " + tr("**Reperto:** {v}").format(v=info["reperto"])] if info.get("reperto") else []),
              "- " + tr("**Iniziata:** {a} · **ultima attività:** {b} · **domande:** {n}").format(
                  a=_utc(d.get("created")), b=_utc(d.get("updated")), n=d.get("questions", 0)),
              "- " + tr("**Modello IA:** {v}").format(v=", ".join(modelli) or tr("non registrato")),
              "- " + tr("**Avvertenza:** le risposte sono testo generato da un modello di IA e vanno verificate sui dati del caso. "
                        "I passaggi dell'agente (strumenti chiamati e loro esiti) non sono riportati qui: restano per intero nel "
                        "file `conversazioni/{id}.json` e nel registro del caso.").format(id=d.get("id") or "?"), ""]
    # (3.0.8) una domanda rimasta senza risposta (elaborazione interrotta, programma chiuso) lo dice
    senza = [tr("Nessuna risposta registrata: l'elaborazione è stata interrotta o non si è conclusa."), ""]
    n, aperta = 0, False
    for e in eventi:
        k, dato = e.get("kind"), e.get("data")
        if k == "user":
            if aperta:
                righe += senza
            aperta = True
            n += 1
            righe += ["## " + tr("Domanda {n}").format(n=n), ""]
            righe += [x for r in str(dato).split("\n") for x in (r.strip(), "")]
        elif k == "answer":
            aperta = False
            righe += ["### " + (tr("Risposta del modello ({m})").format(m=e["model"]) if e.get("model") else tr("Risposta del modello")), ""]
            righe += _risposta(dato) + [""]
        elif k == "error":
            aperta = False
            righe += [tr("**Errore:** {e}").format(e=str(dato)), ""]
    if aperta:
        righe += senza
    righe += ["", tr("Esportata il {t} con {app} {ver}.").format(t=_utc(fa.now()), app=fa.APP_NAME, ver=fa.APP_VERSION)]
    return "\n".join(righe).rstrip() + "\n"


def _runs_html(testo):
    import forense_gui_report as gr
    return "".join("<b>%s</b>" % html.escape(t) if s == "b" else "<code>%s</code>" % html.escape(t) if s == "c" else html.escape(t)
                   for t, s in gr.md_runs(testo))


def conv_html(md, titolo):
    """Pagina HTML unica (stile incluso, nessuna risorsa esterna) dallo stesso Markdown del PDF e del Word."""
    import forense_gui_report as gr
    corpo, elenco = [], False
    for b in gr.md_blocks(md):
        if b[0] == "li":
            if not elenco:
                corpo.append("<ul>")
                elenco = True
            corpo.append('<li style="margin-left:%dem">%s</li>' % (b[1] * 1.4, _runs_html(b[2])))
            continue
        if elenco:
            corpo.append("</ul>")
            elenco = False
        if b[0] == "h":
            corpo.append("<h%d>%s</h%d>" % (min(b[1], 6), _runs_html(b[2]), min(b[1], 6)))
        elif b[0] == "p":
            solo_codice = b[1].startswith("`") and b[1].endswith("`") and b[1].count("`") == 2
            corpo.append('<p class="c">%s</p>' % _runs_html(b[1]) if solo_codice else "<p>%s</p>" % _runs_html(b[1]))
        elif b[0] == "table":
            righe = ["<tr>%s</tr>" % "".join(("<th>%s</th>" if i == 0 else "<td>%s</td>") % _runs_html(c) for c in r)
                     for i, r in enumerate(b[1])]
            corpo.append("<table>%s</table>" % "".join(righe))
    if elenco:
        corpo.append("</ul>")
    stile = ("body{font:15px/1.5 -apple-system,'Segoe UI',Helvetica,Arial,sans-serif;color:#1c1c1c;max-width:900px;margin:32px auto;"
             "padding:0 20px}h1{font-size:24px;border-bottom:2px solid #888;padding-bottom:6px}h2{font-size:19px;margin-top:30px;"
             "border-bottom:1px solid #bbb;padding-bottom:4px}h3{font-size:16px;margin-top:22px}h4,h5,h6{font-size:15px;margin-top:16px}"
             "code{font:13px/1.4 Consolas,Menlo,monospace;background:#f1f1f1;border-radius:3px;padding:1px 3px}"
             "p.c{margin:0;white-space:pre-wrap;word-break:break-word}p.c code{display:block;border-radius:0;padding:1px 8px}"
             "ul{padding-left:20px}table{border-collapse:collapse;margin:10px 0}th,td{border:1px solid #999;padding:4px 8px;"
             "text-align:left;vertical-align:top}th{background:#eee}footer{margin-top:36px;border-top:1px solid #bbb;padding-top:8px;"
             "font-size:12px;color:#555}@media print{body{margin:0;max-width:none}h2{break-after:avoid}}")
    piede = tr("Contiene testo generato da un modello di IA: da verificare.")
    return ('<!DOCTYPE html>\n<html lang="%s"><head><meta charset="utf-8"><title>%s</title><style>%s</style></head>\n<body>\n%s\n'
            '<footer>%s</footer>\n</body></html>\n') % (lingua(), html.escape(titolo), stile, "\n".join(corpo), html.escape(piede))


def conv_export(case, cid, formati=None):
    """Scrive la conversazione `cid` nei formati chiesti in export/conversazione_<cid>/ e ne annota le impronte nel
    registro del caso. Rende {"cartella", "rel", "file": [{"rel", "sha256", "size"}]}."""
    import forense_gui_report as gr
    formati = [f for f in (formati or FORMATI) if f in FORMATI]
    if not formati:
        raise ValueError(tr("Formato non previsto."))
    nome = Path(str(cid)).name
    p = case.root / "conversazioni" / f"{nome}.json"
    if not p.is_file():
        raise ValueError(tr("Conversazione non trovata."))
    d = json.loads(p.read_text(encoding="utf-8"))
    md = conv_md(case, d)
    titolo = tr("Conversazione con il modello IA – {name}").format(name=case.root.name)
    out = Path(case.export_dir) / f"conversazione_{nome}"
    out.mkdir(parents=True, exist_ok=True)
    fatti = []
    for f in formati:
        dati = (conv_html(md, titolo).encode("utf-8") if f == "html" else
                gr.report_pdf(md, titolo, True) if f == "pdf" else gr.report_docx(md, titolo, True))
        dest = out / f"conversazione_{nome}.{f}"
        if dest.exists():
            dest.chmod(0o644)
        dest.write_bytes(dati)
        fatti.append({"rel": dest.relative_to(case.root).as_posix(), "sha256": hashlib.sha256(dati).hexdigest(), "size": len(dati)})
    case.log("conversazione_esportata", {"id": nome, "origine_sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                                         "file": fatti})
    return {"cartella": str(out), "rel": out.relative_to(case.root).as_posix(), "file": fatti}
