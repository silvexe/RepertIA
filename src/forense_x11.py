#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 silvexe
"""(3.0.8) Linux con X11: porta davanti alle altre la finestra di scelta di un file o di una cartella (zenity).

Avviata dal browser, la finestra di scelta non riceve il primo piano: il gestore delle finestre (provato: Marco, MATE)
la lascia dietro al browser e ne mostra solo la voce nella barra. Qui si aspetta che la finestra compaia e si chiede al
gestore di attivarla (_NET_ACTIVE_WINDOW, come farebbe la barra delle finestre). La finestra si riconosce dal processo
oppure dal titolo: con zenity 4 la apre il servizio del sistema (xdg-desktop-portal), non il processo di zenity.

Si lancia come programma a parte:  python forense_x11.py <pid di zenity> <titolo della finestra> [secondi di attesa]
È un processo separato di proposito: la libreria X11, se trova un errore, chiude il processo che la usa; così non può
chiudere RepertIA. Usa solo la libreria X11 del sistema (ctypes): niente programmi da installare. Con Wayland, senza
DISPLAY o senza libX11 esce senza fare nulla. Non scrive nulla."""
import ctypes
import ctypes.util
import os
import sys
import time


def davanti(pid, titolo="", attesa=8.0):
    """Cerca per `attesa` secondi una finestra del processo `pid`, o con quel titolo, e chiede di attivarla.
    Rende True se l'ha trovata. Finisce prima se il processo `pid` non c'è più."""
    if not os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return False
    x = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    ul, vp, ci = ctypes.c_ulong, ctypes.c_void_p, ctypes.c_int
    x.XOpenDisplay.restype, x.XOpenDisplay.argtypes = vp, [ctypes.c_char_p]
    x.XDefaultRootWindow.restype, x.XDefaultRootWindow.argtypes = ul, [vp]
    x.XInternAtom.restype, x.XInternAtom.argtypes = ul, [vp, ctypes.c_char_p, ci]
    x.XGetWindowProperty.restype = ci
    x.XGetWindowProperty.argtypes = [vp, ul, ul, ctypes.c_long, ctypes.c_long, ci, ul, ctypes.POINTER(ul),
                                     ctypes.POINTER(ci), ctypes.POINTER(ul), ctypes.POINTER(ul), ctypes.POINTER(vp)]
    x.XSendEvent.restype, x.XSendEvent.argtypes = ci, [vp, ul, ci, ctypes.c_long, vp]
    x.XFree.argtypes = [vp]
    x.XFlush.argtypes = [vp]
    x.XCloseDisplay.argtypes = [vp]
    # un errore del server (finestra chiusa mentre la si guarda) non deve fermare il programma
    gestore = ctypes.CFUNCTYPE(ci, vp, vp)(lambda d, e: 0)
    x.XSetErrorHandler(gestore)
    dpy = x.XOpenDisplay(None)
    if not dpy:
        return False

    class Messaggio(ctypes.Structure):          # XClientMessageEvent, dentro lo spazio di un XEvent (24 long)
        _fields_ = [("type", ci), ("serial", ul), ("send_event", ci), ("display", vp), ("window", ul),
                    ("message_type", ul), ("format", ci), ("dati", ctypes.c_long * 5), ("resto", ctypes.c_long * 12)]

    radice = x.XDefaultRootWindow(dpy)
    a_elenco = x.XInternAtom(dpy, b"_NET_CLIENT_LIST", 0)
    a_pid = x.XInternAtom(dpy, b"_NET_WM_PID", 0)
    a_attiva = x.XInternAtom(dpy, b"_NET_ACTIVE_WINDOW", 0)
    a_nomi = [x.XInternAtom(dpy, b"_NET_WM_NAME", 0), x.XInternAtom(dpy, b"WM_NAME", 0)]
    titolo_b = titolo.encode("utf-8")

    def proprieta(finestra, atomo):
        tipo, formato, n, resto, dati = ul(), ci(), ul(), ul(), vp()
        if x.XGetWindowProperty(dpy, finestra, atomo, 0, 4096, 0, 0, ctypes.byref(tipo), ctypes.byref(formato),
                                ctypes.byref(n), ctypes.byref(resto), ctypes.byref(dati)) != 0 or not dati.value:
            return []
        try:
            if formato.value == 32:
                return list(ctypes.cast(dati, ctypes.POINTER(ul))[:n.value])
            if formato.value == 8:
                return ctypes.string_at(dati, n.value)
            return []
        finally:
            x.XFree(dati)

    def attiva(finestra):
        m = Messaggio()
        m.type, m.send_event, m.display, m.window, m.message_type, m.format = 33, 1, dpy, finestra, a_attiva, 32
        m.dati[0] = 2                           # richiesta fatta per conto dell'utente (come la barra delle finestre)
        # SubstructureRedirectMask | SubstructureNotifyMask
        x.XSendEvent(dpy, radice, 0, (1 << 20) | (1 << 19), ctypes.byref(m))
        x.XFlush(dpy)

    trovata = False
    try:
        fine = time.monotonic() + attesa
        while time.monotonic() < fine:
            mie = [f for f in proprieta(radice, a_elenco)
                   if pid in proprieta(f, a_pid) or (titolo_b and any(proprieta(f, a) == titolo_b for a in a_nomi))]
            if mie:
                for f in mie:
                    attiva(f)
                if trovata:                      # chiesto due volte, a distanza: la prima può arrivare troppo presto
                    break
                trovata = True
                time.sleep(0.4)
                continue
            try:
                os.kill(pid, 0)                  # il processo c'è ancora?
            except OSError:
                break
            time.sleep(0.15)
    finally:
        x.XCloseDisplay(dpy)
    return trovata


if __name__ == "__main__":
    try:
        ok = davanti(int(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else "",
                     float(sys.argv[3]) if len(sys.argv) > 3 else 8.0)
    except Exception:                            # noqa: BLE001 - nessun errore di qui deve arrivare all'utente
        ok = False
    sys.exit(0 if ok else 1)
