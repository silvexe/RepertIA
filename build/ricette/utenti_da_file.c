/* (RepertIA 3.0.8) Aggiunto al collegamento statico di bulk_extractor su Linux da compila_tsk_be.sh.
 * In un programma collegato in modo statico con la glibc, getpwuid e getpwnam caricano le librerie NSS del
 * computer su cui gira (libnss_compat, libnss_systemd...): se la glibc di quel computer e' di un'altra versione il
 * programma si interrompe all'avvio. bulk_extractor chiama getpwuid a ogni avvio per scrivere il nome utente in
 * report.xml. Queste due funzioni prendono il posto di quelle della glibc e leggono soltanto /etc/passwd.
 * I sorgenti di bulk_extractor non sono modificati. Codice di RepertIA, stessa licenza di RepertIA. */
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

static struct passwd *cerca(uid_t uid, const char *nome) {
    FILE *f = fopen("/etc/passwd", "re");
    struct passwd *p = NULL;
    if (f) {
        while ((p = fgetpwent(f)) != NULL)
            if (nome ? strcmp(p->pw_name, nome) == 0 : p->pw_uid == uid) break;
        fclose(f);
    }
    return p;
}

struct passwd *getpwuid(uid_t uid) {
    static struct passwd senza;
    static char numero[24];
    struct passwd *p = cerca(uid, NULL);
    if (p) return p;
    /* utente che non e' in /etc/passwd: bulk_extractor non controlla il risultato, quindi come nome si da' il numero */
    snprintf(numero, sizeof numero, "%u", (unsigned) uid);
    senza.pw_name = numero; senza.pw_passwd = ""; senza.pw_uid = uid; senza.pw_gid = (gid_t) -1;
    senza.pw_gecos = ""; senza.pw_dir = "/"; senza.pw_shell = "";
    return &senza;
}

struct passwd *getpwnam(const char *nome) { return cerca(0, nome); }
