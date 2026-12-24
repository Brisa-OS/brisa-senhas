/*
 * chave-teste — teste automático da 🔑 do Senhas nos campos de senha dos outros apps (22/12/2026; DIRETRIZ BÁSICA de 20/12).
 * Roda no tablet por SSH, com ninguém tocando:   DISPLAY=:0 chave-teste [vpn backup ponte arquivos config vnc]
 * Cada app abre direto no campo de senha (EST_CHAVE_ESTADO, ver est_chave no estacao.h) com um "senhas" de mentira no
 * PATH (devolve a resposta de /tmp/chave-teste/resposta, ou sai com 1 = cancelou). Passos por app:
 *   aparece  a 🔑 é desenhada no campo de senha;
 *   preenche tocar na 🔑 chama "senhas escolher" e o campo recebe a senha (o estacao.h anota só o tamanho);
 *   tela     o campo muda na tela (mascarado);
 *   cancela  cancelar no Senhas não muda o campo;
 *   fecha    o app continua vivo e fecha com SIGTERM.
 * No fim: a senha de teste não aparece em nenhum arquivo gravado (/root, /mnt/sd, /etc, /var, /tmp) e, sem o Senhas
 * no PATH, a 🔑 não aparece. Relatório /tmp/chave-teste.txt. Variáveis: CHAVE_DIR (pasta dos binários; padrão: PATH).
 * App já aberto na tela = PULADO (o teste não fecha app do usuário).
 */
#include "teste-toque.h"

typedef struct { const char *id, *bin, *classe; } App;
static const App APPS[] = {
    {"vpn", "vpn-fortinet", "vpn-fortinet"}, {"backup", "backup-nas", "backup-nas"}, {"ponte", "ponte", "ponte"},
    {"arquivos", "arquivos", "arquivos"}, {"config", "configuracoes", "configuracoes"}, {"vnc", "vnc", "vnc"},
};
#define NAPPS (int)(sizeof APPS / sizeof APPS[0])
static char STUB[300], RESP[300], SENHA[40];
static pid_t app; static int jan_x;   /* borda esquerda da janela do app na tela */

static void resposta(const char *t) {
    if (!t) { unlink(RESP); return; }
    FILE *f = fopen(RESP, "w"); if (f) { fprintf(f, "%s\n", t); fclose(f); }
}
static void binario(const App *a, char *o, size_t n) {
    const char *d = getenv("CHAVE_DIR");
    if (d && *d) snprintf(o, n, "%s/%s", d, a->bin); else snprintf(o, n, "%s", a->bin);
}
static pid_t lanca(const App *a, const char *estado, int com_senhas) {
    char bin[400], e1[400], e2[1200];
    binario(a, bin, sizeof bin);
    snprintf(e1, sizeof e1, "EST_CHAVE_ESTADO=%s", estado);
    const char *p = getenv("PATH"); if (!p) p = "/usr/bin:/bin";
    if (com_senhas) snprintf(e2, sizeof e2, "PATH=%s:%s", STUB, p);
    else {   /* PATH sem nenhuma pasta que tenha "senhas" */
        char q[1100] = ""; const char *s = p;
        while (*s) { size_t k = strcspn(s, ":"); char dir[300], arq[320];
            if (k && k < sizeof dir) { memcpy(dir, s, k); dir[k] = 0; snprintf(arq, sizeof arq, "%s/senhas", dir);
                if (access(arq, X_OK) && strlen(q) + k + 2 < sizeof q) { if (q[0]) strcat(q, ":"); strcat(q, dir); } }
            s += k; if (*s == ':') s++; }
        snprintf(e2, sizeof e2, "PATH=%s", q);
    }
    char *env[] = {e1, e2, NULL}; char *argv[] = {bin, NULL};
    unlink(estado);
    pid_t pid = tt_lanca(argv, env); tt_app = pid; tt_classe = a->classe;
    return pid;
}
/* centro da 🔑 na tela (lido do arquivo que o est_chave grava); 0 se não apareceu em t ms */
static int acha_chave(const App *a, const char *estado, int t, int *x, int *y) {
    double fim = tt_agora() + t / 1000.0;
    do {
        char *s = tt_le_arq(estado); int cx, cy, ok = s && sscanf(s, "chave=%d %d", &cx, &cy) == 2; free(s);
        Window w[2];
        if (ok && tt_janelas_classe(a->classe, w, 2) == 1) {
            int ox, oy; Window ch; XTranslateCoordinates(tt_d, w[0], tt_raiz, 0, 0, &ox, &oy, &ch);
            *x = ox + cx; *y = oy + cy; jan_x = ox; return 1;
        }
        tt_ms(150);
    } while (tt_agora() < fim);
    return 0;
}
/* assinatura dos pixels da faixa do campo, à esquerda da chave (o texto mascarado fica ali) */
static unsigned long faixa(int kx, int ky) {
    int x0 = jan_x + 4, x1 = kx - 30, y0 = ky - 14, y1 = ky + 14;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 <= x0 + 10 || y1 >= tt_H) return 0;
    XSync(tt_d, False);
    XImage *im = XGetImage(tt_d, tt_raiz, x0, y0, x1 - x0, y1 - y0, AllPlanes, ZPixmap); if (!im) return 0;
    unsigned long h = 1469598103UL;
    for (int y = 0; y < y1 - y0; y++) for (int x = 0; x < x1 - x0; x++) { h ^= XGetPixel(im, x, y); h *= 16777619UL; h &= 0xffffffffUL; }
    XDestroyImage(im); return h;
}
static char *le_res(const char *estado) { char a[400]; snprintf(a, sizeof a, "%s.res", estado); return tt_le_arq(a); }
static int espera_res(const char *estado, int linhas, int t) {   /* espera o .res ter "linhas" linhas */
    double fim = tt_agora() + t / 1000.0;
    do { char *s = le_res(estado); int n = 0; for (char *p = s; p && *p; p++) n += *p == '\n'; free(s); if (n >= linhas) return 1; tt_ms(100); } while (tt_agora() < fim);
    return 0;
}
static void testa(const App *a) {
    char estado[300], id[16]; snprintf(estado, sizeof estado, "%s/%s.estado", tt_dir, a->id);
    char r0[400]; snprintf(r0, sizeof r0, "%s.res", estado); unlink(r0);
    Window ja[2];
    if (tt_janelas_classe(a->classe, ja, 2)) { tt_pula(a->id, "app já aberto na tela", "feche-o para testar"); return; }
    char bin[400]; binario(a, bin, sizeof bin);
    if (!strchr(bin, '/')) { char c[500]; snprintf(c, sizeof c, "command -v %s >/dev/null 2>&1", bin);
        if (tt_roda_limpo(c)) { tt_pula(a->id, "app não instalado", bin); return; } }
    app = lanca(a, estado, 1);
    int kx = 0, ky = 0, tem = acha_chave(a, estado, 12000, &kx, &ky);
    snprintf(id, sizeof id, "%s1", a->id);
    tt_passo(id, "🔑 aparece no campo de senha", tem, "chave em %d,%d", kx, ky);
    if (!tem) { tt_encerra(app); app = 0; return; }
    tt_ms(600); unsigned long antes = faixa(kx, ky);
    resposta(SENHA); tt_toque(kx, ky);
    int ok = espera_res(estado, 1, 6000); char *s = le_res(estado); char esp[32]; snprintf(esp, sizeof esp, "preencheu=%d\n", (int)strlen(SENHA));
    snprintf(id, sizeof id, "%s2", a->id);
    int certo = ok && s && !strcmp(s, esp); if (s) s[strcspn(s, "\n")] = 0;
    tt_passo(id, "tocar na 🔑 chama \"senhas escolher\" e preenche o campo", certo, "resultado «%s»", s ? s : "nada");
    free(s);
    tt_ms(900); unsigned long depois = faixa(kx, ky);
    snprintf(id, sizeof id, "%s3", a->id);
    tt_passo(id, "o campo muda na tela (senha mascarada)", antes && depois && antes != depois, "assinatura %lx → %lx", antes, depois);
    tt_png(a->id);
    resposta(NULL); tt_toque(kx, ky);
    ok = espera_res(estado, 2, 6000); s = le_res(estado); tt_ms(900); unsigned long depois2 = faixa(kx, ky);
    snprintf(id, sizeof id, "%s4", a->id);
    tt_passo(id, "cancelar no Senhas não muda o campo", ok && s && strstr(s, "cancelou") && depois2 == depois, "res «%s» assinatura %lx → %lx", s ? (s[strcspn(s, "\n")] = ' ', s) : "", depois, depois2);
    free(s);
    int vivo = tt_vivo(app); int ms = tt_encerra(app); app = 0;
    snprintf(id, sizeof id, "%s5", a->id);
    tt_passo(id, "o app continua vivo e fecha com SIGTERM", vivo && ms >= 0 && ms < 3000, "vivo=%d, %d ms", vivo, ms);
}
static void ao_sair(int s) { (void)s; if (app > 0) tt_encerra(app); tt_fim_toque(); _exit(2); }
int main(int argc, char **argv) {
    if (!tt_inicia("chave")) return 1;
    { FILE *pf = fopen("/tmp/chave-teste/inicio", "w"); if (pf) fclose(pf); sleep(1); }   /* marca do início (find -newer) */
    signal(SIGINT, ao_sair); signal(SIGTERM, ao_sair); signal(SIGHUP, ao_sair);
    srand(time(NULL) ^ getpid()); snprintf(SENHA, sizeof SENHA, "Chave#Teste%05d", 10000 + rand() % 90000);
    snprintf(STUB, sizeof STUB, "%s/bin", tt_dir); mkdir(STUB, 0755); snprintf(RESP, sizeof RESP, "%s/resposta", tt_dir);
    { char sp[400]; snprintf(sp, sizeof sp, "%s/senhas", STUB); FILE *f = fopen(sp, "w");
      if (f) { fprintf(f, "#!/bin/sh\n[ \"$1\" = escolher ] && [ -f %s ] && exec cat %s\nexit 1\n", RESP, RESP); fclose(f); chmod(sp, 0755); } }
    int sel[NAPPS], ns = 0;
    for (int i = 0; i < NAPPS; i++) {
        int quer = argc < 2; for (int k = 1; k < argc; k++) if (!strcmp(argv[k], APPS[i].id)) quer = 1;
        if (quer) sel[ns++] = i;
    }
    for (int i = 0; i < ns; i++) testa(&APPS[sel[i]]);
    /* a senha não foi gravada em lugar nenhum (só arquivos mudados desde o início, < 1 MB, sem atravessar montagens) */
    { FILE *pf = fopen("/tmp/chave-teste/senha.pat", "w"); if (pf) { fprintf(pf, "%s\n", SENHA); fclose(pf); } }
    tt_roda_limpo("find /root /mnt/sd /etc /var /tmp -xdev -type f -size -1024k -newer /tmp/chave-teste/inicio 2>/dev/null | grep -v '^/tmp/chave-teste/' | "
                  "while read -r f; do grep -qsF -f /tmp/chave-teste/senha.pat \"$f\" && echo \"$f\"; done > /tmp/chave-teste/achou.txt; true");
    char *ac = tt_le_arq("/tmp/chave-teste/achou.txt");
    tt_passo("K1", "a senha preenchida não é gravada em arquivo nenhum", ac && !ac[0], "achado: %s", ac ? ac : "?");
    free(ac);
    /* sem o Senhas: a chave não aparece (no 1º app escolhido) */
    if (ns) {
        const App *a = &APPS[sel[0]]; char estado[300]; snprintf(estado, sizeof estado, "%s/%s-sem.estado", tt_dir, a->id);
        Window ja[2];
        if (tt_janelas_classe(a->classe, ja, 2)) tt_pula("K2", "sem o Senhas a 🔑 some", "app já aberto");
        else {
            app = lanca(a, estado, 0); int x, y; tt_ms(4000); int tem = acha_chave(a, estado, 1500, &x, &y);
            Window w[2]; int janela = tt_janelas_classe(a->classe, w, 2);
            tt_passo("K2", "sem o Senhas instalado a 🔑 não aparece", janela == 1 && !tem, "%s: janela=%d chave=%d", a->id, janela, tem);
            tt_encerra(app); app = 0;
        }
    }
    unlink(RESP);
    return tt_resumo();
}
