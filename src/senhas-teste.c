/*
 * senhas-teste — teste automático do Brisa Senhas (21/12/2026; DIRETRIZ BÁSICA de 20/12).
 * Roda no tablet por SSH, com ninguém tocando a tela:   DISPLAY=:0 senhas-teste
 * (no PC: num Xvfb com o matchbox; TOQUE=xtest). Usa SÓ um cofre de teste criado aqui (/tmp/senhas-teste/dados/
 * teste.kdbx, senha-mestra de teste); nunca abre /root/Senhas. O estado publicado pelo app não tem segredo nenhum.
 * Passos: criar cofre (senhas diferentes barram), entrada nova pelo formulário, olho, Copiar senha + limpeza da área
 * de transferência, gerador (tamanho, classes), Gerar → Usar na entrada, busca, apagar (lixeira do cofre), trancar,
 * senha errada, reabrir, tranca por tempo e por tela apagada (bl_power simulado), toque longo na busca, CPU/RAM em
 * repouso, instância única, SIGTERM, "senhas escolher" (a senha sai no stdout), "senhas gerar", "senhas lista"
 * (o arquivo relido do zero), idioma en, retrato.
 * Relatório: /tmp/senhas-teste.txt; capturas em /tmp/senhas-teste/. Variáveis: SENHAS_BIN (ex.: /tmp/senhas),
 * RETRATO=0, ESTACAO_IDIOMAS.
 */
#include "teste-toque.h"

static char DADOS[300], COF[340], BLF[340], BIN[300];
static pid_t app;
static const char *MESTRA = "Teste-Mestra 42";
static int toca(int id) { int x, y; tt_est_le(); if (!tt_zona(id, &x, &y)) return 0; tt_toque(x, y); return 1; }
static pid_t abre_arg(const char *idioma, const char *arg, int saida_fd) {
    char e1[400], e2[400], e3[64] = "ESTACAO_IDIOMA=pt", e4[400], e5[] = "SENHAS_TRANCA_S=25", e6[] = "SENHAS_LIMPA_S=5";
    snprintf(e1, sizeof e1, "SENHAS_COFRE=%s", COF); snprintf(e2, sizeof e2, "SENHAS_ESTADO=%s", tt_estado);
    snprintf(e4, sizeof e4, "SENHAS_BL=%s", BLF);
    if (idioma) snprintf(e3, sizeof e3, "ESTACAO_IDIOMA=%s", idioma);
    char *env[] = {e1, e2, e3, e4, e5, e6, NULL}; char *argv[] = {BIN, (char *)arg, NULL};
    unlink(tt_estado);
    pid_t p;
    if (saida_fd >= 0) {   /* "escolher": stdout num cano */
        p = fork();
        if (p == 0) { setsid(); dup2(saida_fd, 1); for (int i = 3; i < 1024; i++) close(i); for (int i = 0; env[i]; i++) putenv(env[i]); execvp(BIN, argv); _exit(127); }
    } else p = tt_lanca(argv, env);
    tt_app = p; tt_classe = arg && !strcmp(arg, "escolher") ? "senhas-escolher" : "senhas";
    tt_espera("tela", "tranca", 8000); tt_ms(700);
    return p;
}
static pid_t abre(const char *idioma) { return abre_arg(idioma, NULL, -1); }
static int alvos_pequenos(char *det, size_t n) {
    int ruins = 0; det[0] = 0;
    for (const char *l = tt_est_buf; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        int id; double cx, cy, w, h;
        if (sscanf(l, "z %d %lf %lf %lf %lf", &id, &cx, &cy, &w, &h) != 5) continue;
        int fora = cx - w / 2 < -2 || cy - h / 2 < -2 || cx + w / 2 > tt_W + 2 || cy + h / 2 > tt_H + 2;
        if ((w < 44 || h < 44 || fora) && id != 90) { ruins++; size_t k = strlen(det); snprintf(det + k, n - k, " z%d(%.0fx%.0f%s)", id, w, h, fora ? " fora" : ""); }
    }
    return ruins;
}
static int toca_item(const char *titulo) {
    tt_est_le(); int x, y;
    for (const char *l = tt_est_buf; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL) {
        int z; char t[300];
        if (sscanf(l, "item %d %299[^\n]", &z, t) == 2 && !strcmp(t, titulo) && tt_zona(z, &x, &y)) { tt_toque(x, y); return 1; }
    }
    return 0;
}
static void bl(int v) { FILE *f = fopen(BLF, "w"); if (f) { fprintf(f, "%d\n", v); fclose(f); } }
/* desbloqueia com a senha (tela de tranca já aberta) */
static void destranca(const char *s) {
    toca(1); tt_espera("foco", "1", 2000); tt_digita(s); toca(3);
    for (int i = 0; i < 300; i++) { tt_est_le_bruto(); if (!strcmp(tt_est("aberto"), "1") || tt_est_int("erro")) break; tt_ms(100); }
    tt_est_le();
}
/* roda "senhas <args>" com a senha-mestra (e mais linhas) no stdin; saída em out */
static int cli(const char *args, const char *entrada, char *out, size_t n) {
    char cmd[900]; snprintf(cmd, sizeof cmd, "printf '%%b' '%s' | %s %s > %s/cli.out 2>&1", entrada, BIN, args, tt_dir);
    int r = tt_roda_limpo(cmd);
    char p[400]; snprintf(p, sizeof p, "%s/cli.out", tt_dir); char *b = tt_le_arq(p);
    snprintf(out, n, "%s", b ? b : ""); free(b);
    out[strcspn(out, "\0")] = 0;
    return r;
}

static void roda(void) {
    char det[400], o[2000];
    bl(0);
    /* S1 abrir sem cofre */
    app = abre(NULL); tt_est_le();
    tt_passo("S1", "abre na tela de criar cofre (sem arquivo)", !strcmp(tt_est("tela"), "tranca") && tt_est_int("novo") == 1, "tela=%s novo=%s", tt_est("tela"), tt_est("novo"));
    tt_png("criar");
    tt_calibra(tt_W / 2, tt_H - 40);
    /* S2 alvos */
    tt_est_le(); int r = alvos_pequenos(det, sizeof det);
    tt_passo("S2", "alvos de toque ≥ 44 px e dentro da tela", r == 0, "%s", det);
    /* S3 senhas diferentes */
    toca(1); tt_espera("foco", "1", 2000); tt_digita(MESTRA);
    toca(2); tt_espera("foco", "2", 2000); tt_digita("Outra coisa");
    toca(3); tt_ms(300); tt_est_le();
    tt_passo("S3", "senhas diferentes: avisa e não cria", tt_est_int("erro") == 1 && tt_est_int("aberto") == 0 && !tt_existe(COF), "aviso=«%s»", tt_est("aviso"));
    /* S4 criar (apaga o 2º campo e digita igual) */
    toca(2); tt_espera("foco", "2", 2000);
    for (int i = 0; i < 12; i++) tt_tecla_ks(XK_BackSpace, 0);
    tt_digita(MESTRA);
    tt_est_le(); int l1 = tt_est_int("len_s1"), l2 = tt_est_int("len_s2");
    double t0 = tt_agora(); toca(3);
    for (int i = 0; i < 300; i++) { tt_est_le_bruto(); if (!strcmp(tt_est("aberto"), "1") || tt_est_int("erro")) break; tt_ms(100); }
    double dt = tt_agora() - t0; tt_est_le();
    tt_passo("S4", "cria o cofre .kdbx e abre a lista", tt_est_int("aberto") == 1 && !strcmp(tt_est("tela"), "lista") && tt_existe(COF), "campos %d/%d, %.1f s (Argon2id), aviso=«%s»", l1, l2, dt, tt_est("aviso"));
    /* S5 entrada nova pelo formulário (Enter passa para o próximo campo) */
    toca(12); tt_espera("tela", "edita", 2000);
    int f0 = tt_est_int("foco"), tec = tt_est_int("teclado");
    tt_digita("Banco do Brasil\njoao.silva\nSenha#123");
    toca(50);
    tt_espera("tela", "ver", 4000);
    tt_passo("S5", "+ abre o formulário com o teclado; Salvar grava e mostra a entrada", f0 == 4 && tec == 1 && !strcmp(tt_est("atual"), "Banco do Brasil") &&
             !strcmp(tt_est("usuario"), "joao.silva") && tt_est_int("len_senha") == 9, "foco=%d teclado=%d atual=%s usuário=%s senha=%s letras",
             f0, tec, tt_est("atual"), tt_est("usuario"), tt_est("len_senha"));
    tt_png("entrada");
    /* S6 olho */
    int v0 = tt_est_int("ver_senha"); toca(26); tt_ms(200); tt_est_le();
    tt_passo("S6", "a senha aparece só no olho", v0 == 0 && tt_est_int("ver_senha") == 1, "antes=%d depois=%s", v0, tt_est("ver_senha"));
    tt_png("olho");
    toca(26);
    /* S7/S8 Copiar senha e limpeza da área de transferência */
    if (XGetSelectionOwner(tt_d, XInternAtom(tt_d, "_BRISA_TEXTO", False)) != None) {
        toca(24); tt_ms(600); tt_est_le(); char cl[256]; tt_le_clip(cl, sizeof cl);
        tt_passo("S7", "Copiar põe a senha na área de transferência e avisa", !strcmp(cl, "Senha#123") && tt_est_int("clip_pend") == 1 && tt_est("aviso")[0], "área=%s aviso=«%s»", !strcmp(cl, "Senha#123") ? "a senha" : cl, tt_est("aviso"));
        tt_ms(6500); tt_est_le(); tt_le_clip(cl, sizeof cl);
        int limpa = strcmp(cl, "Senha#123") && strspn(cl, " ") == strlen(cl);   /* vazia (brisa-texto 2.3+) ou um espaço (antigo) */
        tt_passo("S8", "a área de transferência se limpa sozinha (5 s no teste; 30 s de verdade)", limpa && tt_est_int("clip_pend") == 0, "área=«%s» pend=%s", limpa ? cl : "(ainda tem a senha)", tt_est("clip_pend"));
    } else { tt_pula("S7", "Copiar senha", "brisa-texto não está rodando"); tt_pula("S8", "limpeza da área de transferência", "brisa-texto não está rodando"); }
    /* S9 gerador */
    toca(20); tt_espera("tela", "lista", 2000);
    toca(11); tt_espera("tela", "gerador", 2000);
    int g1 = tt_est_int("ger_len"), ok1 = tt_est_int("ger_ok");
    toca(61); toca(61); tt_ms(200); tt_est_le(); int g2 = tt_est_int("ger_len"), ok2 = tt_est_int("ger_ok");
    toca(65); tt_ms(200); tt_est_le(); int cl3 = tt_est_int("ger_cl"), ok3 = tt_est_int("ger_ok");
    tt_passo("S9", "gerador: 20 letras, + aumenta, tirar símbolos vale", g1 == 20 && ok1 && g2 == 22 && ok2 && cl3 == 7 && ok3, "%d/%d → %d/%d; classes=%d ok=%d", g1, ok1, g2, ok2, cl3, ok3);
    tt_png("gerador");
    toca(69); tt_espera("tela", "lista", 2000);
    /* S10 editar → Gerar → Usar na entrada */
    toca_item("Banco do Brasil"); tt_espera("tela", "ver", 2000);
    toca(21); tt_espera("tela", "edita", 2000);
    toca(52); tt_espera("tela", "gerador", 2000); int gt = tt_est_int("ger_tam");
    toca(68); tt_espera("tela", "edita", 2000); int le2 = tt_est_int("len_ed2");
    toca(50); tt_espera("tela", "ver", 3000);
    tt_passo("S10", "Editar → Gerar → Usar na entrada → Salvar troca a senha", le2 == gt && tt_est_int("len_senha") == gt, "gerada=%d campo=%d salva=%s", gt, le2, tt_est("len_senha"));
    /* S11 segunda entrada + busca sem acento */
    toca(20); tt_espera("tela", "lista", 2000);
    toca(12); tt_espera("tela", "edita", 2000); tt_digita("E-mail Ação\nmaria@x.com\nm4r!a"); toca(50); tt_espera("tela", "ver", 3000);
    toca(20); tt_espera("tela", "lista", 2000);
    int n2 = tt_est_int("entradas");
    toca(10); tt_espera("foco", "3", 2000); tt_digita("acao"); tt_ms(300); tt_est_le();
    tt_passo("S11", "duas entradas; a busca \"acao\" acha \"E-mail Ação\"", n2 == 2 && tt_est_int("visiveis") == 1 && strstr(tt_est_buf, "item 100 E-mail Ação"), "entradas=%d visíveis=%s", n2, tt_est("visiveis"));
    tt_png("busca");
    /* S12 toque longo na busca: barra + Selecionar tudo + Apagar */
    { int x, y; if (tt_zona(10, &x, &y)) {
        tt_longo(x - 60, y, 0, 0); tt_est_le(); int sb = tt_est_int("sel");
        if (tt_zona(9003, &x, &y)) tt_toque(x, y);
        tt_est_le(); if (tt_zona(9005, &x, &y)) tt_toque(x, y);
        tt_ms(300); tt_est_le();
        tt_passo("S12", "segurar na busca abre a barra; Selecionar tudo + Apagar limpa", sb == 1 && tt_est("busca")[0] == 0 && tt_est_int("visiveis") == 2, "barra=%d busca=«%s»", sb, tt_est("busca"));
    } }
    tt_tecla_ks(XK_Escape, 0); tt_est_le();
    /* S13 apagar (lixeira do cofre) */
    toca_item("E-mail Ação"); tt_espera("tela", "ver", 2000);
    toca(22); tt_ms(200); tt_est_le(); int dl = tt_est_int("dlg");
    toca(70); tt_espera("tela", "lista", 3000);
    tt_passo("S13", "Apagar pede confirmação e manda para a lixeira do cofre", dl == 1 && tt_est_int("entradas") == 1, "dlg=%d entradas=%s", dl, tt_est("entradas"));
    /* S14 trancar e senha errada */
    toca(13); tt_espera("tela", "tranca", 2000);
    int ab = tt_est_int("aberto");
    destranca("senha errada");
    tt_passo("S14", "Trancar fecha; senha errada não abre", ab == 0 && tt_est_int("aberto") == 0 && tt_est_int("erro") == 1, "aviso=«%s»", tt_est("aviso"));
    tt_png("senha-errada");
    /* S15 reabrir */
    toca(1); for (int i = 0; i < 14; i++) tt_tecla_ks(XK_BackSpace, 0);
    t0 = tt_agora(); destranca(MESTRA); dt = tt_agora() - t0;
    tt_passo("S15", "senha certa reabre com a entrada salva", tt_est_int("aberto") == 1 && tt_est_int("entradas") == 1, "entradas=%s em %.1f s", tt_est("entradas"), dt);
    /* S16 repouso aberto (confere a tela a cada 2 s, sem processo) */
    tt_ms(1500);
    long c1 = tt_cpu_ticks(app), fk1 = tt_forks(); tt_ms(10000); long c2 = tt_cpu_ticks(app), fk2 = tt_forks();
    long rss = tt_rss_kb(app);
    tt_passo("S16", "repouso com o cofre aberto: CPU ~0 em 10 s, sem processos, RAM baixa", c1 >= 0 && c2 - c1 <= 3 && rss > 0 && rss < 20000,
             "CPU %ld tiques, forks do sistema +%ld, RSS %ld KB", c2 - c1, fk2 - fk1, rss);
    /* S17 tranca sozinho por tempo (25 s no teste; 5 min de verdade) */
    for (int i = 0; i < 300; i++) { tt_est_le_bruto(); if (!strcmp(tt_est("tela"), "tranca")) break; tt_ms(100); }
    tt_est_le();
    tt_passo("S17", "tranca sozinho depois do tempo sem toque", !strcmp(tt_est("tela"), "tranca") && tt_est_int("trancas_tempo") == 1, "tela=%s", tt_est("tela"));
    /* S18 tranca quando a tela apaga */
    destranca(MESTRA); int ab2 = tt_est_int("aberto");
    bl(1); for (int i = 0; i < 60; i++) { tt_est_le_bruto(); if (!strcmp(tt_est("tela"), "tranca")) break; tt_ms(100); }
    bl(0); tt_est_le();
    tt_passo("S18", "tranca quando a tela apaga (standby)", ab2 == 1 && !strcmp(tt_est("tela"), "tranca") && tt_est_int("trancas_tela") == 1, "tela=%s", tt_est("tela"));
    /* S19 instância única */
    Window ws[8]; int nw0 = tt_janelas_classe("senhas", ws, 8);
    char e1[400], e2[400]; snprintf(e1, sizeof e1, "SENHAS_COFRE=%s", COF); snprintf(e2, sizeof e2, "SENHAS_ESTADO=%s/estado2", tt_dir);
    char *env[] = {e1, e2, NULL}; char *argv[] = {BIN, NULL};
    pid_t p2 = tt_lanca(argv, env); int saiu = 0;
    for (int i = 0; i < 60 && !saiu; i++) { if (waitpid(p2, NULL, WNOHANG) == p2) saiu = 1; else tt_ms(50); }
    if (!saiu) tt_encerra(p2);
    tt_ms(300); int nw1 = tt_janelas_classe("senhas", ws, 8);
    tt_passo("S19", "abrir de novo não cria 2ª janela", saiu && nw0 == 1 && nw1 == 1, "2º saiu=%d, janelas %d → %d", saiu, nw0, nw1);
    /* S20 SIGTERM */
    destranca(MESTRA);
    int ms = tt_encerra(app); app = 0;
    struct stat st; int modo = stat(COF, &st) ? -1 : (int)(st.st_mode & 0777);
    tt_passo("S20", "SIGTERM sai rápido; o cofre fica só para o dono (0600)", ms >= 0 && ms < 1000 && modo == 0600, "saiu em %d ms, modo %o", ms, modo);
    /* S21 senhas escolher */
    int cano[2]; if (pipe(cano)) cano[0] = cano[1] = -1;
    app = abre_arg(NULL, "escolher", cano[1]); close(cano[1]);
    destranca(MESTRA); toca_item("Banco do Brasil"); tt_espera("tela", "ver", 2000);
    int lsen = tt_est_int("len_senha");
    toca(27);
    char saida[256] = ""; int st2 = -1;
    for (int i = 0; i < 60; i++) { if (waitpid(app, &st2, WNOHANG) == app) break; tt_ms(100); }
    { ssize_t k = read(cano[0], saida, sizeof saida - 1); if (k > 0) saida[k] = 0; } close(cano[0]);
    saida[strcspn(saida, "\n")] = 0;
    tt_passo("S21", "\"senhas escolher\": tocar em Usar devolve a senha no stdout", WIFEXITED(st2) && WEXITSTATUS(st2) == 0 && (int)strlen(saida) == lsen && lsen > 0, "código=%d, %d letras (esperado %d)", WIFEXITED(st2) ? WEXITSTATUS(st2) : -1, (int)strlen(saida), lsen);
    app = 0;
    /* S22 comandos */
    cli("gerar", "", o, sizeof o); int lg = (int)strcspn(o, "\n");
    cli("gerar 12 --sem-simbolos", "", o, sizeof o); int lg2 = (int)strcspn(o, "\n"); int sem = !strpbrk(o, "!@#$%&*-_=+?.,:;");
    tt_passo("S22", "\"senhas gerar\" imprime uma senha (20; 12 sem símbolos)", lg == 20 && lg2 == 12 && sem, "%d, %d, sem símbolos=%d", lg, lg2, sem);
    char ent[300]; snprintf(ent, sizeof ent, "%s\\n", MESTRA); char arg[400]; snprintf(arg, sizeof arg, "lista %s", COF);
    int rl = cli(arg, ent, o, sizeof o);
    tt_passo("S23", "o arquivo relido do zero (\"senhas lista\") tem a entrada e não tem a apagada", rl == 0 && strstr(o, "Banco do Brasil\tjoao.silva") && !strstr(o, "E-mail"), "rc=%d", rl);
    snprintf(ent, sizeof ent, "errada\\n"); rl = cli(arg, ent, o, sizeof o);
    tt_passo("S24", "senha errada no comando: código 4", rl == 4, "rc=%d", rl);
    /* S25 idioma en */
    app = abre("en"); tt_ms(300);
    Window wn[4]; char *nome = NULL;
    if (tt_janelas_classe("senhas", wn, 4)) XFetchName(tt_d, wn[0], &nome);
    tt_passo("S25", "idioma en: título da janela \"Passwords\"", nome && !strcmp(nome, "Passwords"), "título=«%s»", nome ? nome : "");
    tt_png("ingles");
    if (nome) XFree(nome);
    tt_encerra(app); app = 0;
}
static void retrato(void) {
    if (getenv("RETRATO") && !strcmp(getenv("RETRATO"), "0")) { tt_pula("R1", "retrato", "RETRATO=0"); return; }
    if (tt_W < tt_H) { tt_pula("R1", "retrato (giro)", "a tela já está em retrato: a rodada inteira acima já foi em retrato"); return; }
    if (access("/usr/bin/gira-tela", X_OK)) { tt_pula("R1", "retrato", "sem gira-tela (rode a rodada num Xvfb 480x800)"); return; }
    char antes[32] = "normal"; { tt_roda_limpo("gira-tela atual > /tmp/gira-tela-atual 2>/dev/null"); FILE *p = fopen("/tmp/gira-tela-atual", "r"); if (p) { if (fgets(antes, sizeof antes, p)) antes[strcspn(antes, "\n")] = 0; fclose(p); } }
    tt_roda_limpo("gira-tela direita >/dev/null 2>&1");
    tt_ms(4000);
    { XWindowAttributes a; XGetWindowAttributes(tt_d, tt_raiz, &a); tt_W = a.width; tt_H = a.height; }
    tt_fim_toque(); if (!getenv("TOQUE")) tt_cria_uinput();
    app = abre(NULL); tt_est_le(); char det[400];
    int r = alvos_pequenos(det, sizeof det);
    tt_passo("R1", "retrato: abre e os alvos cabem (≥ 44 px)", tt_W < tt_H && r == 0 && tt_est_int("W") < tt_est_int("H"), "tela %dx%d janela %sx%s%s", tt_W, tt_H, tt_est("W"), tt_est("H"), det);
    destranca(MESTRA); toca_item("Banco do Brasil"); tt_espera("tela", "ver", 2000);
    tt_est_le(); r = alvos_pequenos(det, sizeof det);
    tt_passo("R2", "retrato: abre o cofre e a entrada; alvos cabem", tt_est_int("aberto") == 1 && !strcmp(tt_est("tela"), "ver") && r == 0, "tela=%s%s", tt_est("tela"), det);
    tt_png("retrato");
    tt_encerra(app); app = 0;
    char c[80]; snprintf(c, sizeof c, "gira-tela %s >/dev/null 2>&1", antes); tt_roda_limpo(c);
    tt_ms(3000);
}
static void ao_sair(int s) { (void)s; if (app > 0) tt_encerra(app); tt_fim_toque(); _exit(2); }
int main(void) {
    if (!tt_inicia("senhas")) return 1;
    snprintf(DADOS, sizeof DADOS, "%s/dados", tt_dir); snprintf(COF, sizeof COF, "%s/teste.kdbx", DADOS); snprintf(BLF, sizeof BLF, "%s/bl_power", tt_dir);
    snprintf(BIN, sizeof BIN, "%s", getenv("SENHAS_BIN") ? getenv("SENHAS_BIN") : "senhas");
    signal(SIGINT, ao_sair); signal(SIGTERM, ao_sair); signal(SIGHUP, ao_sair);
    Window ja[4];
    if (tt_janelas_classe("senhas", ja, 4)) { tt_anota("ERRO: o Senhas já está aberto; feche antes do teste.\n"); return 1; }
    roda();
    if (app > 0) tt_encerra(app);
    retrato();
    return tt_resumo();
}
