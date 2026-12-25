/*
 * senhas — Brisa Senhas 0.1 alfa (C16 do docs/28, 21/12/2026): cofre de senhas KeePass (.kdbx 4) + gerador.
 *   - cofre em /root/Senhas/senhas.kdbx (ou o arquivo passado / SENHAS_COFRE); abre no KeePassXC, KeePassDX, KeePass 2;
 *     cofre novo: Argon2id + ChaCha20 (parâmetros leves para o A13); abre também AES-256 + Argon2d/AES-KDF;
 *   - a senha-mestra nunca é gravada; o cofre tranca sozinho depois de N min sem toque e quando a tela apaga;
 *   - Copiar usuário/senha: a área de transferência se limpa sozinha em 30 s (se ainda tiver o que copiamos);
 *   - gerador (tamanho, A-Z, a-z, 0-9, símbolos; sem caracteres parecidos);
 *   - sem core dump (prctl), segredos apagados da memória ao trancar.
 * Comandos (para outros apps):
 *   senhas gerar [tam] [--sem-simbolos]   imprime uma senha nova (não precisa do X)
 *   senhas escolher                        abre o cofre, o usuário escolhe uma entrada (ou gera) e a senha sai no stdout
 *                                          (código 0; 1 = cancelou)
 *   senhas lista [cofre]                   (senha-mestra no stdin) grupo<TAB>título<TAB>usuário — testes/scripts
 *   senhas campo <título> <Campo> [cofre]  (senha-mestra no stdin) imprime um campo (Title, UserName, Password, URL, Notes)
 *   senhas poe <título> <usuário> [cofre]  (stdin: senha-mestra, depois a senha da entrada) acrescenta uma entrada
 *   senhas novo [cofre]                    (senha-mestra no stdin) cria um cofre vazio
 * Teste: SENHAS_ESTADO (estado + zonas, sem segredo nenhum), SENHAS_TRANCA_S, SENHAS_LIMPA_S, SENHAS_BL (arquivo
 * bl_power simulado), SENHAS_KDF_MEM (KiB) / SENHAS_KDF_ITER (cofre novo).
 */
#define _GNU_SOURCE
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <X11/keysym.h>
#include <cairo/cairo-xlib.h>
#include <errno.h>
#include <glob.h>
#include <libgen.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <time.h>
#include <openssl/sha.h>
#include "estacao.h"
#include "idioma.h"
#include "texto-util.h"
#include "kdbx.h"

static Display *d; static Window win; static int W = 800, H = 451, scr;
static cairo_surface_t *sup; static cairo_t *cr;
static volatile sig_atomic_t sair;
static char COFRE[600], BL[300];
static int TRANCA_S = 300, LIMPA_S = 30; static uint32_t KDF_MEM = 32768, KDF_ITER = 2;
static int escolher; static int codigo_saida = 1;

enum { Z_S1 = 1, Z_S2, Z_ABRIR, Z_OLHO,
       Z_BUSCA = 10, Z_GERAR, Z_NOVA, Z_TRANCAR, Z_LIMPA_BUSCA,
       Z_VOLTAR = 20, Z_EDITAR, Z_APAGAR, Z_COP_USU, Z_COP_SEN, Z_COP_URL, Z_OLHO_VER, Z_USAR,
       Z_ED = 40, Z_SALVAR = 50, Z_CANCELAR, Z_ED_GERAR, Z_OLHO_ED,
       Z_G_MENOS = 60, Z_G_MAIS, Z_G_C = 62, Z_G_NOVA = 66, Z_G_COPIAR, Z_G_USAR, Z_G_VOLTAR,
       Z_D_SIM = 70, Z_D_NAO, Z_LISTA = 90, Z_ITEM = 100 };
enum { T_TRANCA, T_LISTA, T_VER, T_EDITA, T_GERADOR };
static const char *TELAS[] = {"tranca", "lista", "ver", "edita", "gerador"};
enum { F_NADA, F_S1, F_S2, F_BUSCA, F_ED0 };   /* F_ED0 + i: campos da edição */
static const char *CH[5] = {"Title", "UserName", "Password", "URL", "Notes"};
static const char *ROT[5] = {N_("Título"), N_("Usuário"), N_("Senha"), N_("Endereço"), N_("Notas")};

static Kdbx K; static int aberto, novo_cofre;
static KNo **ent; static int nent; static int *vis; static int nvis;
static int tela = T_TRANCA, dlg; static KNo *atual;
static char busca[128], s1[256], s2[256], ed[5][1024];
static int foco, teclado_vis, ver_senha, ger_volta;
static char aviso[200]; static int aviso_erro;
static int ger_tam = 20, ger_cl = 15; static char ger[132];
static double rol, rol_ed; static time_t ultimo;
static double limpa_em; static unsigned char clip_h[32]; static int clip_pend;
static int trancas_tempo, trancas_tela;   /* contadores (teste) */

static double agora(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static void teclado(int sim) {
    if (sim == teclado_vis) return;
    teclado_vis = sim;
    if (d) { if (sim) est_foca(d, win); est_executa(sim ? "teclado mostrar" : "teclado esconder"); }
}
static void foca(int f) { foco = f; est_mt.tudo = 0; est_mt.aberto = 0; teclado(f != F_NADA); }
static char *campo_foco(size_t *n, int *senha) {
    *senha = 0;
    switch (foco) {
    case F_S1: *n = sizeof s1; *senha = 1; return s1;
    case F_S2: *n = sizeof s2; *senha = 1; return s2;
    case F_BUSCA: *n = sizeof busca; return busca;
    default: if (foco >= F_ED0 && foco < F_ED0 + 5) { *n = sizeof ed[0]; *senha = foco == F_ED0 + 2; return ed[foco - F_ED0]; }
    }
    return NULL;
}
static void apaga_seg(void) {   /* campos com segredo */
    kdbx_limpa(s1, sizeof s1); kdbx_limpa(s2, sizeof s2); kdbx_limpa(ed, sizeof ed); kdbx_limpa(ger, sizeof ger);
    kdbx_limpa(est_mt.txt, sizeof est_mt.txt);
}

/* ---------------------------------------------------------------- área de transferência (limpa em 30 s) */
static void copia(const char *t, int segredo) {
    if (segredo) est_copia_secreta_dp(d, t);   /* fora do histórico do copiar (brisa-texto 2.3) e da raiz */
    else est_copia_dp(d, t);
    if (segredo) { SHA256((const unsigned char *)t, strlen(t), clip_h); clip_pend = 1; limpa_em = agora() + LIMPA_S; }
    snprintf(aviso, sizeof aviso, segredo ? _("Copiado. A área de transferência se limpa em %d s.") : _("Copiado."), LIMPA_S); aviso_erro = 0;
}
static void limpa_clip(void) {
    if (!clip_pend || !d) return;
    clip_pend = 0;
    char *b = calloc(1, 65536); if (!b) return;
    est_cola(d, win, b, 65536);   /* só limpa se ainda for o que copiamos (o usuário pode ter copiado outra coisa) */
    unsigned char h[32]; SHA256((unsigned char *)b, strlen(b), h);
    if (!memcmp(h, clip_h, 32)) {
        est_copia_secreta_dp(d, "");   /* brisa-texto 2.3+: secreto vazio esvazia a área de transferência */
        b[0] = 0; est_cola(d, win, b, 65536); SHA256((unsigned char *)b, strlen(b), h);
        if (!memcmp(h, clip_h, 32)) est_copia_secreta_dp(d, " ");   /* brisa-texto antigo ignora o vazio: troca por um espaço */
    }
    kdbx_limpa(b, 65536); free(b);
    if (aviso[0] && !aviso_erro) aviso[0] = 0;
}

/* ---------------------------------------------------------------- cofre */
static int cmp_ent(const void *a, const void *b) {
    char x[300], y[300]; tu_dobra(kdbx_campo(*(KNo *const *)a, "Title"), x, sizeof x); tu_dobra(kdbx_campo(*(KNo *const *)b, "Title"), y, sizeof y);
    return strcmp(x, y);
}
static void filtra(void) {
    free(vis); vis = malloc(sizeof *vis * (nent + 1)); nvis = 0;
    for (int i = 0; i < nent; i++) {
        KNo *e = ent[i];
        if (!busca[0] || tu_contem(kdbx_campo(e, "Title"), busca) || tu_contem(kdbx_campo(e, "UserName"), busca) ||
            tu_contem(kdbx_campo(e, "URL"), busca) || tu_contem(kdbx_grupo(e), busca)) vis[nvis++] = i;
    }
}
static void recarrega(void) { free(ent); nent = aberto ? kdbx_entradas(&K, &ent) : 0; if (nent > 1) qsort(ent, nent, sizeof *ent, cmp_ent); filtra(); }
static void tranca(void) {
    if (aberto) kdbx_fecha(&K);
    aberto = 0; free(ent); ent = NULL; nent = 0; nvis = 0; atual = NULL; dlg = 0;
    apaga_seg(); busca[0] = 0; ver_senha = 0; est_ver_senha = 0; ger_volta = 0;
    tela = T_TRANCA; novo_cofre = !tu_existe(COFRE); foca(F_NADA);
}
static void desenha(void);
static int grava(void) {
    char e[200];
    if (kdbx_grava(&K, COFRE, e, sizeof e)) { snprintf(aviso, sizeof aviso, _("Não consegui salvar: %s"), e); aviso_erro = 1; return -1; }
    return 0;
}
static void abre_cofre(void) {
    char e[200]; aviso[0] = 0;
    if (novo_cofre) {
        if (strlen(s1) < 4) { snprintf(aviso, sizeof aviso, "%s", _("A senha-mestra precisa de pelo menos 4 caracteres.")); aviso_erro = 1; return; }
        if (strcmp(s1, s2)) { snprintf(aviso, sizeof aviso, "%s", _("As duas senhas não são iguais.")); aviso_erro = 1; return; }
    } else if (!s1[0]) { snprintf(aviso, sizeof aviso, "%s", _("Digite a senha-mestra.")); aviso_erro = 1; return; }
    snprintf(aviso, sizeof aviso, "%s", novo_cofre ? _("Criando o cofre…") : _("Abrindo…")); aviso_erro = 0;
    desenha();   /* o Argon2 leva alguns segundos no A13 */
    int r;
    if (novo_cofre) {
        char d0[600]; snprintf(d0, sizeof d0, "%s", COFRE); tu_mkdir_p(dirname(d0));
        r = kdbx_novo(&K, s1, _("Senhas"), KDF_MEM, KDF_ITER);
        if (!r && kdbx_grava(&K, COFRE, e, sizeof e)) { kdbx_fecha(&K); r = KDBX_ERR_IO; }
        else if (r) snprintf(e, sizeof e, "%s", _("sem memória para o Argon2"));
    } else r = kdbx_abre(COFRE, s1, &K, e, sizeof e);
    kdbx_limpa(s1, sizeof s1); kdbx_limpa(s2, sizeof s2);
    if (r) {
        if (r == KDBX_ERR_SENHA) snprintf(aviso, sizeof aviso, "%s", _("Senha incorreta."));
        else snprintf(aviso, sizeof aviso, _("Não abri o cofre: %s"), e);
        aviso_erro = 1; foca(F_S1); return;
    }
    aberto = 1; novo_cofre = 0; aviso[0] = 0; tela = T_LISTA; rol = 0; foca(F_NADA); ultimo = time(NULL); recarrega();
}
static int so_leitura(void) {
    if (!K.so_leitura) return 0;
    snprintf(aviso, sizeof aviso, "%s", _("Cofre KDBX 3.1: só leitura nesta versão (no KeePassXC, salve no formato KDBX 4)."));
    aviso_erro = 1; return 1;
}
static void ver(KNo *e) { atual = e; tela = T_VER; ver_senha = 0; dlg = 0; foca(F_NADA); aviso[0] = 0; }
static void edita(KNo *e) {   /* e == NULL: entrada nova */
    if (so_leitura()) return;
    atual = e; tela = T_EDITA; rol_ed = 0; ver_senha = 0; est_ver_senha = 0; aviso[0] = 0;
    for (int i = 0; i < 5; i++) snprintf(ed[i], sizeof ed[i], "%s", e ? kdbx_campo(e, CH[i]) : "");
    foca(e ? F_NADA : F_ED0);
}
static void salva_edicao(void) {
    if (!ed[0][0]) { snprintf(aviso, sizeof aviso, "%s", _("Dê um título para a entrada.")); aviso_erro = 1; foca(F_ED0); return; }
    KNo *e = atual ? atual : kdbx_nova_entrada(&K);
    if (!e) { snprintf(aviso, sizeof aviso, "%s", _("Cofre sem grupo raiz.")); aviso_erro = 1; return; }
    for (int i = 0; i < 5; i++) kdbx_poe_campo(&K, e, CH[i], ed[i]);
    kdbx_tocou(e);
    kdbx_limpa(ed, sizeof ed);
    if (grava()) return;
    recarrega(); ver(e); snprintf(aviso, sizeof aviso, "%s", _("Salvo.")); aviso_erro = 0;
}
static void apaga_atual(void) {
    if (!atual) return;
    if (so_leitura()) { dlg = 0; return; }
    kdbx_apaga_entrada(&K, atual); atual = NULL; dlg = 0;
    if (grava()) return;
    recarrega(); tela = T_LISTA; snprintf(aviso, sizeof aviso, "%s", _("Entrada movida para a lixeira do cofre.")); aviso_erro = 0;
}
static void gera(void) { kdbx_gera_senha(ger, ger_tam, ger_cl); }
static int ger_confere(void) {   /* o gerado respeita as classes pedidas (teste) */
    static const char *CL[4] = {"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%&*-_=+?.,:;"};
    if ((int)strlen(ger) != ger_tam) return 0;
    for (const char *p = ger; *p; p++) { int ok = 0; for (int c = 0; c < 4; c++) if ((ger_cl & (1 << c)) && strchr(CL[c], *p)) ok = 1; if (!ok) return 0; }
    for (int c = 0; c < 4; c++) if (ger_cl & (1 << c)) { int tem = 0; for (const char *p = ger; *p; p++) if (strchr(CL[c], *p)) tem = 1; if (!tem) return 0; }
    return 1;
}
static void usa_senha(const char *s) {   /* modo escolher: a senha sai no stdout */
    fputs(s, stdout); fputc('\n', stdout); fflush(stdout); codigo_saida = 0; sair = 1;
}

/* ---------------------------------------------------------------- desenho */
static int n_letras(const char *s) { int n = 0; for (; *s; s++) n += ((unsigned char)*s & 0xC0) != 0x80; return n; }
static void bolinhas(const char *s, char *o, size_t n) { o[0] = 0; int k = n_letras(s); for (int i = 0; i < k && strlen(o) + 4 < n; i++) strcat(o, "•"); }
static void campo_txt(double x, double y, double w, double h, const char *v, const char *dica, int f, int id, int senha, int olho_id) {
    int em_foco = foco == f;
    est_cartao(cr, x, y, w, h, 0);
    if (em_foco) { est_cor(cr, T.destaque, 1); cairo_set_line_width(cr, 2.5); est_ret(cr, x + 1.5, y + 1.5, w - 3, h - 3, 13); cairo_stroke(cr); }
    double tw = w - 32 - (olho_id ? 44 : 0);
    char bol[1100]; const char *mostra = v;
    if (senha && !est_ver_senha) { bolinhas(v, bol, sizeof bol); mostra = bol; }
    if (!v[0] && !em_foco) { est_cor(cr, T.texto2, 0.8); est_texto(cr, dica, x + 16, y + h / 2 + 6, 15.5, 0, 0, tw); }
    else {
        if (em_foco) est_mt_campo(cr, v, mostra, x + 16, y + h / 2 + 6, 17, tw, y + 10, h - 20);
        est_cor(cr, T.texto, 1); double lw = est_texto(cr, mostra, x + 16, y + h / 2 + 6, 17, 0, 0, tw);
        if (em_foco && !est_mt.tudo) { est_cor(cr, T.destaque, 1); cairo_rectangle(cr, x + 18 + lw, y + 11, 2, h - 22); cairo_fill(cr); }
    }
    zona(x, y, w - (olho_id ? 48 : 0), h, id);
    if (olho_id) { est_olho(cr, x + w - 48, y + (h - 40) / 2, 40); zona(x + w - 50, y, 50, h, olho_id); }
}
static void barra_aviso(void) {
    if (!aviso[0]) return;
    double m = 10, ah = 46, ay = H - ah - 8;
    est_cartao(cr, m, ay, W - 2 * m, ah, 0);
    est_cor(cr, aviso_erro ? T.perigo : T.texto, 1); est_texto(cr, aviso, m + 16, ay + ah / 2 + 6, 14, aviso_erro, 0, W - 2 * m - 32);
}
static void desenha_tranca(void) {
    double m = 12, y = 10, bw = 140;
    est_glifo(cr, "chave", m + 18, y + 18, 28, T.destaque, 1);
    est_cor(cr, T.texto, 1);
    est_texto(cr, novo_cofre ? _("Criar cofre de senhas") : _("Cofre trancado"), m + 44, y + 25, 18, 1, 0, W - 2 * m - 60);
    { char b[640]; const char *nm = strrchr(COFRE, '/'); snprintf(b, sizeof b, "%s", nm ? nm + 1 : COFRE);
      est_cor(cr, T.texto2, 1); est_texto(cr, b, W - m, y + 24, 12.5, 0, 2, W / 3.0); }
    y = 48;
    double fw = W - 2 * m - bw - 10;
    campo_txt(m, y, fw, 56, s1, novo_cofre ? _("Nova senha-mestra") : _("Senha-mestra"), F_S1, Z_S1, 1, Z_OLHO);
    if (novo_cofre) { y += 64; campo_txt(m, y, fw, 56, s2, _("Repita a senha-mestra"), F_S2, Z_S2, 1, 0); }
    est_botao(cr, W - m - bw, y, bw, 56, novo_cofre ? _("Criar") : _("Abrir"), T.ok, 17); zona(W - m - bw, y, bw, 56, Z_ABRIR);
    y += 66;
    if (novo_cofre && y + 40 < H - 60) {
        est_cor(cr, T.texto2, 1);
        est_texto(cr, _("A senha-mestra não é gravada em lugar nenhum: sem ela o cofre não abre."), m + 4, y + 16, 13.5, 0, 0, W - 2 * m);
        est_texto(cr, _("O arquivo .kdbx abre no KeePassXC (computador) e no KeePassDX (celular)."), m + 4, y + 38, 13.5, 0, 0, W - 2 * m);
    }
}
static void desenha_lista(void) {
    double k = EST_FONTE > 1 ? EST_FONTE : 1;   /* F6: botões do topo crescem com o texto acima de 100% */
    double m = 10, y = 8, bh = 54, gw = (W < 600 ? 74 : 100) * k, nw = 56, tw = (W < 600 ? 84 : 110) * k;
    double fw = W - 2 * m - gw - nw - tw - 24;
    campo_txt(m, y, fw, bh, busca, _("Buscar"), F_BUSCA, Z_BUSCA, 0, 0);
    if (busca[0]) { est_cor(cr, T.texto2, 1); est_texto(cr, "✕", m + fw - 26, y + bh / 2 + 7, 18, 0, 1, 30); zona(m + fw - 46, y, 46, bh, Z_LIMPA_BUSCA); }
    double x = m + fw + 8;
    est_pilula(cr, x, y, gw, bh, _("Gerar"), T.destaque, 1, 14.5); zona(x, y, gw, bh, Z_GERAR); x += gw + 8;
    est_pilula(cr, x, y, nw, bh, "+", T.destaque, 0, 22); zona(x, y, nw, bh, Z_NOVA); x += nw + 8;
    est_pilula(cr, x, y, tw, bh, _("Trancar"), "#ffffff", 1, 14.5); zona(x, y, tw, bh, Z_TRANCAR);
    y += bh + 10;
    double pe = aviso[0] ? 62 : 0, area = H - y - pe, ih = 72;
    double maxrol = nvis * ih - area + 8; if (maxrol < 0) maxrol = 0;
    if (rol > maxrol) rol = maxrol;
    if (rol < 0) rol = 0;
    zona(0, y, W, area, Z_LISTA);
    cairo_save(cr); cairo_rectangle(cr, 0, y, W, area); cairo_clip(cr);
    if (!nvis) {
        est_cor(cr, T.texto2, 1);
        est_texto(cr, busca[0] ? _("Nada encontrado.") : _("Cofre vazio. Toque em + para guardar a primeira senha."), W / 2.0, y + 50, 15, 0, 1, W - 40);
    }
    for (int k = 0; k < nvis; k++) {
        double iy = y + k * ih - rol; if (iy + ih < y || iy > y + area) continue;
        KNo *e = ent[vis[k]];
        est_cartao(cr, m, iy, W - 2 * m, ih - 8, 0);
        est_glifo(cr, "chave", m + 28, iy + (ih - 8) / 2, 22, T.destaque, 0.9);
        const char *t = kdbx_campo(e, "Title");
        est_cor(cr, T.texto, 1); est_texto(cr, t[0] ? t : _("(sem título)"), m + 54, iy + 27, 16.5, 1, 0, W - 2 * m - 70);
        char sub[400]; const char *u = kdbx_campo(e, "UserName"), *g = kdbx_grupo(e);
        snprintf(sub, sizeof sub, "%s%s%s", u, u[0] && g[0] ? "  ·  " : "", g);
        est_cor(cr, T.texto2, 1); est_texto(cr, sub, m + 54, iy + 50, 13, 0, 0, W - 2 * m - 70);
        if (iy >= y - 1 && iy + ih - 8 <= y + area + 1) zona(m, iy, W - 2 * m, ih - 8, Z_ITEM + k);
        else {   /* meio coberto: só a parte à vista */
            double a = iy > y ? iy : y, b = iy + ih - 8 < y + area ? iy + ih - 8 : y + area;
            if (b - a >= 16) zona(m, a, W - 2 * m, b - a, Z_ITEM + k);
        }
    }
    cairo_restore(cr);
    barra_aviso();
}
static void linha_ver(double y, const char *rot, const char *v, int copiar_id, int olho_id, int senha) {
    double m = 12, bw = 104, rh = 58;
    est_cartao(cr, m, y, W - 2 * m, rh, 0);
    est_cor(cr, T.texto2, 1); est_texto(cr, rot, m + 14, y + 20, 12.5, 0, 0, 200);
    char bol[1100]; const char *mostra = v;
    if (senha && !ver_senha) { bolinhas(v, bol, sizeof bol); mostra = bol; }
    double tw = W - 2 * m - 28 - (copiar_id ? bw + 8 : 0) - (olho_id ? 48 : 0);
    est_cor(cr, T.texto, 1); est_texto(cr, v[0] ? mostra : "—", m + 14, y + 44, 16.5, 0, 0, tw);
    double x = W - m - 6;
    if (copiar_id) { x -= bw; if (v[0]) { est_pilula(cr, x, y + 7, bw, rh - 14, _("Copiar"), T.destaque, 1, 14); zona(x, y, bw, rh, copiar_id); } x -= 8; }
    if (olho_id) { x -= 46; int sv = est_ver_senha; est_ver_senha = ver_senha; est_olho(cr, x, y + 9, 40); est_ver_senha = sv; zona(x - 2, y, 48, rh, olho_id); }
}
static void desenha_ver(void) {
    if (!atual) { tela = T_LISTA; return; }
    double m = 12, y = 8, bh = 54, vw = 110;
    est_pilula(cr, m, y, vw, bh, _("‹ Voltar"), "#ffffff", 1, 15); zona(m, y, vw, bh, Z_VOLTAR);
    double x = W - m;
    if (escolher) { double uw = W < 600 ? 130 : 180; x -= uw; est_pilula(cr, x, y, uw, bh, _("Usar a senha"), T.ok, 0, 14.5); zona(x, y, uw, bh, Z_USAR); x -= 8; }
    double ew = (W < 600 ? 80 : 100) * (EST_FONTE > 1 ? EST_FONTE : 1); x -= ew; est_pilula(cr, x, y, ew, bh, _("Apagar"), T.perigo, 1, 14); zona(x, y, ew, bh, Z_APAGAR); x -= 8;
    x -= ew; est_pilula(cr, x, y, ew, bh, _("Editar"), T.destaque, 1, 14); zona(x, y, ew, bh, Z_EDITAR);
    const char *t = kdbx_campo(atual, "Title");
    est_cor(cr, T.texto, 1); est_texto(cr, t, m + vw + 14, y + bh / 2 + 7, 18, 1, 0, x - m - vw - 24);
    y += bh + 10;
    linha_ver(y, _("Usuário"), kdbx_campo(atual, "UserName"), Z_COP_USU, 0, 0); y += 64;
    linha_ver(y, _("Senha"), kdbx_campo(atual, "Password"), Z_COP_SEN, Z_OLHO_VER, 1); y += 64;
    linha_ver(y, _("Endereço"), kdbx_campo(atual, "URL"), Z_COP_URL, 0, 0); y += 64;
    const char *n = kdbx_campo(atual, "Notes");
    if (n[0] && y + 40 < H - (aviso[0] ? 62 : 0)) {
        est_cor(cr, T.texto2, 1); est_texto(cr, _("Notas"), m + 14, y + 16, 12.5, 0, 0, 200);
        char l[300]; const char *p = n; double ly = y + 38;
        while (*p && ly < H - (aviso[0] ? 62 : 8)) {
            size_t k = strcspn(p, "\n"); snprintf(l, sizeof l, "%.*s", (int)(k < 299 ? k : 299), p);
            est_cor(cr, T.texto, 1); est_texto(cr, l, m + 14, ly, 15, 0, 0, W - 2 * m - 28); ly += 22;
            p += k; if (*p) p++;
        }
    }
    barra_aviso();
    if (dlg) {
        cairo_rectangle(cr, 0, 0, W, H); cairo_set_source_rgba(cr, 0, 0, 0, 0.55); cairo_fill(cr);
        zonas_limpa();
        if (est_tlog_ok) est_tlog(cr, "⧉camada", 0, 0, 0, 0, 0, 0, 0);   /* F6: diálogo por cima (texto-apps) */
        double cw = W - 40 < 460 ? W - 40 : 460, chh = 150, cx = (W - cw) / 2, cy = (H - chh) / 2 > 10 ? (H - chh) / 2 : 10;
        est_cartao(cr, cx, cy, cw, chh, 0);
        est_cor(cr, T.texto, 1); est_texto(cr, _("Apagar esta entrada?"), cx + 18, cy + 34, 17, 1, 0, cw - 36);
        est_cor(cr, T.texto2, 1); est_texto(cr, _("Ela vai para a lixeira do cofre."), cx + 18, cy + 60, 14, 0, 0, cw - 36);
        double bw = (cw - 46) / 2;
        est_botao(cr, cx + 16, cy + 80, bw, 54, _("Apagar"), T.perigo, 16); zona(cx + 16, cy + 80, bw, 54, Z_D_SIM);
        est_botao(cr, cx + 30 + bw, cy + 80, bw, 54, _("Cancelar"), T.texto2, 16); zona(cx + 30 + bw, cy + 80, bw, 54, Z_D_NAO);
    }
}
static double ed_rh = 64, ed_topo = 72;
static void desenha_edita(void) {
    double m = 12, bh = 54, y = 8;
    double cw = 130;
    est_pilula(cr, m, y, cw, bh, _("Cancelar"), "#ffffff", 1, 15); zona(m, y, cw, bh, Z_CANCELAR);
    est_pilula(cr, W - m - cw, y, cw, bh, _("Salvar"), T.ok, 0, 15); zona(W - m - cw, y, cw, bh, Z_SALVAR);
    est_cor(cr, T.texto, 1); est_texto(cr, atual ? _("Editar entrada") : _("Nova entrada"), W / 2.0, y + bh / 2 + 7, 17, 1, 1, W - 2 * cw - 60);
    double area = H - ed_topo - (aviso[0] ? 62 : 0);
    if (foco >= F_ED0) {   /* o campo em foco fica à vista (teclado aberto: janela baixa) */
        double fy = (foco - F_ED0) * ed_rh;
        if (fy < rol_ed) rol_ed = fy;
        if (fy + ed_rh > rol_ed + area) rol_ed = fy + ed_rh - area;
    }
    double maxr = 5 * ed_rh - area; if (maxr < 0) maxr = 0;
    if (rol_ed > maxr) rol_ed = maxr;
    if (rol_ed < 0) rol_ed = 0;
    cairo_save(cr); cairo_rectangle(cr, 0, ed_topo, W, area); cairo_clip(cr);
    double lw = (W < 600 ? 92 : 120) * (EST_FONTE > 1 ? EST_FONTE : 1);   /* F6: coluna dos rótulos cresce com o texto */
    for (int i = 0; i < 5; i++) {
        double fy = ed_topo + i * ed_rh - rol_ed;
        if (fy + ed_rh < ed_topo || fy > ed_topo + area) continue;
        est_cor(cr, T.texto2, 1); est_texto(cr, _(ROT[i]), m + 4, fy + 34, 14.5, 1, 0, lw - 8);
        double fw = W - 2 * m - lw - (i == 2 ? 100 : 0);
        if (fy >= ed_topo - 1 && fy + 56 <= ed_topo + area + 1)
            campo_txt(m + lw, fy, fw, 56, ed[i], "", F_ED0 + i, Z_ED + i, i == 2, i == 2 ? Z_OLHO_ED : 0);
        else {   /* meio cortado: desenha sem zona */
            int sv = est_nz; campo_txt(m + lw, fy, fw, 56, ed[i], "", F_ED0 + i, Z_ED + i, i == 2, i == 2 ? Z_OLHO_ED : 0); est_nz = sv;
        }
        if (i == 2) { est_pilula(cr, W - m - 92, fy + 1, 92, 54, _("Gerar"), T.destaque, 1, 14);
                      if (fy >= ed_topo - 1 && fy + 56 <= ed_topo + area + 1) zona(W - m - 92, fy, 92, 56, Z_ED_GERAR); }
    }
    cairo_restore(cr);
    barra_aviso();
}
static void desenha_gerador(void) {
    double m = 12, bh = 54, y = 8;
    est_pilula(cr, m, y, 110, bh, _("‹ Voltar"), "#ffffff", 1, 15); zona(m, y, 110, bh, Z_G_VOLTAR);
    est_cor(cr, T.texto, 1); est_texto(cr, _("Gerador de senhas"), m + 126, y + bh / 2 + 7, 17, 1, 0, W - m - 140);
    y += bh + 10;
    est_cartao(cr, m, y, W - 2 * m, 64, 0);
    cairo_save(cr); cairo_select_font_face(cr, "DejaVu Sans Mono", 0, CAIRO_FONT_WEIGHT_BOLD);
    double tam = 22; cairo_set_font_size(cr, tam); cairo_text_extents_t te; cairo_text_extents(cr, ger, &te);
    while (te.x_advance > W - 2 * m - 30 && tam > 10) { tam -= 1; cairo_set_font_size(cr, tam); cairo_text_extents(cr, ger, &te); }
    est_cor(cr, T.texto, 1); cairo_move_to(cr, (W - te.x_advance) / 2, y + 40); cairo_show_text(cr, ger); cairo_restore(cr);
    y += 74;
    est_cor(cr, T.texto2, 1); est_texto(cr, _("Tamanho"), m + 4, y + 34, 15, 1, 0, 120);
    double bx = m + 130;
    est_pilula(cr, bx, y, 60, bh, "−", T.destaque, 1, 22); zona(bx, y, 60, bh, Z_G_MENOS);
    char nb[8]; snprintf(nb, sizeof nb, "%d", ger_tam); est_cor(cr, T.texto, 1); est_texto(cr, nb, bx + 100, y + 35, 20, 1, 1, 70);
    est_pilula(cr, bx + 140, y, 60, bh, "+", T.destaque, 1, 22); zona(bx + 140, y, 60, bh, Z_G_MAIS);
    y += bh + 10;
    static const char *CLN[4] = {"A-Z", "a-z", "0-9", "#$%&"};
    double gw = (W - 2 * m - 3 * 8) / 4;
    for (int c = 0; c < 4; c++) {
        int on = ger_cl & (1 << c); double x = m + c * (gw + 8);
        est_pilula(cr, x, y, gw, bh, CLN[c], on ? T.ok : T.texto2, !on, 16); zona(x, y, gw, bh, Z_G_C + c);
    }
    y += bh + 10;
    int usar = ger_volta || escolher; int nbt = usar ? 3 : 2;
    double w3 = (W - 2 * m - (nbt - 1) * 8) / nbt, x = m;
    est_botao(cr, x, y, w3, bh, _("Gerar outra"), T.destaque, 15); zona(x, y, w3, bh, Z_G_NOVA); x += w3 + 8;
    est_botao(cr, x, y, w3, bh, _("Copiar"), T.texto2, 15); zona(x, y, w3, bh, Z_G_COPIAR); x += w3 + 8;
    if (usar) { est_botao(cr, x, y, w3, bh, ger_volta ? _("Usar na entrada") : _("Usar a senha"), T.ok, 15); zona(x, y, w3, bh, Z_G_USAR); }
    barra_aviso();
}
static void publica(void) {
    if (!tu_estado_abre("SENHAS_ESTADO")) return;
    FILE *f = tu_est_f;
    { int ox = 0, oy = 0; Window ch; if (d) XTranslateCoordinates(d, win, DefaultRootWindow(d), 0, 0, &ox, &oy, &ch); fprintf(f, "origem=%d %d\n", ox, oy); }
    /* sem segredo nenhum: só tamanhos e estados */
    fprintf(f, "tela=%s\nW=%d\nH=%d\nteclado=%d\nfoco=%d\naberto=%d\nnovo=%d\nentradas=%d\nvisiveis=%d\nbusca=%s\naviso=%s\nerro=%d\n"
               "sel=%d\nver_senha=%d\nolho=%d\ndlg=%d\nger_tam=%d\nger_cl=%d\nger_len=%d\nger_ok=%d\nlen_s1=%d\nlen_s2=%d\n"
               "clip_pend=%d\ntrancas_tempo=%d\ntrancas_tela=%d\nrol_ed=%.0f\n",
            TELAS[tela], W, H, teclado_vis, foco, aberto, novo_cofre, nent, nvis, busca, aviso, aviso_erro,
            est_mt.aberto, ver_senha, est_ver_senha, dlg, ger_tam, ger_cl, (int)strlen(ger), ger_confere(), (int)strlen(s1), (int)strlen(s2),
            clip_pend, trancas_tempo, trancas_tela, rol_ed);
    if (tela == T_EDITA) for (int i = 0; i < 5; i++) fprintf(f, "len_ed%d=%d\n", i, (int)strlen(ed[i]));
    if (tela == T_VER && atual) fprintf(f, "atual=%s\nusuario=%s\nlen_senha=%d\n", kdbx_campo(atual, "Title"), kdbx_campo(atual, "UserName"), (int)strlen(kdbx_campo(atual, "Password")));
    if (tela == T_LISTA) for (int k = 0; k < nvis; k++) fprintf(f, "item %d %s\n", Z_ITEM + k, kdbx_campo(ent[vis[k]], "Title"));
    tu_estado_fecha();
}
static void desenha(void) {
    if (!cr) return;
    if (idioma_confere() && d) est_janela_app(d, win, _("Senhas"), escolher ? "senhas-escolher" : "senhas");
    cairo_push_group(cr); zonas_limpa(); tema_carrega(); est_fundo(cr, W, H);
    switch (tela) {
    case T_TRANCA: desenha_tranca(); barra_aviso(); break;
    case T_LISTA: desenha_lista(); break;
    case T_VER: desenha_ver(); break;
    case T_EDITA: desenha_edita(); break;
    case T_GERADOR: desenha_gerador(); break;
    }
    est_mt_desenha(cr, W, H);
    cairo_pop_group_to_source(cr); cairo_paint(cr); cairo_surface_flush(sup); if (d) XFlush(d);
    publica();
}

/* ---------------------------------------------------------------- toques e teclas */
static void abre_gerador(int volta) { ger_volta = volta; tela = T_GERADOR; foca(F_NADA); aviso[0] = 0; gera(); }
static void toque(int z) {
    ultimo = time(NULL);
    if (est_mt.aberto) { size_t n; int s; char *c = campo_foco(&n, &s); if (c) est_mt_toque(z, d, win, c, n); else est_mt.aberto = 0; if (c == busca) filtra(); return; }
    if (z != Z_COP_USU && z != Z_COP_SEN && z != Z_COP_URL && z != Z_G_COPIAR) { if (!aviso_erro || z != -1) aviso[0] = 0; }
    switch (tela) {
    case T_TRANCA:
        if (z == Z_S1) foca(F_S1);
        else if (z == Z_S2) foca(F_S2);
        else if (z == Z_OLHO) est_ver_senha = !est_ver_senha;
        else if (z == Z_ABRIR) abre_cofre();
        else foca(F_NADA);
        return;
    case T_LISTA:
        if (z >= Z_ITEM && z < Z_ITEM + nvis) ver(ent[vis[z - Z_ITEM]]);
        else if (z == Z_BUSCA) foca(F_BUSCA);
        else if (z == Z_LIMPA_BUSCA) { busca[0] = 0; filtra(); }
        else if (z == Z_GERAR) abre_gerador(0);
        else if (z == Z_NOVA) edita(NULL);
        else if (z == Z_TRANCAR) tranca();
        else foca(F_NADA);
        return;
    case T_VER:
        if (dlg) { if (z == Z_D_SIM) apaga_atual(); else dlg = 0; return; }
        if (z == Z_VOLTAR) { tela = T_LISTA; atual = NULL; }
        else if (z == Z_EDITAR) edita(atual);
        else if (z == Z_APAGAR) dlg = 1;
        else if (z == Z_COP_USU) copia(kdbx_campo(atual, "UserName"), 0);
        else if (z == Z_COP_SEN) copia(kdbx_campo(atual, "Password"), 1);
        else if (z == Z_COP_URL) copia(kdbx_campo(atual, "URL"), 0);
        else if (z == Z_OLHO_VER) ver_senha = !ver_senha;
        else if (z == Z_USAR && escolher) usa_senha(kdbx_campo(atual, "Password"));
        return;
    case T_EDITA:
        if (z >= Z_ED && z < Z_ED + 5) foca(F_ED0 + z - Z_ED);
        else if (z == Z_OLHO_ED) est_ver_senha = !est_ver_senha;
        else if (z == Z_ED_GERAR) abre_gerador(1);
        else if (z == Z_SALVAR) { foca(F_NADA); salva_edicao(); }
        else if (z == Z_CANCELAR) { kdbx_limpa(ed, sizeof ed); foca(F_NADA); if (atual) ver(atual); else tela = T_LISTA; }
        else foca(F_NADA);
        return;
    case T_GERADOR:
        if (z == Z_G_MENOS && ger_tam > 8) { ger_tam--; gera(); }
        else if (z == Z_G_MAIS && ger_tam < 64) { ger_tam++; gera(); }
        else if (z >= Z_G_C && z < Z_G_C + 4) { int b = 1 << (z - Z_G_C); if ((ger_cl & ~b) & 15) ger_cl ^= b; gera(); }
        else if (z == Z_G_NOVA) gera();
        else if (z == Z_G_COPIAR) copia(ger, 1);
        else if (z == Z_G_USAR && ger_volta) { snprintf(ed[2], sizeof ed[2], "%s", ger); kdbx_limpa(ger, sizeof ger); tela = T_EDITA; ger_volta = 0; est_ver_senha = 1; }
        else if (z == Z_G_USAR && escolher) usa_senha(ger);
        else if (z == Z_G_VOLTAR) { kdbx_limpa(ger, sizeof ger); if (ger_volta) { tela = T_EDITA; ger_volta = 0; } else tela = aberto ? T_LISTA : T_TRANCA; }
        return;
    }
}
static void enter(void) {
    if (tela == T_TRANCA) { if (novo_cofre && foco == F_S1) foca(F_S2); else abre_cofre(); }
    else if (tela == T_EDITA) { if (foco >= F_ED0 && foco < F_ED0 + 4) foca(foco + 1); else { foca(F_NADA); salva_edicao(); } }
    else if (tela == T_LISTA && nvis == 1) ver(ent[vis[0]]);
    else foca(F_NADA);
}
static void tecla(XKeyEvent *k) {
    ultimo = time(NULL);
    char b[16]; KeySym ks; XLookupString(k, b, sizeof b, &ks, NULL);
    if (ks == XK_Escape) {
        if (dlg) dlg = 0;
        else if (foco != F_NADA && tela != T_TRANCA) foca(F_NADA);
        else if (tela == T_VER) { tela = T_LISTA; atual = NULL; }
        else if (tela == T_EDITA) toque(Z_CANCELAR);
        else if (tela == T_GERADOR) toque(Z_G_VOLTAR);
        else if (foco != F_NADA) foca(F_NADA);
        else sair = 1;
        return;
    }
    size_t n; int s; char *c = campo_foco(&n, &s);
    if (!c) {
        char u[8];
        if (tela == T_LISTA && !(k->state & ControlMask) && tu_utf8_de_keysym(ks, u) > 0) { foca(F_BUSCA); c = busca; n = sizeof busca; }
        else if (tela == T_TRANCA && !(k->state & ControlMask) && tu_utf8_de_keysym(ks, u) > 0) { foca(F_S1); c = s1; n = sizeof s1; }
        else { if (ks == XK_Return || ks == XK_KP_Enter) enter(); return; }
    }
    size_t l = strlen(c);
    if (est_tecla_colar(k)) est_mt_cola(d, win, c, n);
    else if (ks == XK_BackSpace) { if (!est_mt_substitui(c)) { l = tu_ant(c, (int)l); c[l] = 0; } }
    else if (ks == XK_Return || ks == XK_KP_Enter) { enter(); return; }
    else if (!(k->state & ControlMask)) {
        char u[8]; int m = tu_utf8_de_keysym(ks, u);
        if (m > 0) { if (est_mt_substitui(c)) l = strlen(c); if (l + m < n - 1) { memcpy(c + l, u, m); c[l + m] = 0; } }
    }
    if (c == busca) filtra();
}

/* ---------------------------------------------------------------- comandos */
static int le_linha(char *o, size_t n) {
    if (!fgets(o, (int)n, stdin)) return -1;
    o[strcspn(o, "\r\n")] = 0; return 0;
}
static int cmd(int argc, char **argv) {
    const char *c = argv[1];
    if (!strcmp(c, "gerar")) {
        int tam = 20, cl = GER_MAI | GER_MIN | GER_NUM | GER_SIM;
        for (int i = 2; i < argc; i++) { if (!strcmp(argv[i], "--sem-simbolos")) cl &= ~GER_SIM; else if (atoi(argv[i]) > 0) tam = atoi(argv[i]); }
        char s[132]; kdbx_gera_senha(s, tam, cl); puts(s); kdbx_limpa(s, sizeof s); return 0;
    }
    char m[256]; Kdbx k; char e[200]; int r;
    const char *arq = COFRE;
    if (!strcmp(c, "novo")) {
        if (argc > 2) arq = argv[2];
        if (le_linha(m, sizeof m) || strlen(m) < 4) { fprintf(stderr, "senhas: senha-mestra (≥ 4) no stdin\n"); return 2; }
        if (kdbx_novo(&k, m, "Senhas", KDF_MEM, KDF_ITER)) return 3;
        kdbx_limpa(m, sizeof m);
        r = kdbx_grava(&k, arq, e, sizeof e); kdbx_fecha(&k);
        if (r) { fprintf(stderr, "senhas: %s\n", e); return 3; }
        return 0;
    }
    int narg = !strcmp(c, "lista") ? 0 : !strcmp(c, "campo") || !strcmp(c, "poe") ? 2 : -1;
    if (narg < 0) { fprintf(stderr, "uso: senhas [gerar [tam] [--sem-simbolos] | escolher | lista | campo <título> <Campo> | poe <título> <usuário> | novo] [cofre]\n"); return 2; }
    if (argc < 2 + narg) { fprintf(stderr, "senhas: faltam argumentos\n"); return 2; }
    if (argc > 2 + narg) arq = argv[2 + narg];
    if (le_linha(m, sizeof m)) { fprintf(stderr, "senhas: senha-mestra no stdin\n"); return 2; }
    r = kdbx_abre(arq, m, &k, e, sizeof e); kdbx_limpa(m, sizeof m);
    if (r) { fprintf(stderr, "senhas: %s\n", e); return r == KDBX_ERR_SENHA ? 4 : 3; }
    KNo **v; int n = kdbx_entradas(&k, &v); r = 0;
    if (!strcmp(c, "lista")) for (int i = 0; i < n; i++) printf("%s\t%s\t%s\n", kdbx_grupo(v[i]), kdbx_campo(v[i], "Title"), kdbx_campo(v[i], "UserName"));
    else if (!strcmp(c, "campo")) {
        r = 5; for (int i = 0; i < n; i++) if (!strcmp(kdbx_campo(v[i], "Title"), argv[2])) { puts(kdbx_campo(v[i], argv[3])); r = 0; break; }
    } else {   /* poe */
        char s[1024] = ""; le_linha(s, sizeof s);
        KNo *x = kdbx_nova_entrada(&k);
        kdbx_poe_campo(&k, x, "Title", argv[2]); kdbx_poe_campo(&k, x, "UserName", argv[3]); kdbx_poe_campo(&k, x, "Password", s);
        kdbx_limpa(s, sizeof s);
        if (kdbx_grava(&k, arq, e, sizeof e)) { fprintf(stderr, "senhas: %s\n", e); r = 3; }
    }
    free(v); kdbx_fecha(&k); return r;
}

/* ---------------------------------------------------------------- principal */
static void ao_sinal(int s) { (void)s; sair = 1; }
static int tela_apagada(void) {
    if (!BL[0]) return 0;
    FILE *f = fopen(BL, "r"); if (!f) return 0;
    int v = 0; if (fscanf(f, "%d", &v) != 1) v = 0;
    fclose(f); return v != 0;
}
int main(int argc, char **argv) {
    EST_TEXTO_RESPONSIVO = 1;   /* F6 (24/12): rótulos com limite → curta/piso/"…" */
    /* nada de core dump com a senha dentro (o salva-core guardaria no cartão) */
    prctl(PR_SET_DUMPABLE, 0); struct rlimit rl = {0, 0}; setrlimit(RLIMIT_CORE, &rl);
    const char *e = getenv("SENHAS_COFRE");
    snprintf(COFRE, sizeof COFRE, "%s", e && *e ? e : "/root/Senhas/senhas.kdbx");
    if ((e = getenv("SENHAS_TRANCA_S")) && atoi(e) > 0) TRANCA_S = atoi(e);
    else { int m = conf_le_int("senhas_tranca_min", 5); if (m > 0) TRANCA_S = m * 60; }
    if ((e = getenv("SENHAS_LIMPA_S")) && atoi(e) > 0) LIMPA_S = atoi(e);
    if ((e = getenv("SENHAS_KDF_MEM")) && atoi(e) >= 64) KDF_MEM = atoi(e);
    if ((e = getenv("SENHAS_KDF_ITER")) && atoi(e) > 0) KDF_ITER = atoi(e);
    if ((e = getenv("SENHAS_BL"))) snprintf(BL, sizeof BL, "%s", e);
    else { glob_t g; if (!glob("/sys/class/backlight/*/bl_power", 0, NULL, &g)) { snprintf(BL, sizeof BL, "%s", g.gl_pathv[0]); globfree(&g); } }
    if (argc > 1 && strcmp(argv[1], "escolher") && argv[1][0] != '/' && !strstr(argv[1], ".kdbx")) return cmd(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "escolher")) escolher = 1;
    else if (argc > 1) snprintf(COFRE, sizeof COFRE, "%s", argv[1]);
    if (getenv("SENHAS_PNG")) {   /* F6 (24/12): prévia sem X com um cofre de exemplo SÓ na memória (nada gravado);
                                     SENHAS_W/_H; SENHAS_TELA 0 tranca, 1 lista, 2 ver, 3 edita, 4 gerador, 5 apagar? */
        tema_carrega(); idioma_inicia("senhas");
        if (getenv("SENHAS_W")) W = atoi(getenv("SENHAS_W"));
        if (getenv("SENHAS_H")) H = atoi(getenv("SENHAS_H"));
        int t = getenv("SENHAS_TELA") ? atoi(getenv("SENHAS_TELA")) : 0;
        if (t > 0 && kdbx_novo(&K, "exemplo", "Senhas", 1024, 1) == 0) {
            static const char *EX[][4] = {{"Banco do Brasil — conta corrente da família", "maria.aparecida.santos", "x7#Qp2!vLm9@", "https://www.bb.com.br"},
                                          {"E-mail", "maria@exemplo.com.br", "abc", "https://mail.exemplo.com.br"}, {"Wi-Fi de casa", "", "rede-123", ""}};
            for (int i = 0; i < 3; i++) { KNo *e = kdbx_nova_entrada(&K); for (int c = 0; c < 4; c++) kdbx_poe_campo(&K, e, CH[c], EX[i][c]); }
            aberto = 1; recarrega(); tela = T_LISTA;
            if (t == 2 || t == 5) { for (int i = 0; i < nent; i++) if (!strncmp(kdbx_campo(ent[i], "Title"), "Banco", 5)) atual = ent[i]; tela = T_VER; if (t == 5) dlg = 1; }
            if (t == 3) { for (int i = 0; i < nent; i++) if (!strncmp(kdbx_campo(ent[i], "Title"), "Banco", 5)) edita(ent[i]); }
            if (t == 4) { tela = T_GERADOR; gera(); }
        }
        sup = cairo_image_surface_create(CAIRO_FORMAT_RGB24, W, H); cr = cairo_create(sup);
        desenha(); cairo_surface_write_to_png(sup, getenv("SENHAS_PNG")); return 0;
    }
    if (!(d = XOpenDisplay(NULL))) { fprintf(stderr, "senhas: sem DISPLAY\n"); return 1; }
    tema_carrega();
    const char *classe = escolher ? "senhas-escolher" : "senhas";
    if (!escolher && est_ja_aberto(d, classe)) return 0;
    idioma_inicia("senhas");
    struct sigaction sg; memset(&sg, 0, sizeof sg); sg.sa_handler = ao_sinal; sigaction(SIGTERM, &sg, NULL); sigaction(SIGINT, &sg, NULL); sigaction(SIGHUP, &sg, NULL);
    signal(SIGCHLD, SIG_IGN);
    scr = DefaultScreen(d); W = DisplayWidth(d, scr); H = DisplayHeight(d, scr);
    win = XCreateSimpleWindow(d, RootWindow(d, scr), 0, 0, W, H, 0, 0, BlackPixel(d, scr));
    est_janela_app(d, win, _("Senhas"), classe);
    { long pid = getpid(); XChangeProperty(d, win, XInternAtom(d, "_NET_WM_PID", False), XA_CARDINAL, 32, PropModeReplace, (unsigned char *)&pid, 1); }
    XSelectInput(d, win, ExposureMask | ButtonPressMask | ButtonReleaseMask | ButtonMotionMask | StructureNotifyMask | KeyPressMask);
    XMapRaised(d, win); est_mt_liga(d, win, desenha);
    sup = cairo_xlib_surface_create(d, win, DefaultVisual(d, scr), W, H); cr = cairo_create(sup);
    novo_cofre = !tu_existe(COFRE);
    int alvo = -1, py0 = 0, arrastou = 0; double rol0 = 0; XEvent ev; EstGesto gst = {0};
    while (!sair) {
        while (!XPending(d) && !sair) {
            /* aberto: confere a cada 2 s se a tela apagou ou passou o tempo (sem processo; só lê um arquivo do sysfs) */
            int precisa = aberto || clip_pend;
            struct timeval tv = {2, 0};
            if (clip_pend) { double f = limpa_em - agora(); if (f < 0) f = 0; if (f < 2) { tv.tv_sec = (long)f; tv.tv_usec = (long)((f - (long)f) * 1e6); } }
            fd_set fs; FD_ZERO(&fs); FD_SET(ConnectionNumber(d), &fs);
            int r = select(ConnectionNumber(d) + 1, &fs, NULL, NULL, precisa ? &tv : NULL);
            if (r == 0) {
                int mudou = 0;
                if (clip_pend && agora() >= limpa_em) { limpa_clip(); mudou = 1; }
                if (aberto && tela_apagada()) { tranca(); trancas_tela++; mudou = 1; }
                else if (aberto && time(NULL) - ultimo >= TRANCA_S) { tranca(); trancas_tempo++; mudou = 1; }
                if (mudou) desenha();
            }
        }
        if (sair) break;
        XNextEvent(d, &ev);
        if (est_pediu_fechar(&ev)) break;
        if (ev.type == Expose && ev.xexpose.count == 0) desenha();
        else if (ev.type == ConfigureNotify && (ev.xconfigure.width != W || ev.xconfigure.height != H)) {
            W = ev.xconfigure.width; H = ev.xconfigure.height; cairo_xlib_surface_set_size(sup, W, H); desenha();
        } else if (ev.type == KeyPress) { tecla(&ev.xkey); if (!sair) desenha(); }
        else if (ev.type == ButtonPress && ev.xbutton.button == 3) {   /* segurar num campo: Copiar/Colar/Selecionar tudo */
            int z = zona_em(ev.xbutton.x, ev.xbutton.y), f = F_NADA;
            if (z == Z_S1) f = F_S1; else if (z == Z_S2) f = F_S2; else if (z == Z_BUSCA) f = F_BUSCA;
            else if (z >= Z_ED && z < Z_ED + 5) f = F_ED0 + z - Z_ED;
            if (!est_mt.aberto && f != F_NADA) {
                if (foco != f) { foca(f); desenha(); }
                est_mt_abre(ev.xbutton.x, ev.xbutton.y, f == F_S1 || f == F_S2 || f == F_ED0 + 2); alvo = -2; desenha();
            }
        } else if (ev.type == ButtonPress && (ev.xbutton.button == 4 || ev.xbutton.button == 5)) {
            double dlt = ev.xbutton.button == 4 ? -60 : 60; if (tela == T_EDITA) rol_ed += dlt; else rol += dlt; desenha();
        } else if (ev.type == ButtonPress && ev.xbutton.button == 1) {
            est_gesto_aperta(&gst, &ev.xbutton);   /* 23/12 (NO6): toque × rolagem */
            ultimo = time(NULL);
            if (est_mt_aperta(ev.xbutton.x, ev.xbutton.y)) { alvo = -2; continue; }
            int z = zona_em(ev.xbutton.x, ev.xbutton.y);
            alvo = z; py0 = ev.xbutton.y; arrastou = 0; rol0 = tela == T_EDITA ? rol_ed : rol;
            if (z != Z_LISTA && z != -1) { est_realca(cr, sup, ev.xbutton.x, ev.xbutton.y); XFlush(d); }
        } else if (ev.type == MotionNotify && alvo != -2) {
            while (XCheckTypedWindowEvent(d, win, MotionNotify, &ev)) ;
            est_gesto_move(&gst, ev.xmotion.x, ev.xmotion.y);
            int dy = ev.xmotion.y - py0;
            int rolavel = (tela == T_LISTA && (alvo == Z_LISTA || (alvo >= Z_ITEM && alvo < Z_ITEM + nvis))) ||
                          (tela == T_EDITA && foco == F_NADA && (alvo == -1 || (alvo >= Z_ED && alvo < Z_ED + 5)));
            if (rolavel && (arrastou || abs(dy) > 14)) { arrastou = 1; if (tela == T_EDITA) rol_ed = rol0 - dy; else rol = rol0 - dy; desenha(); }
        } else if (ev.type == ButtonRelease && ev.xbutton.button == 1) {
            if (alvo == -2) { alvo = -1; desenha(); continue; }
            int z = zona_em(ev.xbutton.x, ev.xbutton.y);
            int gclique = est_gesto_clique(&gst, &ev.xbutton);   /* 23/12 (NO6): item da lista só com toque curto e parado */
            if (!arrastou) {
                if (est_mt.aberto) toque(z);
                else if (alvo >= Z_ITEM ? gclique : z == alvo) toque(alvo);
            }
            alvo = -1; arrastou = 0; if (!sair) desenha();
        }
    }
    if (clip_pend) limpa_clip();   /* saindo antes dos 30 s: limpa já */
    if (aberto) kdbx_fecha(&K);
    apaga_seg();
    if (teclado_vis) est_executa("teclado esconder");
    XDestroyWindow(d, win); XCloseDisplay(d);
    return escolher ? codigo_saida : 0;
}
