/* kdbx.c — KDBX 4 (ver kdbx.h). 21/12/2026, Brisa Senhas 0.1 (alfa). */
#define _GNU_SOURCE
#include "kdbx.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <expat.h>
#include <zlib.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#ifdef KDBX_LIBARGON2
#include <argon2.h>
#else
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#endif

static const unsigned char UUID_AES[16] = {0x31,0xc1,0xf2,0xe6,0xbf,0x71,0x43,0x50,0xbe,0x58,0x05,0x21,0x6a,0xfc,0x5a,0xff};
static const unsigned char UUID_CHACHA[16] = {0xd6,0x03,0x8a,0x2b,0x8b,0x6f,0x4c,0xb5,0xa5,0x24,0x33,0x9a,0x31,0xdb,0xb5,0x9a};
static const unsigned char UUID_ARGON2D[16] = {0xef,0x63,0x6d,0xdf,0x8c,0x29,0x44,0x4b,0x91,0xf7,0xa9,0xa4,0x03,0xe3,0x0a,0x0c};
static const unsigned char UUID_ARGON2ID[16] = {0x9e,0x29,0x8b,0x19,0x56,0xdb,0x47,0x73,0xb2,0x3d,0xfc,0x3e,0xc6,0xf0,0xa1,0xe6};
static const unsigned char UUID_AESKDF[16] = {0xc9,0xd9,0xf3,0x9a,0x62,0x8a,0x44,0x60,0xbf,0x74,0x0d,0x08,0xc1,0x8a,0x4f,0xea};
#define MEM_MAX (160ULL << 20)   /* Argon2 acima disso não cabe no tablet (256 MB) */

void kdbx_limpa(void *p, size_t n) { if (p && n) OPENSSL_cleanse(p, n); }
#define ERRO(c, ...) do { if (erro) snprintf(erro, ne, __VA_ARGS__); r = (c); goto fim; } while (0)

static uint32_t le32(const unsigned char *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const unsigned char *p) { return le32(p) | (uint64_t)le32(p + 4) << 32; }
static void pe32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = v >> (8 * i); }
static void pe64(unsigned char *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = v >> (8 * i); }

/* ---------------------------------------------------------------- buffer crescente */
typedef struct { unsigned char *d; size_t n, cap; } Buf;
static int bput(Buf *b, const void *p, size_t n) {
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 4096; while (c < b->n + n + 1) c *= 2;
        unsigned char *x = malloc(c); if (!x) return -1;
        if (b->d) { memcpy(x, b->d, b->n); kdbx_limpa(b->d, b->cap); free(b->d); }   /* nada de segredo solto no heap */
        b->d = x; b->cap = c;
    }
    memcpy(b->d + b->n, p, n); b->n += n; b->d[b->n] = 0; return 0;
}
static int bputs(Buf *b, const char *s) { return bput(b, s, strlen(s)); }
static void bfree(Buf *b) { if (b->d) { kdbx_limpa(b->d, b->cap); free(b->d); } memset(b, 0, sizeof *b); }

/* ---------------------------------------------------------------- cripto */
static void sha256(const void *a, size_t na, const void *b, size_t nb, unsigned char *o) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    EVP_DigestUpdate(c, a, na); if (b) EVP_DigestUpdate(c, b, nb); EVP_DigestFinal_ex(c, o, NULL); EVP_MD_CTX_free(c);
}
static void hmac_chave_bloco(const unsigned char *base64b, uint64_t i, unsigned char *o) {   /* SHA-512(LE64(i) ‖ base) */
    unsigned char ib[8]; pe64(ib, i);
    EVP_MD_CTX *c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha512(), NULL);
    EVP_DigestUpdate(c, ib, 8); EVP_DigestUpdate(c, base64b, 64); EVP_DigestFinal_ex(c, o, NULL); EVP_MD_CTX_free(c);
}
static void hmac256(const unsigned char *k64, const unsigned char *a, size_t na, const unsigned char *b, size_t nb,
                    const unsigned char *c, size_t nc, unsigned char *o) {
    EVP_MAC *m = EVP_MAC_fetch(NULL, "HMAC", NULL); EVP_MAC_CTX *x = EVP_MAC_CTX_new(m);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0), OSSL_PARAM_construct_end() };
    EVP_MAC_init(x, k64, 64, p);
    if (a) EVP_MAC_update(x, a, na);
    if (b) EVP_MAC_update(x, b, nb);
    if (c) EVP_MAC_update(x, c, nc);
    size_t ol; EVP_MAC_final(x, o, &ol, 32); EVP_MAC_CTX_free(x); EVP_MAC_free(m);
}
static int kdf_roda(Kdbx *k, const unsigned char *comp, char *erro, size_t ne) {
    int r = 0;
    if (k->kdf == KDF_AES) {
        unsigned char b[32]; memcpy(b, comp, 32); int ol;
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), NULL, k->salt, NULL);
        EVP_CIPHER_CTX_set_padding(c, 0);
        for (uint64_t i = 0; i < k->rounds; i++) EVP_EncryptUpdate(c, b, &ol, b, 32);
        EVP_CIPHER_CTX_free(c); sha256(b, 32, NULL, 0, k->chave); kdbx_limpa(b, 32);
        k->tem_chave = 1; return 0;
    }
    if (k->mem > MEM_MAX) ERRO(KDBX_ERR_MEM, "o cofre pede %llu MiB de memória (Argon2); o tablet aguenta até %llu MiB",
                               (unsigned long long)(k->mem >> 20), (unsigned long long)(MEM_MAX >> 20));
#ifdef KDBX_LIBARGON2
    if (argon2_hash((uint32_t)k->iter, (uint32_t)(k->mem / 1024), k->par, comp, 32, k->salt, 32, k->chave, 32, NULL, 0,
                    k->kdf == KDF_ARGON2D ? Argon2_d : Argon2_id, k->ver) != ARGON2_OK) ERRO(KDBX_ERR_MEM, "Argon2 falhou");
#else
    {
        EVP_KDF *f = EVP_KDF_fetch(NULL, k->kdf == KDF_ARGON2D ? "ARGON2D" : "ARGON2ID", NULL);
        if (!f) ERRO(KDBX_ERR_FORMATO, "Argon2 indisponível no OpenSSL");
        EVP_KDF_CTX *c = EVP_KDF_CTX_new(f);
        uint32_t it = (uint32_t)k->iter, mem = (uint32_t)(k->mem / 1024), lanes = k->par, thr = 1, ver = k->ver;
        OSSL_PARAM p[] = {
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)comp, 32),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, k->salt, 32),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &it),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &thr),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &ver),
            OSSL_PARAM_construct_end() };
        int ok = EVP_KDF_derive(c, k->chave, 32, p) == 1;
        EVP_KDF_CTX_free(c); EVP_KDF_free(f);
        if (!ok) ERRO(KDBX_ERR_MEM, "Argon2 falhou (memória?)");
    }
#endif
    k->tem_chave = 1;
fim:
    return r;
}
static void chave_composta(const char *senha, unsigned char *o) {
    unsigned char h[32]; sha256(senha, strlen(senha), NULL, 0, h); sha256(h, 32, NULL, 0, o); kdbx_limpa(h, 32);
}
/* chave da cifra e base do HMAC a partir da semente do arquivo */
static void chaves(Kdbx *k, const unsigned char *semente, unsigned char *cifra, unsigned char *hbase) {
    sha256(semente, 32, k->chave, 32, cifra);
    unsigned char um = 1; EVP_MD_CTX *c = EVP_MD_CTX_new(); EVP_DigestInit_ex(c, EVP_sha512(), NULL);
    EVP_DigestUpdate(c, semente, 32); EVP_DigestUpdate(c, k->chave, 32); EVP_DigestUpdate(c, &um, 1);
    EVP_DigestFinal_ex(c, hbase, NULL); EVP_MD_CTX_free(c);
}

/* ---------------------------------------------------------------- base64 e tempo */
static unsigned char *b64_dec(const char *s, size_t *n) {
    size_t l = 0; char *t = malloc(strlen(s) + 1); if (!t) return NULL;
    for (const char *p = s; *p; p++) if (*p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') t[l++] = *p;
    t[l] = 0;
    unsigned char *o = malloc(l / 4 * 3 + 4); if (!o) { free(t); return NULL; }
    int r = l ? EVP_DecodeBlock(o, (unsigned char *)t, (int)l) : 0;
    if (r < 0) { free(t); free(o); return NULL; }
    if (l >= 1 && t[l - 1] == '=') r--;
    if (l >= 2 && t[l - 2] == '=') r--;
    kdbx_limpa(t, l); free(t); *n = r; return o;
}
static char *b64_enc(const unsigned char *d, size_t n) {
    char *o = malloc(4 * ((n + 2) / 3) + 1); if (!o) return NULL;
    EVP_EncodeBlock((unsigned char *)o, d, (int)n); return o;
}
static char *agora_b64(void) {   /* KDBX4: int64 LE de segundos desde 0001-01-01 */
    unsigned char b[8]; pe64(b, (uint64_t)time(NULL) + 62135596800ULL); return b64_enc(b, 8);
}
static char *uuid_novo(void) { unsigned char u[16]; RAND_bytes(u, 16); return b64_enc(u, 16); }

/* ---------------------------------------------------------------- árvore */
KNo *kno_novo(KNo *pai, const char *nome, const char *texto) {
    KNo *n = calloc(1, sizeof *n); n->nome = strdup(nome);
    if (texto) { n->texto = strdup(texto); n->ntexto = strlen(texto); }
    if (pai) {
        if (pai->nf == pai->cap) { pai->cap = pai->cap ? pai->cap * 2 : 8; pai->f = realloc(pai->f, sizeof *pai->f * pai->cap); }
        pai->f[pai->nf++] = n; n->pai = pai;
    }
    return n;
}
static void kno_attr_poe(KNo *n, const char *a, const char *v) {
    for (int i = 0; i < n->nattr; i++) if (!strcmp(n->attr[2 * i], a)) { free(n->attr[2 * i + 1]); n->attr[2 * i + 1] = strdup(v); return; }
    n->attr = realloc(n->attr, sizeof(char *) * 2 * (n->nattr + 1));
    n->attr[2 * n->nattr] = strdup(a); n->attr[2 * n->nattr + 1] = strdup(v); n->nattr++;
}
const char *kno_attr(KNo *n, const char *a) {
    for (int i = 0; n && i < n->nattr; i++) if (!strcmp(n->attr[2 * i], a)) return n->attr[2 * i + 1];
    return NULL;
}
static void kno_libera(KNo *n) {
    if (!n) return;
    for (int i = 0; i < n->nf; i++) kno_libera(n->f[i]);
    free(n->f);
    for (int i = 0; i < 2 * n->nattr; i++) free(n->attr[i]);
    free(n->attr);
    if (n->texto) { kdbx_limpa(n->texto, n->ntexto); free(n->texto); }
    free(n->nome); free(n);
}
static void kno_solta(KNo *n) {   /* tira do pai sem liberar */
    KNo *p = n->pai; if (!p) return;
    for (int i = 0; i < p->nf; i++) if (p->f[i] == n) { memmove(p->f + i, p->f + i + 1, sizeof *p->f * (p->nf - i - 1)); p->nf--; break; }
    n->pai = NULL;
}
static void kno_poe(KNo *pai, KNo *n) {
    if (pai->nf == pai->cap) { pai->cap = pai->cap ? pai->cap * 2 : 8; pai->f = realloc(pai->f, sizeof *pai->f * pai->cap); }
    pai->f[pai->nf++] = n; n->pai = pai;
}
void kno_tira(KNo *n) { kno_solta(n); kno_libera(n); }
KNo *kno_filho(KNo *n, const char *nome) {
    for (int i = 0; n && i < n->nf; i++) if (!strcmp(n->f[i]->nome, nome)) return n->f[i];
    return NULL;
}
static void kno_texto(KNo *n, const char *t) {
    if (n->texto) { kdbx_limpa(n->texto, n->ntexto); free(n->texto); }
    n->texto = strdup(t ? t : ""); n->ntexto = strlen(n->texto);
}
static KNo *kno_garante(KNo *pai, const char *nome) { KNo *n = kno_filho(pai, nome); return n ? n : kno_novo(pai, nome, NULL); }

/* ---------------------------------------------------------------- XML: leitura (expat) */
/* Salsa20 (fluxo interno dos cofres KDBX 3.1 do KeePass 2; o OpenSSL não tem) */
typedef struct { uint32_t s[16]; unsigned char ks[64]; int pos; } Salsa;
#define ROTL(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
static void salsa_bloco(Salsa *z) {
    uint32_t x[16]; memcpy(x, z->s, sizeof x);
    for (int i = 0; i < 10; i++) {
#define QR(a, b, c, d) x[b] ^= ROTL(x[a] + x[d], 7); x[c] ^= ROTL(x[b] + x[a], 9); x[d] ^= ROTL(x[c] + x[b], 13); x[a] ^= ROTL(x[d] + x[c], 18)
        QR(0, 4, 8, 12); QR(5, 9, 13, 1); QR(10, 14, 2, 6); QR(15, 3, 7, 11);
        QR(0, 1, 2, 3); QR(5, 6, 7, 4); QR(10, 11, 8, 9); QR(15, 12, 13, 14);
#undef QR
    }
    for (int i = 0; i < 16; i++) pe32(z->ks + 4 * i, x[i] + z->s[i]);
    if (!++z->s[8]) z->s[9]++;
    z->pos = 0; kdbx_limpa(x, sizeof x);
}
static void salsa_ini(Salsa *z, const unsigned char *k32, const unsigned char *n8) {
    static const uint32_t C[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    z->s[0] = C[0]; z->s[5] = C[1]; z->s[10] = C[2]; z->s[15] = C[3];
    for (int i = 0; i < 4; i++) { z->s[1 + i] = le32(k32 + 4 * i); z->s[11 + i] = le32(k32 + 16 + 4 * i); }
    z->s[6] = le32(n8); z->s[7] = le32(n8 + 4); z->s[8] = z->s[9] = 0; z->pos = 64;
}
static void salsa_xor(Salsa *z, unsigned char *d, size_t n) { for (size_t i = 0; i < n; i++) { if (z->pos == 64) salsa_bloco(z); d[i] ^= z->ks[z->pos++]; } }
typedef struct { KNo *raiz, *cur; EVP_CIPHER_CTX *fluxo; Salsa *sal; int erro; } Ler;
static void fluxo_xor(EVP_CIPHER_CTX *c, unsigned char *d, size_t n) { int ol; EVP_EncryptUpdate(c, d, &ol, d, (int)n); }
static void XMLCALL x_ini(void *u, const char *nome, const char **at) {
    Ler *l = u; KNo *n = kno_novo(l->cur, nome, NULL);
    for (int i = 0; at[i]; i += 2) kno_attr_poe(n, at[i], at[i + 1]);
    if (!l->raiz) l->raiz = n;
    l->cur = n;
}
static void XMLCALL x_txt(void *u, const char *s, int len) {
    Ler *l = u; KNo *n = l->cur; if (!n) return;
    char *t = malloc(n->ntexto + len + 1); if (!t) { l->erro = 1; return; }
    if (n->texto) { memcpy(t, n->texto, n->ntexto); kdbx_limpa(n->texto, n->ntexto); free(n->texto); }
    memcpy(t + n->ntexto, s, len); n->ntexto += len; t[n->ntexto] = 0; n->texto = t;
}
static void XMLCALL x_fim(void *u, const char *nome) {
    (void)nome; Ler *l = u; KNo *n = l->cur; if (!n) return;
    if (n->nf && n->texto) {   /* espaço entre elementos: fora */
        int so_esp = 1; for (size_t i = 0; i < n->ntexto; i++) if (!strchr(" \t\r\n", n->texto[i])) so_esp = 0;
        if (so_esp) { free(n->texto); n->texto = NULL; n->ntexto = 0; }
    }
    const char *p = kno_attr(n, "Protected");
    if (p && !strcasecmp(p, "True")) {
        size_t m = 0; unsigned char *b = b64_dec(n->texto ? n->texto : "", &m);
        if (!b) l->erro = 1;
        else {
            if (l->sal) salsa_xor(l->sal, b, m); else fluxo_xor(l->fluxo, b, m);
            if (n->texto) { kdbx_limpa(n->texto, n->ntexto); free(n->texto); }
            n->texto = malloc(m + 1); memcpy(n->texto, b, m); n->texto[m] = 0; n->ntexto = m; kdbx_limpa(b, m); free(b);
        }
        n->prot = 1;
    }
    l->cur = n->pai;
}

/* ---------------------------------------------------------------- XML: escrita */
static void esc(Buf *b, const char *s, size_t n, int attr) {
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '&') bputs(b, "&amp;"); else if (c == '<') bputs(b, "&lt;"); else if (c == '>') bputs(b, "&gt;");
        else if (attr && c == '"') bputs(b, "&quot;");
        else if (c == '\r') bputs(b, "&#13;");
        else bput(b, &c, 1);
    }
}
static int x_grava(Buf *b, KNo *n, int nivel, EVP_CIPHER_CTX *fluxo) {
    for (int i = 0; i < nivel; i++) bputs(b, "\t");
    bputs(b, "<"); bputs(b, n->nome);
    for (int i = 0; i < n->nattr; i++) {
        bputs(b, " "); bputs(b, n->attr[2 * i]); bputs(b, "=\""); esc(b, n->attr[2 * i + 1], strlen(n->attr[2 * i + 1]), 1); bputs(b, "\"");
    }
    if (n->prot) {
        size_t m = n->ntexto; unsigned char *t = malloc(m + 1); if (!t) return -1;
        if (m) memcpy(t, n->texto, m);
        fluxo_xor(fluxo, t, m);
        char *e = b64_enc(t, m); free(t); if (!e) return -1;
        bputs(b, ">"); bputs(b, e); free(e); bputs(b, "</"); bputs(b, n->nome); bputs(b, ">\n");
        return 0;
    }
    if (!n->nf && (!n->texto || !n->ntexto)) { bputs(b, " />\n"); return 0; }
    bputs(b, ">");
    if (n->texto && n->ntexto) esc(b, n->texto, n->ntexto, 0);
    if (n->nf) {
        bputs(b, "\n");
        for (int i = 0; i < n->nf; i++) if (x_grava(b, n->f[i], nivel + 1, fluxo)) return -1;
        for (int i = 0; i < nivel; i++) bputs(b, "\t");
    }
    bputs(b, "</"); bputs(b, n->nome); bputs(b, ">\n");
    return 0;
}

/* ---------------------------------------------------------------- VariantDictionary (parâmetros do KDF) */
static int vd_le(Kdbx *k, const unsigned char *p, size_t n) {
    if (n < 2 || p[1] != 1) return -1;
    size_t i = 2; int achou = 0;
    while (i < n) {
        unsigned t = p[i++]; if (!t) break;
        if (i + 4 > n) return -1;
        uint32_t kl = le32(p + i); i += 4;
        if (i + kl + 4 > n) return -1;
        char kn[32]; snprintf(kn, sizeof kn, "%.*s", (int)(kl < 31 ? kl : 31), p + i); i += kl;
        uint32_t vl = le32(p + i); i += 4; if (i + vl > n) return -1;
        const unsigned char *v = p + i; i += vl;
        if (!strcmp(kn, "$UUID") && vl == 16) {
            if (!memcmp(v, UUID_ARGON2D, 16)) k->kdf = KDF_ARGON2D;
            else if (!memcmp(v, UUID_ARGON2ID, 16)) k->kdf = KDF_ARGON2ID;
            else if (!memcmp(v, UUID_AESKDF, 16)) k->kdf = KDF_AES;
            else return -2;
            achou = 1;
        } else if (!strcmp(kn, "S") && vl == 32) memcpy(k->salt, v, 32);
        else if (!strcmp(kn, "M") && vl == 8) k->mem = le64(v);
        else if (!strcmp(kn, "I") && vl == 8) k->iter = le64(v);
        else if (!strcmp(kn, "R") && vl == 8) k->rounds = le64(v);
        else if (!strcmp(kn, "P") && vl == 4) k->par = le32(v);
        else if (!strcmp(kn, "V") && vl == 4) k->ver = le32(v);
    }
    return achou ? 0 : -1;
}
static void vd_item(Buf *b, unsigned t, const char *k, const void *v, uint32_t vl) {
    unsigned char h[4]; unsigned char tt = t; bput(b, &tt, 1);
    pe32(h, strlen(k)); bput(b, h, 4); bputs(b, k); pe32(h, vl); bput(b, h, 4); bput(b, v, vl);
}
static void vd_grava(Kdbx *k, Buf *b) {
    unsigned char ver[2] = {0, 1}; bput(b, ver, 2);
    unsigned char u8[8], u4[4];
    if (k->kdf == KDF_AES) {
        vd_item(b, 0x42, "$UUID", UUID_AESKDF, 16);
        pe64(u8, k->rounds); vd_item(b, 0x05, "R", u8, 8);
        vd_item(b, 0x42, "S", k->salt, 32);
    } else {
        vd_item(b, 0x42, "$UUID", k->kdf == KDF_ARGON2D ? UUID_ARGON2D : UUID_ARGON2ID, 16);
        pe64(u8, k->iter); vd_item(b, 0x05, "I", u8, 8);
        pe64(u8, k->mem); vd_item(b, 0x05, "M", u8, 8);
        pe32(u4, k->par); vd_item(b, 0x04, "P", u4, 4);
        vd_item(b, 0x42, "S", k->salt, 32);
        pe32(u4, k->ver); vd_item(b, 0x04, "V", u4, 4);
    }
    unsigned char z = 0; bput(b, &z, 1);
}

/* ---------------------------------------------------------------- gzip */
static int inflar(const unsigned char *d, size_t n, Buf *o) {
    z_stream z; memset(&z, 0, sizeof z);
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) return -1;
    z.next_in = (unsigned char *)d; z.avail_in = n; unsigned char t[16384]; int r;
    do {
        z.next_out = t; z.avail_out = sizeof t; r = inflate(&z, Z_NO_FLUSH);
        if (r != Z_OK && r != Z_STREAM_END) { inflateEnd(&z); kdbx_limpa(t, sizeof t); return -1; }
        bput(o, t, sizeof t - z.avail_out);
    } while (r != Z_STREAM_END);
    inflateEnd(&z); kdbx_limpa(t, sizeof t); return 0;
}
static int deflar(const unsigned char *d, size_t n, Buf *o) {
    z_stream z; memset(&z, 0, sizeof z);
    if (deflateInit2(&z, 6, Z_DEFLATED, 16 + MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;
    z.next_in = (unsigned char *)d; z.avail_in = n; unsigned char t[16384]; int r;
    do {
        z.next_out = t; z.avail_out = sizeof t; r = deflate(&z, Z_FINISH);
        bput(o, t, sizeof t - z.avail_out);
    } while (r == Z_OK);
    deflateEnd(&z); kdbx_limpa(t, sizeof t); return r == Z_STREAM_END ? 0 : -1;
}

/* ---------------------------------------------------------------- abrir */
static EVP_CIPHER_CTX *fluxo_interno(const unsigned char *chave, size_t n) {
    unsigned char h[64], iv[16] = {0};
    EVP_Digest(chave, n, h, NULL, EVP_sha512(), NULL);
    memcpy(iv + 4, h + 32, 12);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); EVP_EncryptInit_ex(c, EVP_chacha20(), NULL, h, iv);
    kdbx_limpa(h, 64); return c;
}
/* KDBX 3.1 (KeePass 2 sem recursos do 4, keepassxc-cli): só leitura nesta alfa (gravar exigiria converter os anexos) */
static int abre3(Kdbx *k, const unsigned char *f, size_t nf, const char *senha, char *erro, size_t ne) {
    int r = 0; Buf cl = {0}, bl = {0}, gz = {0};
    unsigned char semente[32], iv[16], ini[32], psk[64], cifra_k[32], comp[32]; size_t npsk = 0; int niv = 0, tem = 0; uint32_t fid = 0;
    Salsa sal; EVP_CIPHER_CTX *fl = NULL; XML_Parser xp = NULL; Ler ler = {0};
    size_t i = 12; k->kdf = KDF_AES; k->gzip = 0; k->cifra = -1; k->so_leitura = 1;
    for (;;) {
        if (i + 3 > nf) ERRO(KDBX_ERR_FORMATO, "cabeçalho cortado");
        unsigned id = f[i]; uint32_t l = f[i + 1] | f[i + 2] << 8; i += 3;
        if (i + l > nf) ERRO(KDBX_ERR_FORMATO, "cabeçalho cortado");
        const unsigned char *v = f + i; i += l;
        if (id == 0) break;
        if (id == 2 && l == 16) { if (!memcmp(v, UUID_AES, 16)) k->cifra = KDBX_AES; else if (!memcmp(v, UUID_CHACHA, 16)) k->cifra = KDBX_CHACHA; else ERRO(KDBX_ERR_FORMATO, "cifra não suportada (use AES-256 ou ChaCha20)"); }
        else if (id == 3 && l == 4) k->gzip = le32(v) == 1;
        else if (id == 4 && l == 32) { memcpy(semente, v, 32); tem |= 1; }
        else if (id == 5 && l == 32) { memcpy(k->salt, v, 32); tem |= 2; }
        else if (id == 6 && l == 8) { k->rounds = le64(v); tem |= 4; }
        else if (id == 7 && (l == 16 || l == 12)) { memcpy(iv, v, l); niv = l; }
        else if (id == 8 && l <= 64) { memcpy(psk, v, l); npsk = l; }
        else if (id == 9 && l == 32) { memcpy(ini, v, 32); tem |= 8; }
        else if (id == 10 && l == 4) fid = le32(v);
    }
    if (tem != 15 || !niv || k->cifra < 0 || !npsk) ERRO(KDBX_ERR_FORMATO, "cabeçalho incompleto");
    chave_composta(senha, comp);
    if ((r = kdf_roda(k, comp, erro, ne))) goto fim;
    sha256(semente, 32, k->chave, 32, cifra_k);
    {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int ol = 0, ol2 = 0; unsigned char iv16[16] = {0};
        if (k->cifra == KDBX_AES) EVP_DecryptInit_ex(c, EVP_aes_256_cbc(), NULL, cifra_k, iv);
        else { memcpy(iv16 + 4, iv, 12); EVP_DecryptInit_ex(c, EVP_chacha20(), NULL, cifra_k, iv16); }
        cl.cap = nf - i + 64; cl.d = malloc(cl.cap);
        int ok = EVP_DecryptUpdate(c, cl.d, &ol, f + i, (int)(nf - i)) == 1 && EVP_DecryptFinal_ex(c, cl.d + ol, &ol2) == 1;
        EVP_CIPHER_CTX_free(c); cl.n = ol + ol2;
        if (!ok || cl.n < 32 || memcmp(cl.d, ini, 32)) ERRO(KDBX_ERR_SENHA, "senha incorreta");
    }
    for (size_t p = 32;;) {   /* blocos com SHA-256 */
        if (p + 40 > cl.n) ERRO(KDBX_ERR_FORMATO, "blocos cortados");
        uint32_t l = le32(cl.d + p + 36); const unsigned char *h = cl.d + p + 4; p += 40;
        if (!l) break;
        if (p + l > cl.n) ERRO(KDBX_ERR_FORMATO, "bloco cortado");
        unsigned char x[32]; sha256(cl.d + p, l, NULL, 0, x); if (memcmp(x, h, 32)) ERRO(KDBX_ERR_FORMATO, "bloco corrompido");
        bput(&bl, cl.d + p, l); p += l;
    }
    Buf *in = &bl;
    if (k->gzip) { if (inflar(bl.d, bl.n, &gz)) ERRO(KDBX_ERR_FORMATO, "dados corrompidos (gzip)"); in = &gz; }
    if (fid == 2) { unsigned char h[32]; static const unsigned char N[8] = {0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A};
                    sha256(psk, npsk, NULL, 0, h); salsa_ini(&sal, h, N); kdbx_limpa(h, 32); ler.sal = &sal; }
    else if (fid == 3) { fl = fluxo_interno(psk, npsk); ler.fluxo = fl; }
    else ERRO(KDBX_ERR_FORMATO, "fluxo interno %u não suportado", fid);
    xp = XML_ParserCreate(NULL); XML_SetUserData(xp, &ler);
    XML_SetElementHandler(xp, x_ini, x_fim); XML_SetCharacterDataHandler(xp, x_txt);
    if (XML_Parse(xp, (const char *)in->d, (int)in->n, 1) != XML_STATUS_OK || ler.erro || !ler.raiz) ERRO(KDBX_ERR_FORMATO, "XML inválido");
    k->doc = ler.raiz; ler.raiz = NULL;
fim:
    if (xp) XML_ParserFree(xp);
    if (ler.raiz) kno_libera(ler.raiz);
    if (fl) EVP_CIPHER_CTX_free(fl);
    kdbx_limpa(&sal, sizeof sal); kdbx_limpa(comp, 32); kdbx_limpa(cifra_k, 32); kdbx_limpa(psk, sizeof psk);
    bfree(&cl); bfree(&bl); bfree(&gz);
    return r;
}
int kdbx_abre(const char *arq, const char *senha, Kdbx *k, char *erro, size_t ne) {
    memset(k, 0, sizeof *k);
    int r = 0; unsigned char *f = NULL; size_t nf = 0; Buf pl = {0}, cl = {0}, gz = {0};
    unsigned char semente[32], iv[16], cifra_k[32], hbase[64], comp[32]; int niv = 0, tem_sem = 0, tem_cif = 0;
    EVP_CIPHER_CTX *fl = NULL; XML_Parser xp = NULL; Ler ler = {0};
    {
        FILE *a = fopen(arq, "rb"); if (!a) ERRO(KDBX_ERR_IO, "não abri %s: %s", arq, strerror(errno));
        fseek(a, 0, SEEK_END); long t = ftell(a); fseek(a, 0, SEEK_SET);
        if (t < 12 || t > (64L << 20)) { fclose(a); ERRO(KDBX_ERR_FORMATO, "arquivo não é um cofre KeePass"); }
        f = malloc(t); nf = fread(f, 1, t, a); fclose(a);
    }
    if (le32(f) != 0x9AA2D903 || le32(f + 4) != 0xB54BFB67) ERRO(KDBX_ERR_FORMATO, "arquivo não é um cofre KeePass");
    k->versao = le32(f + 8);
    if ((k->versao >> 16) == 3) { r = abre3(k, f, nf, senha, erro, ne); goto fim; }
    if ((k->versao >> 16) != 4) ERRO(KDBX_ERR_FORMATO, "cofre KDBX %u.%u não suportado", k->versao >> 16, k->versao & 0xffff);
    size_t i = 12;
    k->gzip = 0; k->cifra = -1;
    for (;;) {
        if (i + 5 > nf) ERRO(KDBX_ERR_FORMATO, "cabeçalho cortado");
        unsigned id = f[i]; uint32_t l = le32(f + i + 1); i += 5;
        if (i + l > nf) ERRO(KDBX_ERR_FORMATO, "cabeçalho cortado");
        const unsigned char *v = f + i; i += l;
        if (id == 0) break;
        if (id == 2 && l == 16) { if (!memcmp(v, UUID_AES, 16)) k->cifra = KDBX_AES; else if (!memcmp(v, UUID_CHACHA, 16)) k->cifra = KDBX_CHACHA; else ERRO(KDBX_ERR_FORMATO, "cifra não suportada (use AES-256 ou ChaCha20)"); tem_cif = 1; }
        else if (id == 3 && l == 4) k->gzip = le32(v) == 1;
        else if (id == 4 && l == 32) { memcpy(semente, v, 32); tem_sem = 1; }
        else if (id == 7 && (l == 16 || l == 12)) { memcpy(iv, v, l); niv = l; }
        else if (id == 11) { int x = vd_le(k, v, l); if (x == -2) ERRO(KDBX_ERR_FORMATO, "KDF não suportado"); if (x) ERRO(KDBX_ERR_FORMATO, "parâmetros do KDF inválidos"); }
        else if (id == 12) { k->pub = malloc(l); memcpy(k->pub, v, l); k->npub = l; }
    }
    size_t hfim = i;
    if (!tem_cif || !tem_sem || !niv || hfim + 64 > nf) ERRO(KDBX_ERR_FORMATO, "cabeçalho incompleto");
    { unsigned char h[32]; sha256(f, hfim, NULL, 0, h); if (memcmp(h, f + hfim, 32)) ERRO(KDBX_ERR_FORMATO, "cabeçalho corrompido"); }
    chave_composta(senha, comp);
    if ((r = kdf_roda(k, comp, erro, ne))) goto fim;
    chaves(k, semente, cifra_k, hbase);
    {
        unsigned char hk[64], h[32]; hmac_chave_bloco(hbase, UINT64_MAX, hk);
        hmac256(hk, f, hfim, NULL, 0, NULL, 0, h); kdbx_limpa(hk, 64);
        if (memcmp(h, f + hfim + 32, 32)) ERRO(KDBX_ERR_SENHA, "senha incorreta");
    }
    /* blocos com HMAC */
    i = hfim + 64;
    for (uint64_t b = 0;; b++) {
        if (i + 36 > nf) ERRO(KDBX_ERR_FORMATO, "blocos cortados");
        const unsigned char *hm = f + i; uint32_t l = le32(f + i + 32); i += 36;
        if (i + l > nf) ERRO(KDBX_ERR_FORMATO, "bloco cortado");
        unsigned char hk[64], h[32], ib[8], lb[4]; hmac_chave_bloco(hbase, b, hk); pe64(ib, b); pe32(lb, l);
        hmac256(hk, ib, 8, lb, 4, f + i, l, h); kdbx_limpa(hk, 64);
        if (memcmp(h, hm, 32)) ERRO(KDBX_ERR_FORMATO, "bloco %llu corrompido", (unsigned long long)b);
        if (!l) break;
        bput(&pl, f + i, l); i += l;
    }
    /* decifra */
    {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int ol = 0, ol2 = 0;
        unsigned char iv16[16] = {0};
        if (k->cifra == KDBX_AES) EVP_DecryptInit_ex(c, EVP_aes_256_cbc(), NULL, cifra_k, iv);
        else { memcpy(iv16 + 4, iv, 12); EVP_DecryptInit_ex(c, EVP_chacha20(), NULL, cifra_k, iv16); }
        cl.cap = pl.n + 64; cl.d = malloc(cl.cap);
        int ok = EVP_DecryptUpdate(c, cl.d, &ol, pl.d, (int)pl.n) == 1 && EVP_DecryptFinal_ex(c, cl.d + ol, &ol2) == 1;
        EVP_CIPHER_CTX_free(c); cl.n = ol + ol2;
        if (!ok) ERRO(KDBX_ERR_FORMATO, "dados corrompidos (decifrar)");
    }
    Buf *in = &cl;
    if (k->gzip) { if (inflar(cl.d, cl.n, &gz)) ERRO(KDBX_ERR_FORMATO, "dados corrompidos (gzip)"); in = &gz; }
    /* cabeçalho interno */
    i = 0; uint32_t fluxo_id = 0;
    for (;;) {
        if (i + 5 > in->n) ERRO(KDBX_ERR_FORMATO, "cabeçalho interno cortado");
        unsigned id = in->d[i]; uint32_t l = le32(in->d + i + 1); i += 5;
        if (i + l > in->n) ERRO(KDBX_ERR_FORMATO, "cabeçalho interno cortado");
        unsigned char *v = in->d + i; i += l;
        if (id == 0) break;
        if (id == 1 && l == 4) fluxo_id = le32(v);
        else if (id == 2) { if (fl) EVP_CIPHER_CTX_free(fl); fl = fluxo_interno(v, l); }
        else if (id == 3) {
            k->bin = realloc(k->bin, sizeof *k->bin * (k->nbin + 1));
            k->bin[k->nbin].d = malloc(l ? l : 1); memcpy(k->bin[k->nbin].d, v, l); k->bin[k->nbin].n = l; k->nbin++;
        }
    }
    if (fluxo_id != 3 || !fl) ERRO(KDBX_ERR_FORMATO, "fluxo interno %u não suportado", fluxo_id);
    ler.fluxo = fl;
    xp = XML_ParserCreate(NULL); XML_SetUserData(xp, &ler);
    XML_SetElementHandler(xp, x_ini, x_fim); XML_SetCharacterDataHandler(xp, x_txt);
    if (XML_Parse(xp, (const char *)in->d + i, (int)(in->n - i), 1) != XML_STATUS_OK || ler.erro || !ler.raiz)
        ERRO(KDBX_ERR_FORMATO, "XML inválido");
    k->doc = ler.raiz; ler.raiz = NULL;
fim:
    if (xp) XML_ParserFree(xp);
    if (ler.raiz) kno_libera(ler.raiz);
    if (fl) EVP_CIPHER_CTX_free(fl);
    kdbx_limpa(comp, 32); kdbx_limpa(cifra_k, 32); kdbx_limpa(hbase, 64);
    bfree(&pl); bfree(&cl); bfree(&gz);
    if (f) { kdbx_limpa(f, nf); free(f); }
    if (r) kdbx_fecha(k);
    return r;
}

/* ---------------------------------------------------------------- gravar */
int kdbx_grava(Kdbx *k, const char *arq, char *erro, size_t ne) {
    int r = 0; Buf x = {0}, in = {0}, gz = {0}, cif = {0}, h = {0}, out = {0};
    unsigned char semente[32], iv[16], chave_in[64], cifra_k[32], hbase[64]; int niv = k->cifra == KDBX_AES ? 16 : 12;
    EVP_CIPHER_CTX *fl = NULL; FILE *a = NULL; char tmp[600];
    if (!k->doc || !k->tem_chave) ERRO(KDBX_ERR_FORMATO, "cofre fechado");
    if (k->so_leitura) ERRO(KDBX_ERR_FORMATO, "cofre KDBX 3.1 aberto só para leitura (no KeePassXC: Banco de dados → Configurações → Formato KDBX 4)");
    RAND_bytes(semente, 32); RAND_bytes(iv, niv); RAND_bytes(chave_in, 64);
    fl = fluxo_interno(chave_in, 64);
    bputs(&x, "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n");
    if (x_grava(&x, k->doc, 0, fl)) ERRO(KDBX_ERR_MEM, "sem memória");
    /* cabeçalho interno + XML */
    unsigned char t5[5];
    t5[0] = 1; pe32(t5 + 1, 4); bput(&in, t5, 5); { unsigned char v[4]; pe32(v, 3); bput(&in, v, 4); }
    t5[0] = 2; pe32(t5 + 1, 64); bput(&in, t5, 5); bput(&in, chave_in, 64);
    for (int i = 0; i < k->nbin; i++) { t5[0] = 3; pe32(t5 + 1, k->bin[i].n); bput(&in, t5, 5); bput(&in, k->bin[i].d, k->bin[i].n); }
    t5[0] = 0; pe32(t5 + 1, 0); bput(&in, t5, 5);
    bput(&in, x.d, x.n);
    Buf *pl = &in;
    if (k->gzip) { if (deflar(in.d, in.n, &gz)) ERRO(KDBX_ERR_MEM, "gzip falhou"); pl = &gz; }
    chaves(k, semente, cifra_k, hbase);
    {
        EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int ol = 0, ol2 = 0; unsigned char iv16[16] = {0};
        if (k->cifra == KDBX_AES) EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, cifra_k, iv);
        else { memcpy(iv16 + 4, iv, 12); EVP_EncryptInit_ex(c, EVP_chacha20(), NULL, cifra_k, iv16); }
        cif.cap = pl->n + 64; cif.d = malloc(cif.cap);
        int ok = EVP_EncryptUpdate(c, cif.d, &ol, pl->d, (int)pl->n) == 1 && EVP_EncryptFinal_ex(c, cif.d + ol, &ol2) == 1;
        EVP_CIPHER_CTX_free(c); cif.n = ol + ol2;
        if (!ok) ERRO(KDBX_ERR_MEM, "cifra falhou");
    }
    /* cabeçalho externo */
    unsigned char u4[4];
    pe32(u4, 0x9AA2D903); bput(&h, u4, 4); pe32(u4, 0xB54BFB67); bput(&h, u4, 4);
    pe32(u4, k->versao ? k->versao : 0x00040000); bput(&h, u4, 4);
#define CAMPO(id, p, n) do { t5[0] = (id); pe32(t5 + 1, (n)); bput(&h, t5, 5); bput(&h, (p), (n)); } while (0)
    CAMPO(2, k->cifra == KDBX_AES ? UUID_AES : UUID_CHACHA, 16);
    pe32(u4, k->gzip ? 1 : 0); CAMPO(3, u4, 4);
    CAMPO(4, semente, 32);
    CAMPO(7, iv, niv);
    { Buf vd = {0}; vd_grava(k, &vd); CAMPO(11, vd.d, vd.n); bfree(&vd); }
    if (k->pub) CAMPO(12, k->pub, k->npub);
    CAMPO(0, "\r\n\r\n", 4);
#undef CAMPO
    bput(&out, h.d, h.n);
    { unsigned char s[32]; sha256(h.d, h.n, NULL, 0, s); bput(&out, s, 32); }
    { unsigned char hk[64], s[32]; hmac_chave_bloco(hbase, UINT64_MAX, hk); hmac256(hk, h.d, h.n, NULL, 0, NULL, 0, s); bput(&out, s, 32); kdbx_limpa(hk, 64); }
    /* blocos de até 1 MiB + bloco vazio */
    for (uint64_t b = 0, pos = 0;; b++) {
        uint32_t l = cif.n - pos > (1u << 20) ? (1u << 20) : (uint32_t)(cif.n - pos);
        unsigned char hk[64], s[32], ib[8], lb[4]; hmac_chave_bloco(hbase, b, hk); pe64(ib, b); pe32(lb, l);
        hmac256(hk, ib, 8, lb, 4, cif.d + pos, l, s); kdbx_limpa(hk, 64);
        bput(&out, s, 32); bput(&out, lb, 4); bput(&out, cif.d + pos, l); pos += l;
        if (!l) break;
    }
    snprintf(tmp, sizeof tmp, "%s.gravando", arq);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (fd < 0) ERRO(KDBX_ERR_IO, "não gravei %s: %s", tmp, strerror(errno));
    a = fdopen(fd, "wb");
    if (fwrite(out.d, 1, out.n, a) != out.n || fflush(a) || fsync(fileno(a))) { fclose(a); a = NULL; unlink(tmp); ERRO(KDBX_ERR_IO, "não gravei: %s", strerror(errno)); }
    fclose(a); a = NULL;
    if (rename(tmp, arq)) { unlink(tmp); ERRO(KDBX_ERR_IO, "não gravei: %s", strerror(errno)); }
fim:
    if (fl) EVP_CIPHER_CTX_free(fl);
    kdbx_limpa(chave_in, 64); kdbx_limpa(cifra_k, 32); kdbx_limpa(hbase, 64);
    bfree(&x); bfree(&in); bfree(&gz); bfree(&cif); bfree(&h); bfree(&out);
    return r;
}

/* ---------------------------------------------------------------- cofre novo */
static KNo *times_novo(KNo *pai) {
    char *t = agora_b64(); KNo *x = kno_novo(pai, "Times", NULL);
    kno_novo(x, "CreationTime", t); kno_novo(x, "LastModificationTime", t); kno_novo(x, "LastAccessTime", t);
    kno_novo(x, "ExpiryTime", t); kno_novo(x, "Expires", "False"); kno_novo(x, "UsageCount", "0"); kno_novo(x, "LocationChanged", t);
    free(t); return x;
}
int kdbx_novo(Kdbx *k, const char *senha, const char *nome, uint32_t mem_kib, uint32_t iter) {
    memset(k, 0, sizeof *k);
    k->cifra = KDBX_CHACHA; k->gzip = 1; k->kdf = KDF_ARGON2ID; k->mem = (uint64_t)mem_kib * 1024; k->iter = iter; k->par = 2; k->ver = 0x13;
    k->versao = 0x00040000;
    RAND_bytes(k->salt, 32);
    unsigned char comp[32]; chave_composta(senha, comp); char e[120];
    int r = kdf_roda(k, comp, e, sizeof e); kdbx_limpa(comp, 32); if (r) return r;
    char *t = agora_b64(), *u = uuid_novo();
    KNo *doc = kno_novo(NULL, "KeePassFile", NULL), *m = kno_novo(doc, "Meta", NULL);
    kno_novo(m, "Generator", "Brisa Senhas"); kno_novo(m, "DatabaseName", nome); kno_novo(m, "DatabaseNameChanged", t);
    KNo *mp = kno_novo(m, "MemoryProtection", NULL);
    kno_novo(mp, "ProtectTitle", "False"); kno_novo(mp, "ProtectUserName", "False"); kno_novo(mp, "ProtectPassword", "True");
    kno_novo(mp, "ProtectURL", "False"); kno_novo(mp, "ProtectNotes", "False");
    kno_novo(m, "RecycleBinEnabled", "True"); kno_novo(m, "RecycleBinUUID", "AAAAAAAAAAAAAAAAAAAAAA==");
    KNo *root = kno_novo(doc, "Root", NULL), *g = kno_novo(root, "Group", NULL);
    kno_novo(g, "UUID", u); kno_novo(g, "Name", nome); kno_novo(g, "Notes", NULL); kno_novo(g, "IconID", "49");
    times_novo(g); kno_novo(g, "IsExpanded", "True");
    kno_novo(root, "DeletedObjects", NULL);
    free(t); free(u);
    k->doc = doc; return 0;
}
int kdbx_troca_senha(Kdbx *k, const char *senha) {
    unsigned char comp[32]; chave_composta(senha, comp); RAND_bytes(k->salt, 32); char e[120];
    int r = kdf_roda(k, comp, e, sizeof e); kdbx_limpa(comp, 32); return r;
}
void kdbx_fecha(Kdbx *k) {
    kno_libera(k->doc);
    for (int i = 0; i < k->nbin; i++) { kdbx_limpa(k->bin[i].d, k->bin[i].n); free(k->bin[i].d); }
    free(k->bin); free(k->pub);
    kdbx_limpa(k, sizeof *k);
}

/* ---------------------------------------------------------------- entradas */
static const char *lixeira_uuid(Kdbx *k) {
    KNo *m = kno_filho(k->doc, "Meta"); KNo *e = kno_filho(m, "RecycleBinEnabled"), *u = kno_filho(m, "RecycleBinUUID");
    if (e && e->texto && !strcasecmp(e->texto, "False")) return NULL;
    return u && u->texto && strcmp(u->texto, "AAAAAAAAAAAAAAAAAAAAAA==") ? u->texto : NULL;
}
static void junta(KNo *g, const char *lixo, KNo ***o, int *n, int *cap) {
    KNo *u = kno_filho(g, "UUID");
    if (lixo && u && u->texto && !strcmp(u->texto, lixo)) return;
    for (int i = 0; i < g->nf; i++) {
        KNo *c = g->f[i];
        if (!strcmp(c->nome, "Entry")) { if (*n == *cap) { *cap = *cap ? *cap * 2 : 64; *o = realloc(*o, sizeof **o * *cap); } (*o)[(*n)++] = c; }
        else if (!strcmp(c->nome, "Group")) junta(c, lixo, o, n, cap);
    }
}
int kdbx_entradas(Kdbx *k, KNo ***out) {
    *out = NULL; int n = 0, cap = 0;
    KNo *g = kno_filho(kno_filho(k->doc, "Root"), "Group"); if (!g) return 0;
    junta(g, lixeira_uuid(k), out, &n, &cap);
    return n;
}
static KNo *campo_no(KNo *e, const char *chave) {
    for (int i = 0; i < e->nf; i++) {
        KNo *s = e->f[i]; if (strcmp(s->nome, "String")) continue;
        KNo *kk = kno_filho(s, "Key"); if (kk && kk->texto && !strcmp(kk->texto, chave)) return s;
    }
    return NULL;
}
const char *kdbx_campo(KNo *e, const char *chave) {
    KNo *s = campo_no(e, chave); KNo *v = s ? kno_filho(s, "Value") : NULL;
    return v && v->texto ? v->texto : "";
}
void kdbx_poe_campo(Kdbx *k, KNo *e, const char *chave, const char *valor) {
    (void)k;
    KNo *s = campo_no(e, chave);
    if (!s) { s = kno_novo(e, "String", NULL); kno_novo(s, "Key", chave); }
    KNo *v = kno_garante(s, "Value"); kno_texto(v, valor);
    if (!strcmp(chave, "Password")) { v->prot = 1; kno_attr_poe(v, "Protected", "True"); }
}
const char *kdbx_grupo(KNo *e) { KNo *n = e->pai ? kno_filho(e->pai, "Name") : NULL; return n && n->texto ? n->texto : ""; }
void kdbx_tocou(KNo *e) {
    KNo *t = kno_garante(e, "Times"); char *a = agora_b64();
    kno_texto(kno_garante(t, "LastModificationTime"), a); kno_texto(kno_garante(t, "LastAccessTime"), a); free(a);
}
KNo *kdbx_nova_entrada(Kdbx *k) {
    KNo *g = kno_filho(kno_filho(k->doc, "Root"), "Group"); if (!g) return NULL;
    KNo *e = kno_novo(NULL, "Entry", NULL); char *u = uuid_novo();
    kno_novo(e, "UUID", u); kno_novo(e, "IconID", "0"); kno_novo(e, "ForegroundColor", NULL); kno_novo(e, "BackgroundColor", NULL);
    kno_novo(e, "OverrideURL", NULL); kno_novo(e, "Tags", NULL); times_novo(e); free(u);
    static const char *ch[] = {"Title", "UserName", "Password", "URL", "Notes"};
    for (int i = 0; i < 5; i++) kdbx_poe_campo(k, e, ch[i], "");
    kno_novo(e, "AutoType", NULL); kno_novo(e, "History", NULL);
    /* entra antes dos subgrupos (KeePass põe as entradas antes dos grupos) */
    int pos = g->nf; for (int i = 0; i < g->nf; i++) if (!strcmp(g->f[i]->nome, "Group")) { pos = i; break; }
    kno_poe(g, e); memmove(g->f + pos + 1, g->f + pos, sizeof *g->f * (g->nf - 1 - pos)); g->f[pos] = e;
    return e;
}
void kdbx_apaga_entrada(Kdbx *k, KNo *e) {
    KNo *m = kno_filho(k->doc, "Meta"), *en = kno_filho(m, "RecycleBinEnabled");
    KNo *root = kno_filho(k->doc, "Root"), *g = kno_filho(root, "Group");
    int com_lixeira = !(en && en->texto && !strcasecmp(en->texto, "False")) && g;
    if (com_lixeira) {
        const char *lu = lixeira_uuid(k); KNo *lix = NULL;
        if (lu) for (int i = 0; i < g->nf && !lix; i++) {
            KNo *c = g->f[i], *u = kno_filho(c, "UUID"); if (!strcmp(c->nome, "Group") && u && u->texto && !strcmp(u->texto, lu)) lix = c;
        }
        if (!lix) {
            lix = kno_novo(g, "Group", NULL); char *u = uuid_novo();
            kno_novo(lix, "UUID", u); kno_novo(lix, "Name", "Lixeira"); kno_novo(lix, "IconID", "43"); times_novo(lix);
            kno_novo(lix, "EnableAutoType", "false"); kno_novo(lix, "EnableSearching", "false");
            kno_texto(kno_garante(m, "RecycleBinUUID"), u); free(u);
        }
        if (e->pai == lix) { kno_tira(e); return; }
        kno_solta(e); kno_poe(lix, e);
        KNo *t = kno_garante(e, "Times"); char *a = agora_b64(); kno_texto(kno_garante(t, "LocationChanged"), a); free(a);
        return;
    }
    KNo *u = kno_filho(e, "UUID"), *dobj = kno_garante(root, "DeletedObjects");
    if (u && u->texto) { KNo *o = kno_novo(dobj, "DeletedObject", NULL); char *a = agora_b64(); kno_novo(o, "UUID", u->texto); kno_novo(o, "DeletionTime", a); free(a); }
    kno_tira(e);
}

/* ---------------------------------------------------------------- gerador */
int kdbx_gera_senha(char *o, int tam, int classes) {
    static const char *CL[4] = {"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%&*-_=+?.,:;"};
    if (!(classes & 15)) classes = GER_MAI | GER_MIN | GER_NUM;
    if (tam < 4) tam = 4;
    if (tam > 128) tam = 128;
    char todos[128] = ""; int nc = 0;
    for (int c = 0; c < 4; c++) if (classes & (1 << c)) { strcat(todos, CL[c]); nc++; }
    int n = (int)strlen(todos);
    for (int tent = 0; tent < 1000; tent++) {
        for (int i = 0; i < tam; i++) {
            unsigned char b; do RAND_bytes(&b, 1); while (b >= 256 - 256 % n);   /* sem viés */
            o[i] = todos[b % n];
        }
        o[tam] = 0;
        int ok = 1;   /* pelo menos um de cada classe pedida */
        for (int c = 0; c < 4 && ok; c++) if (classes & (1 << c)) { int tem = 0; for (int i = 0; i < tam; i++) if (strchr(CL[c], o[i])) tem = 1; ok = tem; }
        if (ok || tam < nc) return tam;
    }
    return tam;
}
