/*
 * kdbx — leitura e gravação de cofres KeePass KDBX 4 (KeePass 2.x, KeePassXC, KeePassDX…) para o Brisa Senhas.
 * Formato: assinatura + cabeçalho (cifra, compressão, semente, IV, parâmetros do KDF) + SHA-256 e HMAC do cabeçalho +
 * blocos com HMAC-SHA-256 → cifra (AES-256-CBC ou ChaCha20) → gzip → cabeçalho interno (fluxo ChaCha20 dos campos
 * protegidos, anexos) → XML. KDF: Argon2d/Argon2id (OpenSSL ≥ 3.2 no tablet; libargon2 no PC) ou AES-KDF (cofres antigos).
 * O XML fica numa árvore genérica: tudo o que não entendemos (histórico, ícones, campos extras, anexos) volta igual ao
 * gravar. A senha-mestra nunca é gravada; na memória fica só a chave derivada (apagada no kdbx_fecha).
 */
#ifndef KDBX_H
#define KDBX_H
#include <stddef.h>
#include <stdint.h>

typedef struct KNo {
    char *nome;
    char **attr; int nattr;          /* pares nome, valor */
    char *texto; size_t ntexto;      /* texto (valor protegido já em claro) */
    int prot;                        /* Value Protected="True" */
    struct KNo **f; int nf, cap;     /* filhos */
    struct KNo *pai;
} KNo;

enum { KDBX_AES = 0, KDBX_CHACHA = 1 };
enum { KDF_ARGON2D = 0, KDF_ARGON2ID = 1, KDF_AES = 2 };

typedef struct {
    KNo *doc;                        /* elemento KeePassFile */
    int cifra, gzip;
    int kdf; uint64_t mem, iter, rounds; uint32_t par, ver;
    unsigned char salt[32];          /* sal do Argon2 / semente do AES-KDF */
    unsigned char chave[32];         /* chave transformada (saída do KDF); a senha não fica */
    int tem_chave;
    unsigned char *pub; size_t npub; /* PublicCustomData (cabeçalho 12), devolvido igual */
    struct { unsigned char *d; size_t n; } *bin; int nbin;   /* anexos do cabeçalho interno (1º byte = flags) */
    uint32_t versao;                 /* 0x00040000 ou 0x00040001 (0x0003xxxx: KDBX 3.1, só leitura) */
    int so_leitura;
} Kdbx;

/* erros (texto curto em português; o app traduz) */
#define KDBX_ERR_SENHA   1   /* senha errada (HMAC do cabeçalho não confere) */
#define KDBX_ERR_FORMATO 2   /* não é KDBX 4 / corrompido */
#define KDBX_ERR_IO      3
#define KDBX_ERR_MEM     4   /* Argon2 pede mais memória do que o tablet tem */

int kdbx_abre(const char *arq, const char *senha, Kdbx *k, char *erro, size_t ne);
int kdbx_grava(Kdbx *k, const char *arq, char *erro, size_t ne);
/* cofre novo: Argon2id (mem_kib, iter), ChaCha20; grupo raiz "nome" */
int kdbx_novo(Kdbx *k, const char *senha, const char *nome, uint32_t mem_kib, uint32_t iter);
void kdbx_fecha(Kdbx *k);
int kdbx_troca_senha(Kdbx *k, const char *senha);

/* árvore */
KNo *kno_filho(KNo *n, const char *nome);                  /* primeiro filho com esse nome */
KNo *kno_novo(KNo *pai, const char *nome, const char *texto);
void kno_tira(KNo *n);                                     /* tira da árvore e libera */
const char *kno_attr(KNo *n, const char *nome);

/* entradas */
int kdbx_entradas(Kdbx *k, KNo ***out);                    /* todas fora da lixeira e do histórico (malloc) */
const char *kdbx_campo(KNo *e, const char *chave);         /* "" se não há */
void kdbx_poe_campo(Kdbx *k, KNo *e, const char *chave, const char *valor);
const char *kdbx_grupo(KNo *e);                            /* nome do grupo da entrada */
KNo *kdbx_nova_entrada(Kdbx *k);
void kdbx_apaga_entrada(Kdbx *k, KNo *e);                  /* vai para a lixeira do cofre (ou some, com DeletedObject) */
void kdbx_tocou(KNo *e);                                   /* atualiza LastModificationTime */

/* gerador (RAND_bytes): classes = bits 1 maiúsculas, 2 minúsculas, 4 números, 8 símbolos; sem parecidos (Il1O0) */
#define GER_MAI 1
#define GER_MIN 2
#define GER_NUM 4
#define GER_SIM 8
int kdbx_gera_senha(char *o, int tam, int classes);
void kdbx_limpa(void *p, size_t n);
#endif
