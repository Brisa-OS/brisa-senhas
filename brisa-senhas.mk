################################################################################
# brisa-senhas — Brisa Senhas (C16, docs/28): cofre KeePass .kdbx 4 + gerador de senhas. 0.1 alfa 21/12/2026.
# Cripto: libcrypto (OpenSSL 3.2: Argon2, AES, ChaCha20, HMAC), expat (XML), zlib (gzip) — todas já na imagem.
# senhas-teste: teste automático no tablet (relatório /tmp/senhas-teste.txt). App da loja.
# chave-teste (0.2, 22/12): a chave do Senhas nos campos de senha dos outros apps (VPN, Backup, Ponte, Arquivos/NAS, Wi-Fi, VNC).
################################################################################
BRISA_SENHAS_VERSION = 0.2
BRISA_SENHAS_SITE = $(BR2_EXTERNAL_AINOL_PATH)/package/brisa-senhas/src
BRISA_SENHAS_SITE_METHOD = local
BRISA_SENHAS_LICENSE = GPL-3.0+
BRISA_SENHAS_DEPENDENCIES = xlib_libX11 xlib_libXtst xlib_libXi cairo openssl expat zlib host-pkgconf
define BRISA_SENHAS_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -Wno-format-truncation -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/senhas $(@D)/senhas.c $(@D)/kdbx.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo cairo-xlib x11 libcrypto expat zlib) -lm $(TARGET_LDFLAGS)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -Wno-format-truncation -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/senhas-teste $(@D)/senhas-teste.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo x11 xtst xi) -lm $(TARGET_LDFLAGS)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -Wno-format-truncation -Wno-unused-function -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/chave-teste $(@D)/chave-teste.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo x11 xtst xi) -lm $(TARGET_LDFLAGS)
endef
define BRISA_SENHAS_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/senhas $(TARGET_DIR)/usr/bin/senhas
	$(INSTALL) -D -m 0755 $(@D)/senhas-teste $(TARGET_DIR)/usr/bin/senhas-teste
	$(INSTALL) -D -m 0755 $(@D)/chave-teste $(TARGET_DIR)/usr/bin/chave-teste
	for f in $(BR2_EXTERNAL_AINOL_PATH)/package/brisa-senhas/idiomas/*.txt; do \
		$(INSTALL) -D -m 0644 $$f $(TARGET_DIR)/usr/share/estacao/idiomas/$$(basename $$f .txt)/senhas.txt || exit 1; \
	done
endef
$(eval $(generic-package))
