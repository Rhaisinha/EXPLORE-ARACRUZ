# Explore Aracruz | Go Inn — Publicação e Uso

Este projeto contém:
- **Área pública (`/`)**: Guia bilíngue PT/EN idêntico ao site de referência, com todos os 24 lugares, filtros, busca e URLs reais.
- **Painel administrativo privado (`/admin`)**: Autenticação real no servidor (cookie `HttpOnly`, senha verificada com `scrypt` + `timingSafeEqual`), edição de textos, fotos (URL ou upload), estabelecimentos, categorias, endereços, horários, contatos, links, reordenação, adição/exclusão, pré-visualização (`/?preview=1`) e publicação em armazenamento compartilhado (`data/store.json`).

## 1. Gerar senha segura (sem expor no código)
```bash
node scripts/hash_password.js "SuaSenhaForteAqui"
```
Copie a linha `ADMIN_PASSWORD_HASH=scrypt$...` gerada.

## 2. Configurar variáveis de ambiente no servidor
Defina na hospedagem (ou em um arquivo `.env` fora do Git):
- `PORT=3000`
- `ADMIN_USER=seu_usuario`
- `ADMIN_PASSWORD_HASH=scrypt$...`

## 3. Subir localmente ou na nuvem
Não há dependências externas (`npm install` não é necessário):
```bash
node server.js
```
Em hospedagens como **Railway**, **Render**, **Fly.io** ou **VPS com Docker**:
- Conecte um **volume persistente** em `/app/data` e `/app/uploads` para que alterações e fotos enviadas sobrevivam a reinicializações e novos deploys.
- Aponte o domínio público (ou o destino do QR Code) para a URL HTTPS gerada pela hospedagem.

## 4. Fluxo de edição no `/admin`
1. Acesse `https://seu-dominio/admin` e faça login.
2. Edite lugares, categorias, textos ou fontes (adicione, exclua, reordene ou envie novas fotos).
3. Clique em **Salvar rascunho**.
4. Clique em **Pré-visualizar** para conferir em `/?preview=1` antes de ir ao ar.
5. Clique em **Publicar alterações** — a área pública `/` é atualizada imediatamente para todos os celulares e visitantes.
