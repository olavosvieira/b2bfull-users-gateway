# Correção da falha de autenticação — bbackend-jwt2 (b2bBackend-users)

Arquivo: `src/shared/infra/http/routes/users.routes.ts`
Middleware: `ensureAuthenticated` (import de `"../middlewares/ensureAuthenticated"`),
já usado nas rotas de leitura/delete/permissions/avatar.

## Rotas SEM autenticação (confirmadas no fonte + testadas ao vivo)
```ts
usersRoutes.post("/", createUserController.handle);                 // criar (201 sem token)
usersRoutes.post("/:id/edit", editUserController.handle);           // editar/ativar (passa sem token)
usersRoutes.post("/piperun/update", updateUserPipeRunCodeController.handle); // update sem token
```

## Correção A — no código-fonte (precisa de acesso ao repo ImediaB2B/b2bBackend-users, branch master)
```ts
usersRoutes.post("/piperun/update", ensureAuthenticated, updateUserPipeRunCodeController.handle);
usersRoutes.post("/:id/edit", ensureAuthenticated, editUserController.handle);
// A rota de CRIAR nao pode simplesmente ganhar ensureAuthenticated: o
// microservico de auto-cadastro (b2bfull-cadastro) chama POST /users sem token.
// Ver "efeito colateral" abaixo.
```
`git push` na master -> a DigitalOcean rebuilda sozinha (autodeploy do componente).

### Efeito colateral (rota de criar)
`b2bfull-cadastro` (repo do dono) cria o usuario pendente com `POST /users` SEM token.
Duas saidas:
- (b, recomendada) Criar rota dedicada `POST /users/signup` SEM auth que forca
  `active=false` e ignora `active/active_at/signature_*/transacao_id`; apontar o
  cadastro (`usersApiClient.ts`) para ela; e proteger `POST /users` com
  ensureAuthenticated.
- (a) Proteger `POST /users` e dar ao cadastro um token de servico.

## Correção B — sem o fonte (gateway) : ver server.js neste diretorio
Gateway na frente do bbackend-jwt2 que exige token de admin (validado contra o
/me do backend) nas 3 rotas de escrita, e permite so criar-pendente via
X-Service-Secret (forcando active=false). Cutover no app spec do
b2bfull-microservices2 (reroteia /users -> gateway; bbackend-jwt2 so interno).
