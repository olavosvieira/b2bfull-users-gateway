// Gateway de autenticação na frente do backend de usuários (bbackend-jwt2).
//
// Problema: as rotas POST /users (criar) e POST /users/:id/edit (editar/ativar)
// do backend não exigem token. Qualquer um cria usuário ativo ou ativa a
// própria conta pulando a aprovação. As rotas de leitura e delete já exigem
// token (401).
//
// Este proxy fica na frente do backend e:
//   - repassa TUDO transparentemente (login /sessions, /me, buscas, etc.);
//   - nas rotas de ESCRITA de usuário, exige autorização:
//       * token de admin válido  -> valida chamando o /me do próprio backend
//         (não precisa do segredo JWT), ou
//       * segredo de serviço (X-Service-Secret) usado só pelo microserviço de
//         cadastro -> permite APENAS criar usuário pendente (force active=false),
//         nunca ativar.
//   - qualquer escrita sem uma dessas credenciais -> 401.
//
// Deploy: como componente do app b2bfull-microservices2, com o ingress de
// /users apontando para ESTE serviço, e o bbackend-jwt2 sem rota pública.
// O gateway encaminha para o backend via BACKEND_URL (interno após o cutover).

const http = require("http");
const https = require("https");
const { URL } = require("url");

const BACKEND_URL   = process.env.BACKEND_URL;          // ex.: http://bbackend-jwt2:8080
const SERVICE_SECRET = process.env.SERVICE_SECRET || ""; // compartilhado com o cadastro
const PORT = Number(process.env.PORT) || 8080;

if (!BACKEND_URL) { console.error("BACKEND_URL ausente"); process.exit(1); }
const backend = new URL(BACKEND_URL);
const agent = backend.protocol === "https:" ? https : http;

// Uma requisição é "escrita sensível de usuário" se for POST em:
//   /users            (criar)            [após o strip do ingress]
//   /users/:id/edit   (editar/ativar)
// Ajuste os padrões conforme o path real que o ingress entrega (ver ingress).
function isSensitiveWrite(method, path) {
  if (method !== "POST") return false;
  const p = path.split("?")[0].replace(/\/+$/, "");
  return /(^|\/)users$/.test(p)                     // criar
      || /(^|\/)users\/[^/]+\/edit$/.test(p)         // editar/ativar
      || /(^|\/)users\/piperun\/update$/.test(p);    // piperun update
}
function isCreate(path) {
  const p = path.split("?")[0].replace(/\/+$/, "");
  return /(^|\/)users$/.test(p);
}

function proxy(req, res, bodyBuf) {
  const opts = {
    protocol: backend.protocol, hostname: backend.hostname,
    port: backend.port || (backend.protocol === "https:" ? 443 : 80),
    method: req.method, path: req.url,
    headers: { ...req.headers, host: backend.host },
  };
  const up = agent.request(opts, (r) => {
    res.writeHead(r.statusCode, r.headers);
    r.pipe(res);
  });
  up.on("error", (e) => { res.writeHead(502); res.end(JSON.stringify({ message: "gateway: " + e.message })); });
  if (bodyBuf) up.end(bodyBuf); else req.pipe(up);
}

// valida um token chamando o /me do backend; resolve true se 200
function tokenIsValid(auth) {
  return new Promise((resolve) => {
    if (!auth) return resolve(false);
    const opts = {
      protocol: backend.protocol, hostname: backend.hostname,
      port: backend.port || (backend.protocol === "https:" ? 443 : 80),
      method: "GET", path: "/users/me",
      headers: { host: backend.host, authorization: auth },
    };
    const r = agent.request(opts, (rr) => { rr.resume(); resolve(rr.statusCode === 200); });
    r.on("error", () => resolve(false));
    r.end();
  });
}

const server = http.createServer((req, res) => {
  if (!isSensitiveWrite(req.method, req.url)) return proxy(req, res);

  // rota sensível: bufferiza o corpo para poder inspecionar/validar
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", async () => {
    const body = Buffer.concat(chunks);
    const auth = req.headers["authorization"];
    const svc  = req.headers["x-service-secret"];

    // 1) admin com token válido -> libera qualquer escrita
    if (await tokenIsValid(auth)) return proxy(req, res, body);

    // 2) microserviço de cadastro (segredo de serviço) -> só CRIAR pendente
    if (SERVICE_SECRET && svc && svc === SERVICE_SECRET && isCreate(req.url)) {
      let obj;
      try { obj = JSON.parse(body.toString("utf8") || "{}"); } catch { obj = null; }
      if (obj && typeof obj === "object") {
        obj.active = false;               // nunca deixa criar já ativo
        delete obj.active_at;
        delete obj.signature_start;
        delete obj.signature_end;
        const nb = Buffer.from(JSON.stringify(obj));
        req.headers["content-length"] = String(nb.length);
        return proxy(req, res, nb);
      }
    }

    res.writeHead(401, { "content-type": "application/json" });
    res.end(JSON.stringify({ message: "Nao autorizado" }));
  });
});
server.listen(PORT, () => console.log("auth-gateway ouvindo na porta " + PORT));
