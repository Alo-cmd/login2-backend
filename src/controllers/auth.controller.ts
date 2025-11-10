import { Request, Response } from "express";
import { query, queryOne } from "../db";
import { comparePassword, hashPassword } from "../utils/password";
import { signJwt } from "../utils/jwt";
import { getClientIp } from "../utils/ip";
import { v4 as uuidv4 } from "uuid";
import { sendMail } from "../utils/mailer";

const MAX_ATTEMPTS = Number(process.env.LOGIN_MAX_ATTEMPTS || 3);
const FAIL_WINDOW_MIN = Number(process.env.LOGIN_FAIL_WINDOW_MIN || 15);
const IP_BLOCK_MIN = Number(process.env.IP_BLOCK_MIN || 15);
const RESET_TOKEN_TTL_MIN = Number(process.env.RESET_TOKEN_TTL_MIN || 60);

// URL pública opcional para la página HTML de reseteo (por ejemplo en LAN)
// Si no está, usaremos http://<host>/auth/reset-ui
const PUBLIC_RESET_URL = process.env.PUBLIC_RESET_URL; // ej: http://192.168.1.64:3000/auth/reset-ui

const rolToRoute = (rol: string) => {
  switch (rol) {
    case "administrador": return "/admin/home";
    case "operador":      return "/operador/home";
    case "cliente":       return "/cliente/home";
    default:              return "/home";
  }
};

/** ======================== LOGIN ======================== */
export const login = async (req: Request, res: Response) => {
  const { usuario, clave } = req.body as { usuario?: string; clave?: string };
  const ip = getClientIp(req);

  if (!usuario || !clave) {
    return res.status(400).json({ ok: false, mensaje: "usuario y clave requeridos" });
  }

  const user = await queryOne<{
    pk_usuario: number; usuario: string; email: string;
    clave_hash: string; fk_tipo_usuario: number; rol: string;
  }>(
    `SELECT u.pk_usuario, u.usuario, u.email, u.clave_hash, u.fk_tipo_usuario,
            tu.nombre AS rol
       FROM usuario u
       JOIN tipo_usuario tu ON tu.pk_tipo_usuario = u.fk_tipo_usuario
      WHERE u.usuario = $1 AND u.estado = 1
      LIMIT 1`,
    [usuario]
  );

  if (!user) {
    await logFail(null, ip, "usuario/clave incorrectos");
    await maybeBlockIp(ip);
    return failWithRemaining(ip, res);
  }

  const ok = await comparePassword(clave, user.clave_hash);
  if (!ok) {
    await logFail(user.pk_usuario, ip, "usuario/clave incorrectos");
    await maybeBlockIp(ip);
    return failWithRemaining(ip, res);
  }

  // Éxito: registra OK
  await query(
    `INSERT INTO login_intento (fk_usuario, ip, exito, detalle)
     VALUES ($1, $2, 1, 'login ok')`,
    [user.pk_usuario, ip]
  );

  await query(`UPDATE usuario SET ultimo_acceso = NOW() WHERE pk_usuario = $1`, [user.pk_usuario]);

  // Levanta bloqueo (si lo hubiera)
  await query(`UPDATE ip_bloqueo SET estado = 0 WHERE ip = $1 AND estado = 1`, [ip]);

  const token = signJwt({
    uid: user.pk_usuario,
    usuario: user.usuario,
    rolId: user.fk_tipo_usuario,
    rolNombre: user.rol,
  });

  return res.json({
    ok: true,
    token,
    usuario: {
      id: user.pk_usuario,
      usuario: user.usuario,
      email: user.email,
      rol: user.rol,
      rutaDestino: rolToRoute(user.rol),
    },
  });
};

export const me = async (req: Request, res: Response) => {
  const user = (req as any).user;
  return res.json({ ok: true, user });
};

/** ========== RECUPERACIÓN: SOLICITAR TOKEN (POST /auth/forgot) ========== */
export const forgot = async (req: Request, res: Response) => {
  const { email } = req.body as { email?: string };
  if (!email) return res.status(400).json({ ok: false, mensaje: "email requerido" });

  const user = await queryOne<{ pk_usuario: number; email: string; usuario: string }>(
    `SELECT pk_usuario, email, usuario
       FROM usuario
      WHERE email = $1 AND estado = 1
      LIMIT 1`,
    [email]
  );

  // Para no filtrar existencia devolvemos OK igual, pero sólo generamos token si existe
  if (!user) {
    return res.json({ ok: true, mensaje: "Si el email existe, se envió un correo con instrucciones" });
  }

  const token = uuidv4().replace(/-/g, "");
  await query(
    `INSERT INTO password_reset (fk_usuario, token, expira, usado)
     VALUES ($1, $2, NOW() + INTERVAL '${RESET_TOKEN_TTL_MIN} minutes', 0)`,
    [user.pk_usuario, token]
  );

  const base =
    PUBLIC_RESET_URL ||
    `http://${req.headers.host}/auth/reset-ui`; // sirve una página HTML desde el backend
  const resetUrl = `${base}?token=${token}`;

  const html = `
    <h3>Recuperar contraseña</h3>
    <p>Usuario: <b>${user.usuario}</b></p>
    <p>Haz click para restablecer tu contraseña (expira en ${RESET_TOKEN_TTL_MIN} min):</p>
    <p><a href="${resetUrl}">${resetUrl}</a></p>
  `;

  const result = await sendMail(user.email, "Recuperación de contraseña", html);

  return res.json({
    ok: true,
    mensaje: "Si el email existe, se envió un correo con instrucciones",
    demo: (result as any)?.preview ? { token, resetUrl } : undefined,
  });
};

/** ========== PÁGINA HTML (GET /auth/reset-ui) ========== */
export const resetPage = async (req: Request, res: Response) => {
  const tokenQS = (req.query.token || "").toString();
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(`<!doctype html><html lang="es"><head><meta charset="utf-8"/>
<title>Restablecer contraseña</title>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,'Helvetica Neue',Arial;background:#f6f7fb;margin:0;padding:24px}
.card{max-width:420px;margin:32px auto;background:#fff;border-radius:12px;box-shadow:0 6px 24px rgba(0,0,0,.08);padding:24px}
h1{font-size:20px;margin:0 0 16px} label{display:block;margin:12px 0 6px;font-weight:600}
input{width:100%;padding:12px;border:1px solid #dcdfe4;border-radius:10px;font-size:16px}
button{width:100%;padding:12px 16px;margin-top:18px;background:#2563eb;border:none;color:#fff;font-weight:600;border-radius:10px;cursor:pointer}
.msg{margin-top:14px;font-size:14px}
</style></head>
<body>
<div class="card">
  <h1>Restablecer contraseña</h1>
  <form id="f">
    <label>Nueva contraseña</label>
    <input id="p1" type="password" required minlength="6"/>
    <label>Confirmar contraseña</label>
    <input id="p2" type="password" required minlength="6"/>
    <button>Actualizar</button>
    <div id="msg" class="msg"></div>
  </form>
</div>
<script>
 (function(){
   const params = new URLSearchParams(location.search);
   const token = params.get("token") || "${tokenQS}";
   const f = document.getElementById("f");
   const msg = document.getElementById("msg");
   f.addEventListener("submit", async function(e){
     e.preventDefault();
     const p1 = document.getElementById("p1").value.trim();
     const p2 = document.getElementById("p2").value.trim();
     if(p1 !== p2){ msg.textContent = "Las contraseñas no coinciden."; return; }
     msg.textContent = "Procesando...";
     try{
       const r = await fetch("/auth/reset", {
         method:"POST",
         headers:{ "Content-Type":"application/json" },
         body: JSON.stringify({ token: token, nuevaClave: p1 })
       });
       const j = await r.json();
       msg.textContent = j.mensaje || (j.ok ? "OK" : "Error");
     }catch(_){ msg.textContent = "Error de red."; }
   });
 })();
</script>
</body></html>`);
};

/** ========== CONSUMIR TOKEN (POST /auth/reset) ========== */
export const reset = async (req: Request, res: Response) => {
  const { token, nuevaClave } = req.body as { token?: string; nuevaClave?: string };
  if (!token || !nuevaClave) return res.status(400).json({ ok: false, mensaje: "token y nuevaClave requeridos" });

  const pr = await queryOne<{ pk_password_reset: number; fk_usuario: number }>(
    `SELECT pk_password_reset, fk_usuario
       FROM password_reset
      WHERE token = $1 AND usado = 0 AND expira > NOW()
      LIMIT 1`,
    [token]
  );

  if (!pr) return res.status(400).json({ ok: false, mensaje: "Token inválido o expirado" });

  const newHash = await hashPassword(nuevaClave);

  await query(`UPDATE usuario SET clave_hash = $1 WHERE pk_usuario = $2`, [newHash, pr.fk_usuario]);
  await query(`UPDATE password_reset SET usado = 1 WHERE pk_password_reset = $1`, [pr.pk_password_reset]);

  return res.json({ ok: true, mensaje: "Contraseña actualizada" });
};

/** =================== helpers de intentos/bloqueo =================== */

const logFail = async (userId: number | null, ip: string, detalle: string) => {
  await query(
    `INSERT INTO login_intento (fk_usuario, ip, exito, detalle)
     VALUES ($1, $2, 0, $3)`,
    [userId, ip, detalle]
  );
};

const maybeBlockIp = async (ip: string) => {
  const row = await queryOne<{ fallos: number }>(
    `SELECT COUNT(*)::int AS fallos
       FROM login_intento
      WHERE ip = $1
        AND exito = 0
        AND (fecha + hora) > NOW() - INTERVAL '${FAIL_WINDOW_MIN} minutes'`,
    [ip]
  );

  const fallos = row?.fallos || 0;
  if (fallos >= MAX_ATTEMPTS) {
    const existing = await queryOne<{ ip: string }>(
      `SELECT ip
         FROM ip_bloqueo
        WHERE ip = $1 AND estado = 1 AND hasta > NOW()
        LIMIT 1`,
      [ip]
    );

    if (!existing) {
      await query(
        `INSERT INTO ip_bloqueo (ip, hasta, motivo, estado)
         VALUES ($1, NOW() + INTERVAL '${IP_BLOCK_MIN} minutes', 'Exceso de intentos fallidos', 1)`,
        [ip]
      );
    } else {
      // extiende bloqueo
      await query(
        `UPDATE ip_bloqueo
            SET hasta  = NOW() + INTERVAL '${IP_BLOCK_MIN} minutes',
                estado = 1
          WHERE ip = $1`,
        [ip]
      );
    }
  }
};

const failWithRemaining = async (ip: string, res: Response) => {
  const row = await queryOne<{ fallos: number }>(
    `SELECT COUNT(*)::int AS fallos
       FROM login_intento
      WHERE ip = $1
        AND exito = 0
        AND (fecha + hora) > NOW() - INTERVAL '${FAIL_WINDOW_MIN} minutes'`,
    [ip]
  );
  const fallos = row?.fallos || 0;
  const restantes = Math.max(0, MAX_ATTEMPTS - fallos);
  return res.status(401).json({
    ok: false,
    mensaje:
      restantes > 0
        ? `Usuario/clave incorrectos. Intentos restantes: ${restantes}`
        : "IP bloqueada por intentos fallidos",
  });
};
