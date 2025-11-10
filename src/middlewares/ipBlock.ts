import { NextFunction, Request, Response } from "express";
import { query, queryOne } from "../db";
import { getClientIp } from "../utils/ip";

export const ipBlockGuard = async (req: Request, res: Response, next: NextFunction) => {
  const ip = getClientIp(req);

  // Tomamos el registro vigente (estado=1 y hasta>NOW). Puedes mantener la vista o consultar la tabla.
  const bloqueo = await queryOne<{ ip: string; hasta: string }>(
    `SELECT ip, hasta
       FROM ip_bloqueo
      WHERE ip = $1 AND estado = 1 AND hasta > NOW()
      ORDER BY hasta DESC
      LIMIT 1`,
    [ip]
  );

  if (!bloqueo) {
    return next();
  }

  const msLeft = new Date(bloqueo.hasta).getTime() - Date.now();
  const secsLeft = Math.max(1, Math.ceil(msLeft / 1000));

  // Sugerencia HTTP estándar:
  res.setHeader("Retry-After", String(secsLeft));

  return res.status(429).json({
    ok: false,
    mensaje: `IP bloqueada. Inténtalo nuevamente en ${secsLeft} segundos`,
    ip,
    hasta: bloqueo.hasta,
  });
};
