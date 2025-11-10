import { NextFunction, Request, Response } from "express";
import { verifyJwt, JwtPayload } from "../utils/jwt";

export const requireAuth = (req: Request, res: Response, next: NextFunction) => {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token) return res.status(401).json({ ok: false, mensaje: "Token faltante" });
  try {
    const payload = verifyJwt(token) as JwtPayload;
    (req as any).user = payload;
    next();
  } catch {
    return res.status(401).json({ ok: false, mensaje: "Token inválido" });
  }
};
