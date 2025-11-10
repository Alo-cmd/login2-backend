import { Request } from "express";

export const getClientIp = (req: Request): string => {
  const xf = (req.headers["x-forwarded-for"] as string) || "";
  const ip = xf.split(",")[0].trim() || req.socket.remoteAddress || "";
  // Normaliza IPv6 localhost
  return ip.replace("::ffff:", "");
};
