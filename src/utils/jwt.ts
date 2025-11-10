import jwt, { SignOptions, Secret } from "jsonwebtoken";

const JWT_SECRET: Secret = (process.env.JWT_SECRET ?? "secret") as Secret;

// 👇 haz que cumpla el tipo exacto que espera jsonwebtoken
const JWT_EXPIRES: SignOptions["expiresIn"] =
  ((process.env.JWT_EXPIRES as unknown) as SignOptions["expiresIn"]) ?? "2h";

export type JwtPayload = {
  uid: number;
  usuario: string;
  rolId: number;
  rolNombre: string;
};

export const signJwt = (payload: JwtPayload) => {
  const options: SignOptions = {
    expiresIn: JWT_EXPIRES,   // ahora sí coincide el tipo
    algorithm: "HS256",
  };
  return jwt.sign(payload, JWT_SECRET, options);
};

export const verifyJwt = (token: string) =>
  jwt.verify(token, JWT_SECRET) as JwtPayload;
