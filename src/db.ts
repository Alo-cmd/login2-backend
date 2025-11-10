import { Pool } from "pg";
import dotenv from "dotenv";
dotenv.config();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Si usas campos sueltos, configura aquí host, user, password, database, ssl, etc.
});

export const query = async <T = any>(text: string, params?: any[]): Promise<T[]> => {
  const res = await pool.query(text, params);
  return res.rows as T[];
};

export const queryOne = async <T = any>(text: string, params?: any[]): Promise<T | null> => {
  const res = await pool.query(text, params);
  return res.rows[0] || null;
};
