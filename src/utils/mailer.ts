import nodemailer from "nodemailer";

const host = process.env.SMTP_HOST;
const port = Number(process.env.SMTP_PORT || 587);
const secure = String(process.env.SMTP_SECURE || "false") === "true";
const user = process.env.SMTP_USER;
const pass = process.env.SMTP_PASS;
const from = process.env.SMTP_FROM || "Soporte <no-reply@demo.com>";

export const transporter = nodemailer.createTransport({
  host,
  port,
  secure,
  auth: user && pass ? { user, pass } : undefined,
});

export const sendMail = async (to: string, subject: string, html: string) => {
  if (!user || !pass) {
    // Modo demo: no hay SMTP real — simulamos envío retornando datos
    return { accepted: [to], messageId: "demo-no-smtp", preview: html };
  }
  return transporter.sendMail({ from, to, subject, html });
};
