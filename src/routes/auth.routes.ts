import { Router } from "express";
import { forgot, login, me, reset, resetPage } from "../controllers/auth.controller";
import { ipBlockGuard } from "../middlewares/ipBlock";
import { requireAuth } from "../middlewares/requireAuth";

const router = Router();

// Login con guard de IP
router.post("/login", ipBlockGuard, login);

// Recuperación
router.post("/forgot", forgot);
router.post("/reset", reset);

// Página HTML para restablecer (enlace del correo)
router.get("/reset-ui", resetPage);

// Verificar sesión
router.get("/me", requireAuth, me);

export default router;
