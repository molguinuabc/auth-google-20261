// middleware/autorizacion.js
import jwt from "jsonwebtoken";

// Lista de rutas que NO requieren autorización
const RUTAS_PUBLICAS = [
  "/auth/google/login",
  "/public/service",
  "/health",
  "/cliente",
];

// Middleware de autorización
function autorizacionMiddleware(req, res, next) {
  try {
    const rutaActual = req.path;

    // Si la ruta está en la lista de rutas públicas, permitir acceso
    if (RUTAS_PUBLICAS.some(ruta => rutaActual.startsWith(ruta))) {
      return next();
    }

    // 1. Leer la cookie httpOnly llamada session_token
    const tokenSesion = req.cookies?.session_token;
    if (!tokenSesion) {
      return res.status(401).json({ error: "Falta el token de sesión" });
    }

    // 2. Leer el encabezado CSRF
    const csrfHeader = req.headers["x-csrf"];
    if (!csrfHeader) {
      return res.status(403).json({ error: "Falta el encabezado CSRF" });
    }

    // 3. Verificar el JWT contenido en la cookie
    let datosToken;
    try {
      datosToken = jwt.verify(tokenSesion, process.env.JWT_SECRETO);
    } catch (err) {
      return res.status(401).json({ error: "Token inválido o expirado" });
    }

    // 4. Comparar el csrfToken dentro del JWT con el enviado en el encabezado
    if (datosToken.csrfToken !== csrfHeader) {
      return res.status(403).json({ error: "CSRF token inválido" });
    }

    // 5. Guardar los datos del usuario extraídos del token por si se quieren usar en la ruta
    req.usuario = datosToken;

    next();
  } catch (err) {
    console.error("Error en el middleware de autorización:", err);
    res.status(500).json({ error: "Error interno de autorización" });
  }
}

export default autorizacionMiddleware;
