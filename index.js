import dotenv from "dotenv";
dotenv.config();
import express from "express";
import cookieParser from "cookie-parser";
import { google } from "googleapis";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import cors from "cors";
import autorizacionMiddleware from "./middleware/autorizacion.js";
import path from "path";
import fs from "fs";
import https from "https";

// Recrear __dirname para ES Modules

const app = express();

const HTTPS_PORT = process.env.HTTPS_PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(cookieParser());
app.use(express.urlencoded({ extended: true }));

// Middleware de autorización
app.use(autorizacionMiddleware);

// Configuración de Google OAuth 2.0
const oauth2Client = new google.auth.OAuth2(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI,
);

// Base de datos simulada de usuarios
const usuariosDB = new Map();

// Generador de tokens CSRF
function generarTokenCSRF() {
  return crypto.randomBytes(32).toString("hex");
}

// Verificador de tokens CSRF
function verificarTokenCSRF(tokenCSRF, tokenSesion) {
  try {
    const payload = jwt.verify(tokenSesion, process.env.JWT_SECRET);
    return payload.csrfToken === tokenCSRF;
  } catch (error) {
    return false;
  }
}

// Endpoint de login con Google
app.get("/auth/google/login", (req, res) => {
  // Crear URL de autorización de Google
  const authUrl = oauth2Client.generateAuthUrl({
    access_type: "offline",
    scope: [
      "https://www.googleapis.com/auth/userinfo.profile",
      "https://www.googleapis.com/auth/userinfo.email",
    ],
    callbackURL: process.env.GOOGLE_REDIRECT_URI,
  });
  res.send(authUrl);
});

app.get("/public/service", (req, res) => {
  res.send("Servicio publico");
});

app.get("/cliente", (req, res) => {
  const filePath = path.join(process.env.HOME_APP_DIR,"public", "cliente-ejemplo.html");

  res.sendFile(filePath, (err) => {
    if (err) {
      console.error("Error al enviar el archivo:", err);
      res.status(404).send("Archivo no encontrado");
    }
  });
});

// Callback de Google OAuth
app.get("/auth/google/callback", async (req, res) => {
  try {
    const { code, state } = req.query;

    // Intercambiar código por tokens de acceso
    const { tokens } = await oauth2Client.getToken(code);
    oauth2Client.setCredentials(tokens);

    // Obtener información del usuario de Google
    const oauth2 = google.oauth2({ version: "v2", auth: oauth2Client });
    const { data } = await oauth2.userinfo.get();
    console.log(data);
    res.send(JSON.stringify(data));

    // Simular verificación en base de datos local
    const usuarioExistente = usuariosDB.get(data.id);
    let usuario;

    if (usuarioExistente) {
      // Usuario existe, actualizar información
      usuario = {
        ...usuarioExistente,
        nombre: data.name,
        email: data.email,
        avatar: data.picture,
        ultimoAcceso: new Date(),
      };
    } else {
      // Crear nuevo usuario
      usuario = {
        id: data.id,
        nombre: data.name,
        email: data.email,
        avatar: data.picture,
        fechaRegistro: new Date(),
        ultimoAcceso: new Date(),
      };
    }

    usuariosDB.set(data.id, usuario);

    // Generar NUEVO token CSRF para la sesión autenticada
    const nuevoTokenCSRF = generarTokenCSRF();

    // Generar tokens JWT
    const tokenAcceso = jwt.sign(
      {
        userId: usuario.id,
        email: usuario.email,
        csrfToken: nuevoTokenCSRF, // Incluir CSRF en el JWT para verificación
      },
      process.env.JWT_SECRET,
      { expiresIn: "15m" },
    );

    const tokenRefresh = jwt.sign(
      { userId: usuario.id },
      process.env.JWT_REFRESH_SECRET,
      { expiresIn: "7d" },
    );

    // Configurar cookies
    res.cookie("access_token", tokenAcceso, {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 15 * 60 * 1000, // 15 minutos
    });

    res.cookie("refresh_token", tokenRefresh, {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 días
    });

    // Cookie NO HTTP-only para el token CSRF (accesible desde JavaScript)
    res.cookie("csrf_token", nuevoTokenCSRF, {
      httpOnly: false, // IMPORTANTE: false para que JavaScript pueda leerlo
      secure: true,
      sameSite: "lax",
      maxAge: 15 * 60 * 1000, // 15 minutos (misma duración que access_token)
    });
    console.log("Token CSRF generado:", nuevoTokenCSRF);
    // Limpiar cookie de sesión temporal
    res.clearCookie("session_token");

    res.json({
      mensaje: "Autenticación exitosa",
      usuario: {
        id: usuario.id,
        nombre: usuario.nombre,
        email: usuario.email,
        avatar: usuario.avatar,
      },
      tokens: {
        acceso: tokenAcceso,
        refresh: tokenRefresh,
        csrf: nuevoTokenCSRF, // También devolver en la respuesta por si acaso
      },
    });
  } catch (error) {
    console.error("Error en callback de Google:", error);
    res.status(500).json({
      error: "Error en la autenticación con Google",
    });
  }
});

// Middleware de autenticación
function autenticarToken(req, res, next) {
  const tokenAcceso = req.cookies.access_token;
  const tokenCSRF = req.headers["x-csrf-token"];

  if (!tokenAcceso || !tokenCSRF) {
    return res.status(401).json({
      error: "Token de acceso o CSRF faltante",
    });
  }

  try {
    const payload = jwt.verify(tokenAcceso, process.env.JWT_SECRET);

    // Verificar que el token CSRF del header coincida con el del JWT
    if (payload.csrfToken !== tokenCSRF) {
      return res.status(403).json({
        error: "Token CSRF inválido",
      });
    }

    req.usuario = payload;
    next();
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      return res.status(401).json({
        error: "Token expirado",
      });
    }
    return res.status(403).json({
      error: "Token inválido",
    });
  }
}

// Servicio autorizado de ejemplo
app.get("/authorized/service", autenticarToken, (req, res) => {
  const usuario = usuariosDB.get(req.usuario.userId);

  if (!usuario) {
    return res.status(404).json({
      error: "Usuario no encontrado",
    });
  }

  res.json({
    mensaje: "Acceso autorizado al servicio",
    datosServicio: {
      servicio: "Servicio protegido de ejemplo",
      timestamp: new Date().toISOString(),
      usuario: {
        id: usuario.id,
        nombre: usuario.nombre,
        email: usuario.email,
      },
      informacionAdicional:
        "Esta es información sensible que requiere autenticación",
    },
  });
});

// Endpoint para refrescar token
app.post("/auth/refresh", (req, res) => {
  const tokenRefresh = req.cookies.refresh_token;

  if (!tokenRefresh) {
    return res.status(401).json({
      error: "Token de refresh faltante",
    });
  }

  try {
    const payload = jwt.verify(tokenRefresh, process.env.JWT_REFRESH_SECRET);
    const usuario = usuariosDB.get(payload.userId);

    if (!usuario) {
      return res.status(404).json({
        error: "Usuario no encontrado",
      });
    }

    // Generar NUEVO token CSRF
    const nuevoTokenCSRF = generarTokenCSRF();

    // Generar nuevo token de acceso
    const nuevoTokenAcceso = jwt.sign(
      {
        userId: usuario.id,
        email: usuario.email,
        csrfToken: nuevoTokenCSRF,
      },
      process.env.JWT_SECRET,
      { expiresIn: "15m" },
    );

    // Actualizar cookies
    res.cookie("access_token", nuevoTokenAcceso, {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      maxAge: 15 * 60 * 1000,
    });

    res.cookie("csrf_token", nuevoTokenCSRF, {
      httpOnly: false, // NO HTTP-only para acceso desde JavaScript
      secure: true,
      sameSite: "lax",
      maxAge: 15 * 60 * 1000,
    });

    res.json({
      mensaje: "Token refrescado exitosamente",
      csrfToken: nuevoTokenCSRF,
    });
  } catch (error) {
    res.status(403).json({
      error: "Token de refresh inválido",
    });
  }
});

// Endpoint para logout
app.post("/auth/logout", (req, res) => {
  res.clearCookie("access_token");
  res.clearCookie("refresh_token");
  res.clearCookie("session_token");
  res.clearCookie("csrf_token"); // Limpiar también el token CSRF

  res.json({
    mensaje: "Logout exitoso",
  });
});

// Endpoint de salud
app.get("/health", (req, res) => {
  res.json({
    estado: "Servidor funcionando correctamente",
    timestamp: new Date().toISOString(),
  });
});

// Configuración de opciones SSL
const sslOptions = {
  key: fs.readFileSync('./cert/server.key'),
  cert: fs.readFileSync('./cert/server.crt')
};

// Crear servidor HTTPS
const httpsServer = https.createServer(sslOptions, app);

// Iniciar servidor HTTPS
httpsServer.listen(HTTPS_PORT, () => {
  console.log(`Servidor HTTPS ejecutándose en https://localhost:${HTTPS_PORT}`);
  console.log("Endpoints disponibles:");
  console.log(
    "  GET  /auth/google/login     - Iniciar autenticación con Google",
  );
  console.log("  GET  /auth/google/callback  - Callback de Google OAuth");
  console.log(
    "  GET  /authorized/service    - Servicio protegido (requiere autenticación)",
  );
  console.log("  POST /auth/refresh          - Refrescar token de acceso");
  console.log("  POST /auth/logout           - Cerrar sesión");
  console.log("  GET  /health                - Estado del servidor");
});

// También mantener el servidor HTTP para redirecciones si es necesario
/* app.listen(PORT, () => {
  console.log(`Servidor HTTP ejecutándose en http://localhost:${PORT}`);
  console.log("(Redirigiendo a HTTPS para endpoints seguros)");
}); */