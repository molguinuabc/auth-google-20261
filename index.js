require('dotenv').config();
const express = require('express');
const cookieParser = require('cookie-parser');
const { google } = require('googleapis');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Configuración de Google OAuth 2.0
const oauth2Client = new google.auth.OAuth2(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.GOOGLE_REDIRECT_URI
);

// Base de datos simulada de usuarios
const usuariosDB = new Map();

// Generador de tokens CSRF
function generarTokenCSRF() {
    return crypto.randomBytes(32).toString('hex');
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
app.get('/auth/google/login', (req, res) => {
    // Generar token CSRF para esta sesión
    const tokenCSRF = generarTokenCSRF();
    
    // Crear URL de autorización de Google
    const authUrl = oauth2Client.generateAuthUrl({
        access_type: 'offline',
        scope: [
            'https://www.googleapis.com/auth/userinfo.profile',
            'https://www.googleapis.com/auth/userinfo.email'
        ],
        state: tokenCSRF // Incluir token CSRF en el state
    });
    
    // Guardar token CSRF en cookie de sesión
    const tokenSesion = jwt.sign(
        { csrfToken: tokenCSRF },
        process.env.JWT_SECRET,
        { expiresIn: '15m' }
    );
    
    res.cookie('session_token', tokenSesion, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 15 * 60 * 1000 // 15 minutos
    });
    
    res.redirect(authUrl);
});

// Callback de Google OAuth
app.get('/auth/google/callback', async (req, res) => {
    try {
        const { code, state } = req.query;
        const tokenSesion = req.cookies.session_token;
        
        if (!tokenSesion || !state) {
            return res.status(400).json({ 
                error: 'Sesión inválida o token CSRF faltante' 
            });
        }
        
        // Verificar token CSRF
        if (!verificarTokenCSRF(state, tokenSesion)) {
            return res.status(403).json({ 
                error: 'Token CSRF inválido' 
            });
        }
        
        // Intercambiar código por tokens de acceso
        const { tokens } = await oauth2Client.getToken(code);
        oauth2Client.setCredentials(tokens);
        
        // Obtener información del usuario de Google
        const oauth2 = google.oauth2({ version: 'v2', auth: oauth2Client });
        const { data } = await oauth2.userinfo.get();
        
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
                ultimoAcceso: new Date()
            };
        } else {
            // Crear nuevo usuario
            usuario = {
                id: data.id,
                nombre: data.name,
                email: data.email,
                avatar: data.picture,
                fechaRegistro: new Date(),
                ultimoAcceso: new Date()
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
                csrfToken: nuevoTokenCSRF // Incluir CSRF en el JWT para verificación
            },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );
        
        const tokenRefresh = jwt.sign(
            { userId: usuario.id },
            process.env.JWT_REFRESH_SECRET,
            { expiresIn: '7d' }
        );
        
        // Configurar cookies
        res.cookie('access_token', tokenAcceso, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000 // 15 minutos
        });
        
        res.cookie('refresh_token', tokenRefresh, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7 días
        });
        
        // Cookie NO HTTP-only para el token CSRF (accesible desde JavaScript)
        res.cookie('csrf_token', nuevoTokenCSRF, {
            httpOnly: false, // IMPORTANTE: false para que JavaScript pueda leerlo
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000 // 15 minutos (misma duración que access_token)
        });
        
        // Limpiar cookie de sesión temporal
        res.clearCookie('session_token');
        
        res.json({
            mensaje: 'Autenticación exitosa',
            usuario: {
                id: usuario.id,
                nombre: usuario.nombre,
                email: usuario.email,
                avatar: usuario.avatar
            },
            tokens: {
                acceso: tokenAcceso,
                refresh: tokenRefresh,
                csrf: nuevoTokenCSRF // También devolver en la respuesta por si acaso
            }
        });
        
    } catch (error) {
        console.error('Error en callback de Google:', error);
        res.status(500).json({ 
            error: 'Error en la autenticación con Google' 
        });
    }
});

// Middleware de autenticación
function autenticarToken(req, res, next) {
    const tokenAcceso = req.cookies.access_token;
    const tokenCSRF = req.headers['x-csrf-token'];
    
    if (!tokenAcceso || !tokenCSRF) {
        return res.status(401).json({ 
            error: 'Token de acceso o CSRF faltante' 
        });
    }
    
    try {
        const payload = jwt.verify(tokenAcceso, process.env.JWT_SECRET);
        
        // Verificar que el token CSRF del header coincida con el del JWT
        if (payload.csrfToken !== tokenCSRF) {
            return res.status(403).json({ 
                error: 'Token CSRF inválido' 
            });
        }
        
        req.usuario = payload;
        next();
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({ 
                error: 'Token expirado' 
            });
        }
        return res.status(403).json({ 
            error: 'Token inválido' 
        });
    }
}

// Servicio autorizado de ejemplo
app.get('/authorized/service', autenticarToken, (req, res) => {
    const usuario = usuariosDB.get(req.usuario.userId);
    
    if (!usuario) {
        return res.status(404).json({ 
            error: 'Usuario no encontrado' 
        });
    }
    
    res.json({
        mensaje: 'Acceso autorizado al servicio',
        datosServicio: {
            servicio: 'Servicio protegido de ejemplo',
            timestamp: new Date().toISOString(),
            usuario: {
                id: usuario.id,
                nombre: usuario.nombre,
                email: usuario.email
            },
            informacionAdicional: 'Esta es información sensible que requiere autenticación'
        }
    });
});

// Endpoint para refrescar token
app.post('/auth/refresh', (req, res) => {
    const tokenRefresh = req.cookies.refresh_token;
    
    if (!tokenRefresh) {
        return res.status(401).json({ 
            error: 'Token de refresh faltante' 
        });
    }
    
    try {
        const payload = jwt.verify(tokenRefresh, process.env.JWT_REFRESH_SECRET);
        const usuario = usuariosDB.get(payload.userId);
        
        if (!usuario) {
            return res.status(404).json({ 
                error: 'Usuario no encontrado' 
            });
        }
        
        // Generar NUEVO token CSRF
        const nuevoTokenCSRF = generarTokenCSRF();
        
        // Generar nuevo token de acceso
        const nuevoTokenAcceso = jwt.sign(
            { 
                userId: usuario.id, 
                email: usuario.email,
                csrfToken: nuevoTokenCSRF
            },
            process.env.JWT_SECRET,
            { expiresIn: '15m' }
        );
        
        // Actualizar cookies
        res.cookie('access_token', nuevoTokenAcceso, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000
        });
        
        res.cookie('csrf_token', nuevoTokenCSRF, {
            httpOnly: false, // NO HTTP-only para acceso desde JavaScript
            secure: process.env.NODE_ENV === 'production',
            sameSite: 'lax',
            maxAge: 15 * 60 * 1000
        });
        
        res.json({
            mensaje: 'Token refrescado exitosamente',
            csrfToken: nuevoTokenCSRF
        });
        
    } catch (error) {
        res.status(403).json({ 
            error: 'Token de refresh inválido' 
        });
    }
});

// Endpoint para logout
app.post('/auth/logout', (req, res) => {
    res.clearCookie('access_token');
    res.clearCookie('refresh_token');
    res.clearCookie('session_token');
    res.clearCookie('csrf_token'); // Limpiar también el token CSRF
    
    res.json({ 
        mensaje: 'Logout exitoso' 
    });
});

// Endpoint de salud
app.get('/health', (req, res) => {
    res.json({ 
        estado: 'Servidor funcionando correctamente',
        timestamp: new Date().toISOString()
    });
});

app.listen(PORT, () => {
    console.log(`Servidor ejecutándose en http://localhost:${PORT}`);
    console.log('Endpoints disponibles:');
    console.log('  GET  /auth/google/login     - Iniciar autenticación con Google');
    console.log('  GET  /auth/google/callback  - Callback de Google OAuth');
    console.log('  GET  /authorized/service    - Servicio protegido (requiere autenticación)');
    console.log('  POST /auth/refresh          - Refrescar token de acceso');
    console.log('  POST /auth/logout           - Cerrar sesión');
    console.log('  GET  /health                - Estado del servidor');
});