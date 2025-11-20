# Servidor REST con Autenticación Google OAuth 2.0

Este proyecto implementa un servidor REST con autenticación mediante Google OAuth 2.0, incluyendo protección CSRF y manejo de tokens JWT.

## Características

- ✅ Autenticación con Google OAuth 2.0
- ✅ Protección CSRF (Cross-Site Request Forgery)
- ✅ Tokens JWT para autorización
- ✅ Cookies HTTP-only seguras
- ✅ Base de datos simulada en memoria
- ✅ Endpoints protegidos
- ✅ Refresh tokens
- ✅ Logout seguro

## Instalación

1. Instalar dependencias:
```bash
npm install
```

2. Configurar variables de entorno:
```bash
cp .env.example .env
```

3. Editar el archivo `.env` con tus credenciales:
```env
PORT=3000
GOOGLE_CLIENT_ID=tu_google_client_id_aqui
GOOGLE_CLIENT_SECRET=tu_google_client_secret_aqui
GOOGLE_REDIRECT_URI=http://localhost:3000/auth/google/callback
JWT_SECRET=tu_jwt_secret_muy_seguro_aqui
JWT_REFRESH_SECRET=tu_jwt_refresh_secret_muy_seguro_aqui
CSRF_SECRET=tu_csrf_secret_muy_seguro_aqui
```

## Configuración de Google OAuth 2.0

1. Ve a [Google Cloud Console](https://console.cloud.google.com/)
2. Crea un nuevo proyecto o selecciona uno existente
3. Habilita la API de Google+
4. Ve a "Credenciales" y crea credenciales OAuth 2.0
5. Configura las URIs autorizadas:
   - URI de redirección autorizada: `http://localhost:3000/auth/google/callback`
   - Orígenes de JavaScript autorizados: `http://localhost:3000`
6. Copia el Client ID y Client Secret al archivo `.env`

## Endpoints Disponibles

### Autenticación
- `GET /auth/google/login` - Inicia el flujo de autenticación con Google
- `GET /auth/google/callback` - Callback de Google OAuth (maneja tokens)
- `POST /auth/refresh` - Refresca el token de acceso
- `POST /auth/logout` - Cierra la sesión

### Servicios
- `GET /authorized/service` - Servicio protegido (requiere autenticación)
- `GET /health` - Estado del servidor

## Flujo de Autenticación

1. **Inicio de sesión**: El cliente accede a `/auth/google/login`
2. **Redirección a Google**: El servidor redirige a la página de autenticación de Google
3. **Callback**: Google redirige de vuelta a `/auth/google/callback` con el código de autorización
4. **Intercambio de tokens**: El servidor intercambia el código por tokens de acceso
5. **Verificación de usuario**: Se simula la verificación en base de datos local
6. **Generación de tokens JWT**: Se crean tokens de acceso y refresh
7. **Configuración de cookies**: Se establecen cookies HTTP-only seguras
8. **Respuesta al cliente**: Se devuelve información del usuario y tokens

## Protección CSRF

El sistema implementa protección CSRF mediante:

1. **Token CSRF en estado OAuth**: Se incluye en el parámetro `state`
2. **Verificación en callback**: Se valida contra el token de sesión
3. **Tokens JWT con CSRF**: Los tokens JWT incluyen el token CSRF
4. **Headers requeridos**: Los endpoints protegidos requieren el header `X-CSRF-Token`

## Uso de Endpoints Protegidos

Para acceder a endpoints protegidos como `/authorized/service`:

1. El cliente debe tener una sesión activa (cookies `access_token` y `refresh_token`)
2. Cada request debe incluir el header `X-CSRF-Token` con el token CSRF válido
3. El token de acceso debe ser válido (no expirado)

## Ejecución

```bash
# Desarrollo (con nodemon)
npm run dev

# Producción
npm start
```

El servidor estará disponible en `http://localhost:3000`

## Estructura de Tokens

### Token de Acceso (JWT)
```json
{
  "userId": "123456789",
  "email": "usuario@example.com",
  "csrfToken": "token_csrf_generado",
  "iat": 1234567890,
  "exp": 1234567890
}
```

### Token de Refresh (JWT)
```json
{
  "userId": "123456789",
  "iat": 1234567890,
  "exp": 1234567890
}
```

## Seguridad

- ✅ Cookies HTTP-only para prevenir acceso desde JavaScript
- ✅ SameSite=lax para protección CSRF
- ✅ Tokens JWT firmados con secretos seguros
- ✅ Expiración corta para tokens de acceso (15 minutos)
- ✅ Verificación de tokens CSRF en cada request
- ✅ Base de datos en memoria (simulada)

## Notas Importantes

- Este es un proyecto de ejemplo para desarrollo
- En producción, utiliza una base de datos real
- Configura HTTPS en producción
- Usa secretos seguros y únicos
- Considera rate limiting para endpoints públicos