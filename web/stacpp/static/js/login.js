/* ==========================================
   STACKPP LOGIN & AUTHENTICATION (Control Plane)
   Secuencia: Cuenta -> Telegram -> Dashboard
   ========================================== */

const API_URL = window.location.origin;

/* ==========================================
   HELPERS
   ========================================== */

function showMsg(text, isError = false) {
    const el = document.getElementById('status-msg');
    if (!el) return;
    el.innerText = text;
    el.style.display = 'block';
    el.className = isError ? 'status-error' : 'status-success';
}

function setButtonLoading(button, loadingText) {
    if (!button) return;
    button.dataset.originalText = button.innerText;
    button.disabled = true;
    button.innerText = loadingText;
}

function resetButton(button) {
    if (!button) return;
    button.disabled = false;
    if (button.dataset.originalText) {
        button.innerText = button.dataset.originalText;
    }
}

function validateEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}

/* ==========================================
   TOGGLE USUARIO / ADMINISTRADOR
   ========================================== */

const wrapperUser = document.getElementById('wrapper-user-login');
const wrapperAdmin = document.getElementById('wrapper-admin-login');
const wrapperSetup = document.getElementById('wrapper-setup');
const wrapperTelegram = document.getElementById('wrapper-telegram');
const statusMsg = document.getElementById('status-msg');

/* ==========================================
   CONTINUAR TRAS AUTENTICAR CUENTA
   ========================================== */

async function continuarFlujo(email, name, role) {
    localStorage.setItem('user_email', email);
    localStorage.setItem('user_realname', name || '');
    localStorage.setItem('user_role', role);

    // Verificar si la cuenta ya tiene Telegram vinculado (misma cuenta para todo)
    try {
        const checkRes = await fetch(`${API_URL}/auth/check_user`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email })
        });
        const checkData = await checkRes.json();

        if (checkData.telegram_linked === true) {
            localStorage.setItem('tg_user', checkData.user || name);
            showMsg('Cuenta lista. Redirigiendo...');
            setTimeout(() => window.location.replace('dashboard.html'), 900);
            return;
        }
    } catch (err) {
        console.warn('No se pudo verificar Telegram:', err);
    }

    // Sin Telegram: mostrar paso de vinculación
    if (wrapperUser) wrapperUser.style.display = 'none';
    if (wrapperSetup) wrapperSetup.style.display = 'none';
    if (wrapperAdmin) wrapperAdmin.style.display = 'none';
    if (wrapperTelegram) wrapperTelegram.style.display = 'block';
    const welcome = document.getElementById('user-welcome');
    if (welcome) {
        welcome.innerText = `Bienvenido ${name || email}. Vincula tu Telegram para activar el escudo.`;
    }
    showMsg('Cuenta autenticada. Ahora vincula tu cuenta de Telegram.');
}

/* ==========================================
   LOGIN DE USUARIO (crea cuenta si no existe)
   ========================================== */

async function loginUsuario(e) {
    if (e) e.preventDefault();
    const btn = document.getElementById('btn-user-login');
    const email = document.getElementById('user-email').value.trim();
    const password = document.getElementById('user-password').value;

    if (!email || !password) {
        showMsg('Ingresa tu correo y contraseña.', true);
        return;
    }
    if (!validateEmail(email)) {
        showMsg('Formato de correo electrónico inválido.', true);
        return;
    }

    try {
        setButtonLoading(btn, 'Validando...');
        showMsg('Validando credenciales...');

        const response = await fetch(`${API_URL}/auth/local_login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });
        const data = await response.json();

        if (response.ok && data.status === 'success') {
            await continuarFlujo(data.email, data.name, data.role);
        } else {
            showMsg(data.detail || 'Credenciales incorrectas.', true);
        }
    } catch (error) {
        console.error('Error login usuario:', error);
        showMsg('Error de conexión con el servidor.', true);
    } finally {
        resetButton(btn);
    }
}

/* ==========================================
   REGISTRO DEL PROPIETARIO (PRIMER ARRANQUE)
   ========================================== */

async function registrarPropietario(e) {
    if (e) e.preventDefault();
    const btn = document.getElementById('btn-setup');
    const name = document.getElementById('setup-name').value.trim();
    const email = document.getElementById('setup-email').value.trim();
    const password = document.getElementById('setup-password').value;

    if (!name || !email || !password) {
        showMsg('Completa nombre, correo y contraseña.', true);
        return;
    }
    if (!validateEmail(email)) {
        showMsg('Formato de correo electrónico inválido.', true);
        return;
    }
    if (password.length < 8) {
        showMsg('La contraseña debe tener al menos 8 caracteres.', true);
        return;
    }

    try {
        setButtonLoading(btn, 'Creando cuenta...');
        const response = await fetch(`${API_URL}/auth/register_owner`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, email, password })
        });
        const data = await response.json();

        if (response.ok && data.status === 'success') {
            await continuarFlujo(data.email, data.name, data.role);
        } else {
            showMsg(data.detail || 'No se pudo crear la cuenta.', true);
        }
    } catch (error) {
        console.error('Error registro propietario:', error);
        showMsg('Error de conexión con el servidor.', true);
    } finally {
        resetButton(btn);
    }
}

async function verificarSetup() {
    try {
        const res = await fetch(`${API_URL}/auth/setup_status`);
        const data = await res.json();
        if (data.needs_setup === true) {
            ['user_email', 'user_realname', 'user_role', 'tg_user'].forEach((k) => localStorage.removeItem(k));
            if (wrapperUser) wrapperUser.style.display = 'none';
            if (wrapperAdmin) wrapperAdmin.style.display = 'none';
            if (wrapperTelegram) wrapperTelegram.style.display = 'none';
            if (wrapperSetup) wrapperSetup.style.display = 'block';
        }
    } catch (err) {
        console.warn('No se pudo verificar el estado de configuración:', err);
    }
}

/* ==========================================
   VINCULACIÓN TELEGRAM: SOLICITAR CÓDIGO
   ========================================== */

async function solicitarCodigo() {
    const phone = document.getElementById('phone').value.trim();
    const btn = document.getElementById('btn-send-code');

    if (!phone) {
        showMsg('Introduce tu número de teléfono de Telegram.', true);
        return;
    }
    const phoneRegex = /^\+\d{8,15}$/;
    if (!phoneRegex.test(phone)) {
        showMsg('Formato inválido. Ejemplo: +51987654321', true);
        return;
    }

    try {
        setButtonLoading(btn, 'Enviando...');
        showMsg('Enviando código de acceso...');

        const res = await fetch(`${API_URL}/auth/solicitar_codigo`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone, email: localStorage.getItem('user_email') })
        });
        const data = await res.json();

        if (data.status === 'ok') {
            document.getElementById('step-phone').style.display = 'none';
            document.getElementById('step-verify').style.display = 'block';
            showMsg('Código enviado a tu aplicación de Telegram.');
        } else {
            showMsg(data.msg || 'Error al solicitar el código.', true);
        }
    } catch (err) {
        console.error(err);
        showMsg('Error de conexión con el servidor.', true);
    } finally {
        resetButton(btn);
    }
}

/* ==========================================
   VINCULACIÓN TELEGRAM: VERIFICAR CÓDIGO
   ========================================== */

async function verificarCodigo() {
    const phone = document.getElementById('phone').value.trim();
    const code = document.getElementById('code').value.trim();
    const password = document.getElementById('password').value.trim();
    const btn = document.getElementById('btn-verify');

    if (!code) {
        showMsg('Introduce el código de verificación recibido.', true);
        return;
    }

    try {
        setButtonLoading(btn, 'Validando...');

        const res = await fetch(`${API_URL}/auth/verificar`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                phone, code, password,
                email: localStorage.getItem('user_email')
            })
        });
        const data = await res.json();

        if (data.status === 'requires_password') {
            document.getElementById('wrapper-pwd').style.display = 'block';
            showMsg('Tu cuenta tiene 2FA activo. Ingresa tu contraseña de Telegram.', true);
            return;
        }

        if (data.status === 'success') {
            localStorage.setItem('tg_user', data.user);
            showMsg('Escudo de protección sincronizado correctamente.');
            setTimeout(() => window.location.replace('dashboard.html'), 1100);
            return;
        }

        showMsg(data.msg || 'El código introducido no es válido.', true);
    } catch (err) {
        console.error(err);
        showMsg('Error de conexión con el servidor.', true);
    } finally {
        resetButton(btn);
    }
}

/* ==========================================
   EVENTOS
   ========================================== */

const userForm = document.getElementById('user-login-form');
if (userForm) userForm.addEventListener('submit', loginUsuario);

const setupForm = document.getElementById('setup-form');
if (setupForm) setupForm.addEventListener('submit', registrarPropietario);

verificarSetup();

const btnSend = document.getElementById('btn-send-code');
if (btnSend) btnSend.addEventListener('click', solicitarCodigo);

const btnVerify = document.getElementById('btn-verify');
if (btnVerify) btnVerify.addEventListener('click', verificarCodigo);

window.handleCredentialResponse = function () {
    showMsg('El acceso con Google no está habilitado. Usa correo y contraseña.', true);
};

/* ==========================================
   REANUDAR VINCULACIÓN SI YA HAY CUENTA SIN TELEGRAM
   ========================================== */
(function reanudarVinculacion() {
    const savedEmail = localStorage.getItem('user_email');
    const savedRole = (localStorage.getItem('user_role') || '').toLowerCase();
    const savedTg = localStorage.getItem('tg_user');

    if (savedEmail && savedRole && !savedTg) {
        if (wrapperUser) wrapperUser.style.display = 'none';
        if (wrapperAdmin) wrapperAdmin.style.display = 'none';
        if (wrapperSetup) wrapperSetup.style.display = 'none';
        if (wrapperTelegram) {
            wrapperTelegram.style.display = 'block';
            const welcome = document.getElementById('user-welcome');
            const realName = localStorage.getItem('user_realname') || savedEmail;
            if (welcome) welcome.innerText = `${realName}, vincula tu Telegram para activar el escudo.`;
        }
        showMsg('Ya iniciaste sesión. Completa la vinculación de Telegram.');
    }
})();
