/* ==========================================
   STACKPP ADMIN PORTAL
   ========================================== */

const API_URL = window.location.origin;
// Verificar que sea admin al cargar (Redirección de respaldo rápida)
const userRole = localStorage.getItem('user_role');
const userEmail = localStorage.getItem('user_email');
// Mostrar correo del admin
const adminEmailDisplay = document.getElementById('admin-email-display');
if (adminEmailDisplay) {
    adminEmailDisplay.innerText = userEmail || '';
}

/* ==========================================
   LISTA DE SERVICIOS A MONITOREAR
   ========================================== */

// Mapeo de tarjetas del panel -> claves devueltas por /api/health/services
const serviceMap = {
    gestor: 'gestor',
    adjuntos: 'adjuntos',
    detector: 'detector',
    orquestador: 'control-plane'
};

/* ==========================================
   HELPERS & COMUNICACIÓN CON API
   ========================================== */

async function fetchSecure(url, options = {}) {
    try {
        // Forzamos el envío de cookies HttpOnly
        options.credentials = "include";
        const response = await fetch(url, options);
        if (response.status === 401) {
            if (url.includes("/api/")) {
                logout();
            }
            return null;
        }
        if (response.status === 403 && url.includes("/api/admin/")) {
            logout();
            return null;
        }
        return response;
    } catch (error) {
        console.error("Error de conexión:", error);
        return null;
    }
}


/* ==========================================
   MONITOREO DE INFRAESTRUCTURA (PINGS)
   ========================================== */

function pintarEstado(id, online) {
    const card = document.querySelector(`[data-service="${id}"]`);
    if (!card) return;
    const dot = card.querySelector('.status-dot');
    const text = card.querySelector('.status-text') || card.querySelector('.service-status span:not(.status-dot)');

    if (dot) dot.className = 'status-dot ' + (online ? 'online' : 'offline');
    if (text) {
        text.innerText = online ? 'Activo' : 'Fuera de Servicio';
        text.style.color = online ? 'var(--success)' : 'var(--danger)';
    }
    const miniDot = document.querySelector(`[data-mini-service="${id}"] .status-dot`);
    if (miniDot) miniDot.className = 'status-dot ' + (online ? 'online' : 'offline');
}

async function monitorearServicios() {
    // Estado "comprobando"
    Object.keys(serviceMap).forEach((id) => {
        const card = document.querySelector(`[data-service="${id}"]`);
        if (!card) return;
        const dot = card.querySelector('.status-dot');
        const text = card.querySelector('.status-text') || card.querySelector('.service-status span:not(.status-dot)');
        if (dot) dot.className = 'status-dot checking';
        if (text) { text.innerText = 'Comprobando'; text.style.color = 'var(--warning)'; }
        const miniDot = document.querySelector(`[data-mini-service="${id}"] .status-dot`);
        if (miniDot) miniDot.className = 'status-dot checking';
    });

    try {
        const res = await fetchSecure(`${API_URL}/api/health/services`);
        if (!res) return;
        const data = await res.json();
        const services = data.services || {};
        Object.entries(serviceMap).forEach(([cardId, key]) => {
            pintarEstado(cardId, services[key] === true);
        });
    } catch (error) {
        console.error('Error monitoreando servicios:', error);
        Object.keys(serviceMap).forEach((id) => pintarEstado(id, false));
    }
}

/* ==========================================
   CARGA DE DATOS DEL SOC
   ========================================== */

async function cargarAlertas() {
    const res = await fetchSecure(`${API_URL}/api/admin/alertas`);
    if (!res) return;

    const data = await res.json();
    const tbody = document.getElementById('threats-table-body');
    if (!tbody) return;
    tbody.innerHTML = '';

    const celdaMensaje = (texto) => {
        const valor = texto || '';
        if (valor.length <= 110) return escapeHTML(valor);
        const corto = valor.slice(0, 110);
        return `<details class="cell-details"><summary>${escapeHTML(corto)}…</summary><div>${escapeHTML(valor)}</div></details>`;
    };

    if (data.status === 'ok' && data.alertas.length > 0) {
        data.alertas.forEach(alerta => {
            const tr = document.createElement('tr');
            
            // Formatear tipo
            const isMalware = alerta.tipo === 'Malware';
            const badgeClass = isMalware ? 'badge badge-malware' : 'badge badge-phishing';
            
            // Formatear fecha
            const fechaStr = new Date(alerta.fecha).toLocaleString('es-ES', {
                hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit'
            });

            tr.innerHTML = `
                <td data-label="Tipo">
                    <span class="${badgeClass}">
                        ${escapeHTML(alerta.tipo)}
                    </span>
                </td>
                <td data-label="Fecha" style="color: var(--muted); font-size: 0.85rem;">${fechaStr}</td>
                <td data-label="Detalle"><code style="color: var(--accent-strong); font-family: var(--font-mono); font-size: 0.85rem;">${escapeHTML(alerta.detalle)}</code></td>
                <td data-label="Mensaje" style="color: var(--muted); font-style: italic; font-size: 0.9rem;">
                    ${celdaMensaje(alerta.texto)}
                </td>
            `;
            tbody.appendChild(tr);
        });
    } else {
        tbody.innerHTML = `
            <tr>
                <td colspan="4" style="padding: 24px; text-align: center; color: var(--muted);">No se han detectado amenazas recientes.</td>
            </tr>
        `;
    }
}

function csvEsc(value) {
    const str = value == null ? '' : String(value);
    return '"' + str.replace(/"/g, '""') + '"';
}

async function exportarAlertas() {
    const res = await fetchSecure(`${API_URL}/api/admin/alertas`);
    if (!res) { alert('No se pudieron obtener las alertas para exportar.'); return; }
    const data = await res.json();
    const alertas = data.alertas || [];
    if (!alertas.length) { alert('No hay amenazas recientes para exportar.'); return; }

    const cabecera = ['Tipo', 'Fecha', 'Mensaje ID', 'Detalle', 'Mensaje'];
    const lineas = [cabecera.map(csvEsc).join(',')];
    alertas.forEach((a) => {
        const fecha = new Date(a.fecha).toLocaleString('es-ES');
        lineas.push([
            csvEsc(a.tipo),
            csvEsc(fecha),
            csvEsc(a.mensaje_id),
            csvEsc(a.detalle),
            csvEsc(a.texto)
        ].join(','));
    });

    const blob = new Blob(['\uFEFF' + lineas.join('\r\n')], { type: 'text/csv;charset=utf-8' });
    const enlace = document.createElement('a');
    const fecha = new Date().toISOString().slice(0, 10);
    enlace.href = URL.createObjectURL(blob);
    enlace.download = 'teleshield-amenazas-' + fecha + '.csv';
    enlace.click();
    URL.revokeObjectURL(enlace.href);
}

/* ==========================================
   SEGURIDAD & UTILS
   ========================================== */

function escapeHTML(str) {
    if (!str) return '';
    return str.replace(/[&<>'"]/g, 
        tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag)
    );
}

/* ==========================================
   INICIALIZACIÓN & MONITOREO (panel unificado)
   ========================================== */

function inicializar() {
    cargarCuenta(true);
    cargarAlertas();
    monitorearServicios();

    const intervalDatos = setInterval(() => {
        cargarCuenta(true);
        cargarAlertas();
    }, 15000);

    const intervalInfra = setInterval(monitorearServicios, 30000);

    window.addEventListener('beforeunload', () => {
        clearInterval(intervalDatos);
        clearInterval(intervalInfra);
    });
}

/* ==========================================
   MENÚ PERSONAL RETRO (CUENTA / IMÁGENES / ASPECTO / SISTEMA)
   ========================================== */

const SETTINGS_KEY = 'ts_settings_v1';
const IMAGES_KEY = 'ts_images_v1';
const AVATAR_KEY = 'ts_avatar_v1';
const NOTES_KEY = 'ts_notas_v1';
const ACTIVITY_KEY = 'ts_actividad_v1';

const DEFAULT_SETTINGS = {
    palette: 'clasico',
    grid: true,
    effects: false,
    sounds: true,
    density: 'normal',
    winSize: 'media'
};

const MAX_IMGS = 8;
const MAX_IMG_BYTES = 1.5 * 1024 * 1024;
const MAX_IMG_TOTAL = 4500000;

let menuAbierto = false;
let lastCuenta = null;
let reemplazoTarget = null;
let modalResolver = null;
let notasTimer = null;
let toastTimer = null;
let audioCtx = null;

function safeParse(key, fallback) {
    try {
        const raw = localStorage.getItem(key);
        if (!raw) return fallback;
        return JSON.parse(raw);
    } catch {
        return fallback;
    }
}

function setText(id, texto) {
    const el = document.getElementById(id);
    if (el) el.textContent = texto;
}

function setBadge(texto, activo) {
    const el = document.getElementById('cuenta-estado');
    if (!el) return;
    el.textContent = texto;
    el.className = 'retro-badge ' + (activo ? 'retro-badge-on' : 'retro-badge-off');
}

function formatFecha(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleString('es-ES', {
        day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit'
    });
}

function beep(freq = 620, duracion = 0.045) {
    const settings = loadSettings();
    if (!settings.sounds) return;
    try {
        const Ctx = window.AudioContext || window.webkitAudioContext;
        if (!Ctx) return;
        if (!audioCtx) audioCtx = new Ctx();
        if (audioCtx.state === 'suspended') audioCtx.resume();
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.type = 'square';
        osc.frequency.value = freq;
        gain.gain.value = 0.025;
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start();
        osc.stop(audioCtx.currentTime + duracion);
    } catch {
        /* audio no disponible */
    }
}

function showToast(mensaje) {
    const toast = document.getElementById('retro-toast');
    if (!toast) return;
    toast.textContent = mensaje;
    toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.hidden = true; }, 3200);
}

function logActividad(texto) {
    let lista = safeParse(ACTIVITY_KEY, []);
    if (!Array.isArray(lista)) lista = [];
    lista.unshift({ ts: new Date().toISOString(), texto });
    lista = lista.slice(0, 40);
    try { localStorage.setItem(ACTIVITY_KEY, JSON.stringify(lista)); } catch { /* sin espacio */ }
    if (menuAbierto) renderActividad();
}

/* ---------- Ajustes / aspecto ---------- */

function loadSettings() {
    const guardado = safeParse(SETTINGS_KEY, {});
    return { ...DEFAULT_SETTINGS, ...(guardado && typeof guardado === 'object' ? guardado : {}) };
}

function saveSettings(settings) {
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch { /* sin espacio */ }
    applySettings(settings);
}

function setToggle(btn, on) {
    if (!btn) return;
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.textContent = on ? 'ON' : 'OFF';
}

function loadAvatar() {
    const data = safeParse(AVATAR_KEY, null);
    return data && data.dataUrl ? data : null;
}

function applyAvatar() {
    const avatar = loadAvatar();
    const nodos = [
        document.getElementById('header-avatar'),
        document.getElementById('cuenta-avatar')
    ];
    nodos.forEach((nodo) => {
        if (!nodo) return;
        if (avatar) {
            nodo.style.backgroundImage = `url("${avatar.dataUrl}")`;
            nodo.textContent = '';
        } else {
            nodo.style.backgroundImage = '';
            nodo.textContent = 'TS';
        }
    });
}

function applySettings(settings) {
    document.documentElement.dataset.palette = settings.palette;
    const body = document.body;
    body.classList.toggle('retro-grid-off', !settings.grid);
    body.classList.toggle('retro-effects', !!settings.effects);
    body.classList.remove('density-compacta', 'density-normal', 'density-amplia');
    body.classList.add('density-' + settings.density);
    body.classList.remove('window-pequena', 'window-media', 'window-grande');
    body.classList.add('window-' + settings.winSize);

    const selPalette = document.getElementById('sel-palette');
    const selDensity = document.getElementById('sel-density');
    const selWindow = document.getElementById('sel-window');
    if (selPalette) selPalette.value = settings.palette;
    if (selDensity) selDensity.value = settings.density;
    if (selWindow) selWindow.value = settings.winSize;
    setToggle(document.getElementById('tog-grid'), settings.grid);
    setToggle(document.getElementById('tog-effects'), settings.effects);
    setToggle(document.getElementById('tog-sounds'), settings.sounds);
    applyAvatar();
}

/* ---------- Menú ---------- */

function abrirMenu() {
    if (menuAbierto) return;
    const menu = document.getElementById('retro-menu');
    const overlay = document.getElementById('retro-menu-overlay');
    const btn = document.getElementById('btn-retro-menu');
    if (!menu || !overlay) return;
    menuAbierto = true;
    overlay.hidden = false;
    menu.classList.add('is-open');
    menu.setAttribute('aria-hidden', 'false');
    if (btn) btn.setAttribute('aria-expanded', 'true');
    beep(520);
    cargarCuenta(true);
    cargarEstadoSistema();
    renderActividad();
    const activo = document.querySelector('.retro-tab.is-active');
    if (activo) activarTab(activo.dataset.tab);
}

function cerrarMenu() {
    if (!menuAbierto) return;
    const menu = document.getElementById('retro-menu');
    const overlay = document.getElementById('retro-menu-overlay');
    const btn = document.getElementById('btn-retro-menu');
    menuAbierto = false;
    if (overlay) overlay.hidden = true;
    if (menu) {
        menu.classList.remove('is-open');
        menu.setAttribute('aria-hidden', 'true');
    }
    if (btn) {
        btn.setAttribute('aria-expanded', 'false');
        btn.focus();
    }
}

function activarTab(nombre) {
    document.querySelectorAll('.retro-tab').forEach((tab) => {
        const on = tab.dataset.tab === nombre;
        tab.classList.toggle('is-active', on);
        tab.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.retro-panel').forEach((panel) => {
        const on = panel.dataset.panel === nombre;
        panel.classList.toggle('is-active', on);
        panel.hidden = !on;
    });
    if (nombre === 'imagenes') renderImages();
    if (nombre === 'cuenta') cargarCuenta(true);
    if (nombre === 'sistema') {
        cargarEstadoSistema();
        renderActividad();
        cargarNotas();
    }
}

/* ---------- Modal retro ---------- */

function retroConfirm(texto, titulo = 'Confirmar') {
    return new Promise((resolve) => {
        modalResolver = resolve;
        setText('modal-titulo', titulo);
        setText('modal-texto', texto);
        const acciones = document.getElementById('modal-acciones');
        const modal = document.getElementById('retro-modal');
        if (!acciones || !modal) { resolve(false); return; }
        acciones.innerHTML = '';
        const cancelar = document.createElement('button');
        cancelar.type = 'button';
        cancelar.className = 'btn btn-secondary btn-sm';
        cancelar.textContent = 'Cancelar';
        cancelar.addEventListener('click', () => cerrarModal(false));
        const confirmar = document.createElement('button');
        confirmar.type = 'button';
        confirmar.className = 'btn btn-danger btn-sm';
        confirmar.textContent = 'Confirmar';
        confirmar.addEventListener('click', () => cerrarModal(true));
        acciones.append(cancelar, confirmar);
        modal.hidden = false;
        beep(440);
        confirmar.focus();
    });
}

function cerrarModal(resultado) {
    const modal = document.getElementById('retro-modal');
    if (modal) modal.hidden = true;
    if (modalResolver) {
        const resolver = modalResolver;
        modalResolver = null;
        resolver(resultado);
    }
}

/* ---------- Cuenta / escudo ---------- */

async function cargarCuenta(silencioso = false) {
    if (!userEmail && !silencioso) {
        showToast('No hay correo de sesión');
        return;
    }
    setText('cuenta-email-val', userEmail || '—');
    const res = await fetchSecure(`${API_URL}/api/telegram/estado`);
    if (!res) {
        if (!silencioso) showToast('No se pudo consultar el escudo');
        return;
    }
    try {
        const data = await res.json();
        lastCuenta = data;
        const usuario = data.usuario;
        const btnDesvincular = document.getElementById('btn-desvincular');
        const btnRevincular = document.getElementById('btn-revincular');
        const relinkBox = document.getElementById('relink-box');

        if (!data.vinculado || !usuario) {
            setText('cuenta-nombre', 'Sin escudo vinculado');
            setText('cuenta-nombre-val', '—');
            setText('cuenta-id-val', '—');
            setText('cuenta-tel-val', '—');
            setText('cuenta-email-val', data.email || userEmail || '—');
            setText('cuenta-estado-val', 'DESVINCULADO');
            setBadge('DESVINCULADO', false);
            if (btnDesvincular) btnDesvincular.hidden = true;
            if (btnRevincular) btnRevincular.hidden = false;
            if (relinkBox) relinkBox.hidden = true;
            if (!silencioso) showToast('No hay escudo vinculado');
            return;
        }

        setText('cuenta-nombre', usuario.nombre || 'Mi cuenta');
        setText('cuenta-nombre-val', usuario.nombre || '—');
        setText('cuenta-id-val', String(usuario.telegram_id ?? '—'));
        setText('cuenta-tel-val', usuario.telefono || '—');
        setText('cuenta-email-val', usuario.email || userEmail || '—');
        setText('cuenta-estado-val', usuario.activo ? 'VINCULADO · ACTIVO' : 'VINCULADO · DESCONECTADO');
        setBadge('VINCULADO', !!usuario.activo);
        if (btnDesvincular) btnDesvincular.hidden = false;
        if (btnRevincular) btnRevincular.hidden = true;
        if (relinkBox) relinkBox.hidden = true;
        if (!silencioso) {
            showToast('Estado del escudo actualizado');
            logActividad('Cuenta refrescada: ' + (usuario.nombre || usuario.telegram_id));
        }
    } catch (error) {
        console.error('Error cargando cuenta:', error);
        if (!silencioso) showToast('Error leyendo la cuenta');
    }
}

async function desvincularEscudo() {
    const ok = await retroConfirm('Se desvinculará tu cuenta de Telegram. Podrás revincularla después.', 'Desvincular escudo');
    if (!ok) return;
    const res = await fetchSecure(`${API_URL}/api/telegram/desvincular`, { method: 'POST' });
    if (!res) { showToast('No se pudo desvincular'); return; }
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.status !== 'error') {
        showToast('Escudo desvinculado');
        logActividad('Escudo desvinculado');
        await cargarCuenta(true);
        cargarEstadoSistema();
    } else {
        showToast(data.detail || data.msg || 'No se pudo desvincular');
    }
}

async function copiarTelegramId() {
    const id = lastCuenta && lastCuenta.usuario ? String(lastCuenta.usuario.telegram_id ?? '') : '';
    if (!id) { showToast('No hay Telegram ID para copiar'); return; }
    try {
        await navigator.clipboard.writeText(id);
        showToast('Telegram ID copiado');
    } catch {
        const tmp = document.createElement('textarea');
        tmp.value = id;
        document.body.appendChild(tmp);
        tmp.select();
        try { document.execCommand('copy'); showToast('Telegram ID copiado'); }
        catch { showToast('No se pudo copiar'); }
        tmp.remove();
    }
    logActividad('Telegram ID copiado');
}

async function enviarCodigoRelink() {
    const phone = (document.getElementById('relink-phone')?.value || '').trim();
    if (!phone.startsWith('+')) { showToast('Usa formato internacional, por ejemplo +51999999999'); return; }
    const btn = document.getElementById('btn-relink-enviar');
    const original = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Enviando…'; }
    try {
        const res = await fetch(`${API_URL}/auth/solicitar_codigo`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.status !== 'error') {
            document.getElementById('relink-code-box').hidden = false;
            document.getElementById('relink-code')?.focus();
            showToast('Código enviado por Telegram');
            logActividad('Código de vinculación solicitado');
        } else {
            showToast(data.msg || data.detail || 'No se pudo enviar el código');
        }
    } catch (error) {
        console.error(error);
        showToast('Error de conexión al enviar código');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = original; }
    }
}

async function verificarRelink() {
    const phone = (document.getElementById('relink-phone')?.value || '').trim();
    const code = (document.getElementById('relink-code')?.value || '').trim();
    const password = document.getElementById('relink-password')?.value || '';
    if (!phone || !code) { showToast('Teléfono y código son obligatorios'); return; }
    const btn = document.getElementById('btn-relink-verificar');
    const original = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Verificando…'; }
    try {
        const res = await fetch(`${API_URL}/auth/verificar`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ phone, code, password, email: userEmail || '' })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.status === 'success') {
            showToast('Escudo vinculado correctamente');
            logActividad('Escudo vinculado: ' + (data.user || phone));
            document.getElementById('relink-code-box').hidden = true;
            document.getElementById('relink-phone').value = '';
            document.getElementById('relink-code').value = '';
            document.getElementById('relink-password').value = '';
            await cargarCuenta(true);
            cargarEstadoSistema();
        } else if (data.status === 'password_needed' || data.status === 'password_required') {
            const err = document.getElementById('relink-code-box');
            if (err) err.hidden = false;
            showToast('Se requiere contraseña 2FA');
        } else {
            showToast(data.msg || data.detail || 'Código inválido');
        }
    } catch (error) {
        console.error(error);
        showToast('Error de conexión al verificar');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = original; }
    }
}

/* ---------- Imágenes ---------- */

function loadImages() {
    const lista = safeParse(IMAGES_KEY, []);
    return Array.isArray(lista) ? lista.filter((i) => i && i.dataUrl) : [];
}

function renderImages() {
    const galeria = document.getElementById('img-gallery');
    const contador = document.getElementById('img-count');
    if (!galeria) return;
    const lista = loadImages();
    galeria.innerHTML = '';
    if (!lista.length) {
        galeria.innerHTML = '<p class="retro-meta">Aún no hay imágenes guardadas.</p>';
    } else {
        lista.forEach((img) => {
            const card = document.createElement('figure');
            card.className = 'img-card';
            card.dataset.id = img.id;
            const visual = document.createElement('img');
            visual.src = img.dataUrl;
            visual.alt = img.name || 'imagen';
            visual.loading = 'lazy';
            const caption = document.createElement('figcaption');
            caption.textContent = img.name || 'imagen';
            const acciones = document.createElement('div');
            acciones.className = 'img-actions';
            acciones.innerHTML = `
                <button type="button" data-act="avatar">Avatar</button>
                <button type="button" data-act="replace">Cambiar</button>
                <button type="button" data-act="remove">Quitar</button>
            `;
            card.append(visual, caption, acciones);
            galeria.appendChild(card);
        });
    }
    if (contador) contador.textContent = lista.length + (lista.length === 1 ? ' imagen' : ' imágenes');
}

function guardarImagen(dataUrl, nombre) {
    const lista = loadImages();
    if (lista.length >= MAX_IMGS) { showToast('Máximo ' + MAX_IMGS + ' imágenes'); return false; }
    const siguiente = lista.concat([{
        id: 'img_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7),
        name: nombre || 'imagen',
        dataUrl,
        addedAt: new Date().toISOString()
    }]);
    if (JSON.stringify(siguiente).length > MAX_IMG_TOTAL) {
        showToast('Espacio insuficiente en este navegador');
        return false;
    }
    try { localStorage.setItem(IMAGES_KEY, JSON.stringify(siguiente)); }
    catch { showToast('Espacio insuficiente en este navegador'); return false; }
    renderImages();
    return true;
}

function fileToDataUrl(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

async function addImageBlob(blob, nombre) {
    if (!blob || !blob.type || !blob.type.startsWith('image/')) {
        showToast('El archivo no es una imagen válida');
        return;
    }
    if (blob.size > MAX_IMG_BYTES) {
        showToast('Imagen demasiado grande (máximo 1.5 MB)');
        return;
    }
    try {
        const dataUrl = await fileToDataUrl(blob);
        if (guardarImagen(dataUrl, nombre)) {
            showToast('Imagen añadida');
            logActividad('Imagen añadida: ' + (nombre || 'imagen'));
        }
    } catch {
        showToast('No se pudo leer la imagen');
    }
}

async function addImageFromUrl(url) {
    if (!/^https?:\/\//i.test(url)) { showToast('URL inválida'); return; }
    try {
        const res = await fetch(url, { mode: 'cors' });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const blob = await res.blob();
        if (!blob.type.startsWith('image/')) throw new Error('la URL no es una imagen');
        const nombre = decodeURIComponent((url.split('/').pop() || 'imagen').split('?')[0]) || 'imagen';
        await addImageBlob(blob, nombre);
    } catch (error) {
        showToast('No se pudo cargar la URL: ' + error.message);
    }
}

async function pegarImagenes() {
    if (!navigator.clipboard || !navigator.clipboard.read) {
        showToast('Permiso de portapapeles no disponible; usa Ctrl+V');
        return;
    }
    try {
        const items = await navigator.clipboard.read();
        let agregada = false;
        for (const item of items) {
            for (const tipo of item.types) {
                if (tipo.startsWith('image/')) {
                    const blob = await item.getType(tipo);
                    await addImageBlob(blob, 'portapapeles');
                    agregada = true;
                }
            }
        }
        if (!agregada) showToast('No hay imágenes en el portapapeles');
    } catch {
        showToast('Permiso de portapapeles denegado; usa Ctrl+V');
    }
}

async function reemplazarImagen(id) {
    reemplazoTarget = id;
    const input = document.getElementById('img-file');
    if (input) {
        input.value = '';
        input.click();
    }
}

async function procesarReemplazo(file) {
    if (!file || !file.type.startsWith('image/')) { showToast('El archivo no es una imagen'); return; }
    if (file.size > MAX_IMG_BYTES) { showToast('Imagen demasiado grande (máximo 1.5 MB)'); return; }
    const lista = loadImages();
    const indice = lista.findIndex((img) => img.id === reemplazoTarget);
    if (indice < 0) { showToast('Imagen no encontrada'); return; }
    try {
        const dataUrl = await fileToDataUrl(file);
        const siguiente = lista.slice();
        siguiente[indice] = { ...siguiente[indice], dataUrl, name: file.name || siguiente[indice].name };
        if (JSON.stringify(siguiente).length > MAX_IMG_TOTAL) { showToast('Espacio insuficiente'); return; }
        localStorage.setItem(IMAGES_KEY, JSON.stringify(siguiente));
        renderImages();
        showToast('Imagen actualizada');
        logActividad('Imagen actualizada: ' + (file.name || 'imagen'));
    } catch {
        showToast('No se pudo leer la imagen');
    } finally {
        reemplazoTarget = null;
    }
}

async function quitarImagen(id) {
    const lista = loadImages();
    const img = lista.find((i) => i.id === id);
    if (!img) return;
    const ok = await retroConfirm('¿Quitar esta imagen del navegador?', 'Quitar imagen');
    if (!ok) return;
    const siguiente = lista.filter((i) => i.id !== id);
    try { localStorage.setItem(IMAGES_KEY, JSON.stringify(siguiente)); } catch { /* sin espacio */ }
    const avatar = loadAvatar();
    if (avatar && avatar.dataUrl === img.dataUrl) {
        localStorage.removeItem(AVATAR_KEY);
        applyAvatar();
    }
    renderImages();
    showToast('Imagen quitada');
    logActividad('Imagen quitada: ' + (img.name || 'imagen'));
}

async function usarComoAvatar(id) {
    const img = loadImages().find((i) => i.id === id);
    if (!img) return;
    try { localStorage.setItem(AVATAR_KEY, JSON.stringify({ name: img.name, dataUrl: img.dataUrl })); }
    catch { showToast('Espacio insuficiente'); return; }
    applyAvatar();
    showToast('Avatar actualizado');
    logActividad('Avatar actualizado');
}

async function limpiarImagenes() {
    const lista = loadImages();
    if (!lista.length) { showToast('No hay imágenes'); return; }
    const ok = await retroConfirm('¿Quitar todas las imágenes guardadas?', 'Quitar todas');
    if (!ok) return;
    localStorage.removeItem(IMAGES_KEY);
    localStorage.removeItem(AVATAR_KEY);
    applyAvatar();
    renderImages();
    showToast('Imágenes eliminadas');
    logActividad('Todas las imágenes eliminadas');
}

/* ---------- Sistema ---------- */

function sysRow(nombre, ok, detalle) {
    return `<div class="sys-row"><span>${escapeHTML(nombre)}</span><span class="sys-pill ${ok ? 'ok' : 'bad'}">${escapeHTML(detalle || (ok ? 'OK' : 'FALLA'))}</span></div>`;
}

async function cargarEstadoSistema() {
    const contenedor = document.getElementById('sys-status');
    if (!contenedor) return;
    contenedor.innerHTML = '<span class="retro-meta">Comprobando…</span>';
    try {
        const [resHealth, resTelegram, resVersion] = await Promise.all([
            fetchSecure(`${API_URL}/api/health/services`).catch(() => null),
            fetchSecure(`${API_URL}/api/telegram/estado`).catch(() => null),
            fetchSecure(`${API_URL}/api/version`).catch(() => null)
        ]);
        let servicios = {};
        if (resHealth) {
            const data = await resHealth.json().catch(() => ({}));
            servicios = data.services || {};
        }
        let vinculado = false;
        let activo = false;
        if (resTelegram) {
            const data = await resTelegram.json().catch(() => ({}));
            vinculado = !!data.vinculado;
            activo = !!(data.usuario && data.usuario.activo);
        }
        const filas = [
            sysRow('Control Plane (05)', servicios['control-plane'] === true),
            sysRow('Gestor mensajes (01)', servicios['gestor'] === true),
            sysRow('Analizador adjuntos (02)', servicios['adjuntos'] === true),
            sysRow('Detector phishing (03)', servicios['detector'] === true),
            sysRow('Cuenta Telegram', vinculado, vinculado ? (activo ? 'ACTIVO' : 'INACTIVO') : 'SIN VINCULAR'),
            sysRow('Escudo en línea', activo, activo ? 'OK' : 'OFF')
        ];
        if (resVersion) {
            const v = await resVersion.json().catch(() => null);
            if (v && v.current) {
                if (v.update_available && v.latest) {
                    filas.push(sysRow('Actualización', false, 'v' + v.current + ' → ' + v.latest + ' disponible'));
                } else {
                    filas.push(sysRow('Versión', true, 'v' + v.current + (v.error ? ' (sin comprobar)' : '')));
                }
            }
        }
        contenedor.innerHTML = filas.join('');
    } catch (error) {
        console.error(error);
        contenedor.innerHTML = '<span class="retro-error">No se pudo comprobar el estado.</span>';
    }
}

function cargarNotas() {
    const area = document.getElementById('notas-rapidas');
    if (!area) return;
    area.value = localStorage.getItem(NOTES_KEY) || '';
    setText('notas-estado', '');
}

function guardarNotas() {
    const area = document.getElementById('notas-rapidas');
    if (!area) return;
    clearTimeout(notasTimer);
    setText('notas-estado', 'Guardando…');
    notasTimer = setTimeout(() => {
        try {
            localStorage.setItem(NOTES_KEY, area.value);
            const hora = new Date().toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' });
            setText('notas-estado', 'Guardado ' + hora);
        } catch {
            setText('notas-estado', 'No se pudo guardar');
        }
    }, 400);
}

function exportarRespaldo() {
    const respaldo = {
        app: 'teleshield-personal',
        version: 1,
        exportedAt: new Date().toISOString(),
        settings: loadSettings(),
        notes: localStorage.getItem(NOTES_KEY) || '',
        images: loadImages(),
        avatar: loadAvatar(),
        activity: safeParse(ACTIVITY_KEY, [])
    };
    const blob = new Blob([JSON.stringify(respaldo, null, 2)], { type: 'application/json' });
    const enlace = document.createElement('a');
    const fecha = new Date().toISOString().slice(0, 10);
    enlace.href = URL.createObjectURL(blob);
    enlace.download = 'teleshield-backup-' + fecha + '.json';
    enlace.click();
    URL.revokeObjectURL(enlace.href);
    showToast('Respaldo exportado');
    logActividad('Respaldo exportado');
}

async function importarRespaldo(file) {
    if (!file) return;
    try {
        const data = JSON.parse(await file.text());
        if (!data || data.app !== 'teleshield-personal') throw new Error('Formato no reconocido');
        if (data.settings && typeof data.settings === 'object') {
            localStorage.setItem(SETTINGS_KEY, JSON.stringify({ ...DEFAULT_SETTINGS, ...data.settings }));
        }
        if (typeof data.notes === 'string') localStorage.setItem(NOTES_KEY, data.notes);
        if (Array.isArray(data.activity)) localStorage.setItem(ACTIVITY_KEY, JSON.stringify(data.activity.slice(0, 40)));
        if (Array.isArray(data.images)) {
            localStorage.setItem(IMAGES_KEY, JSON.stringify(data.images.filter((i) => i && i.dataUrl)));
        }
        if (data.avatar && data.avatar.dataUrl) localStorage.setItem(AVATAR_KEY, JSON.stringify(data.avatar));
        applySettings(loadSettings());
        cargarNotas();
        renderImages();
        renderActividad();
        showToast('Respaldo importado');
        logActividad('Respaldo importado');
    } catch (error) {
        showToast('JSON inválido: ' + error.message);
    }
}

async function limpiarDatosLocales() {
    const ok = await retroConfirm('Se borrarán ajustes, imágenes, notas y actividad de este navegador. La cuenta no se toca.', 'Limpiar datos locales');
    if (!ok) return;
    [SETTINGS_KEY, IMAGES_KEY, AVATAR_KEY, NOTES_KEY, ACTIVITY_KEY].forEach((k) => localStorage.removeItem(k));
    applySettings(loadSettings());
    cargarNotas();
    renderImages();
    renderActividad();
    applyAvatar();
    showToast('Datos locales limpiados');
    logActividad('Datos locales limpiados');
}

async function renderActividad() {
    const lista = document.getElementById('actividad-lista');
    if (!lista) return;
    const filas = [];
    try {
        const res = await fetchSecure(`${API_URL}/api/eventos?limit=5`);
        if (res) {
            const data = await res.json();
            (data.eventos || []).forEach((evento) => {
                filas.push({
                    ts: evento.fecha || evento.timestamp || '',
                    html: `<li><time>${escapeHTML(formatFecha(evento.fecha))} · Evento</time>${escapeHTML(evento.tipo || 'Mensaje')}: ${escapeHTML((evento.texto || '').slice(0, 90))} <strong>${escapeHTML(evento.veredicto || '')}</strong></li>`
                });
            });
        }
    } catch { /* sin eventos */ }
    safeParse(ACTIVITY_KEY, []).slice(0, 12).forEach((accion) => {
        filas.push({
            ts: accion.ts || '',
            html: `<li><time>${escapeHTML(formatFecha(accion.ts))} · Acción</time>${escapeHTML(accion.texto)}</li>`
        });
    });
    filas.sort((a, b) => new Date(b.ts || 0) - new Date(a.ts || 0));
    lista.innerHTML = filas.length ? filas.slice(0, 12).map((f) => f.html).join('') : '<li class="retro-meta">Sin actividad reciente.</li>';
}

/* ---------- Bloqueo / sesión ---------- */

function abrirBloqueo() {
    const overlay = document.getElementById('lock-overlay');
    if (!overlay) return;
    setText('lock-email', userEmail || '—');
    const pass = document.getElementById('lock-password');
    if (pass) pass.value = '';
    const error = document.getElementById('lock-error');
    if (error) error.hidden = true;
    overlay.hidden = false;
    logActividad('Pantalla bloqueada');
    setTimeout(() => pass && pass.focus(), 60);
}

async function desbloquear() {
    const pass = document.getElementById('lock-password');
    const error = document.getElementById('lock-error');
    const valor = pass ? pass.value : '';
    if (!valor) {
        if (error) { error.textContent = 'Introduce tu contraseña'; error.hidden = false; }
        return;
    }
    const url = userRole === 'admin' ? '/auth/admin_login' : '/auth/local_login';
    try {
        const res = await fetch(url, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: userEmail, password: valor })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.status === 'success') {
            const overlay = document.getElementById('lock-overlay');
            if (overlay) overlay.hidden = true;
            logActividad('Sesión desbloqueada');
            showToast('Bienvenido de nuevo');
        } else {
            if (error) { error.textContent = data.detail || data.msg || 'Contraseña incorrecta'; error.hidden = false; }
            if (pass) pass.select();
        }
    } catch {
        if (error) { error.textContent = 'Error de conexión'; error.hidden = false; }
    }
}

/* ---------- Inicialización del menú ---------- */

function initPersonalMenu() {
    applySettings(loadSettings());
    renderImages();
    cargarNotas();
    applyAvatar();

    const btnMenu = document.getElementById('btn-retro-menu');
    if (btnMenu) btnMenu.addEventListener('click', () => (menuAbierto ? cerrarMenu() : abrirMenu()));
    document.getElementById('btn-menu-close')?.addEventListener('click', cerrarMenu);
    document.getElementById('retro-menu-overlay')?.addEventListener('click', cerrarMenu);

    document.querySelectorAll('.retro-tab').forEach((tab) => {
        tab.addEventListener('click', () => { activarTab(tab.dataset.tab); beep(660); });
    });

    document.getElementById('btn-refrescar-cuenta')?.addEventListener('click', () => { cargarCuenta(false); cargarEstadoSistema(); });
    document.getElementById('btn-copiar-id')?.addEventListener('click', copiarTelegramId);
    document.getElementById('btn-desvincular')?.addEventListener('click', desvincularEscudo);
    document.getElementById('btn-revincular')?.addEventListener('click', () => {
        const box = document.getElementById('relink-box');
        if (box) box.hidden = !box.hidden;
        if (box && !box.hidden) document.getElementById('relink-phone')?.focus();
    });
    document.getElementById('btn-relink-enviar')?.addEventListener('click', enviarCodigoRelink);
    document.getElementById('btn-relink-verificar')?.addEventListener('click', verificarRelink);
    document.getElementById('btn-relink-cancelar')?.addEventListener('click', () => {
        const box = document.getElementById('relink-box');
        if (box) box.hidden = true;
    });

    const dropzone = document.getElementById('img-dropzone');
    const fileInput = document.getElementById('img-file');
    if (dropzone && fileInput) {
        dropzone.addEventListener('click', () => fileInput.click());
        dropzone.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); }
        });
        ['dragenter', 'dragover'].forEach((tipo) => dropzone.addEventListener(tipo, (e) => {
            e.preventDefault();
            dropzone.classList.add('is-over');
        }));
        ['dragleave', 'dragend'].forEach((tipo) => dropzone.addEventListener(tipo, () => dropzone.classList.remove('is-over')));
        dropzone.addEventListener('drop', async (e) => {
            e.preventDefault();
            dropzone.classList.remove('is-over');
            const archivos = Array.from(e.dataTransfer?.files || []);
            for (const archivo of archivos) await addImageBlob(archivo, archivo.name);
        });
        fileInput.addEventListener('change', async () => {
            const archivos = Array.from(fileInput.files || []);
            if (reemplazoTarget) {
                if (archivos[0]) await procesarReemplazo(archivos[0]);
                fileInput.value = '';
                return;
            }
            for (const archivo of archivos) await addImageBlob(archivo, archivo.name);
            fileInput.value = '';
        });
    }

    document.getElementById('btn-img-url')?.addEventListener('click', () => {
        const input = document.getElementById('img-url');
        const url = (input?.value || '').trim();
        if (!url) { showToast('Escribe una URL'); return; }
        addImageFromUrl(url);
        if (input) input.value = '';
    });
    document.getElementById('btn-img-paste')?.addEventListener('click', pegarImagenes);
    document.getElementById('btn-img-clear')?.addEventListener('click', limpiarImagenes);

    document.getElementById('img-gallery')?.addEventListener('click', (e) => {
        const boton = e.target.closest('button[data-act]');
        if (!boton) return;
        const card = boton.closest('.img-card');
        const id = card?.dataset.id;
        if (!id) return;
        if (boton.dataset.act === 'avatar') usarComoAvatar(id);
        if (boton.dataset.act === 'replace') reemplazarImagen(id);
        if (boton.dataset.act === 'remove') quitarImagen(id);
    });

    document.addEventListener('paste', (e) => {
        if (!menuAbierto) return;
        const items = Array.from(e.clipboardData?.items || []);
        const imagenes = items.filter((i) => i.type.startsWith('image/'));
        if (!imagenes.length) return;
        e.preventDefault();
        imagenes.forEach((item) => {
            const archivo = item.getAsFile();
            if (archivo) addImageBlob(archivo, archivo.name || 'portapapeles');
        });
    });

    document.getElementById('sel-palette')?.addEventListener('change', (e) => {
        saveSettings({ ...loadSettings(), palette: e.target.value });
        logActividad('Paleta: ' + e.target.value);
    });
    document.getElementById('tog-grid')?.addEventListener('click', () => {
        const s = loadSettings();
        saveSettings({ ...s, grid: !s.grid });
        beep(700);
    });
    document.getElementById('tog-effects')?.addEventListener('click', () => {
        const s = loadSettings();
        saveSettings({ ...s, effects: !s.effects });
        beep(600);
        logActividad('Efectos CRT: ' + (s.effects ? 'off' : 'on'));
    });
    document.getElementById('tog-sounds')?.addEventListener('click', () => {
        const s = loadSettings();
        saveSettings({ ...s, sounds: !s.sounds });
        if (!s.sounds) logActividad('Sonidos activados');
    });
    document.getElementById('sel-density')?.addEventListener('change', (e) => {
        saveSettings({ ...loadSettings(), density: e.target.value });
        logActividad('Densidad: ' + e.target.value);
    });
    document.getElementById('sel-window')?.addEventListener('change', (e) => {
        saveSettings({ ...loadSettings(), winSize: e.target.value });
        logActividad('Tamaño de ventana: ' + e.target.value);
    });
    document.getElementById('btn-reset-aspecto')?.addEventListener('click', () => {
        saveSettings({ ...DEFAULT_SETTINGS });
        showToast('Aspecto restablecido');
        logActividad('Aspecto restablecido');
    });

    document.getElementById('btn-sys-refresh')?.addEventListener('click', cargarEstadoSistema);
    document.getElementById('btn-export')?.addEventListener('click', exportarRespaldo);
    document.getElementById('btn-import')?.addEventListener('click', () => document.getElementById('import-file')?.click());
    document.getElementById('import-file')?.addEventListener('change', async (e) => {
        const file = e.target.files && e.target.files[0];
        await importarRespaldo(file);
        e.target.value = '';
    });
    document.getElementById('btn-clear-data')?.addEventListener('click', limpiarDatosLocales);

    const notas = document.getElementById('notas-rapidas');
    if (notas) {
        notas.addEventListener('input', guardarNotas);
        notas.addEventListener('blur', () => {
            if (notas.value.trim()) logActividad('Notas actualizadas');
        });
    }

    document.getElementById('btn-bloquear')?.addEventListener('click', abrirBloqueo);
    document.getElementById('btn-reiniciar-sesion')?.addEventListener('click', async () => {
        const ok = await retroConfirm('¿Cerrar la sesión actual y volver al login?', 'Reiniciar sesión');
        if (ok) logout();
    });
    document.getElementById('btn-desbloquear')?.addEventListener('click', desbloquear);
    document.getElementById('lock-password')?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { e.preventDefault(); desbloquear(); }
    });

    document.getElementById('modal-cerrar')?.addEventListener('click', () => cerrarModal(false));
    document.getElementById('retro-modal')?.addEventListener('click', (e) => {
        if (e.target.id === 'retro-modal') cerrarModal(false);
    });

    document.addEventListener('click', (e) => {
        if (e.target.closest('button.btn, .retro-tab, .retro-toggle, .retro-x, .img-actions button')) beep(560, 0.035);
    }, true);

    document.addEventListener('keydown', (e) => {
        const tag = (e.target.tagName || '').toLowerCase();
        const escribiendo = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target.isContentEditable;
        const lock = document.getElementById('lock-overlay');
        const modal = document.getElementById('retro-modal');

        if (e.key === 'Escape') {
            if (lock && !lock.hidden) return;
            if (modal && !modal.hidden) { cerrarModal(false); return; }
            if (menuAbierto) { cerrarMenu(); return; }
        }
        if (escribiendo) return;
        if (e.key === 'm' || e.key === 'M') {
            e.preventDefault();
            menuAbierto ? cerrarMenu() : abrirMenu();
        }
        if (!menuAbierto) return;
        if (e.key === 'r' || e.key === 'R') { e.preventDefault(); cargarCuenta(false); }
        if (['1', '2', '3', '4'].includes(e.key)) {
            e.preventDefault();
            activarTab(['cuenta', 'imagenes', 'aspecto', 'sistema'][Number(e.key) - 1]);
        }
    });
}

// Eventos
document.getElementById('btn-export-alertas')?.addEventListener('click', exportarAlertas);

initPersonalMenu();


// Candado global anti-bucles infinitos
if (!window.adminInitialized) {
    window.adminInitialized = true;
    inicializar();
}
