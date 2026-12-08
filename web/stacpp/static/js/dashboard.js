/* ==========================================
   STACKPP DASHBOARD (por usuario, tiempo real)
   ========================================== */

const email = localStorage.getItem('user_email');
const tgUser = localStorage.getItem('tg_user');

if (!email) {
    window.location.replace('index.html');
}

/* ==========================================
   ELEMENTOS
   ========================================== */

const metaUser = document.getElementById('meta-user');
const tgAccount = document.getElementById('tg-account');
const statLinks = document.getElementById('stat-links');
const statFiles = document.getElementById('stat-files');
const statDanger = document.getElementById('stat-danger');
const statMitig = document.getElementById('stat-mitig');
const apiStatus = document.getElementById('api-status');
const welcomeTitle = document.getElementById('welcome-title');
const liveFeed = document.getElementById('live-feed');
const feedEmpty = document.getElementById('feed-empty');
const liveDot = document.getElementById('live-dot');
const pipelineStatus = document.getElementById('pipeline-status');

if (metaUser) metaUser.innerText = email || '';
if (tgAccount) tgAccount.innerText = tgUser || '';

/* ==========================================
   HELPERS
   ========================================== */

function escapeHtml(value) {
    return String(value == null ? '' : value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

function hora(iso) {
    try {
        const d = new Date(iso);
        if (isNaN(d.getTime())) return '';
        return d.toLocaleTimeString('es-PE', { hour12: false });
    } catch (e) {
        return '';
    }
}

function pct(v) {
    return Math.round((Number(v) || 0) * 100);
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function manejarSesion(response) {
    if (response.status === 401 || response.status === 403) {
        logout();
        return true;
    }
    return false;
}

/* ==========================================
   MÉTRICAS
   ========================================== */

async function cargarMetricas() {
    try {
        const response = await fetch(`${window.location.origin}/api/metricas`, { cache: 'no-store' });
        if (manejarSesion(response)) return;
        const data = await response.json();

        if (data.status === 'ok') {
            if (statLinks) statLinks.innerText = data.links_procesados ?? 0;
            if (statFiles) statFiles.innerText = data.archivos_procesados ?? 0;
            if (statDanger) statDanger.innerText = data.peligrosos ?? 0;
            if (statMitig) statMitig.innerText = data.mitigaciones ?? 0;
            if (apiStatus) {
                apiStatus.innerText = 'Conectado';
                apiStatus.style.color = 'var(--success)';
            }
        }
    } catch (error) {
        console.error(error);
        if (apiStatus) {
            apiStatus.innerText = 'Sin conexión';
            apiStatus.style.color = 'var(--danger)';
        }
    } finally {
        if (typeof window.removeShield === 'function') window.removeShield();
    }
}

/* ==========================================
   FLUJO / PIPELINE
   ========================================== */

let animToken = 0;

function resetPipeline() {
    document.querySelectorAll('.pipe-stage').forEach((el) => {
        el.className = 'pipe-stage idle';
        const state = el.querySelector('.pipe-state');
        if (state) state.textContent = '—';
    });
}

function setStage(name, cls, text) {
    const el = document.querySelector(`.pipe-stage[data-stage="${name}"]`);
    if (!el) return;
    el.className = `pipe-stage ${cls}`;
    const state = el.querySelector('.pipe-state');
    if (state) state.textContent = text;
}

async function animarPipeline(evento) {
    const token = ++animToken;
    resetPipeline();
    const risk = pct(evento.riesgo);
    const veredicto = evento.veredicto || 'LIMPIO';

    const pasos = [
        ['recibido', 'ok', 'Recibido'],
        ['nlp', evento.tipo === 'Malware' ? 'idle' : 'ok', evento.tipo === 'Malware' ? 'N/A' : 'Analizado'],
        ['url', evento.has_links ? (veredicto === 'PELIGROSO' ? 'bad' : 'ok') : 'idle', evento.has_links ? 'Revisado' : 'Sin enlaces'],
        ['archivo', evento.has_file ? (veredicto === 'PELIGROSO' ? 'bad' : (veredicto === 'SOSPECHOSO' ? 'warn' : 'ok')) : 'idle', evento.has_file ? 'Escaneado' : 'Sin archivo'],
        ['mitigacion', evento.mitigado ? 'ok' : 'idle', evento.mitigado ? 'Aplicada' : 'No requerida'],
        ['resultado', veredicto === 'PELIGROSO' ? 'bad' : (veredicto === 'SOSPECHOSO' ? 'warn' : 'ok'), `${veredicto} ${risk}%`],
    ];

    for (const [name, cls, text] of pasos) {
        if (token !== animToken) return;
        const el = document.querySelector(`.pipe-stage[data-stage="${name}"]`);
        if (el) el.className = 'pipe-stage active';
        await sleep(150);
        if (token !== animToken) return;
        setStage(name, cls, text);
    }

    if (pipelineStatus) {
        pipelineStatus.textContent = `Último evento: ${evento.tipo || 'Mensaje'} · riesgo ${risk}% · ${(evento.texto || '').slice(0, 90)}`;
    }
}

/* ==========================================
   FEED EN VIVO
   ========================================== */

function construirFeedItem(evento) {
    const veredicto = evento.veredicto || 'LIMPIO';
    const meta = [`riesgo ${pct(evento.riesgo)}%`];
    if (evento.has_links) meta.push(`${(evento.links || []).length} enlace(s)`);
    if (evento.has_file) meta.push(evento.archivo || 'archivo');
    if (evento.mitigado) meta.push('mitigado');
    if (evento.indicadores && evento.indicadores.length) meta.push(evento.indicadores.slice(0, 3).join(', '));

    const texto = evento.texto || '';
    const largo = texto.length > 220;
    const cuerpoCorto = texto.slice(0, 220);

    const div = document.createElement('div');
    div.className = `feed-item ${veredicto}`;
    div.innerHTML = `
        <div class="feed-head">
            <span class="feed-type">${escapeHtml(evento.tipo || 'Mensaje')} · ${escapeHtml(veredicto)}</span>
            <span class="feed-time">${escapeHtml(hora(evento.fecha))}</span>
        </div>
        <div class="feed-body${largo ? ' clamp-3' : ''}">${escapeHtml(largo ? cuerpoCorto : texto) || '—'}</div>
        ${largo ? '<button class="ver-mas" type="button" data-act="vermas">Ver más ▸</button>' : ''}
        <div class="feed-meta">${escapeHtml(meta.join(' · '))}</div>
        <div class="feed-actions">
            <button class="feed-btn feed-confirm" type="button" data-act="phishing">Confirmar phishing</button>
            <button class="feed-btn feed-clear" type="button" data-act="falsa">Falsa alarma</button>
        </div>
    `;

    div.querySelectorAll('.feed-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
            const esPhishing = btn.dataset.act === 'phishing';
            enviarFeedback(evento, esPhishing, btn);
        });
    });

    const btnVerMas = div.querySelector('.ver-mas');
    if (btnVerMas) {
        const cuerpo = div.querySelector('.feed-body');
        btnVerMas.addEventListener('click', () => {
            const plegado = cuerpo.classList.toggle('clamp-3');
            if (plegado) {
                cuerpo.textContent = cuerpoCorto;
                btnVerMas.textContent = 'Ver más ▸';
            } else {
                cuerpo.textContent = texto;
                btnVerMas.textContent = 'Ver menos ▾';
            }
        });
    }

    return div;
}

async function enviarFeedback(evento, esPhishing, boton) {
    if (!evento || !evento.texto) return;
    const original = boton ? boton.textContent : '';
    if (boton) {
        boton.disabled = true;
        boton.textContent = 'Enviando…';
    }
    try {
        const response = await fetch(`${window.location.origin}/api/feedback`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                texto: evento.texto,
                etiqueta_real: esPhishing ? 1 : 0,
                categoria: esPhishing ? 'reporte_usuario_phishing' : 'falsa_alarma',
                mensaje_id: evento.mensaje_id
            })
        });
        if (manejarSesion(response)) return;
        const data = await response.json().catch(() => ({}));
        if (data.status === 'success' || data.status === 'ok') {
            mostrarFeedback(`Gracias. ${data.accion || 'Registro enviado al modelo.'}`);
        } else {
            mostrarFeedback('No se pudo registrar el feedback.', true);
        }
    } catch (error) {
        console.error(error);
        mostrarFeedback('Error de conexión al enviar feedback.', true);
    } finally {
        if (boton) {
            boton.disabled = false;
            boton.textContent = original;
        }
    }
}

function mostrarFeedback(mensaje, esError) {
    let toast = document.getElementById('feedback-toast');
    if (!toast) {
        toast = document.createElement('div');
        toast.id = 'feedback-toast';
        toast.className = 'feedback-toast';
        document.body.appendChild(toast);
    }
    toast.textContent = mensaje;
    toast.classList.toggle('error', !!esError);
    toast.classList.add('show');
    clearTimeout(mostrarFeedback._timer);
    mostrarFeedback._timer = setTimeout(() => toast.classList.remove('show'), 3000);
}

function agregarAlFeed(evento, alInicio) {
    if (!liveFeed) return;
    if (feedEmpty) feedEmpty.style.display = 'none';
    const item = construirFeedItem(evento);
    if (alInicio) {
        liveFeed.insertBefore(item, liveFeed.firstChild);
    } else {
        liveFeed.appendChild(item);
    }
    while (liveFeed.querySelectorAll('.feed-item').length > 40) {
        liveFeed.removeChild(liveFeed.lastElementChild);
    }
}

function renderFeed(eventos) {
    if (!liveFeed) return;
    liveFeed.querySelectorAll('.feed-item').forEach((el) => el.remove());
    if (!eventos || eventos.length === 0) {
        if (feedEmpty) feedEmpty.style.display = 'block';
        return;
    }
    if (feedEmpty) feedEmpty.style.display = 'none';
    eventos.forEach((e) => agregarAlFeed(e, false));
}

async function cargarEventos() {
    try {
        const response = await fetch(`${window.location.origin}/api/eventos?limit=30`, { cache: 'no-store' });
        if (manejarSesion(response)) return;
        const data = await response.json();
        if (data.status === 'ok') {
            renderFeed(data.eventos || []);
            if (data.eventos && data.eventos.length) {
                animarPipeline(data.eventos[0]);
            }
        }
    } catch (error) {
        console.error(error);
    }
}

/* ==========================================
   REPORTES
   ========================================== */

function renderBars(containerId, items, colorMap) {
    const container = document.getElementById(containerId);
    if (!container) return;
    if (!items || items.length === 0) {
        container.innerHTML = '<p class="feed-empty">Sin datos</p>';
        return;
    }
    const max = Math.max(1, ...items.map((i) => i.total));
    container.innerHTML = items.map((i) => {
        const color = colorMap && colorMap[i.nombre] ? `fill-${colorMap[i.nombre]}` : '';
        const width = Math.max(4, Math.round((i.total / max) * 100));
        return `<div class="bar-row">
            <span class="bar-name" title="${escapeHtml(i.nombre)}">${escapeHtml(i.nombre)}</span>
            <div class="bar-track"><div class="bar-fill ${color}" style="width:${width}%"></div></div>
            <span class="bar-val">${i.total}</span>
        </div>`;
    }).join('');
}

function renderReportes(data) {
    if (!data || data.status !== 'ok') return;

    const dist = data.distribucion_veredicto || {};
    const veredictos = [
        { nombre: 'LIMPIO', total: dist.LIMPIO || 0 },
        { nombre: 'SOSPECHOSO', total: dist.SOSPECHOSO || 0 },
        { nombre: 'PELIGROSO', total: dist.PELIGROSO || 0 },
    ];
    renderBars('rep-veredicto', veredictos, { LIMPIO: 'success', SOSPECHOSO: 'warning', PELIGROSO: 'danger' });

    const mit = data.mitigaciones_aplicadas || { total: 0, eventos: 0 };
    const mitEl = document.getElementById('rep-mitigaciones');
    if (mitEl) {
        mitEl.innerHTML = `<div class="report-big">${mit.total}</div><div class="report-sub">de ${data.total_eventos || 0} eventos analizados</div>`;
    }

    const actividad = (data.actividad_por_dia || []).map((d) => ({ nombre: d.fecha.slice(5), total: d.total }));
    renderBars('rep-actividad', actividad, {});

    renderBars('rep-indicadores', data.detecciones_por_indicador || [], {});
    renderBars('rep-enlaces', data.top_enlaces || [], {});
    renderBars('rep-archivos', data.top_archivos || [], {});
}

async function cargarReportes() {
    try {
        const response = await fetch(`${window.location.origin}/api/reportes`, { cache: 'no-store' });
        if (manejarSesion(response)) return;
        const data = await response.json();
        renderReportes(data);
    } catch (error) {
        console.error(error);
    }
}

let reportTimer = null;
function programarReportes() {
    clearTimeout(reportTimer);
    reportTimer = setTimeout(cargarReportes, 700);
}

/* ==========================================
   TIEMPO REAL (SSE) + FALLBACK POLLING
   ========================================== */

let evtSource = null;
let pollTimer = null;

function nuevoEventoRecibido(evento) {
    agregarAlFeed(evento, true);
    animarPipeline(evento);
    cargarMetricas();
    programarReportes();
}

function iniciarPolling() {
    if (pollTimer) return;
    pollTimer = setInterval(() => {
        cargarEventos();
        cargarMetricas();
        cargarReportes();
    }, 6000);
}

function detenerPolling() {
    if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
    }
}

function conectarSSE() {
    if (typeof EventSource === 'undefined') {
        iniciarPolling();
        return;
    }
    try {
        evtSource = new EventSource(`${window.location.origin}/api/stream`);
    } catch (e) {
        iniciarPolling();
        return;
    }

    evtSource.onopen = () => {
        if (liveDot) liveDot.classList.add('on');
        detenerPolling();
    };

    evtSource.onmessage = (msg) => {
        try {
            const evento = JSON.parse(msg.data);
            nuevoEventoRecibido(evento);
        } catch (e) {
            console.warn('Evento SSE inválido', e);
        }
    };

    evtSource.onerror = () => {
        if (liveDot) liveDot.classList.remove('on');
        if (evtSource) {
            evtSource.close();
            evtSource = null;
        }
        iniciarPolling();
        setTimeout(conectarSSE, 8000);
    };
}

/* ==========================================
   LOGOUT
   ========================================== */

function logout() {
    if (typeof window.secureLogout === 'function') {
        window.secureLogout();
    } else {
        localStorage.removeItem('user_email');
        localStorage.removeItem('user_realname');
        localStorage.removeItem('tg_user');
        localStorage.removeItem('user_role');
        document.cookie = 'session_token=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;';
        window.location.replace('index.html');
    }
}

/* ==========================================
   ARRANQUE
   ========================================== */

cargarMetricas();
cargarEventos();
cargarReportes();
conectarSSE();

const btnLogout = document.getElementById('btn-logout');
if (btnLogout) btnLogout.addEventListener('click', logout);

window.addEventListener('beforeunload', () => {
    detenerPolling();
    clearTimeout(reportTimer);
    if (evtSource) evtSource.close();
});
