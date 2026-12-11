/* ==========================================
   TELESHIELD · NAVEGACIÓN POR SECCIONES
   ========================================== */

(function () {
    const layout = document.getElementById('dash-layout');
    const sidebar = document.getElementById('dash-sidebar');
    const overlay = document.getElementById('dash-sidebar-overlay');
    const btnOpen = document.getElementById('btn-sidebar-open');
    const btnClose = document.getElementById('btn-sidebar-close');
    const btnCollapse = document.getElementById('btn-sidebar-collapse');
    const navItems = Array.from(document.querySelectorAll('.dash-nav-item[data-view]'));
    const views = Array.from(document.querySelectorAll('.dash-view'));
    const validViews = views.map((v) => v.dataset.view);
    const STORAGE_KEY = 'ts_sidebar_collapsed';
    const mq = window.matchMedia('(max-width: 900px)');

    if (!layout || !views.length) return;

    function labelOf(name) {
        const item = navItems.find((i) => i.dataset.view === name);
        const label = item && item.querySelector('.dash-nav-label');
        return label ? label.textContent : name;
    }

    function currentFromHash() {
        const raw = (window.location.hash || '').replace(/^#\/?/, '');
        return validViews.includes(raw) ? raw : 'inicio';
    }

    function setView(name, updateHash) {
        const destino = validViews.includes(name) ? name : 'inicio';
        views.forEach((v) => { v.hidden = v.dataset.view !== destino; });
        navItems.forEach((item) => {
            const activo = item.dataset.view === destino;
            item.classList.toggle('is-active', activo);
            if (activo) item.setAttribute('aria-current', 'page');
            else item.removeAttribute('aria-current');
        });
        document.title = 'TeleShield - Panel · ' + labelOf(destino);
        if (updateHash) {
            const target = '#/' + destino;
            if (window.location.hash !== target) window.location.hash = target;
        }
        window.scrollTo({ top: 0, behavior: 'auto' });
    }

    function setCollapsed(value, persist) {
        layout.classList.toggle('is-collapsed', value);
        if (btnCollapse) {
            btnCollapse.textContent = value ? '»' : '«';
            btnCollapse.setAttribute('aria-label', value ? 'Expandir navegación' : 'Contraer navegación');
        }
        if (persist) {
            try { localStorage.setItem(STORAGE_KEY, value ? '1' : '0'); } catch (e) { /* sin espacio */ }
        }
    }

    function openDrawer() {
        if (!sidebar) return;
        sidebar.classList.add('is-open');
        if (overlay) overlay.hidden = false;
        if (btnOpen) btnOpen.setAttribute('aria-expanded', 'true');
    }

    function closeDrawer() {
        if (!sidebar) return;
        sidebar.classList.remove('is-open');
        if (overlay) overlay.hidden = true;
        if (btnOpen) btnOpen.setAttribute('aria-expanded', 'false');
    }

    try {
        setCollapsed(localStorage.getItem(STORAGE_KEY) === '1', false);
    } catch (e) {
        setCollapsed(false, false);
    }

    if (btnOpen) {
        btnOpen.addEventListener('click', () => {
            if (mq.matches) openDrawer();
            else setCollapsed(!layout.classList.contains('is-collapsed'), true);
        });
    }
    if (btnClose) btnClose.addEventListener('click', closeDrawer);
    if (overlay) overlay.addEventListener('click', closeDrawer);
    if (btnCollapse) {
        btnCollapse.addEventListener('click', () => {
            setCollapsed(!layout.classList.contains('is-collapsed'), true);
        });
    }

    navItems.forEach((item) => {
        item.addEventListener('click', (e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
            e.preventDefault();
            if (mq.matches) closeDrawer();
            setView(item.dataset.view, true);
        });
    });

    const cuentaBtn = document.getElementById('dash-nav-cuenta');
    if (cuentaBtn) {
        cuentaBtn.addEventListener('click', () => {
            if (mq.matches) closeDrawer();
            if (typeof window.abrirMenu === 'function') {
                window.abrirMenu();
                if (typeof window.activarTab === 'function') window.activarTab('cuenta');
            }
        });
    }

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && sidebar && sidebar.classList.contains('is-open')) closeDrawer();
    });

    if (mq.addEventListener) {
        mq.addEventListener('change', closeDrawer);
    } else if (mq.addListener) {
        mq.addListener(closeDrawer);
    }

    window.addEventListener('hashchange', () => setView(currentFromHash(), false));

    setView(currentFromHash(), false);
})();
