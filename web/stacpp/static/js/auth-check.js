/* ==========================================
   STACKPP CENTRAL SECURITY & ROUTING SHIELD
   ========================================== */

(function () {
    // Escudo visual instantáneo para evitar parpadeo de contenido no autorizado
    const style = document.createElement('style');
    style.id = 'auth-shield';
    style.innerHTML = 'html { display: none !important; }';
    document.head.appendChild(style);

    const email = localStorage.getItem('user_email');
    const role = (localStorage.getItem('user_role') || '').toLowerCase().trim();
    const tgUser = localStorage.getItem('tg_user');
    const path = window.location.pathname;

    const isHome = path === '/' || path.endsWith('index.html') || path.endsWith('/');
    const isLogin = path.endsWith('login.html');
    const isDashboard = path.endsWith('dashboard.html');

    window.removeShield = function () {
        const shield = document.getElementById('auth-shield');
        if (shield) shield.remove();
    };

    window.secureLogout = function () {
        localStorage.removeItem('user_email');
        localStorage.removeItem('user_realname');
        localStorage.removeItem('user_role');
        localStorage.removeItem('tg_user');
        document.cookie = 'session_token=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;';
        fetch('/auth/logout', { method: 'POST' }).catch(() => {});
        window.location.replace('login.html');
    };

    if (isDashboard) {
        if (!email) {
            window.location.replace('index.html');
            return;
        }
    }

    if (isLogin) {
        window.removeShield();
        return;
    }

    if (isHome) {
        if (email) {
            window.location.replace('dashboard.html');
            return;
        }
        window.removeShield();
        return;
    }

    window.removeShield();
})();
