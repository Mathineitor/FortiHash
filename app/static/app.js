let currentVaultItems = [];
let activeMasterPassword = "";
let autoLockTimer = null;
let secondsRemaining = 60;
let revealTimers = {};

// Init Event Listeners
document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('passInput').addEventListener('input', (e) => {
        if (e.target.value.length > 0) analyzePassword(e.target.value);
    });
});

// Switch Tabs
let algoCloudsLoaded = false;

function switchTab(tabName) {
    ['generator', 'vault', 'ports', 'integrity'].forEach(t => {
        document.getElementById(`tab-${t}`).classList.add('hidden');
        document.getElementById(`tabBtn-${t}`).classList.toggle('active', t === tabName);
    });
    document.getElementById(`tab-${tabName}`).classList.remove('hidden');

    if (tabName === 'vault' && !activeMasterPassword) {
        showLockOverlay(true);
    }
    if (tabName === 'integrity' && !algoCloudsLoaded) {
        loadAlgorithmClouds();
    }
}

// ------------------------------------------------------------------
// Generador y Analizador
// ------------------------------------------------------------------
async function generatePassword() {
    const payload = {
        length: parseInt(document.getElementById('lengthRange').value),
        use_digits: document.getElementById('chkDigits').checked,
        use_symbols: document.getElementById('chkSymbols').checked,
        use_uppercase: document.getElementById('chkUpper').checked
    };

    const res = await fetch('/api/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await res.json();
    document.getElementById('passInput').value = data.password;
    analyzePassword(data.password);
}

async function analyzePassword(password) {
    const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password })
    });
    const data = await res.json();

    document.getElementById('metricsArea').classList.remove('hidden');
    document.getElementById('entropyVal').innerText = data.entropy_bits;
    document.getElementById('scoreVal').innerText = data.score;

    const bar = document.getElementById('entropyBar');
    const percentage = Math.min((data.entropy_bits / 100) * 100, 100);
    bar.style.width = `${percentage}%`;

    const alertBox = document.getElementById('pwnedAlert');
    if (data.pwned_count > 0) {
        alertBox.innerText = `⚠️ Filtrada ${data.pwned_count.toLocaleString()} veces en brechas de seguridad.`;
        alertBox.classList.remove('hidden');
    } else {
        alertBox.classList.add('hidden');
    }
}

// ------------------------------------------------------------------
// Bóveda Cifrada (Sesión + Auto-lock)
// ------------------------------------------------------------------
async function unlockVault() {
    const master = document.getElementById('masterAuthInput').value;
    if (!master) return showToast("Ingresa tu contraseña maestra.", 'warning');

    try {
        // 1. Enviar SOLO la contraseña maestra al backend (sin cámara)
        let res = await fetch('/api/vault/unlock', {
            method: 'POST', 
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ master_password: master })
        });
        let vaultData = await res.json();
        
        if (!res.ok) throw new Error(vaultData.detail || "Contraseña incorrecta");

        // 2. Si es correcta, guardar sesión en RAM y mostrar bóveda
        activeMasterPassword = master;
        currentVaultItems = vaultData.items || [];
        document.getElementById('masterAuthInput').value = '';
        
        showLockOverlay(false);
        renderVault();
        startAutoLockTimer();
        showToast("Bóveda desbloqueada con contraseña", "success");
    } catch (e) {
        showToast(e.message, "error");
    }
}

function startAutoLockTimer() {
    stopAutoLockTimer();
    secondsRemaining = 60;
    updateTimerDisplay();

    autoLockTimer = setInterval(() => {
        secondsRemaining--;
        updateTimerDisplay();

        if (secondsRemaining <= 0) {
            lockVaultSession();
            showToast("La sesión de la bóveda ha expirado (60s). Vuelve a ingresar tu clave maestra.", 'warning');
        }
    }, 1000);
}

function stopAutoLockTimer() {
    if (autoLockTimer) clearInterval(autoLockTimer);
}

function updateTimerDisplay() {
    const timerElem = document.getElementById('sessionTimer');
    if (timerElem) timerElem.innerText = `${secondsRemaining}s`;
}

function lockVaultSession() {
    stopAutoLockTimer();
    activeMasterPassword = "";
    currentVaultItems = [];
    showLockOverlay(true);
}

async function showLockOverlay(show) {
    const content = document.getElementById('vaultContent');
    const lockOverlay = document.getElementById('vaultLockOverlay');
    const createOverlay = document.getElementById('vaultCreateOverlay');

    if (!show) {
        lockOverlay.classList.add('hidden');
        createOverlay.classList.add('hidden');
        content.classList.remove('hidden');
        return;
    }

    content.classList.add('hidden');

    const res = await fetch('/api/vault/status');
    const data = await res.json();

    if (data.exists) {
        lockOverlay.classList.remove('hidden');
        createOverlay.classList.add('hidden');
    } else {
        createOverlay.classList.remove('hidden');
        lockOverlay.classList.add('hidden');
    }
}

async function saveNewCredential() {
    if (!activeMasterPassword) return showToast("La sesión está bloqueada.", 'warning');

    const service = document.getElementById('inputService').value;
    const username = document.getElementById('inputUser').value;
    const password = document.getElementById('inputPass').value;
    const description = document.getElementById('inputDesc').value;

    if (!service || !username || !password) {
        return showToast("Completa el servicio, correo/usuario y la contraseña.", 'warning');
    }

    currentVaultItems.push({ service, username, password, description });

    const res = await fetch('/api/vault/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            master_password: activeMasterPassword,
            items: currentVaultItems
        })
    });

    if (res.ok) {
        showToast("¡Credencial cifrada y guardada!", 'success');
        document.getElementById('inputService').value = '';
        document.getElementById('inputUser').value = '';
        document.getElementById('inputPass').value = '';
        document.getElementById('inputDesc').value = '';
        renderVault();
        startAutoLockTimer();
    } else {
        showToast("Error al guardar la credencial.", 'error');
    }
}

async function deleteSingleItem(index) {
    const confirmed = await showConfirmModal("Esto eliminará el registro de la bóveda.", { title: '¿Eliminar credencial?', danger: true });
    if (!confirmed) return;

    currentVaultItems.splice(index, 1);

    const res = await fetch('/api/vault/save', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            master_password: activeMasterPassword,
            items: currentVaultItems
        })
    });

    if (res.ok) {
        renderVault();
        startAutoLockTimer();
    }
}

async function clearEntireVault() {
    const confirmed = await showConfirmModal("Esto eliminará PERMANENTEMENTE toda la bóveda. Requiere Face ID.", { title: '¿Estás seguro?', danger: true });
    if (!confirmed) return;

    try {
        await startFaceIdModal("Autorizando Borrado");
        
        let res = await fetch('/api/biometric/login/start', { method: 'POST' });
        let data = await res.json();
        
        const frames = await captureFaceFrames(3);
        document.getElementById('faceIdStatus').innerText = "Validando identidad...";
        
        res = await fetch('/api/biometric/login/face', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ challenge_id: data.challenge_id, username: BIOMETRIC_USER, frames_b64: frames, actions_performed: [] })
        });
        
        if (!res.ok) throw new Error("El rostro no coincide. Operación cancelada.");

        // Si pasó el FaceID, autorizamos borrar la bóveda normal
        const resClear = await fetch('/api/vault/clear', { method: 'DELETE' });
        if (resClear.ok) {
            showToast("Bóveda eliminada por completo.", 'success');
            lockVaultSession();
        }
    } catch (e) {
        showToast(e.message, 'error');
    } finally {
        cancelFaceId();
    }
}
async function wipeVaultForgotPassword() {
    const step1 = await showConfirmModal("Esto borrará TODA la bóveda y la contraseña maestra actual, sin ninguna forma de recuperarlo.", { title: '¿Continuar?', danger: true });
    if (!step1) return;

    const typed = await showPromptModal('Escribe la palabra "BORRAR" en mayúsculas para confirmar:', { title: 'Confirmación final', placeholder: 'BORRAR', isPassword: false, acceptLabel: 'Borrar todo' });
    if (typed !== "BORRAR") return showToast("Cancelado. No se borró nada.", 'info');

    const res = await fetch('/api/vault/clear', { method: 'DELETE' });
    if (res.ok) {
        showToast("Bóveda y contraseña maestra eliminadas por completo. Ingresa una nueva contraseña maestra para empezar de nuevo.", 'success');
        lockVaultSession();
    } else {
        showToast("No se pudo completar el borrado. Intenta de nuevo.", 'error');
    }
}


async function createVault() {
    const pass = document.getElementById('masterCreateInput').value;
    const confirmPass = document.getElementById('masterCreateConfirmInput').value;
    if (!pass || pass.length < 12) return showToast("La clave requiere 12 caracteres (mayúscula, minúscula, número).", 'warning');
    if (pass !== confirmPass) return showToast("Las contraseñas no coinciden.", 'warning');

    try {
        await startFaceIdModal("Registrando Rostro");
        
        let res = await fetch('/api/biometric/enroll/start', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: BIOMETRIC_USER })
        });
        let data = await safeParseJSON(res);
        if (!res.ok) throw new Error(data.detail);

        const frames = await captureFaceFrames(8, 400);
        document.getElementById('faceIdStatus').innerText = "Procesando liveness...";
        
        res = await fetch('/api/biometric/enroll/face', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ challenge_id: data.challenge_id, username: BIOMETRIC_USER, frames_b64: frames, actions_performed: [] })
        });
        if (!res.ok) throw new Error((await safeParseJSON(res)).detail);

        res = await fetch('/api/biometric/enroll/password', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: BIOMETRIC_USER, master_password: pass })
        });
        if (!res.ok) throw new Error((await safeParseJSON(res)).detail);

        // --- ESTO ES LO QUE FALTABA ---
        // Le decimos al backend que también cree la bóveda de contraseñas clásica
        res = await fetch('/api/vault/create', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ master_password: pass })
        });
        if (!res.ok) throw new Error((await safeParseJSON(res)).detail);
        // ------------------------------

        showToast("Bóveda y biometría creadas con éxito", "success");
        activeMasterPassword = pass;
        currentVaultItems = [];
        
        document.getElementById('vaultCreateOverlay').classList.add('hidden');
        document.getElementById('vaultContent').classList.remove('hidden');
        renderVault();
        startAutoLockTimer();
    } catch (e) {
        showToast(e.message || "Falló el registro biométrico", "error");
    } finally {
        cancelFaceId();
    }
}

async function changeMasterKey() {
    const oldKey = await showPromptModal("Ingresa tu Contraseña Maestra Actual:", { title: 'Cambiar contraseña maestra' });
    if (!oldKey) return;
    const newKey = await showPromptModal("Ingresa tu NUEVA Contraseña Maestra (mínimo 6 caracteres):", { title: 'Nueva contraseña maestra' });
    if (!newKey || newKey.length < 6) return showToast("Clave inválida.", 'warning');

    const res = await fetch('/api/vault/change-master', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            old_master_password: oldKey,
            new_master_password: newKey
        })
    });

    const data = await res.json();
    if (res.ok) {
        showToast("¡Contraseña Maestra cambiada con éxito! Inicia sesión con tu nueva clave.", 'success');
        lockVaultSession();
    } else {
        showToast(extractErrorMessage(data), 'error');
    }
}
// Convierte cualquier forma de "detail" de FastAPI en texto legible
function extractErrorMessage(data) {
    if (!data || !data.detail) return "Error al actualizar la contraseña maestra.";
    if (typeof data.detail === 'string') return data.detail;
    if (Array.isArray(data.detail)) {
        return data.detail.map(e => e.msg || JSON.stringify(e)).join('\n');
    }
    return JSON.stringify(data.detail);
}

function renderVault() {
    const container = document.getElementById('vaultItemsContainer');
    container.innerHTML = '';

    currentVaultItems.forEach((item, index) => {
        container.innerHTML += `
            <div class="bg-slate-900 border border-slate-700 p-3 rounded flex justify-between items-center">
                <div>
                    <strong class="text-cyan-400 text-sm">${escapeHtml(item.service)}</strong>
                    <div class="text-xs text-slate-300">${escapeHtml(item.username)}</div>
                    <div class="text-xs text-slate-500 italic">${escapeHtml(item.description || '')}</div>
                    <div class="text-xs text-slate-600 mt-1">Contraseña: <span class="tracking-widest">••••••••</span></div>
                </div>
<div class="flex gap-2 items-center">
    <button onclick="copyToClipboard('${escapeJs(item.password)}')" class="bg-cyan-600 hover:bg-cyan-500 text-white text-xs px-2.5 py-1 rounded">Copiar</button>
    <button id="viewBtn-${index}" onclick="revealPassword(${index})" class="bg-base-700 hover:bg-base-600 border border-base-600 text-slate-200 text-xs px-2.5 py-1 rounded">Ver</button>
    <span id="revealed-${index}" class="hidden data-text text-brass-400 text-xs px-1"></span>
    <button onclick="deleteSingleItem(${index})" class="bg-red-900/60 hover:bg-red-700 text-red-200 text-xs px-2 py-1 rounded border border-red-700">Borrar</button>
</div>
            </div>
        `;
    });
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text);
    showToast("¡Contraseña copiada al portapapeles!", 'success', 2000);
}

function escapeHtml(str) {
    return str.replace(/[&<>"']/g, (m) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[m]));
}

function escapeJs(str) {
    return str.replace(/'/g, "\\'");
}

let revealAttempts = { count: 0, lockedUntil: 0 };

async function revealPassword(index) {
    const now = Date.now();
    if (revealAttempts.lockedUntil > now) {
        const remaining = Math.ceil((revealAttempts.lockedUntil - now) / 1000);
        return showToast(`Demasiados intentos. Espera ${remaining} segundos antes de volver a intentar.`, 'error');
    }

    const confirmPass = await showPromptModal("Vuelve a ingresar tu contraseña maestra para ver esta contraseña:", { title: 'Confirma tu identidad', acceptLabel: 'Ver contraseña' });
    if (confirmPass === null) return;

    if (confirmPass !== activeMasterPassword) {
        revealAttempts.count++;
        if (revealAttempts.count % 3 === 0) {
            const level = revealAttempts.count / 3;
            const duration = 30 * Math.pow(2, level - 1);
            revealAttempts.lockedUntil = Date.now() + duration * 1000;
            showToast(`Contraseña maestra incorrecta. Por seguridad, espera ${duration} segundos antes de volver a intentar.`, 'error');
        } else {
            showToast("Contraseña maestra incorrecta.", 'error');
        }
        return;
    }

    revealAttempts.count = 0;

    const revealEl = document.getElementById(`revealed-${index}`);
    const viewBtn = document.getElementById(`viewBtn-${index}`);
    if (revealTimers[index]) clearTimeout(revealTimers[index]);

    revealEl.innerText = currentVaultItems[index].password;
    revealEl.classList.remove('hidden');
    if (viewBtn) viewBtn.classList.add('hidden');

    revealTimers[index] = setTimeout(() => {
        revealEl.classList.add('hidden');
        revealEl.innerText = '';
        if (viewBtn) viewBtn.classList.remove('hidden');
    }, 10000);
}
// ------------------------------------------------------------------
// Auditoría de Puertos
// ------------------------------------------------------------------
async function scanPorts() {
    const btn = document.getElementById('scanPortsBtn');
    btn.disabled = true;
    btn.innerText = 'Escaneando...';

    try {
        const res = await fetch('/api/system/ports');
        const data = await res.json();

        if (!res.ok || data.status === 'error') {
            showToast(data.detail || 'No se pudo escanear. Puede que falten permisos del sistema operativo.', 'error');
            return;
        }

        renderPortsResult(data);
        if (data.alerts && data.alerts.length > 0) {
            showAlertModal(data.alerts);
        }
    } catch (e) {
        showToast('Error de conexión al escanear puertos.', 'error');
    } finally {
        btn.disabled = false;
        btn.innerText = 'Escanear ahora';
    }
}

function renderPortsResult(data) {
    document.getElementById('portsEmptyState').classList.add('hidden');

    const grid = document.getElementById('portsStatsGrid');
    grid.classList.remove('hidden');
    grid.innerHTML = `
        <div class="bg-base-900 border border-ok-500/30 rounded p-3">
            <div class="text-lg font-semibold text-ok-500 data-text">${data.stats.legit}</div>
            <div class="text-[10px] text-slate-500 uppercase tracking-wide">Legítimos</div>
        </div>
        <div class="bg-base-900 border border-warn-500/30 rounded p-3">
            <div class="text-lg font-semibold text-warn-500 data-text">${data.stats.suspicious}</div>
            <div class="text-[10px] text-slate-500 uppercase tracking-wide">Revisar</div>
        </div>
        <div class="bg-base-900 border border-bad-500/30 rounded p-3">
            <div class="text-lg font-semibold text-bad-500 data-text">${data.stats.critical}</div>
            <div class="text-[10px] text-slate-500 uppercase tracking-wide">Críticos</div>
        </div>
        <div class="bg-base-900 border border-base-600 rounded p-3">
            <div class="text-lg font-semibold text-slate-200 data-text">${data.total_listening}</div>
            <div class="text-[10px] text-slate-500 uppercase tracking-wide">Total</div>
        </div>
    `;

    const badgeClass = { critical: 'bg-bad-500/15 text-bad-500 border-bad-500/40', suspicious: 'bg-warn-500/15 text-warn-500 border-warn-500/40', legit: 'bg-ok-500/10 text-ok-500 border-ok-500/30' };
    const badgeLabel = { critical: 'Crítico', suspicious: 'Revisar', legit: 'Legítimo' };

    const tbody = document.getElementById('portsTableBody');
    tbody.innerHTML = '';
    data.ports.forEach(p => {
        tbody.innerHTML += `
            <tr class="border-b border-base-700/60">
                <td class="py-2 pr-2 data-text text-slate-200">${p.port}</td>
                <td class="py-2 pr-2 text-slate-400">${escapeHtml(p.protocol)}</td>
                <td class="py-2 pr-2 text-slate-300">${escapeHtml(p.process || 'N/A')}</td>
                <td class="py-2 pr-2 text-slate-500">${escapeHtml(p.description)}</td>
                <td class="py-2 text-right">
                    <span class="text-[10px] border px-2 py-0.5 rounded ${badgeClass[p.verdict]}">${badgeLabel[p.verdict]}</span>
                </td>
            </tr>
        `;
    });
    document.getElementById('portsTableWrap').classList.remove('hidden');
}

function showAlertModal(alerts) {
    const list = document.getElementById('alertModalList');
    list.innerHTML = '';
    alerts.forEach((a, i) => {
        const isCritical = a.level === 'critical';
        list.innerHTML += `
            <div class="alert-item bg-base-900 border ${isCritical ? 'border-bad-500/40' : 'border-warn-500/40'} rounded p-3" style="animation-delay:${i * 70}ms">
                <div class="flex items-start gap-2">
                    <span class="${isCritical ? 'text-bad-500' : 'text-warn-500'} text-sm">${isCritical ? '🚨' : '⚠️'}</span>
                    <div>
                        <div class="text-xs font-semibold ${isCritical ? 'text-bad-500' : 'text-warn-500'}">Puerto ${a.port} — ${escapeHtml(a.process || 'Desconocido')}</div>
                        <p class="text-[11px] text-slate-400 mt-0.5">${escapeHtml(a.summary)}</p>
                    </div>
                </div>
            </div>
        `;
    });
    document.getElementById('alertModalOverlay').classList.remove('hidden');
}

function closeAlertModal() {
    document.getElementById('alertModalOverlay').classList.add('hidden');
}

function closeAlertModalOnBackdrop(e) {
    if (e.target.id === 'alertModalOverlay') closeAlertModal();
}

async function scanSuspiciousFiles() {
    const res = await fetch('/api/system/suspicious-files');
    const data = await res.json();
    const listEl = document.getElementById('filesList');
    const emptyEl = document.getElementById('filesEmptyState');

    if (!res.ok) {
        showToast('No se pudo escanear archivos.', 'error');
        return;
    }

    if (data.count === 0) {
        listEl.classList.add('hidden');
        emptyEl.classList.remove('hidden');
        emptyEl.innerText = '✅ No se encontraron archivos sospechosos recientes.';
        return;
    }

    emptyEl.classList.add('hidden');
    listEl.classList.remove('hidden');
    listEl.innerHTML = '';
    data.files.forEach(f => {
        listEl.innerHTML += `
            <div class="alert-item bg-base-900 border border-warn-500/30 rounded p-2.5 text-xs">
                <strong class="text-warn-500">${escapeHtml(f.name)}</strong>
                <div class="text-slate-400 mt-0.5">${escapeHtml(f.path)}</div>
                <div class="text-slate-500 mt-1">${f.reasons.map(r => escapeHtml(r)).join(' · ')}</div>
            </div>
        `;
    });
}
const TOAST_STYLES = {
    success: { icon: '✅', border: 'border-ok-500/40', text: 'text-ok-500' },
    error:   { icon: '🚨', border: 'border-bad-500/40', text: 'text-bad-500' },
    warning: { icon: '⚠️', border: 'border-warn-500/40', text: 'text-warn-500' },
    info:    { icon: 'ℹ️', border: 'border-brass-500/40', text: 'text-brass-400' },
};

function showToast(message, type = 'info', duration = 4000) {
    const container = document.getElementById('toastContainer');
    const style = TOAST_STYLES[type] || TOAST_STYLES.info;

    const toast = document.createElement('div');
    toast.className = `toast-in bg-base-800 border ${style.border} rounded p-3 shadow-lg flex items-start gap-2 text-xs cursor-pointer`;
    toast.innerHTML = `
        <span class="${style.text}">${style.icon}</span>
        <span class="text-slate-200 flex-1 whitespace-pre-line">${escapeHtml(message)}</span>
    `;

    const dismiss = () => {
        toast.classList.remove('toast-in');
        toast.classList.add('toast-out');
        setTimeout(() => toast.remove(), 200);
    };

    toast.addEventListener('click', dismiss);
    container.appendChild(toast);
    setTimeout(dismiss, duration);
}
let modalResolver = null;

function showConfirmModal(message, { title = 'Confirmar acción', danger = false } = {}) {
    return new Promise((resolve) => {
        modalResolver = resolve;
        document.getElementById('actionModalTitle').innerText = title;
        document.getElementById('actionModalMessage').innerText = message;
        document.getElementById('actionModalInputWrap').classList.add('hidden');

        const acceptBtn = document.getElementById('actionModalAccept');
        acceptBtn.innerText = 'Aceptar';
        acceptBtn.className = danger
            ? 'flex-1 bg-bad-500 hover:brightness-110 text-white font-semibold py-2 rounded text-xs'
            : 'flex-1 bg-brass-500 hover:bg-brass-400 text-base-900 font-semibold py-2 rounded text-xs';

        document.getElementById('actionModalOverlay').classList.remove('hidden');
    });
}

function showPromptModal(message, { title = 'Ingresa un valor', placeholder = '', isPassword = true, acceptLabel = 'Aceptar' } = {}) {
    return new Promise((resolve) => {
        modalResolver = resolve;
        document.getElementById('actionModalTitle').innerText = title;
        document.getElementById('actionModalMessage').innerText = message;

        const inputWrap = document.getElementById('actionModalInputWrap');
        inputWrap.classList.remove('hidden');

        const input = document.getElementById('actionModalInput');
        input.type = isPassword ? 'password' : 'text';
        input.placeholder = placeholder;
        input.value = '';

        const acceptBtn = document.getElementById('actionModalAccept');
        acceptBtn.innerText = acceptLabel;
        acceptBtn.className = 'flex-1 bg-brass-500 hover:bg-brass-400 text-base-900 font-semibold py-2 rounded text-xs';

        document.getElementById('actionModalOverlay').classList.remove('hidden');
        setTimeout(() => input.focus(), 50);
    });
}

function acceptActionModal() {
    const inputWrap = document.getElementById('actionModalInputWrap');
    const value = inputWrap.classList.contains('hidden')
        ? true
        : document.getElementById('actionModalInput').value;
    document.getElementById('actionModalOverlay').classList.add('hidden');
    if (modalResolver) { modalResolver(value); modalResolver = null; }
}

function cancelActionModal() {
    const inputWrap = document.getElementById('actionModalInputWrap');
    const value = inputWrap.classList.contains('hidden') ? false : null;
    document.getElementById('actionModalOverlay').classList.add('hidden');
    if (modalResolver) { modalResolver(value); modalResolver = null; }
}

function closeActionModalOnBackdrop(e) {
    if (e.target.id === 'actionModalOverlay') cancelActionModal();
}

// Enter para aceptar, Escape para cancelar, mientras el modal esté abierto
document.addEventListener('keydown', (e) => {
    const overlay = document.getElementById('actionModalOverlay');
    if (overlay && !overlay.classList.contains('hidden')) {
        if (e.key === 'Enter') acceptActionModal();
        if (e.key === 'Escape') cancelActionModal();
    }
});

// ------------------------------------------------------------------
// Validador de Integridad
// ------------------------------------------------------------------
let selectedIntegrityFile = null;

const ALGO_BY_LENGTH = { 32: 'md5', 40: 'sha1', 64: 'sha256', 96: 'sha384', 128: 'sha512' };
const WEBCRYPTO_NAME = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };

function detectAlgoFromHash(hash) {
    let clean = hash.trim().toLowerCase();
    if (clean.includes(':')) clean = clean.split(':').pop();
    clean = clean.replace(/\s/g, '');
    return ALGO_BY_LENGTH[clean.length] || null;
}

function onIntegrityFileSelected(e) {
    const file = e.target.files[0];
    if (!file) return;
    selectedIntegrityFile = file;
    const sizeKb = (file.size / 1024).toFixed(1);
    document.getElementById('fileDropLabel').innerText = `${file.name} (${sizeKb} KB)`;
}

function onExpectedHashInput() {
    const hash = document.getElementById('expectedHashInput').value;
    const algo = detectAlgoFromHash(hash);
    const hint = document.getElementById('detectedAlgoHint');
    if (!hash) {
        hint.innerText = 'El algoritmo se detecta automáticamente según la longitud del hash.';
        return;
    }
    hint.innerText = algo
        ? `Algoritmo detectado: ${algo.toUpperCase()}`
        : 'No se reconoce la longitud de este hash. Revisa que lo hayas copiado completo.';
}

async function computeFileHash(file, algo) {
    const buffer = await file.arrayBuffer();

    if (algo === 'md5') {
        if (typeof SparkMD5 === 'undefined') {
            throw new Error('No se pudo cargar el motor de MD5. Revisa tu conexión a internet.');
        }
        return SparkMD5.ArrayBuffer.hash(buffer);
    }

    const hashBuffer = await crypto.subtle.digest(WEBCRYPTO_NAME[algo], buffer);
    return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function verifyIntegrity() {
    const expectedHash = document.getElementById('expectedHashInput').value.trim();

    if (!selectedIntegrityFile) return showToast('Selecciona un archivo primero.', 'warning');
    if (!expectedHash) return showToast('Pega el hash esperado.', 'warning');

    const algo = detectAlgoFromHash(expectedHash);
    if (!algo) return showToast('No se reconoce el algoritmo por la longitud del hash.', 'error');

    const btn = document.getElementById('verifyIntegrityBtn');
    btn.disabled = true;
    btn.innerText = 'Calculando hash...';

    try {
        const computedHash = await computeFileHash(selectedIntegrityFile, algo);

        const res = await fetch('/api/integrity/compare', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ computed_hash: computedHash, expected_hash: expectedHash, algorithm: algo })
        });
        const data = await res.json();

        renderIntegrityResult(data, algo);
    } catch (err) {
        showToast(err.message || 'No se pudo calcular el hash del archivo.', 'error');
    } finally {
        btn.disabled = false;
        btn.innerText = 'Verificar integridad';
    }
}

function renderIntegrityResult(data, algo) {
    const box = document.getElementById('integrityResult');
    box.classList.remove('hidden', 'border-ok-500/40', 'border-bad-500/40', 'result-animate');
    void box.offsetWidth; // reinicia la animación si se verifica más de una vez
    box.classList.add('result-animate');

    if (data.is_valid) {
        box.classList.add('border-ok-500/40');
        box.innerHTML = `
            <div class="flex items-center gap-2 text-ok-500 text-sm font-semibold">✅ Integridad verificada</div>
            <p class="text-[11px] text-slate-400">${escapeHtml(data.message)}</p>
            <p class="text-[11px] text-slate-500 data-text">Algoritmo: ${algo.toUpperCase()} · Hash: ${data.computed_hash.slice(0, 24)}...</p>
        `;
        showToast('El archivo coincide con el hash esperado.', 'success');
    } else {
        box.classList.add('border-bad-500/40');
        box.innerHTML = `
            <div class="flex items-center gap-2 text-bad-500 text-sm font-semibold">🚨 El archivo NO coincide</div>
            <p class="text-[11px] text-slate-400">${escapeHtml(data.message)}</p>
            <p class="text-[11px] text-slate-500 data-text">Esperado: ${data.expected_hash.slice(0, 24)}...</p>
            <p class="text-[11px] text-slate-500 data-text">Calculado: ${data.computed_hash.slice(0, 24)}...</p>
        `;
        showToast('El hash no coincide. El archivo pudo ser modificado.', 'error');
    }
}

// ------------------------------------------------------------------
// Nubes de conocimiento — qué es cada tipo de hash, por qué se usa e importancia
// ------------------------------------------------------------------
const ALGO_KNOWLEDGE = {
    md5: {
        why: 'Se usó por años para checksums rápidos de archivos y detección de errores de copia.',
        importance: 'Está roto criptográficamente: se pueden generar colisiones a propósito. Solo sirve para detectar errores accidentales, nunca para seguridad.',
    },
    sha1: {
        why: 'Sucesor de MD5, ampliamente usado en Git y certificados antiguos.',
        importance: 'Tiene colisiones conocidas desde 2017. Aceptable para verificación casual, pero evita usarlo donde la seguridad importe.',
    },
    sha256: {
        why: 'Parte de la familia SHA-2. Es el estándar actual para verificar descargas, firmas digitales y blockchain.',
        importance: 'No se conocen colisiones prácticas. Es la opción recomendada por defecto hoy en día.',
    },
    sha384: {
        why: 'Variante de SHA-2 con salida más larga, usada en TLS y certificados de alta seguridad.',
        importance: 'Tan segura como SHA-256, con margen extra contra ataques futuros a costa de un poco más de cómputo.',
    },
    sha512: {
        why: 'La variante más larga de SHA-2, usada donde se requiere el máximo margen de seguridad.',
        importance: 'Muy resistente a colisiones. Común en sistemas que priorizan seguridad sobre velocidad.',
    },
};

const SECURITY_BADGE = {
    secure: { label: 'Seguro', class: 'bg-ok-500/10 text-ok-500 border-ok-500/30' },
    weak:   { label: 'Débil',  class: 'bg-warn-500/10 text-warn-500 border-warn-500/30' },
    broken: { label: 'Roto',   class: 'bg-bad-500/10 text-bad-500 border-bad-500/30' },
};

async function loadAlgorithmClouds() {
    algoCloudsLoaded = true;
    const grid = document.getElementById('algoCloudsGrid');

    try {
        const res = await fetch('/api/integrity/algorithms');
        const data = await res.json();

        grid.innerHTML = '';
        data.algorithms.forEach((algo, i) => {
            const knowledge = ALGO_KNOWLEDGE[algo.name] || { why: 'Sin información adicional.', importance: '' };
            const badge = SECURITY_BADGE[algo.security_level] || SECURITY_BADGE.weak;
            const isRecommended = algo.name === data.recommendation;

            grid.innerHTML += `
                <div class="alert-item bg-base-900 border border-base-600 rounded p-3 space-y-1.5" style="animation-delay:${i * 80}ms">
                    <div class="flex items-center justify-between">
                        <span class="text-slate-100 font-semibold text-sm data-text">${algo.name.toUpperCase()}</span>
                        <div class="flex items-center gap-1">
                            ${isRecommended ? '<span class="text-[10px] border border-brass-500/40 text-brass-400 px-1.5 py-0.5 rounded">Recomendado</span>' : ''}
                            <span class="text-[10px] border px-1.5 py-0.5 rounded ${badge.class}">${badge.label}</span>
                        </div>
                    </div>
                    <p class="text-[11px] text-slate-500">${algo.hex_length} caracteres hexadecimales</p>
                    <p class="text-[11px] text-slate-400"><strong class="text-slate-300">Uso:</strong> ${knowledge.why}</p>
                    <p class="text-[11px] text-slate-400"><strong class="text-slate-300">Importancia:</strong> ${knowledge.importance}</p>
                </div>
            `;
        });
    } catch (err) {
        grid.innerHTML = '<div class="text-bad-500 text-center py-6 col-span-2">No se pudo cargar la información de algoritmos.</div>';
    }
}
// ==================================================================
// BIOMETRÍA FACIAL (Face ID)
// ==================================================================
const BIOMETRIC_USER = "admin_local"; // El backend requiere un nombre de usuario
let videoStream = null;

// Enciende la cámara y muestra el modal estilo iOS
async function startFaceIdModal(titleText) {
    document.getElementById('faceIdTitle').innerText = titleText;
    document.getElementById('faceIdStatus').innerText = "Mueve tu rostro lentamente...";
    document.getElementById('faceIdProgress').style.width = '0%';
    
    document.getElementById('faceIdIcon').classList.add('hidden');
    const video = document.getElementById('faceIdVideo');
    video.classList.remove('hidden');
    document.getElementById('faceIdModalOverlay').classList.remove('hidden');

    try {
        videoStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "user" } });
        video.srcObject = videoStream;
        await new Promise(r => setTimeout(r, 1000)); // Esperar que la cámara enfoque
    } catch (err) {
        document.getElementById('faceIdStatus').innerText = "Error: Sin acceso a la cámara";
        throw new Error("Cámara no disponible");
    }
}

function cancelFaceId() {
    if (videoStream) {
        videoStream.getTracks().forEach(track => track.stop());
        videoStream = null;
    }
    document.getElementById('faceIdModalOverlay').classList.add('hidden');
}

async function captureFaceFrames(count = 8, delayMs = 400) {
    const video = document.getElementById('faceIdVideo');
    const canvas = document.getElementById('faceIdCanvas');
    const ctx = canvas.getContext('2d');
    const frames = [];

    // 1. Darle 2 segundos a la cámara para auto-enfocar y ajustar la luz
    document.getElementById('faceIdStatus').innerText = "Enfocando... mira directamente.";
    await new Promise(r => setTimeout(r, 2000));
    
    document.getElementById('faceIdStatus').innerText = "Analizando biometría...";

    // 2. Tomar las fotos más lento
    for (let i = 0; i < count; i++) {
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        let b64 = canvas.toDataURL('image/jpeg', 0.8).split(',')[1];
        frames.push(b64);
        
        // Actualizar barra de progreso suavemente
        document.getElementById('faceIdProgress').style.width = `${((i+1)/count)*100}%`;
        await new Promise(r => setTimeout(r, delayMs)); 
    }
    return frames;
}
async function addSecondProfile() {
    try {
        await startFaceIdModal("Registrando Perfil 2");
        
        let res = await fetch('/api/biometric/login/start', { method: 'POST' });
        let data = await res.json();
        
        const frames = await captureFaceFrames(8, 400); // Usa la nueva función lenta
        document.getElementById('faceIdStatus').innerText = "Guardando biometría...";
        
        res = await fetch('/api/biometric/enroll/second_profile', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ challenge_id: data.challenge_id, username: BIOMETRIC_USER, frames_b64: frames, actions_performed: [] })
        });
        
        if (!res.ok) throw new Error((await res.json()).detail);
        showToast("Segundo perfil agregado. Cualquiera de los dos puede desbloquear ahora.", "success");
    } catch (e) {
        showToast(e.message, "error");
    } finally {
        cancelFaceId();
    }
}
// Función para atrapar errores del servidor (500) y hacerlos legibles
async function safeParseJSON(res) {
    try {
        return await res.json();
    } catch (e) {
        if (res.status === 500) {
            return { detail: "El servidor de IA está saturado o falló. Revisa tu terminal." };
        }
        if (res.status === 413) {
            return { detail: "La imagen capturada es demasiado pesada." };
        }
        return { detail: `Error desconocido de conexión (Código: ${res.status}).` };
    }
}
async function unlockWithFaceId() {
    try {
        await startFaceIdModal("Desbloqueando Bóveda");
        
        // 1. Iniciar el desafío biométrico
        let res = await fetch('/api/biometric/login/start', {
            method: 'POST', 
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: BIOMETRIC_USER })
        });
        let data = await safeParseJSON(res);
        if (!res.ok) throw new Error(data.detail || "Error al iniciar Face ID");

        // 2. Capturar ráfaga de fotos
        const frames = await captureFaceFrames(8, 400);
        document.getElementById('faceIdStatus').innerText = "Autenticando...";
        
        // 3. Enviar rostros al backend
        res = await fetch('/api/biometric/login/face', {
            method: 'POST', 
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ 
                challenge_id: data.challenge_id, 
                username: BIOMETRIC_USER, 
                frames_b64: frames, 
                actions_performed: [] 
            })
        });
        let resultData = await safeParseJSON(res);
        if (!res.ok) {
            // Manejo del estado criptográfico "cold start"
            if (resultData.detail === "session_expired_unlock_vault_first") {
                throw new Error("El servidor se reinició. Desbloquea con contraseña maestra por primera vez.");
            }
            throw new Error(resultData.detail || "Rostro no reconocido");
        }

        // 4. Si el servidor devuelve la bóveda directamente o habilita la sesión
        showToast("Bóveda desbloqueada con Face ID", "success");
        
        // Ocultar pantalla de bloqueo y mostrar contenido
        document.getElementById('vaultLockOverlay').classList.add('hidden');
        document.getElementById('vaultContent').classList.remove('hidden');
        
        // Cargar los items (si tu backend devuelve los items en login/face, asígnalos aquí)
        
        currentVaultItems = resultData.items || [];
        if (resultData.master_password) {
            activeMasterPassword = resultData.master_password;
        }
        
        renderVault();
        startAutoLockTimer();
    } catch (e) {
        showToast(e.message, "error");
    } finally {
        cancelFaceId();
    }
}