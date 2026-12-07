const VALIDATION = {
    name: { regex: /^[А-Яа-яЁё\s\-]+$/, msg: "Допустимы только русские буквы, пробелы и дефисы" },
    email: { regex: /^[^\s@]+@[^\s@]+\.[^\s@]+$/, msg: "Введите корректный email" },
    password: { regex: /^(?=.*[A-Za-zА-Яа-яЁё]).{6,}$/, msg: "Минимум 6 символов, не может состоять только из цифр" }
};

function escapeHtml(str) {
    if (str == null) return '';
    return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' Б';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' КБ';
    return (bytes / 1024 / 1024).toFixed(1) + ' МБ';
}

// ⬇️ НОВЫЕ ФУНКЦИИ ДЛЯ РАБОТЫ С ФАЙЛАМИ (Base64) ⬇️
function fileToBase64(file) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.readAsDataURL(file);
        reader.onload = () => resolve(reader.result);
        reader.onerror = error => reject(error);
    });
}

function base64ToBlob(base64String) {
    const [metadata, data] = base64String.split(',');
    const mime = metadata.match(/:(.*?);/)[1];
    const binary = atob(data);
    const array = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        array[i] = binary.charCodeAt(i);
    }
    return new Blob([array], { type: mime });
}

// Хеширование пароля (SHA-256) для имитации безопасного хранения
async function hashPassword(password) {
    const encoder = new TextEncoder();
    const data = encoder.encode(password);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Проверка пароля на утечки (Have I Been Pwned API, k-анонимность)
async function isPasswordCompromised(password) {
    try {
        const encoder = new TextEncoder();
        const data = encoder.encode(password);
        const hashBuffer = await crypto.subtle.digest('SHA-1', data);
        const hashHex = Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
        const prefix = hashHex.substring(0, 5);
        const suffix = hashHex.substring(5);

        const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
        if (!response.ok) return false;

        const text = await response.text();
        const lines = text.split('\n');
        for (const line of lines) {
            const [hashSuffix] = line.split(':');
            if (hashSuffix === suffix) return true;
        }
        return false;
    } catch (e) {
        console.warn("HIBP check failed, skipping:", e);
        return false;
    }
}

/* ХРАНИЛИЩЕ (localStorage) */
const Storage = {
    getUsers() { return JSON.parse(localStorage.getItem('conf_users') || '[]'); },
    saveUsers(u) { localStorage.setItem('conf_users', JSON.stringify(u)); },
    getApps() { return JSON.parse(localStorage.getItem('conf_apps') || '[]'); },
    saveApps(a) { localStorage.setItem('conf_apps', JSON.stringify(a)); },
    getCurrentUser() { return JSON.parse(sessionStorage.getItem('conf_current') || 'null'); },
    setCurrentUser(u) { u ? sessionStorage.setItem('conf_current', JSON.stringify(u)) : sessionStorage.removeItem('conf_current'); }
};

// Инициализация демо-админа
(function initAdmin() {
    const users = Storage.getUsers();
    if (!users.find(u => u.email === CONFIG.defaultAdmin.email)) {
        users.push({ id: 'admin-1', ...CONFIG.defaultAdmin });
        Storage.saveUsers(users);
    }
})();

async function register(data) {
    if (!VALIDATION.name.regex.test(data.name)) return { ok: false, field: 'name', error: VALIDATION.name.msg };
    if (!VALIDATION.email.regex.test(data.email)) return { ok: false, field: 'email', error: VALIDATION.email.msg };
    if (!VALIDATION.password.regex.test(data.password)) return { ok: false, field: 'password', error: VALIDATION.password.msg };
    if (data.password !== data.repeatPassword) return { ok: false, field: 'repeatPassword', error: "Пароли не совпадают" };
    if (!data.consent) return { ok: false, field: 'consent', error: "Необходимо дать согласие на обработку персональных данных" };

    const users = Storage.getUsers();
    if (users.find(u => u.email.toLowerCase() === data.email.toLowerCase())) {
        return { ok: false, field: 'email', error: "Пользователь с таким email уже существует" };
    }

    const passwordHash = await hashPassword(data.password);
    const newUser = {
        id: 'u-' + Date.now(),
        name: data.name.trim(),
        email: data.email.trim().toLowerCase(),
        passwordHash: passwordHash,
        isAdmin: false
    };
    users.push(newUser);
    Storage.saveUsers(users);
    Storage.setCurrentUser(newUser);
    return { ok: true };
}

async function login(email, password) {
    const users = Storage.getUsers();
    const user = users.find(u => u.email.toLowerCase() === email.toLowerCase());

    if (!user) return { ok: false, error: "Пользователь с таким email не найден" };

    const inputHash = await hashPassword(password);
    if (inputHash !== user.passwordHash) return { ok: false, error: "Неверный пароль" };

    Storage.setCurrentUser(user);
    return { ok: true };
}

function logout() {
    Storage.setCurrentUser(null);
    window.location.hash = '';
    render(); // ⬅️ ЯВНО ВЫЗЫВАЕМ RENDER
}

/* РАБОТА С ЗАЯВКАМИ */
// ⬇️ ИЗМЕНЕНО: теперь async и сохраняет Base64 в localStorage ⬇️
async function createApplication(data, currentUser) {
    const apps = Storage.getApps();

    // Конвертируем файлы в Base64 для сохранения в localStorage
    const reportBase64 = await fileToBase64(data.reportFile);
    const presentationBase64 = await fileToBase64(data.presentationFile);

    const newApp = {
        id: 'app-' + Date.now(),
        authorId: currentUser.id,
        authorName: currentUser.name,
        authorEmail: currentUser.email,
        title: data.title,
        speakerInfo: data.speakerInfo,
        topic: data.topic,
        description: data.description,
        reportFileName: data.reportFile.name,
        reportFileSize: data.reportFile.size,
        presentationFileName: data.presentationFile.name,
        presentationFileSize: data.presentationFile.size,
        // ⬇️ СОХРАНЯЕМ BASE64 В БАЗУ ⬇️
        reportBase64: reportBase64,
        presentationBase64: presentationBase64,
        createdAt: new Date().toISOString()
    };

    apps.push(newApp);
    Storage.saveApps(apps);
    return newApp;
}

function getMyApplications(userId) { return Storage.getApps().filter(a => a.authorId === userId); }
function getAllApplications() { return Storage.getApps(); }
function getApplicationById(id) { return Storage.getApps().find(a => a.id === id); }

/* РОУТЕР (SPA) */
function navigate(route) { window.location.hash = route; }

function render() {
    const hash = window.location.hash.replace('#', '') || '';
    const user = Storage.getCurrentUser();
    const [page, param] = hash.split('/');

    renderHeader(user);
    const main = document.querySelector('main');
    main.innerHTML = '';

    if (!user && (page === 'new' || page === 'app')) {
        navigate('login');
        return;
    }

    switch (page) {
        case 'login': return renderLoginPage(main);
        case 'register': return renderRegisterPage(main);
        case 'new': return renderNewAppPage(main, user);
        case 'app': return renderAppDetailPage(main, param, user);
        default: return renderHomePage(main, user);
    }
}

function renderHeader(user) {
    const header = document.getElementById('site-header');
    header.innerHTML = `
        <h1 onclick="navigate('')">🎤 Конференция 2026</h1>
        <nav>
            ${user
            ? `<span style="margin-right:10px;">Привет, ${escapeHtml(user.name)}!</span><button onclick="logout()">Выход</button>`
            : `<a href="#login">Вход</a><a href="#register">Регистрация</a>`
        }
        </nav>
    `;
}

function renderHomePage(main, user) {
    if (!user) {
        main.innerHTML = `
            <div class="card">
                <h2>Добро пожаловать на конференцию 2026!</h2>
                <p>Наша система позволяет подать заявку на участие в конференции в качестве докладчика.</p>
                <p style="margin-top:20px;">Чтобы получить доступ к подаче и просмотру заявок, пожалуйста, 
                <a href="#login">войдите</a> или <a href="#register">зарегистрируйтесь</a>.</p>
            </div>`;
        return;
    }

    if (user.isAdmin) {
        const apps = getAllApplications();
        main.innerHTML = `<div class="card"><h2>Панель администратора</h2><p>Всего заявок: <strong>${apps.length}</strong></p></div>${renderApplicationsList(apps)}`;
    } else {
        const apps = getMyApplications(user.id);
        main.innerHTML = `
            <div class="card">
                <h2>Мои заявки</h2>
                <p>Подано заявок: <strong>${apps.length}</strong></p>
                <p style="margin-top:15px;"><a href="#new" class="btn">+ Подать новую заявку</a></p>
            </div>${renderApplicationsList(apps)}`;
    }
}

function renderApplicationsList(apps) {
    if (!apps.length) return `<div class="card empty-state" style="text-align:center;padding:40px;color:#7f8c8d;">Пока нет ни одной заявки.</div>`;
    return apps.map(a => `
        <div class="application-item card">
            <h3><a href="#app/${a.id}">${escapeHtml(a.title)}</a></h3>
            <div class="meta">👤 ${escapeHtml(a.authorName)} &nbsp;·&nbsp; ✉ ${escapeHtml(a.authorEmail)}</div>
            <div class="topic">${escapeHtml(a.topic)}</div>
            <p>${escapeHtml(a.description)}</p>
        </div>`).join('');
}

function renderLoginPage(main) {
    main.innerHTML = `
        <div class="card" style="max-width:450px; margin: 40px auto;">
            <h2>Вход в систему</h2>
            <div id="login-error"></div>
            <form id="login-form">
                <div class="form-group">
                    <label>Email</label>
                    <input type="email" name="email" required>
                    <div class="error-msg">Введите email</div>
                </div>
                <div class="form-group">
                    <label>Пароль</label>
                    <input type="password" name="password" required>
                    <div class="error-msg">Введите пароль</div>
                </div>
                <button type="submit" class="btn" id="login-btn">Войти</button>
                <p style="margin-top:15px;">Нет аккаунта? <a href="#register">Зарегистрироваться</a></p>
                <p style="margin-top:10px; font-size:13px; color:#7f8c8d;">Демо-админ: <code>admin@conf.ru / Admin2026!</code></p>
            </form>
        </div>`;

    document.getElementById('login-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('login-btn');
        btn.disabled = true; btn.textContent = 'Проверка...';

        const fd = new FormData(e.target);
        const res = await login(fd.get('email'), fd.get('password'));

        btn.disabled = false; btn.textContent = 'Войти';
        if (res.ok) navigate('');
        else document.getElementById('login-error').innerHTML = `<div class="alert alert-error">${res.error}</div>`;
    });
}

function renderRegisterPage(main) {
    main.innerHTML = `
        <div class="card" style="max-width:500px; margin: 40px auto;">
            <h2>Регистрация</h2>
            <div id="reg-error"></div>
            <form id="reg-form">
                <div class="form-group" id="fg-name">
                    <label>Имя *</label>
                    <input type="text" name="name" required>
                    <div class="error-msg">${VALIDATION.name.msg}</div>
                </div>
                <div class="form-group" id="fg-email">
                    <label>Email *</label>
                    <input type="email" name="email" required>
                    <div class="error-msg">${VALIDATION.email.msg}</div>
                </div>
                <div class="form-group" id="fg-password">
                    <label>Пароль *</label>
                    <input type="password" name="password" required minlength="6">
                    <div class="error-msg">${VALIDATION.password.msg}</div>
                </div>
                <div class="form-group" id="fg-repeatPassword">
                    <label>Повтор пароля *</label>
                    <input type="password" name="repeatPassword" required>
                    <div class="error-msg">Пароли не совпадают</div>
                </div>
                <div class="checkbox-group" id="fg-consent">
                    <input type="checkbox" name="consent" id="consent-check" required>
                    <label for="consent-check">Я даю согласие на обработку персональных данных *</label>
                </div>
                <div class="error-msg" id="consent-error" style="margin-left: 28px;">Необходимо дать согласие</div>

                <button type="submit" class="btn" id="reg-btn" style="margin-top:20px;">Зарегистрироваться</button>
                <p style="margin-top:15px;">Уже есть аккаунт? <a href="#login">Войти</a></p>
            </form>
        </div>`;

    document.getElementById('reg-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        clearErrors();
        const btn = document.getElementById('reg-btn');
        btn.disabled = true; btn.textContent = 'Проверка пароля...';

        const fd = new FormData(e.target);
        const data = {
            name: fd.get('name'),
            email: fd.get('email'),
            password: fd.get('password'),
            repeatPassword: fd.get('repeatPassword'),
            consent: fd.get('consent') === 'on'
        };

        const res = await register(data);
        btn.disabled = false; btn.textContent = 'Зарегистрироваться';

        if (res.ok) {
            navigate('');
        } else {
            document.getElementById('reg-error').innerHTML = `<div class="alert alert-error">${res.error}</div>`;
            if (res.field) {
                if (res.field === 'consent') {
                    document.getElementById('fg-consent').classList.add('has-error');
                    document.getElementById('consent-error').style.display = 'block';
                } else {
                    document.getElementById('fg-' + res.field).classList.add('has-error');
                }
            }
        }
    });
}

function clearErrors() {
    document.querySelectorAll('.form-group, .checkbox-group').forEach(el => el.classList.remove('has-error'));
    document.getElementById('consent-error').style.display = 'none';
    document.getElementById('reg-error').innerHTML = '';
}

function renderNewAppPage(main, user) {
    const topicOptions = CONFIG.topics.map(t => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join('');
    main.innerHTML = `
        <div class="card">
            <h2>Новая заявка на доклад</h2>
            <form id="app-form" novalidate>
                <div class="form-group">
                    <label>Название доклада *</label>
                    <input type="text" name="title" required><div class="error-msg">Введите название</div>
                </div>
                <div class="form-group">
                    <label>Краткая информация о докладчике *<br><small style="color:#7f8c8d;font-weight:400;">Место работы/учёбы, должность, достижения</small></label>
                    <textarea name="speakerInfo" required></textarea><div class="error-msg">Заполните информацию</div>
                </div>
                <div class="form-group">
                    <label>Тематика *</label>
                    <select name="topic" required><option value="">— выберите —</option>${topicOptions}</select><div class="error-msg">Выберите тематику</div>
                </div>
                <div class="form-group">
                    <label>Краткое описание доклада *</label>
                    <textarea name="description" required></textarea><div class="error-msg">Введите описание</div>
                </div>
                <div class="form-group">
                    <label>Файл с текстом выступления * (doc, docx, pdf; до 10 МБ)</label>
                    <input type="file" name="reportFile" accept=".doc,.docx,.pdf" required><div class="error-msg">Недопустимый формат или размер > 10 МБ</div>
                </div>
                <div class="form-group">
                    <label>Файл с презентацией * (ppt, pptx, pdf; до 30 МБ)</label>
                    <input type="file" name="presentationFile" accept=".ppt,.pptx,.pdf" required><div class="error-msg">Недопустимый формат или размер > 30 МБ</div>
                </div>
                <button type="submit" class="btn">Отправить заявку</button>
                <a href="#" class="btn btn-secondary" style="margin-left:10px;" onclick="history.back();return false;">Отмена</a>
            </form>
        </div>`;

    // ⬇️ ИЗМЕНЕНО: добавлен async/await ⬇️
    document.getElementById('app-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        if (validateAppForm(e.target)) {
            const fd = new FormData(e.target);
            const rFile = fd.get('reportFile');
            const pFile = fd.get('presentationFile');

            const app = await createApplication({
                title: fd.get('title').trim(),
                speakerInfo: fd.get('speakerInfo').trim(),
                topic: fd.get('topic'),
                description: fd.get('description').trim(),
                reportFile: rFile,
                presentationFile: pFile
            }, user);

            if (app) {
                navigate('app/' + app.id);
            }
        }
    });
}

function validateAppForm(form) {
    let valid = true;
    form.querySelectorAll('.form-group').forEach(g => g.classList.remove('has-error'));
    const fd = new FormData(form);
    if (!fd.get('title').trim()) { markError(form, 'title'); valid = false; }
    if (!fd.get('speakerInfo').trim()) { markError(form, 'speakerInfo'); valid = false; }
    if (!fd.get('topic')) { markError(form, 'topic'); valid = false; }
    if (!fd.get('description').trim()) { markError(form, 'description'); valid = false; }

    const rFile = fd.get('reportFile');
    if (!rFile?.name || !['doc', 'docx', 'pdf'].includes(rFile.name.split('.').pop().toLowerCase()) || rFile.size > CONFIG.maxFileSize.report) { markError(form, 'reportFile'); valid = false; }

    const pFile = fd.get('presentationFile');
    if (!pFile?.name || !['ppt', 'pptx', 'pdf'].includes(pFile.name.split('.').pop().toLowerCase()) || pFile.size > CONFIG.maxFileSize.presentation) { markError(form, 'presentationFile'); valid = false; }
    return valid;
}

function markError(form, fieldName) {
    const input = form.querySelector(`[name="${fieldName}"]`);
    if (input) input.closest('.form-group').classList.add('has-error');
}

// ⬇️ ПОЛНОСТЬЮ ПЕРЕПИСАНА: восстанавливает файлы из Base64 ⬇️
function renderAppDetailPage(main, appId, user) {
    const app = getApplicationById(appId);
    
    if (!app) {
        main.innerHTML = `
            <div class="card">
                <h2>Заявка не найдена</h2>
                <p>Возможно, она была удалена или ссылка неверна.</p>
                <p style="margin-top:15px;">
                    <a href="#" class="btn btn-secondary" onclick="navigate('');return false;">← На главную</a>
                </p>
            </div>`;
        return;
    }

    if (!user.isAdmin && app.authorId !== user.id) {
        main.innerHTML = `
            <div class="card">
                <h2>Доступ запрещён</h2>
                <p>Вы можете просматривать только свои заявки.</p>
                <p style="margin-top:15px;">
                    <a href="#" class="btn btn-secondary" onclick="navigate('');return false;">← На главную</a>
                </p>
            </div>`;
        return;
    }

    // ⬇️ ВОССТАНАВЛИВАЕМ ФАЙЛЫ ИЗ BASE64 ⬇️
    let reportUrl = '#';
    let presUrl = '#';

    try {
        if (app.reportBase64) {
            const reportBlob = base64ToBlob(app.reportBase64);
            reportUrl = URL.createObjectURL(reportBlob);
        }
    } catch (e) {
        console.warn('Не удалось восстановить файл отчёта:', e);
    }

    try {
        if (app.presentationBase64) {
            const presBlob = base64ToBlob(app.presentationBase64);
            presUrl = URL.createObjectURL(presBlob);
        }
    } catch (e) {
        console.warn('Не удалось восстановить презентацию:', e);
    }

    function fileLink(url, name, size, icon) {
        if (url === '#' || !name) {
            return `<span class="file-link" style="opacity:0.5;cursor:not-allowed;">${icon} ${escapeHtml(name || 'Файл недоступен')} (${formatSize(size || 0)})</span>`;
        }
        return `<a href="${url}" class="file-link" download="${escapeHtml(name)}">${icon} ${escapeHtml(name)} (${formatSize(size)})</a>`;
    }

    main.innerHTML = `
        <div class="card">
            <h2>${escapeHtml(app.title)}</h2>
            <p style="color:#7f8c8d; margin-bottom:20px;">
                Автор: ${escapeHtml(app.authorName)} (${escapeHtml(app.authorEmail)})
            </p>

            <div class="detail-section">
                <h4>О докладчике</h4>
                <p>${escapeHtml(app.speakerInfo).replace(/\n/g, '<br>')}</p>
            </div>

            <div class="detail-section">
                <h4>Тематика</h4>
                <div class="topic">${escapeHtml(app.topic)}</div>
            </div>

            <div class="detail-section">
                <h4>Описание доклада</h4>
                <p>${escapeHtml(app.description).replace(/\n/g, '<br>')}</p>
            </div>

            <div class="detail-section">
                <h4>Прикреплённые файлы</h4>
                ${fileLink(reportUrl, app.reportFileName, app.reportFileSize, '📄')}
                ${fileLink(presUrl, app.presentationFileName, app.presentationFileSize, '📊')}
            </div>

            <p style="margin-top:25px;">
                <a href="#" class="btn btn-secondary" onclick="navigate('');return false;">← Назад к списку</a>
            </p>
        </div>
    `;
}

window.addEventListener('DOMContentLoaded', render);
window.addEventListener('hashchange', render);