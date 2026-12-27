const $ = s => document.querySelector(s);
let flash = ''; // success message carried to the next view

function show(text, ok) {
  $('#msg').textContent = text;
  $('#msg').className = ok ? 'ok' : 'error';
}

async function api(url, method = 'GET', body) {
  const res = await fetch(url, { method, headers: body && { 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed.');
  return data;
}

// Password strength: one point per rule met
const strength = p => [/.{8,}/, /[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(r => r.test(p)).length;

function validate(form, data) {
  if ('name' in data && data.name.trim().length < 2) return 'Enter your full name.';
  if ('email' in data && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.email.trim())) return 'Enter a valid email.';
  if (form === 'login' && !data.password) return 'Enter your password.';
  if ('confirmPassword' in data) {
    if (strength(data.password) < 5) return 'Password is too weak.';
    if (data.password !== data.confirmPassword) return 'Passwords do not match.';
  }
}

function go(view, message) {
  flash = message || '';
  location.hash = view;
}

async function route() {
  const view = location.hash.slice(1).split('=')[0] || 'login';
  let user;
  if (view === 'dashboard') {
    try { user = await api('/me'); } catch { return go('login', ''); }
  }
  document.querySelectorAll('[data-view]').forEach(el => el.hidden = el.dataset.view !== view);
  show(flash, true);
  flash = '';
  if (!user) return;
  $('#welcome').textContent = `Welcome, ${user.name}`;
  $('#details').textContent = `Role: ${user.role}. Member since ${user.created_at.slice(0, 10)}.`;
  $('#profile').elements.name.value = user.name;
  $('#profile').elements.email.value = user.email;
  $('#admin').hidden = user.role !== 'admin';
  if (user.role === 'admin') {
    const users = await api('/admin/users');
    $('#users').replaceChildren(...users.map(u => {
      const li = document.createElement('li');
      li.textContent = `${u.name} (${u.email}), ${u.role}`; // textContent blocks XSS
      return li;
    }));
  }
}

const actions = {
  register: async d => { await api('/register', 'POST', d); go('login', 'Account created. Please log in.'); },
  login: async d => { await api('/login', 'POST', d); go('dashboard'); },
  forgot: async d => show((await api('/forgot-password', 'POST', d)).message, true),
  reset: async d => {
    await api('/reset-password', 'POST', { ...d, token: location.hash.split('=')[1] });
    go('login', 'Password updated. Please log in.');
  },
  profile: async d => { await api('/me', 'PUT', d); flash = 'Profile saved.'; await route(); }
};

document.addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  const data = Object.fromEntries(new FormData(form));
  const problem = validate(form.getAttribute('id'), data);
  if (problem) return show(problem);
  try {
    await actions[form.getAttribute('id')](data);
    form.querySelectorAll('[type=password]').forEach(i => i.value = '');
  } catch (err) { show(err.message); }
});

document.addEventListener('input', e => {
  const meter = e.target.name === 'password' && e.target.form.querySelector('meter');
  if (meter) meter.value = strength(e.target.value);
});

$('#logout').addEventListener('click', async () => {
  try { await api('/logout', 'POST'); go('login', 'Logged out.'); } catch (err) { show(err.message); }
});
window.addEventListener('hashchange', route);
route();
