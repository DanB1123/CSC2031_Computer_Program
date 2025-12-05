function showWelcome(name) {
  if (typeof Swal === 'undefined') {
    console.error('SweetAlert2 not loaded');
    return;
  }
  Swal.fire({
    title: 'Welcome!',
    text: `Hello, ${name}`,
    icon: 'success'
  });
}

document.addEventListener('DOMContentLoaded', () => {
  const btn = document.getElementById('greet-btn');
  if (btn) {
    btn.addEventListener('click', () => {
      const name = btn.dataset.username || 'there';
      showWelcome(name);
    });
  }

  const regForm = document.querySelector('form[action$="/register"]') || document.querySelector('form');
  if (regForm) {
    const pw = regForm.querySelector('input[name="password"]');
    if (pw) {
      pw.addEventListener('input', () => {
        // Simple length hint - do not rely on this for security
        const hint = document.getElementById('pw-hint') || (() => {
          const el = document.createElement('div'); el.id = 'pw-hint'; pw.parentNode.appendChild(el); return el;
        })();
        hint.textContent = pw.value.length >= 10 ? 'Password length OK' : 'Password must be at least 10 characters';
      });
    }
  }
});
