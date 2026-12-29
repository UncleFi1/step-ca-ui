// Терминал сервера: пароль и код 2FA → одноразовый пропуск → WebSocket.
(function () {
  'use strict';
  const box = document.getElementById('terminal');
  if (!box) return;

  const form = document.getElementById('terminalForm');
  const password = document.getElementById('terminalPassword');
  const code = document.getElementById('terminalCode');
  const submit = form.querySelector('button');
  const status = document.getElementById('terminalStatus');
  const screen = document.getElementById('terminalScreen');
  const bar = document.getElementById('terminalBar');
  let term = null;
  let fit = null;
  let ws = null;
  let ping = 0;
  let left = false; // пользователь отключился сам

  function say(text, bad) {
    status.textContent = text;
    status.classList.toggle('bad', !!bad);
  }

  function send(message) {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(message));
  }

  function type(text) {
    // Большая вставка идёт частями: сервер принимает сообщения до 64 КБ.
    for (let i = 0; i < text.length; i += 8192) send({ input: text.slice(i, i + 8192) });
  }

  function createTerminal() {
    const css = getComputedStyle(document.documentElement);
    term = new Terminal({
      cursorBlink: true,
      fontFamily: 'Consolas, "SF Mono", Menlo, "DejaVu Sans Mono", monospace',
      fontSize: 14,
      scrollback: 10000,
      theme: { background: '#0b0d10', foreground: '#e6e8eb', cursor: css.getPropertyValue('--admin-accent').trim() || '#4493f8' },
    });
    fit = new FitAddon.FitAddon();
    term.loadAddon(fit);
    term.open(screen);
    term.onData(type);
    term.onResize(function (size) { send({ cols: size.cols, rows: size.rows }); });
    // Ctrl+C с выделенным текстом копирует, Ctrl+V вставляет, как в обычных программах.
    term.attachCustomKeyEventHandler(function (e) {
      if (e.type !== 'keydown' || !e.ctrlKey || e.altKey) return true;
      if (e.code === 'KeyC' && term.hasSelection()) {
        navigator.clipboard.writeText(term.getSelection());
        term.clearSelection();
        e.preventDefault();
        return false;
      }
      return e.code !== 'KeyV';
    });
    new ResizeObserver(function () { if (box.classList.contains('open')) fit.fit(); }).observe(screen);
  }

  function connect(ticket) {
    box.classList.add('open'); // до createTerminal: в скрытом блоке он не измерит буквы
    if (!term) createTerminal();
    term.reset();
    fit.fit();
    let reason = '';
    let opened = false;
    left = false;
    ws = new WebSocket(location.origin.replace(/^http/, 'ws') + '/admin/console/ws');
    ws.binaryType = 'arraybuffer';
    ws.onopen = function () {
      send({ ticket: ticket, cols: term.cols, rows: term.rows });
      ping = setInterval(function () { send({}); }, 30000);
    };
    ws.onmessage = function (e) {
      if (typeof e.data === 'string') {
        reason = JSON.parse(e.data).closed || '';
        return;
      }
      if (!opened) {
        opened = true;
        say('Подключено: ' + box.dataset.target);
        term.focus();
      }
      term.write(new Uint8Array(e.data));
    };
    ws.onclose = function () {
      clearInterval(ping);
      ws = null;
      if (document.fullscreenElement) document.exitFullscreen();
      box.classList.remove('open');
      submit.disabled = false;
      password.focus();
      if (left) say('Вы отключились. Запущенные команды продолжают работать.');
      else say(reason || 'Связь прервалась. Запущенные команды продолжают работать, войдите ещё раз.', reason !== 'Сеанс завершён.');
    };
  }

  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    if (submit.disabled) return;
    submit.disabled = true;
    say('Подключаюсь…');
    try {
      const reply = await fetch('/admin/console/open', { method: 'POST', body: new URLSearchParams(new FormData(form)) });
      if (reply.redirected) {
        location.reload(); // сессия закончилась
        return;
      }
      const data = await reply.json();
      if (data.ticket) {
        password.value = code.value = ''; // пароль не должен ждать на странице
        connect(data.ticket);
        return;
      }
      say(data.error, true);
    } catch (err) {
      say('Сервер не ответил. Попробуйте ещё раз.', true);
    }
    submit.disabled = false;
    code.select();
  });

  bar.addEventListener('click', function (e) {
    const button = e.target.closest('button');
    if (!button) return;
    if (button.dataset.command) {
      type(button.dataset.command);
      term.focus();
    } else if (button.id === 'terminalFull') {
      if (document.fullscreenElement) document.exitFullscreen(); else box.requestFullscreen();
      term.focus();
    } else if (button.id === 'terminalClose' && ws) {
      left = true;
      ws.close();
    }
  });
})();
