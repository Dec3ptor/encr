import { encrypt, decrypt, inspect, EncrError, KEMS, CIPHERS, HARDENING } from './crypto.js';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
};
// Bumped whenever inputs change, so a slow result never lands on newer inputs.
let run = 0;
let uid = 0;

function quiet(field) {
  field.autocomplete = 'off';
  field.spellcheck = false; // some browsers send text away for spell checking
  field.setAttribute('autocorrect', 'off');
  field.setAttribute('autocapitalize', 'none');
  return field;
}

function addEntry() {
  const id = `text-${++uid}`;
  const name = quiet(el('input', { className: 'name', placeholder: 'Name, such as Email login' }));
  name.setAttribute('aria-label', 'Name for this text');
  const text = quiet(el('textarea', { id, rows: 4 }));
  const remove = el('button', { className: 'text remove', textContent: 'Remove' });
  const label = el('label', { htmlFor: id, textContent: 'Text to encrypt' });
  const entry = el('div', { className: 'entry' }, el('div', { className: 'row' }, label, remove), name, text);
  remove.onclick = () => { entry.remove(); syncEntries(); resetEnc(); };
  $('entries').append(entry);
  syncEntries();
  return entry;
}

function syncEntries() {
  const all = [...$('entries').children];
  const single = all.length === 1;
  all.forEach((e, i) => {
    e.classList.toggle('single', single);
    e.querySelector('.name').hidden = single;
    e.querySelector('.remove').hidden = single;
    e.querySelector('label').textContent = single ? 'Text to encrypt' : `Text ${i + 1}`;
  });
}

function fail(id, err) {
  $(id).textContent = err instanceof EncrError ? err.message : 'Something went wrong in this browser. Update it and try again.';
  $(id).hidden = false;
}

function resetEnc() {
  run++;
  $('enc-err').hidden = true;
  $('enc-out').textContent = '';
  $('enc-done').hidden = true;
  $('enc-empty').hidden = false;
}
function resetDec() {
  run++;
  $('dec-err').hidden = true;
  $('dec-out').replaceChildren();
  $('dec-empty').hidden = false;
}

async function busy(button, label, work) {
  const was = button.textContent;
  button.disabled = true;
  button.textContent = label;
  await new Promise((r) => setTimeout(r, 40)); // let the label paint first
  try { return await work(); } finally { button.disabled = false; button.textContent = was; }
}

async function copy(button, text) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = 'Copied';
  } catch { button.textContent = 'Select and copy by hand'; }
  setTimeout(() => { button.textContent = 'Copy'; }, 1800);
}

$('do-enc').onclick = async () => {
  resetEnc();
  const mine = run;
  try {
    const all = [...$('entries').children].map((e) => ({
      label: e.querySelector('.name').hidden ? '' : e.querySelector('.name').value.trim(),
      text: e.querySelector('textarea').value,
    }));
    const entries = all.filter((e) => e.text || e.label);
    if (!entries.some((e) => e.text)) throw new EncrError('Enter some text to encrypt.');
    const pw = $('pw').value;
    if (!pw) throw new EncrError('Enter a password.');
    if (pw !== $('pw2').value) throw new EncrError('The two passwords don’t match.');
    const out = await busy($('do-enc'), 'Encrypting…', () =>
      encrypt(entries, pw, { kem: +$('kem').value, cipher: +$('cipher').value, hardening: +$('hardening').value }));
    if (mine !== run) return;
    $('enc-out').textContent = out;
    $('enc-empty').hidden = true;
    $('enc-done').hidden = false;
    if (innerWidth < 800) $('sealed-out').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion:reduce)').matches ? 'auto' : 'smooth' });
  } catch (e) { if (mine === run) fail('enc-err', e); }
};

$('do-dec').onclick = async () => {
  resetDec();
  const mine = run;
  try {
    const list = await busy($('do-dec'), 'Decrypting…', () => decrypt($('ct').value, $('dpw').value));
    if (mine !== run) return;
    $('dec-out').replaceChildren(...list.map(({ label, text }) => {
      const btn = el('button', { className: 'text', textContent: 'Copy' });
      btn.onclick = () => copy(btn, text);
      return el('div', { className: 'found' },
        el('div', { className: 'row' }, el('span', { className: 'label', textContent: label || 'Decrypted text' }), btn),
        el('output', { textContent: text }));
    }));
    $('dec-empty').hidden = true;
    if (innerWidth < 800) $('dec-out').scrollIntoView();
  } catch (e) { if (mine === run) fail('dec-err', e); }
};

function mode(encrypting) {
  $('enc').hidden = !encrypting;
  $('dec').hidden = encrypting;
  $('m-enc').setAttribute('aria-pressed', encrypting);
  $('m-dec').setAttribute('aria-pressed', !encrypting);
}

function clearAll() {
  document.querySelectorAll('input,textarea').forEach((f) => { f.value = ''; });
  $('entries').replaceChildren();
  addEntry();
  resetEnc(); resetDec();
  $('ct-info').hidden = true;
  document.querySelectorAll('[data-show]').forEach((b) => show(b, false));
}

function show(button, on) {
  button.dataset.show.split(' ').forEach((id) => { $(id).type = on ? 'text' : 'password'; });
  button.textContent = on ? 'Hide' : 'Show';
  button.setAttribute('aria-pressed', on);
}

$('m-enc').onclick = () => mode(true);
$('m-dec').onclick = () => mode(false);
$('add').onclick = () => { const e = addEntry(); resetEnc(); e.querySelector('.name').focus(); };
$('copy-enc').onclick = () => copy($('copy-enc'), $('enc-out').textContent);
$('save-enc').onclick = () => {
  const url = URL.createObjectURL(new Blob([$('enc-out').textContent], { type: 'text/plain' }));
  el('a', { href: url, download: 'encrypted.txt' }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60000); // some phones read the file late
};
$('clear').onclick = clearAll;
document.querySelectorAll('[data-show]').forEach((b) => { b.onclick = () => show(b, b.textContent === 'Show'); });
$('enc').addEventListener('input', resetEnc);
$('dec').addEventListener('input', resetDec);
$('ct').addEventListener('input', () => {
  const i = inspect($('ct').value);
  $('ct-info').hidden = !i;
  if (i) $('ct-info').textContent = `Locked with ${i.kem ? KEMS[i.kem].name + ', ' : ''}${CIPHERS[i.cipher].name} and ${HARDENING[i.hardening].name}.`;
});
for (const [field, button] of [['pw', 'do-enc'], ['pw2', 'do-enc'], ['dpw', 'do-dec']])
  $(field).addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.isComposing) $(button).click(); });
// Leaving the page empties it, so the back button can't bring secrets back.
addEventListener('pagehide', clearAll);
clearAll();
