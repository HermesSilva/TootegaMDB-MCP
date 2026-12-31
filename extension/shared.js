/* O arquivo de conexões é um por usuário, e não um por editor: o VS Code, os editores derivados dele e
 * os agentes (Claude Code, Cursor...) veem as mesmas conexões. O caminho é o padrão do executável
 * (plat_default_config_path, em core/src/plat.c). Sem vscode aqui: tests/shared.js roda com node. */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

function sharedDir(env = process.env, platform = process.platform, home = os.homedir()) {
  if (platform === 'win32') return path.win32.join(env.APPDATA || path.win32.join(home, 'AppData', 'Roaming'), 'TootegaMDB');
  return path.posix.join(env.XDG_CONFIG_HOME || path.posix.join(home, '.config'), 'tootega-mdb');
}

function readConnections(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
  const data = JSON.parse(text);
  return Array.isArray(data.connections) ? data.connections.filter((c) => c && typeof c === 'object') : [];
}

const PLACE = ['type', 'host', 'port', 'database', 'service', 'sid', 'user'];
const samePlace = (a, b) => PLACE.every((k) => String(a[k] ?? '').toLowerCase() === String(b[k] ?? '').toLowerCase());
const sameName = (a, b) => String(a.name || '').toLowerCase() === String(b.name || '').toLowerCase();

/** As de cá, e as de lá que faltam. A mesma conexão não entra duas vezes; outra de mesmo nome ganha um número. */
function merged(mine, theirs) {
  const all = mine.slice();
  for (const c of theirs) {
    if (all.some((x) => x.id === c.id || (sameName(x, c) && samePlace(x, c)))) continue;
    let name = c.name;
    for (let n = 2; all.some((x) => sameName(x, { name })); n++) name = c.name + ' (' + n + ')';
    all.push(Object.assign({}, c, { name }));
  }
  return all;
}

/** O que gravar quando a tela salva: o que ela tem, e o que outro editor incluiu depois que ela abriu. */
function saved(incoming, shownIds, now) {
  const shown = new Set(shownIds);
  const kept = new Set(incoming.map((c) => c.id));
  return {
    connections: incoming.concat(now.filter((c) => !shown.has(c.id) && !kept.has(c.id))),
    gone: now.filter((c) => shown.has(c.id) && !kept.has(c.id)).map((c) => c.id),
  };
}

module.exports = { sharedDir, readConnections, merged, saved };
