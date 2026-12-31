/* O arquivo de conexões de todos os editores. Uso: node tests/shared.js */
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const S = require('../extension/shared.js');

assert.strictEqual(S.sharedDir({ APPDATA: 'C:\\Users\\José\\AppData\\Roaming' }, 'win32', 'C:\\Users\\José'), 'C:\\Users\\José\\AppData\\Roaming\\TootegaMDB');
assert.strictEqual(S.sharedDir({}, 'linux', '/home/ana'), '/home/ana/.config/tootega-mdb');
assert.strictEqual(S.sharedDir({ XDG_CONFIG_HOME: '/cfg' }, 'linux', '/home/ana'), '/cfg/tootega-mdb');

const c = (id, name, host = 'h', user = 'u') => ({ id, name, type: 'postgres', host, port: 5432, user });
// a mesma, por id ou por nome e lugar, entra uma vez; outra de mesmo nome ganha um número
const all = S.merged([c('1', 'Dev'), c('2', 'Prod')], [c('1', 'Outra'), c('9', 'dev'), c('8', 'PROD', 'outro'), c('7', 'Nova')]);
assert.deepStrictEqual(all.map((x) => [x.id, x.name]), [['1', 'Dev'], ['2', 'Prod'], ['8', 'PROD (2)'], ['7', 'Nova']]);

// a tela removeu a 1; a 3 entrou por outro editor depois que ela abriu
const r = S.saved([c('2', 'Prod'), c('4', 'Daqui')], ['1', '2'], [c('1', 'Dev'), c('2', 'Prod'), c('3', 'De lá')]);
assert.deepStrictEqual([r.connections.map((x) => x.id), r.gone], [['2', '4', '3'], ['1']]);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tmdb-'));
const file = path.join(dir, 'connections.json');
assert.deepStrictEqual(S.readConnections(file), []);
fs.writeFileSync(file, '{"connections":[{"id":"1"},null]}');
assert.deepStrictEqual(S.readConnections(file), [{ id: '1' }]);
// um arquivo estragado não é tomado por vazio: seria gravado por cima
fs.writeFileSync(file, '{"connections":');
assert.throws(() => S.readConnections(file));
fs.rmSync(dir, { recursive: true });
console.log('shared: ok');
