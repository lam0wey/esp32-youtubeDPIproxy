const assert = require('assert');

// Воспроизведение PAC-скрипта из main.cpp
var DOMS=[
"youtube.com","googlevideo.com","ytimg.com","ggpht.com","gvt1.com",
"youtu.be","youtubei.googleapis.com","youtube.googleapis.com",
"jnn-pa.googleapis.com","googleusercontent.com","youtube-nocookie.com","widevine.com",
"gstatic.com",
"discord.com","discordapp.com","discordapp.net","discord.gg","discord.media","discordapp.io",
"instagram.com","cdninstagram.com","fbcdn.net","facebook.com",
"telegram.org","web.telegram.org","t.me","telegram.me","telesco.pe"
];

function dnsDomainIs(h, d) {
    if (d.charAt(0) === '.') {
        return h.endsWith(d);
    }
    return h === d || h.endsWith('.' + d);
}

function shExpMatch(str, pat) {
    var regex = new RegExp('^' + pat.replace(/\./g, '\\.').replace(/\*/g, '.*') + '$');
    return regex.test(str);
}

function isPlainHostName(h) {
    return h.indexOf('.') === -1;
}

function FindProxyForURL(url, host) {
  var h = host.toLowerCase();
  if (isPlainHostName(h) || shExpMatch(h, '192.168.*') || shExpMatch(h, '127.*') || shExpMatch(h, '*.ru') || shExpMatch(h, '*.local')) return 'DIRECT';
  for (var i = 0; i < DOMS.length; i++) {
    var d = DOMS[i];
    if (h === d || dnsDomainIs(h, '.' + d) || shExpMatch(h, '*.' + d) || (h.length > d.length && h.substring(h.length - d.length - 1) === '.' + d)) {
      return 'PROXY 192.168.31.203:8080';
    }
  }
  return 'DIRECT';
}

// Тесты
console.log('Testing PAC Rules...');

// 1. Превью YouTube
assert.strictEqual(FindProxyForURL('https://i.ytimg.com/vi/123/default.jpg', 'i.ytimg.com'), 'PROXY 192.168.31.203:8080');
assert.strictEqual(FindProxyForURL('https://yt3.ggpht.com/avatar', 'yt3.ggpht.com'), 'PROXY 192.168.31.203:8080');
assert.strictEqual(FindProxyForURL('https://fonts.gstatic.com/font', 'fonts.gstatic.com'), 'PROXY 192.168.31.203:8080');

// 2. Видео и API
assert.strictEqual(FindProxyForURL('https://rr1---sn-xxx.googlevideo.com/videoplayback', 'rr1---sn-xxx.googlevideo.com'), 'PROXY 192.168.31.203:8080');
assert.strictEqual(FindProxyForURL('https://youtubei.googleapis.com/youtubei/v1/browse', 'youtubei.googleapis.com'), 'PROXY 192.168.31.203:8080');

// 3. Прямой доступ для российских сайтов
assert.strictEqual(FindProxyForURL('https://yandex.ru/', 'yandex.ru'), 'DIRECT');
assert.strictEqual(FindProxyForURL('https://vk.ru/', 'vk.ru'), 'DIRECT');
assert.strictEqual(FindProxyForURL('https://192.168.31.1/', '192.168.31.1'), 'DIRECT');

console.log('ALL PAC TESTS PASSED!');
