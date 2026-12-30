// 启动两个本地网关并由 Chromium 统计真实的解码输出。
const {chromium} = require('playwright-core');
const {spawn} = require('node:child_process');
const path = require('node:path');
const build = path.resolve(process.argv[2] || 'build');
const children = [];

async function start(target) {
  const child = spawn(path.join(build, target), ['0'], {stdio: ['ignore', 'pipe', 'pipe']});
  children.push(child);
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('网关启动超时')), 15000);
    const ready = (chunk) => {
      const match = chunk.toString().match(/http:\/\/127\.0\.0\.1:[0-9]+\//);
      if (match) {
        clearTimeout(timeout);
        resolve(match[0]);
      }
    };
    child.stderr.on('data', ready);
    child.stdout.on('data', ready);
    child.on('error', reject);
  });
}

async function check(browser, url, mode) {
  const page = await browser.newPage();
  page.on('pageerror', e => console.error(e.message));
  await page.addInitScript(() => {
    window.observed = 0;
    const RTC = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends RTC {
      constructor(...args) {
        super(...args);
        window.peer = this;
      }
    };
    const startBuffer = AudioBufferSourceNode.prototype.start;
    AudioBufferSourceNode.prototype.start = function(...args) {
      if (this.buffer.getChannelData(0).some(v => Math.abs(v) > .005)) window.observed++;
      return startBuffer.apply(this, args);
    };
  });
  await page.goto(url);
  if (mode !== 'p2p') await page.selectOption('#modeSelect', mode);
  await page.click('button');
  try {
    await page.waitForFunction(async () => {
      if (!window.peer) return window.observed >= 3;
      const stats = await window.peer.getStats();
      for (const row of stats.values()) {
        if (row.type === 'inbound-rtp' && row.kind === 'audio' &&
            row.packetsReceived >= 10 && row.totalAudioEnergy > 0) return true;
      }
      return false;
    }, null, {timeout: 12000});
    console.log(mode, '音频通过');
  } catch (error) {
    console.error(mode, (await page.innerText('#logBox')).slice(-600));
    process.exitCode = 1;
  } finally {
    await page.close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROME_BIN});
  try {
    const p2p = await start('rtc_example_browser_p2p');
    const moq = await start('rtc_example_browser_moq');
    await Promise.all([check(browser, p2p, 'p2p'), check(browser, moq, 'ws'), check(browser, moq, 'wt')]);
  } finally {
    await browser.close();
    for (const child of children) child.kill();
  }
})().catch(error => {console.error(error); process.exitCode = 1;});
