/* pstack / jstack / folded parser test.  tools/node/bin/node tools/test_pstack.js
 * All fixtures are synthetic and inlined — no capture/test data lives in this repo. */
const path = require('path');
const P = require(path.join(__dirname, '..', 'js', 'pstack.js'));

let ok = true;
function check(name, cond, extra) {
  console.log(`  ${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? ' — ' + extra : ''}`);
  if (!cond) ok = false;
}

// synthetic two-thread pstack/gdb output (invented function names)
const sampleTxt = [
  'Thread 1 (Thread 0x7f8c1a2b3400 (LWP 4242)):',
  '#0  0x00007f8c1b0e2e93 in malloc () from /opt/splunk/opt/jemalloc/lib/libjemalloc.so.2',
  '#1  0x0000558a687288de in Acme::Compressor::compress() () from /opt/splunk/bin/splunkd',
  '#2  0x0000558a6442d9a8 in Acme::CompressThread::main() () from /opt/splunk/bin/splunkd',
  '',
  'Thread 2 (Thread 0x7f8c1a4b6400 (LWP 4243)):',
  '#0  0x00007f8c1b0e2e93 in __futex_abstimed_wait_common () from /lib64/libc.so.6',
  '#1  0x0000558a686312b5 in Acme::Worker::run() () from /opt/splunk/bin/splunkd',
].join('\n');
const sample = P.parse(sampleTxt);
console.log('synthetic pstack:', sample.format, 'samples', sample.total, 'unique', sample.stacks.length);
check('pstack format', sample.format === 'pstack');
check('two threads', sample.total === 2);

const folded = P.parse('main;worker;recv 5\nmain;poll 3\nmain;worker;recv 2');
check('folded format', folded.format === 'folded', JSON.stringify(folded.stacks));
check('folded aggregates', folded.total === 10 && folded.stacks[0].value === 7);

const java = P.parse('"main" #1 prio=5\n   at java.lang.Object.wait(Native Method)\n   at com.splunk.Foo.bar(Foo.java:10)');
check('java format', java.format === 'java');
check('java frames', java.stacks[0].frames.length === 3);

// Splunk stack-collector format (PID / TID / module map) — synthetic
const splunkTxt = [
  'PID 4242 - process module memory map',
  '0x0000558a6209b000-0x0000558a6aa9e000 splunkd',
  '  [ff8f]',
  '  /opt/splunk/bin/splunkd',
  'PID 4242 - process',
  'TID 4242:',
  '#0  0x00007f5de272b4f9 syscall',
  '#1  0x0000558a686312b5 _ZN9EventLoop3runEv',
  'TID 4300:',
  '#0  0x00007f5de26a30fe __futex_abstimed_wait_common',
  '#1  0x0000558a64c057ec _ZN11StreamGroup3runEm',
].join('\n');
const splunk = P.parse(splunkTxt);
console.log('splunk:', splunk.format, 'modules', splunk.modules.length, 'stacks', splunk.stacks.length, 'total', splunk.total);
check('splunk format', splunk.format === 'splunk');
check('splunk splits per TID', splunk.stacks.length === 2 && splunk.total === 2);
check('splunk module map', splunk.modules.length === 1 && splunk.modules[0].path === '/opt/splunk/bin/splunkd');

// symbolisation hook
const sym = P.parse(splunkTxt, {
  symbolize: (addr, mod) => (mod.name === 'splunkd' ? 'DEMANGLED' : null),
});
check('splunk symbolize hook', sym.stacks.some(s => s.frames.includes('DEMANGLED')));

process.exit(ok ? 0 : 1);
