"""Regression test for the browser demo in docs/index.html.

The demo once shipped a JavaScript regex with an invalid character-class
range (``your[_- ]``), which threw a SyntaxError while parsing the whole
script, so the Scan button silently did nothing. This test executes the
demo script in Node with a minimal DOM stub and clicks Scan.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

NODE_HARNESS = r"""
const fs = require('fs');
const html = fs.readFileSync(process.argv[1], 'utf8');
const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
let handler;
const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
const fakeAwsTemp = 'ASIA' + 'IOSFODNN7EXAMPLE';
const els = {
  code: {value: 'AWS_KEY = "' + fakeAws + '"\n' +
                'api_key = os.environ["API_KEY"]\n' +
                'password = "your_password_here"'},
  scan: {addEventListener: (event, fn) => { handler = fn; }},
  out: {innerHTML: ''},
};
global.document = {getElementById: (id) => els[id]};
eval(script);
if (typeof handler !== 'function') throw new Error('no click handler');
handler();
if (!els.out.innerHTML.includes('AWS access key ID')) {
  throw new Error('missing AWS finding: ' + els.out.innerHTML);
}
if (!els.out.innerHTML.includes('Stripe secret key')) {
  throw new Error('missing Stripe finding: ' + els.out.innerHTML);
}
els.code.value = 'password = "your_password_here"';
handler();
if (!els.out.innerHTML.includes('Clean')) {
  throw new Error('clean case failed: ' + els.out.innerHTML);
}
els.code.value = 'a = "' + fakeAws + '" b = "' + fakeAwsTemp + '"';
handler();
const awsCount = (els.out.innerHTML.match(/AWS access key ID/g) || []).length;
if (awsCount !== 2) {
  throw new Error('expected two AWS findings on one line: ' + els.out.innerHTML);
}
els.code.value = 'password = "<svg onload=alert(1)>"';
handler();
if (els.out.innerHTML.includes('<svg')) {
  throw new Error('demo output is not HTML-escaped: ' + els.out.innerHTML);
}
els.code.value = 'my_api_key = "a8F3kL9mQ2xZ7pR4"\ndb_password: "Sup3rSecret99x"';
handler();
if (!els.out.innerHTML.includes('Hard-coded secret assignment')) {
  throw new Error('prefixed key missed in demo: ' + els.out.innerHTML);
}
els.code.value = 'password = "testing12345"';
handler();
if (!els.out.innerHTML.includes('Hard-coded secret assignment')) {
  throw new Error('real value suppressed as placeholder in demo: ' + els.out.innerHTML);
}
els.code.value = 'password = "test_password_1"';
handler();
if (!els.out.innerHTML.includes('Clean')) {
  throw new Error('placeholder not ignored in demo: ' + els.out.innerHTML);
}
console.log('DEMO OK');
"""


def test_demo_scan_button_produces_output():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the browser demo script")
    result = subprocess.run(
        [node, "-e", NODE_HARNESS, str(ROOT / "docs" / "index.html")],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DEMO OK" in result.stdout


def test_demo_has_no_invalid_regex_range():
    html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "your[_- ]" not in html
    assert "your[-_ ]" in html
