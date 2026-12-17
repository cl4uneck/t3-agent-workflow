// Shared by snapshot, envelope, pinned triage and real CLI checks.
export const audit14Cases = [
  ...['{"msg":"see []","password":"audit234567"}', '{"msg":\n [1],"password":"audit234567"}']
    .map(s => JSON.stringify(JSON.stringify(s)).slice(0, -1) + '\n{"ok":1}'),
  '12" screen TOKEN=one PASSWORD="hello audit234567" id=23',
  '12" screen \\n TOKEN=one PASSWORD="hello audit234567" id=23',
  '12" screen "PASSWORD\\u003daudit234567"',
  '12" screen ' + JSON.stringify('-----BEGIN PRIVATE KEY-----\naudit234567') + '\n{"ok":1}',
  "PASSWORD=[\n\\'audit234567\\']",
  'PASSWORD=foo[1]{\\"p\\":\n\\\\t\\"audit234567\\"}',
  'echo "PASSWORD=foo\\ audit234567" {"ok":1}',
];

export const cycle16Cases = [
  '12" \\u0020\nTOKEN=a PASSWORD="audit234567"',
  '12" [x]\nTOKEN=a PASSWORD="audit234567"',
  '12" [x] \tTOKEN=a PASSWORD="audit234567"',
  '12" screen [HD]\nTOKEN=one PASSWORD="hello audit234567" id=23',
  '12" screen []\nTOKEN=one PASSWORD\\u003d"hello audit234567" id=23',
  '12" screen \\n TOKEN=one PASSWORD\\u003d"hello audit234567" id=23',
  '12" screen \\u0020 TOKEN=one PASSWORD\\u003d"hello audit234567" id=23',
  '12" screen \\u0020 PASSWORD=foo"hello audit234567" id=23',
  '12" screen TOKEN=a PASSWORD=foo"hello audit234567" id=23',
  '12" screen PASSWORD\\u003d"audit234567"',
  '12" screen "PASSWORD\\u003daudit234567" id=23',
  '12" screen "-----BEGIN PRIVATE KEY-----audit234567"\n{"ok":1}',
  '12" screen "-----BEGIN PRIVATE KEY-----"\n{"ok":1}',
  '12" screen "-----BEGIN PRIVATE KEY-----\\nfirst"\n{"ok":1}',
  '12" screen "-----BEGIN PRIVATE KEY-----\\\\nfirst"\n{"ok":1}',
  'echo "PASSWORD=foo\\ audit234567[1]" {"ok":1}',
  'echo "PASSWORD=foo\\ audit234567\\\\end" {"ok":1}',
  'echo "PASSWORD=foo\\ audit234567\\u0021" {"ok":1}',
  '12" screen TOKEN=one PASSWORD=\\"hello audit234567\\" id=23',
  '12" screen \\nTOKEN=one PASSWORD="hello audit234567" id=23',
];

export const cycle16Prefixes = [
  '12" screen []\n', '12" screen \\n ', '12" screen \\u0020 ', '12" screen \\t ',
  '12" screen \\ ', '12" screen \\u0020\n', '12" screen \\n\n', '12" screen \\n [] ',
  '12" screen \\n abc ', '12" screen \\x ', '12" screen [2] \\ ', '12" screen \\u0020 \\ ',
  '12" screen \n', 'log "see ', '12" screen \\n \t',
];

export const cycle16Values = [
  'PASSWORD="hello audit234567" id=23',
  'PASSWORD=foo"hello audit234567" id=23',
  'PASSWORD\\u003d"hello audit234567" id=23',
];

export const cycle16MatrixCases = cycle16Prefixes.flatMap(prefix =>
  cycle16Values.flatMap(value => ['', 'TOKEN=one '].map(mid => prefix + mid + value)),
);

const mask = '[REDACTED:env_assignment]';
export const cycle17Cases: [string, string][] = [
  // F1. Preserve the complete unquoted prefix up to the next quoted part.
  ['12" \\nPASSWORD= foo"hello audit234567" id=23', '12" \\n' + mask + ' id=23'],
  ['12" screen PASSWORD\\u003d foo"hello audit234567" id=23', '12" screen ' + mask + ' id=23'],
  ['12" [x]\nPASSWORD=foo\\ bar"hello audit234567" id=23', '12" [x]\n' + mask + ' id=23'],
  ['12" [x]\nPASSWORD \t: foo\\\tbar"hello audit234567" id=23', '12" [x]\n' + mask + ' id=23'],
  // F2. Containers remain attached to their assignment.
  ['12" [x]\nTOKEN=a PASSWORD=["audit234567"] id=23', '12" [x]\n' + mask + ' ' + mask + ' id=23'],
  ['12" [x]\nPASSWORD=foo{"p":"audit234567"} id=23', '12" [x]\n' + mask + ' id=23'],
  ['12" [x]\nPASSWORD= ["audit234567"] id=23', '12" [x]\n' + mask + ' id=23'],
  // F3. Single and double escapes, including multiple letters.
  ['12" screen \\u0050ASSWORD\\u003d"audit234567" id=23', '12" screen ' + mask + ' id=23'],
  ['\\u0050ASSWORD="audit234567" id=23', mask + ' id=23'],
  ['\\u0050ASSWORD\\u003daudit234567 id=23', mask + ' id=23'],
  ['12" screen \\u0050\\u0041SSWORD\\u003d"audit234567" id=23', '12" screen ' + mask + ' id=23'],
  ['\\u0074oken\\u003a audit234567', mask],
  ['\\\\u0050ASSWORD\\\\u003d"audit234567"', mask],
  // F4. A raw unbounded PEM still consumes the remainder.
  ['12" screen "-----BEGIN PRIVATE KEY-----\naudit234567"\n{"ok":1}', '12" screen "[REDACTED:pem_private_key]"\n{"ok":1}'],
  ['-----BEGIN PRIVATE KEY-----\naudit234567', '[REDACTED:pem_private_key]'],
  // F5. Escaped and shared quote boundaries.
  ['12" screen TOKEN=one PASSWORD=\\"hello audit234567\\" id=23', '12" screen ' + mask + ' ' + mask + ' id=23'],
  ['log "see "PASSWORD\\u003daudit234567" id=23', 'log "see "' + mask + '" id=23'],
  // F6. Shell escapes preserve both enclosing quotes.
  ['echo "PASSWORD=foo\\ audit234567[1]" {"ok":1}', 'echo "' + mask + '" {"ok":1}'],
  ['echo "PASSWORD=foo\\ audit234567\\\\end" {"ok":1}', 'echo "' + mask + '" {"ok":1}'],
  ['echo "PASSWORD=foo\\ audit234567\\u0021" {"ok":1}', 'echo "' + mask + '" {"ok":1}'],
];

export const cycle18Cases: [string, string][] = [];
function addAssignment(prefix: string, assignment: string, suffix = ' id=23') {
  cycle18Cases.push([prefix + assignment + suffix, prefix + mask + suffix]);
}

// A17-01. Both truncated and complete enclosing quotes.
for (const q of ['"', "'"]) {
  const value = 'PASSWORD=foo\\' + q + 'hello audit234567\\' + q;
  addAssignment('log ' + q + 'see ', value);
  addAssignment('log ' + q + 'see ', value, q + ' id=23');
  addAssignment('echo ' + q, value, q + ' {"ok":1}');
  addAssignment('12" screen ', value);
}
// A17-02. Preserve the escape prefix at its original width.
for (const prefix of ['\\', '\\\\']) {
  addAssignment(prefix, 'TOKEN=audit234567');
  for (const key of ['NONE_TOKEN=', 'NEW_PASSWORD=', 'ROOT_SECRET=', 'TOKEN:'])
    addAssignment(prefix, key + 'audit234567', '');
}
for (const [prefix, key] of [['\\t', 'TOKEN'], ['\\r', 'SECRET'], ['\\n', 'PASSWORD']])
  addAssignment(prefix, key + '=audit234567', '');

// A17-03. Encoded horizontal spacing on either side of the operator.
for (const head of [
  '\\u0050ASSWORD\\u0020\\u003d', '\\u0050ASSWORD\\t= ', 'PASSWORD\\u0020=\\u0020',
  'PASSWORD\\u0009=\\u0009', 'PASSWORD\\t\\u003d\\t', '\\\\u0050ASSWORD\\\\u0020\\\\u003d',
]) {
  addAssignment('', head + '"audit234567"');
  addAssignment('12" screen ', head + '"audit234567"');
}
addAssignment('', '\\u0050ASSWORD\\u0020\\u003d\\u0020audit234567');

// A17-04. Encoded quotes within values and containers.
for (const slash of ['\\', '\\\\']) for (const code of ['u0022', 'u0027']) {
  const q = slash + code;
  const value = q + 'hello audit234567' + q;
  addAssignment('', slash + 'u0050ASSWORD' + slash + 'u003d' + value);
  addAssignment('', 'PASSWORD=' + value);
  addAssignment('', 'PASSWORD=foo' + value);
  addAssignment('', 'PASSWORD=' + q + 'hello' + slash + q + ' audit234567' + q);
  addAssignment('', 'PASSWORD=[' + q + '] audit234567' + q + ']');
}

// A17-05 and A17-06. Keep independent fields and shared closing delimiters.
for (const mid of ['', 'TOKEN=one ']) {
  cycle18Cases.push(['12" screen ' + mid + 'PASSWORD\\u003d\\"hello audit234567\\" id=23',
    '12" screen ' + (mid ? mask + ' ' : '') + mask + ' id=23']);
}
for (const op of ['=', '\\u003d', ' \\u003d\t']) for (const mid of ['', 'SECRET=two ']) {
  cycle18Cases.push(['log "see "TOKEN=one ' + mid + 'PASSWORD' + op + 'audit234567" id=23',
    'log "see "' + mask + ' ' + (mid ? mask + ' ' : '') + mask + '" id=23']);
}

// A decoded backslash escapes a space beyond the raw assignment boundary.
cycle18Cases.push(['12" screen TOKEN=one PASSWORD=foo\\u005c audit234567 id=23',
  '12[REDACTED:embedded_json_secret]']);

// A17-07. A raw PEM without a closing boundary must consume the suffix.
const pem18 = '-----BEGIN PRIVATE KEY-----\naudit234567';
for (const suffix of [' id=23', '\n{"ok":1}', '\t{"ok":1}'])
  cycle18Cases.push(['12" screen "' + pem18 + '"' + suffix, '12" screen "[REDACTED:pem_private_key]"' + suffix]);
cycle18Cases.push([pem18 + '\nid=23', '[REDACTED:pem_private_key]']);

export const cycle19Cases: [string, string][] = [];
const id19 = ' id=23';
// A18-01 and A18-06. A shared delimiter can also open a continuation.
for (const q of ['"', "'"]) {
  const prefix = 'log ' + q + 'see ' + q;
  const redacted = prefix + mask + ' ' + mask;
  for (const op of ['=', '\\u003d']) {
    const start = prefix + 'TOKEN=one PASSWORD' + op;
    cycle19Cases.push([start + 'audit234567' + q + id19, redacted + q + id19],
      [start + 'foo' + q + ' audit234567' + q + 'bar' + id19, redacted + id19]);
  }
}
cycle19Cases.push(['echo "PASSWORD=audit234567" "hello"', 'echo "' + mask + '" "hello"']);
// A18-02, A18-03, A18-08. Keep separators at their exact source width.
for (const escape of ['\\u', '\\U', '\\\\u', '\\\\U']) {
  const q = escape + '0022', bs = escape + '005c', space = escape + '0020';
  for (const value of [q + 'a' + bs + q + ' audit234567' + q, 'foo' + bs + ' audit234567'])
    cycle19Cases.push(['PASSWORD=' + value + id19, mask + id19]);
  cycle19Cases.push([escape + '0050ASSWORD=audit234567' + id19, mask + id19],
    ['PASSWORD' + escape + '003Daudit234567' + id19, mask + id19],
    [q + 'TOKEN=audit234567' + q + id19, q + mask + q + id19],
    ['PASSWORD=' + q + 'hello audit234567' + q + space + 'id=23', mask + space + 'id=23']);
}
// A18-04. Literal key initials and actual escaped separators.
for (const slash of ['\\', '\\\\']) {
  for (const key of ['token', 'new_password', 'root_secret'])
    cycle19Cases.push([slash + key + '=audit234567' + id19, slash + mask + id19]);
}
cycle19Cases.push(['{"k":"\\\\token=audit234567"}', '{"k":"\\\\' + mask + '"}'],
  ['\\tTOKEN=audit234567', '\\t' + mask], ['\\nPASSWORD=audit234567', '\\n' + mask]);
// A18-05. Only the JSON value is replaced.
for (const [open, q, colon, close] of [
  ['{', '\\u0022', ':', '}'], ['{', '"', '\\u003a', '}'],
  ['{', '\\u0022', '\\u003a', '}'], ['\\u007b', '\\u0022', '\\u003a', '\\u007d'],
]) {
  const key = open + q + 'password' + q + colon;
  for (const value of [q + 'audit234567' + q, '[' + q + 'audit234567' + q + ']'])
    cycle19Cases.push([key + value + close, key + '"[REDACTED:json_secret]"' + close]);
}
// A18-07. Quoted PEM boundaries before punctuation and quoted metadata.
for (const suffix of [', id=23', ' "meta"', '; id=23', ') id=23', '] id=23', '} id=23'])
  cycle19Cases.push(['12" screen "' + pem18 + '"' + suffix, '12" screen "[REDACTED:pem_private_key]"' + suffix]);

export const cycle20Cases: [string, string][] = [];
function assignment20(prefix: string, body: string, suffix = ' id=23') {
  cycle20Cases.push([prefix + body + suffix, prefix + mask + suffix]);
}
// A19-01, A19-02. Escaped data inside raw values must survive decoding as data.
for (const op of ['=', '\\u003d']) {
  assignment20('', 'PASSWORD' + op + '\\u000a\\u000aaudit234567');
  assignment20('', 'PASSWORD' + op + '"audit234567\\u005c"');
  for (const hex of ['00a0', '000a', '000d', '000b', '000c', '0085', '2028', '2029'])
    assignment20('', 'PASSWORD' + op + '\\u' + hex + 'audit234567');
  for (const value of ['"a\\u0022 audit234567"', "'a\\u0027 audit234567'", '"a\\u000aaudit234567"', '"a\\u000daudit234567"'])
    assignment20('', 'PASSWORD' + op + value);
}
// A19-03. Mix encoded structure with raw JSON strings in either position.
function json20(head: string, value: string, tail = '}') {
  cycle20Cases.push([head + value + tail, head + '"[REDACTED:json_secret]"' + tail]);
}
for (const escape of ['\\u0009', '\\u000a']) {
  json20('"password' + escape + '":', '"audit234567"', '');
  json20('{\\u0022password' + escape + '\\u0022\\u003a', '\\u0022audit234567\\u0022');
}
for (const escape of ['\\u0022', '\\u000a', '\\u000d'])
  json20('{"password"\\u003a', '"a' + escape + 'audit234567"');
json20('{\\u0022password\\u0022:', '\\u0022a\\u005c\\u0022audit234567\\u0022');
for (const [quote, q] of [['"', '\\u0022'], ["'", '\\u0027']]) {
  // A19-04, A19-05. Unrelated inch marks and shared delimiters.
  for (const sep of [' ', '\n'])
    assignment20('12' + q + ' screen' + sep, 'PASSWORD=' + q + 'a\\' + q + ' audit234567' + q);
  assignment20('log ' + quote + 'see ' + quote, 'PASSWORD=foo' + quote + ' audit234567 ' + quote + 'bar');
  // A19-08. Preserve the exact width of the closing delimiter and separator.
  for (const sep of ['\\t', '\\n', '\\r', '\\\\t', '\\\\n', '\\\\r'])
    assignment20(q, 'TOKEN=audit234567', q + sep + 'id=23');
}
// A19-07. A separator may precede a lowercase compound identifier.
for (const [prefix, key] of [['\\t', 'app_token'], ['\\n', 'my_password'], ['\\r', 'api_key'], ['\\', 'token'], ['\\\\', 'token']])
  assignment20(prefix, key + '=audit234567');
cycle20Cases.push(['{"k":"\\\\token=audit234567"}', '{"k":"\\\\' + mask + '"}'],
  ['echo "PASSWORD=audit234567" "hello"', 'echo "' + mask + '" "hello"'],
  ['log "see "TOKEN=one PASSWORD\\u003daudit234567" id=23', 'log "see "' + mask + ' ' + mask + '" id=23']);

export const cycle21Cases: [string, string][] = [];
const q21 = '\\u0022';
const j21 = '"[REDACTED:json_secret]"';
function env21(value: string, suffix = ' id=23', prefix = '') {
  cycle21Cases.push([prefix + 'PASSWORD=' + value + suffix, prefix + mask + suffix]);
}

// A20-A01. The key and value each establish their own delimiter width.
const key21 = q21 + 'password\\' + q21 + q21;
const value21 = q21 + 'a\\' + q21 + 'audit234567' + q21;
for (const [head, value, tail] of [
  [key21 + ':', '"audit234567"', ''],
  ['"password":', value21, ''],
  [key21 + '\\u003a', value21, ''],
  ['12\\u0022 screen "password":', value21, ''],
  ['{"password":', q21 + 'a\\\\u005c\\\\u0022audit234567' + q21, '}'],
  ['{"password":', q21 + 'a\\u005c\\u0022audit234567' + q21, '}'],
]) cycle21Cases.push([head + value + tail, head + j21 + tail]);

const double21 = '\\' + q21;
const escaped21 = double21 + 'a\\\\' + double21 + 'audit234567' + double21;
cycle21Cases.push(['"password":' + escaped21, '"password":' + j21]);
env21('[' + escaped21.replace('audit', '] audit') + ']');

// A20-A02. A bracket inside a string cannot end the surrounding value.
for (const [q, raw] of [[q21, '"'], ['\\u0027', "'"]]) {
  for (const [open, close] of [['[', ']'], ['{' + q + 'k' + q + ':', '}'], ['(', ')']]) {
    const body = open + q + 'a\\' + q + close + ' audit234567' + q + close;
    env21(body);
    env21(body, ' id=23', '12' + q + ' screen ');
    env21(open + raw + 'a' + q + close + ' audit234567' + raw + close);
  }
}

// A20-A03. Independent tokens, attached continuations and partial overlap.
for (const q of ['"', "'"]) {
  const prefix = 'log ' + q + 'see ' + q;
  env21('audit234567', q + ' ' + q + 'hello' + q + ' id=23', prefix);
  cycle21Cases.push([prefix + 'PASSWORD=foo' + q + ' ' + q + 'TOKEN= audit234567' + q + ' id=23',
    prefix + mask + q + ' ' + q + mask + q + ' id=23']);
  env21('foo' + q + ' audit234567 ' + q + 'bar', ' id=23', prefix);
  cycle21Cases.push([prefix + 'TOKEN=one PASSWORD=foo' + q + ' audit234567' + q + 'bar id=23',
    prefix + mask + ' ' + mask + ' id=23']);
}
cycle21Cases.push(['PASSWORD=foo/TOKEN= audit234567 id=23', '[REDACTED:overlap] id=23']);

// A20-A04. JSON Unicode escapes and actual JS whitespace.
for (const hex of ['00a0', '000a', '000d', '000b', '000c', '0085', '2028', '2029']) {
  env21('\\u' + hex + 'audit234567', ' id=23"}', '{"k":"');
  if (hex !== '000a' && hex !== '000d') env21(String.fromCharCode(parseInt(hex, 16)) + 'audit234567');
}
for (const hex of ['000a', '000d', '0022'])
  env21('\\"a\\u' + hex + (hex === '0022' ? ' ' : '') + 'audit234567\\"', ' id=23"}', '{"k":"');
env21('\\u00a0 audit234567', ' id=23"}]}', '{"a":[{"k":"');

// A20-A05. Mixed leading whitespace.
for (const gap of ['\\u00a0 ', '\\u00a0\t', '\\u00a0\\t', '\\u000a ', ' \\u00a0 ', '\\u0020\\u00a0 '])
  env21(gap + 'audit234567');
env21('\\u00a0 "audit234567"');
env21('\\u00a0 audit234567', ' id=23"}', '{"k":"');
cycle21Cases.push(['PASSWORD\\u003d\\u00a0 audit234567 id=23', mask + ' id=23']);

// A20-A06. The exact source spelling of metadata must survive.
for (const sep of ['\\u0020', '\\u0009', '\\u000a']) env21('audit234567', sep + 'id=23');
for (const q of [q21, '\\u0027']) {
  for (const sep of ['\\t', '\t', '\\u0020']) {
    const suffix = q + sep + 'id=23';
    cycle21Cases.push([q + 'TOKEN=one PASSWORD=audit234567' + suffix, q + mask + ' ' + mask + suffix]);
  }
}

// The oracle is built from public prefixes and suffixes alone. Transporting
// either side through a JSON string must commute with masking.
export const cycle22Cases: [string, string][] = [];
for (const [input, expected] of cycle21Cases)
  cycle22Cases.push([JSON.stringify(input), JSON.stringify(expected)]);
function transport(input: string, expected: string) {
  for (const wrap of [
    (s: string) => s,
    (s: string) => JSON.stringify({ k: s, ok: 1 }),
    (s: string) => JSON.stringify([JSON.stringify({ k: s }), 'ok']),
  ]) cycle22Cases.push([wrap(input), wrap(expected)]);
}
function assignment22(prefix: string, value: string, tail = ' id=23', safeTail = tail) {
  transport(prefix + 'PASSWORD=' + value + tail, prefix + mask + safeTail);
}

// JSON source escapes are intentionally written directly into the leaf.
// JSON.stringify of the same source adds another backslash layer.
const leaf22 = (s: string) => '{"k":"' + s + '"}';
for (const q of ['\\u0022', '\\u0027']) {
  const quoted = q + 'a\\' + q + ' audit234567' + q;
  for (const [open, close] of [['', ''], ['(', ')'], ['[{k:(', ')}]']]) {
    assignment22('', open + quoted + close);
    transport(leaf22('PASSWORD=' + open + quoted + close + ' id=23'), leaf22(mask + ' id=23'));
  }
}
for (const key of [q21 + 'password' + q21, key21]) {
  const head = key + ':';
  const value = q21 + 'a\\' + q21 + ' audit234567' + q21;
  transport(head + value, head + j21);
  for (const v of [value, q21 + 'audit234567' + q21]) {
    transport(leaf22(head + v), JSON.stringify({ k: JSON.parse(leaf22(head)).k + j21 }));
  }
}
for (const gap of ['\\n', '\\r', '\\r\\n', '\\u00a0\\n ', '\\t\\r\\u0020']) {
  for (const value of [gap + 'audit234567', '\\"a' + gap + 'audit234567\\"', '(a' + gap + 'audit234567)'])
    transport(leaf22('PASSWORD=' + value + ' id=23'), leaf22(mask + ' id=23'));
}
for (const q of ['"', "'", '\\u0022', '\\u0027', '\\"', "\\'"]) {
  const other = q.length === 1 ? (q === '"' ? q21 : '\\u0027') : (q === q21 ? '"' : "'");
  for (const before of ['', other + ' ']) {
    const prefix = before + 'log ' + q + 'see ' + q;
    assignment22(prefix, 'foo' + q + ' audit234567 ' + q + 'bar');
    for (const gap of ['\\t', '\\n', '\\r', '\\\\t', '\\\\n', '\\\\r', ' \\t ', '\\u0009']) {
      const sep = q + gap + q;
      assignment22(prefix, 'foo', sep + 'hello' + q + ' id=23');
      assignment22(prefix, 'foo', sep + 'TOKEN= audit234567' + q + ' id=23', sep + mask + q + ' id=23');
    }
  }
  assignment22('', '(' + q + 'a' + q + ' ' + q + 'audit234567' + q + ')');
  assignment22('', '({k:[' + q + 'a)]}' + q + ',(b audit234567)]})');
}
for (const open of ['(', '\\u0028']) {
  const close = open === '(' ? ')' : '\\u0029';
  assignment22('', open + 'a audit234567' + close);
  assignment22('', open + 'a [b {k:(x audit234567)}]' + close);
  assignment22('', open + 'a TOKEN=secret' + close);
}
transport('PASSWORD=(a)/TOKEN= audit234567 id=23', '[REDACTED:overlap] id=23');
transport('"password":' + escaped21, '"password":' + j21);
assignment22('', '[' + escaped21.replace('audit', '] audit') + ']');

for (const n of [1, 2, 3, 4]) {
  for (const tail of ['', ' id=23', ' "hello"']) {
    transport(JSON.stringify('PASSWORD=foo' + '\\'.repeat(n)) + tail, JSON.stringify(mask) + tail);
    for (const q of ["'", '"']) {
      const delimiter = '\\'.repeat(n % 2) + q;
      const pairs = '\\'.repeat(2 * (1 + n % 2) * Math.ceil(n / 2));
      assignment22(delimiter, 'foo' + pairs, delimiter + tail);
    }
  }
}
for (const newline of ['\n', '\r', '\r\n']) {
  for (const last of ['xyz', '']) {
    const input = 'PASSWORD="a' + newline + 'audit234567" TOKEN=' + last;
    const expected = mask + ' ' + (last ? mask : 'TOKEN=');
    for (const tail of ['', ' id=23', ' "hello"'])
      transport(JSON.stringify(input) + tail, JSON.stringify(expected) + tail);
    transport(JSON.stringify({ k: input }), JSON.stringify({ k: expected }));
    transport(JSON.stringify([input]), JSON.stringify([expected]));
  }
  for (const record of ['{"ok":1}', '[1,2]', '"hello"']) {
    for (const value of ['(', '(a,', '(a:']) cycle22Cases.push(['PASSWORD=' + value + newline + record, mask + newline + record]);
  }
}
assignment22('log \'see "', 'foo" audit234567 "bar', "' id=23");
assignment22('log "see "', 'foo" audit234567 "[x]');
for (const head of ['log "see "', 'log \'see "']) {
  assignment22(head, 'foo', '" status="ok" id=23');
  assignment22(head, 'foo', '" id=23 "hello"');
}
assignment22('', '(a\\) audit234567)');
assignment22('', '(a\\( audit234567)');
assignment22('', '(a\\\\)');

// A quote can close prose and begin an assignment group. All assignments
// in the group share its outer delimiter, including after attached values.
function group22(input: string, expected: string) {
  transport(input, expected);
  transport(JSON.stringify(input), JSON.stringify(expected));
}
for (const [outer, inner] of [["'", '"'], ['"', "'"]]) {
  const head = 'log ' + outer + 'see ' + inner;
  for (const [fields, safe] of [['', ''], ['TOKEN=one ', mask + ' '],
    ['TOKEN=one SECRET=two ', mask + ' ' + mask + ' ']]) {
    for (const value of ['foo', 'foo[1]', 'foo{}(a)']) {
      const tail = outer + ' id=23';
      group22(head + fields + 'PASSWORD=' + value + inner + ' audit234567 ' + inner + 'bar' + tail,
        head + safe + mask + tail);
      const metadata = inner + ' status="ok" id=23';
      group22(head + fields + 'PASSWORD=' + value + metadata, head + safe + mask + metadata);
    }
  }
  const prefix = 'log ' + outer + 'see ';
  group22(prefix + 'PASSWORD=' + outer + ' audit234567' + outer + ' id=23', prefix + mask + ' id=23');
  const shared = prefix + outer;
  group22(shared + 'PASSWORD=foo' + outer + ' https://example.org audit234567 ' + outer + 'bar id=23',
    shared + mask + ' id=23');
  for (const pairs of ['\\\\', '\\\\\\\\']) {
    const path = 'echo ' + outer + 'path' + pairs + outer + ' ';
    group22(path + 'PASSWORD=foo' + pairs + outer + ' audit234567' + outer + 'bar id=23', path + mask + ' id=23');
  }
}
group22(JSON.stringify("PASSWORD='foo"), JSON.stringify(mask));
for (const gap of [' ', '  ', '\t']) {
  const first = JSON.stringify("PASSWORD='foo");
  const last = JSON.stringify(' TOKEN=one PASSWORD=');
  const fields = gap + '"ok"' + gap + 'id=23';
  group22(first + gap + last + fields, JSON.stringify(mask) + gap + JSON.stringify(' ' + mask + ' PASSWORD=') + fields);
  group22('"hello"' + gap + first + fields, '"hello"' + gap + JSON.stringify(mask) + fields);
}

// Each complete record owns its delimiters, even between other JSON types.
const multiline22 = JSON.stringify('PASSWORD="a\naudit234567" TOKEN=xyz');
const safeMultiline22 = JSON.stringify(mask + ' ' + mask);
for (const [before, after] of [
  ['', '\n{"ok":1}'], ['[1]\r\n', '\rtrue'], ['"hello"  ', '\t[2]'],
  ['{"ok":1} ', ' "hello" id=23'], ['null 42 ', ' false'], ['id=23\n', ''],
]) transport(before + multiline22 + after, before + safeMultiline22 + after);

for (const prefix of ['{"k":"\'foo"}', '["\'foo"]', '"\'foo"', 'status="\'foo"']) {
  group22(prefix + " PASSWORD=foo' audit234567 'bar id=23", prefix + ' ' + mask + ' id=23');
}
for (const [field, safe] of [
  ['TOKEN={"k":1}', mask], ['TOKEN="one"', mask], ['TOKEN=["a"] SECRET=\'b\'', mask + ' ' + mask],
  ['status="one"', 'status="one"'], ['status=(a "b")', 'status=(a "b")'],
]) {
  const head = 'log \'see "';
  group22(head + field + ' PASSWORD=foo" audit234567 "bar\' id=23', head + safe + ' ' + mask + "' id=23");
  const tail = '" status="ok" id=23';
  transport(head + field + '\tPASSWORD=foo' + tail, head + safe + '\t' + mask + tail);
}

// A completed field restores the enclosing group even when a nested
// assignment needed the field's own delimiters.
for (const [input, expected] of [
  [String.raw`log "see "PASSWORD=foo" TOKEN\t="a audit234567" id=23`, `log "see "${mask}" ${mask} id=23`],
  [`status="'TOKEN='x'" PASSWORD=foo" audit234567 "bar id=23`, `status="'${mask}" ${mask} id=23`],
  [String.raw`log "see 'TOKEN=\u0020'TOKEN=x' PASSWORD=foo' audit234567 'bar" id=23`, `log "see '${mask} ${mask}" id=23`],
  [`log 'see "status=foo"bar" PASSWORD=foo" audit234567 "bar' id=23`, `log 'see "status=foo"bar" ${mask}' id=23`],
]) {
  group22(input, expected);
  cycle22Cases.push([JSON.stringify([input]), JSON.stringify([expected])]);
}
cycle22Cases.push([
  String.raw`"PASSWORD=\"a\naudit234567\" TOKEN=xyz" status\t=ok id=23`,
  String.raw`"${mask} ${mask}" status\t=ok id=23`,
]);
