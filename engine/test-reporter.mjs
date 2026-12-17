export default async function* (source) {
  for await (const event of source) {
    if (event.type === 'test:start') {
      yield JSON.stringify({ type: 'test:start', name: event.data.name, nesting: event.data.nesting }) + '\n';
    } else if (event.type === 'test:pass' || event.type === 'test:fail') {
      const d = event.data;
      yield JSON.stringify({ type: event.type, name: d.name, nesting: d.nesting, testType: d.details?.type ?? null, skip: Boolean(d.skip || d.todo) }) + '\n';
    } else if (event.type === 'test:diagnostic' || event.type === 'test:stderr' || event.type === 'test:stdout') {
      const message = String(event.data.message ?? '');
      yield JSON.stringify({ type: /Bail out!/i.test(message) ? 'bailout' : event.type, message }) + '\n';
    }
  }
}
