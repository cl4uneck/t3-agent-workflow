import {test} from 'node:test'
import assert from 'node:assert/strict'
import {service} from '../tools/watch-service.ts'
test('login jobs keep argument boundaries and reject injected directives',()=>{
  const args=['/node','/a b/cli.ts','--profile','/X & Y']
  assert.match(service('linux','label',[...args,'/a%h/$X']),/"\/a b\/cli.ts".*"\/a%%h\/\$\$X"/)
  assert.match(service('darwin','label',args),/<string>\/X &amp; Y<\/string>/)
  assert.match(service('win32','label',args),/"\/a b\/cli.ts" "--profile"/)
  for (const os of ['linux','darwin','win32']) assert.throws(()=>service(os,'label',[...args,'a\nExecStart=x']))
})


test('Windows task commands quote paths and enforce the 261 character limit',()=>{
  assert.equal(service('win32','label',['C:\\Program Files\\node.exe','C:\\profile dir\\']),
    '"C:\\Program Files\\node.exe" "C:\\profile dir\\\\"')
  assert.equal(service('win32','label',['x'.repeat(259)]).length,261)
  assert.throws(()=>service('win32','label',['x'.repeat(260)]), /261 characters.*shorter profile path.*foreground/)
  for (const arg of ['C:\\bad%PATH%', 'C:\\bad"name'])
    assert.throws(()=>service('win32','label',[arg]), /Unsupported Windows path/)
})
