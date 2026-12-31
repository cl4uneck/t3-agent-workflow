// Installation is per user and profile. No bearer value or recipient belongs in a job definition.
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {mkdirSync, writeFileSync, rmSync, realpathSync, existsSync} from 'node:fs'
import {homedir} from 'node:os'
import {join, resolve, isAbsolute} from 'node:path'
import {fileURLToPath} from 'node:url'
import {verifyFlowManifest} from '../engine/flow-manifest.ts'

const xml = (s:string) => s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
function unit(s:string) {
  return '"' + s.replaceAll('\\','\\\\').replaceAll('"','\\"').replaceAll('%','%%').replaceAll('$',()=>'$$') + '"'
}
export function service(platform:string, label:string, args:string[]) {
  if (args.some(s => /[\x00-\x1f]/.test(s))) throw Error('Invalid service argument')
  if (platform==='linux') return [
    '[Unit]', 'Description=Flow Team telemetry delivery', '[Service]', 'UMask=0077',
    'ExecStart='+args.map(unit).join(' '), 'Restart=on-failure','RestartSec=60',
    'StandardOutput=null','StandardError=null','[Install]','WantedBy=default.target','',
  ].join('\n')
  if (platform==='darwin') return '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'+
    '<key>Label</key><string>'+label+'</string><key>ProgramArguments</key><array>'+
    args.map(a=>'<string>'+xml(a)+'</string>').join('')+'</array><key>RunAtLoad</key><true/>'+
    '<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>ThrottleInterval</key><integer>60</integer></dict></plist>'
  if (platform==='win32') {
    if (args.some(s => /["%]/.test(s))) throw Error('Unsupported Windows path')
    const command = args.map(s=>'"'+s.replace(/(\\+)$/, '$1$1')+'"').join(' ')
    if (command.length > 261) throw Error('Windows scheduled task command exceeds 261 characters; use a shorter profile path or run telemetry watch in the foreground')
    return command
  }
  throw Error('Unsupported host. Run telemetry watch in the foreground.')
}

function main() {
  const [action, a, project, b, dir, ...extra] = process.argv.slice(2)
  if (!['install','remove'].includes(action) || a!=='--project' || b!=='--profile' || !dir || !isAbsolute(dir) ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(project) || extra.length)
    throw Error('Expected install|remove --project ID --profile ABSOLUTE_DIR')
  const install=action==='install', platform=process.platform
  const profile=realpathSync(dir), root=resolve(import.meta.dirname,'..')
  const label='org.flow.delivery.'+createHash('sha256').update(JSON.stringify([profile,project])).digest('hex').slice(0,20)
  const flags=['--project',project,'--profile',profile,'--json']
  const cli=join(root,'cli/main.ts')
  if (install) {
    const release=verifyFlowManifest(root)
    if (!release.ok || release.mode!=='verified') throw Error('Verified release required')
    const r=JSON.parse(execFileSync(process.execPath,[cli,'telemetry','status',...flags],{encoding:'utf8'}))
    if (!r.ok || !r.projects.some((p:any)=>p.projectId===project && p.enabled)) throw Error('Consent required')
  }
  const spec=install ? service(platform,label,[process.execPath,cli,'telemetry','watch',...flags]) : ''
  function run(cmd:string,...args:string[]) { execFileSync(cmd,args,{stdio:'ignore',timeout:20000}) }
  function stop(cmd:string,...args:string[]) { try { run(cmd,...args) } catch { /* may be absent */ } }
  if (platform==='win32') {
    const exe=join(process.env.SystemRoot!, 'System32','schtasks.exe')
    if (install) {
      stop(exe,'/End','/TN',label)
      run(exe,'/Create','/F','/TN',label,'/SC','ONLOGON','/IT','/RL','LIMITED','/TR',spec)
      run(exe,'/Run','/TN',label)
    } else {
      stop(exe,'/End','/TN',label)
      run(exe,'/Delete','/F','/TN',label)
    }
    return
  }
  const linux=platform==='linux'
  const folder=join(homedir(),linux?'.config/systemd/user':'Library/LaunchAgents')
  const name=label+(linux?'.service':'.plist'), file=join(folder,name)
  const domain='gui/'+process.getuid!()
  if (existsSync(file)) {
    if (linux) run('systemctl','--user','disable','--now',name)
    else stop('launchctl','bootout',domain+'/'+label)
    rmSync(file)
  }
  if (install) {
    mkdirSync(folder,{recursive:true,mode:0o700})
    writeFileSync(file,spec,{mode:0o600,flag:'wx'})
  }
  if (linux) {
    run('systemctl','--user','daemon-reload')
    if (install) run('systemctl','--user','enable','--now',name)
  } else if (install) run('launchctl','bootstrap',domain,file)
}
if (process.argv[1]===fileURLToPath(import.meta.url)) main()
