import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const [version, binDirArg, outDirArg, mode] = process.argv.slice(2)
if (!version || !binDirArg || !outDirArg || (mode !== undefined && mode !== '--bundle')) {
  console.error('usage: node scripts/npm-packages.mjs <version> <binaries dir> <out dir> [--bundle]')
  process.exit(2)
}

const binDir = path.resolve(binDirArg)
const outDir = path.resolve(outDirArg)
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')
const cargo = fs.readFileSync(path.join(root, 'Cargo.toml'), 'utf8')
const cargoVersion = cargo.match(/^version = "(.*)"/m)?.[1]
if (cargoVersion !== version) {
  console.error(`version ${version} does not match Cargo.toml ${cargoVersion ?? 'missing'}`)
  process.exit(1)
}

const platforms = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64']
const inputs = platforms.map((key) => {
  const os = key.split('-')[0]
  const exe = os === 'win32' ? 'blood-anything.exe' : 'blood-anything'
  return { key, exe, from: path.join(binDir, `npm-${key}`, exe) }
})

for (const { key, from } of inputs) {
  if (!fs.existsSync(from) || !fs.statSync(from).isFile()) {
    console.error(`missing binary for ${key}: ${from}`)
    process.exit(1)
  }
}

const bundle = mode === '--bundle'
const parentDir = path.dirname(outDir)
fs.mkdirSync(parentDir, { recursive: true })
const stageRoot = fs.mkdtempSync(path.join(parentDir, `.${path.basename(outDir)}-`))
const stageDir = path.join(stageRoot, path.basename(outDir))
const mainDir = path.join(stageDir, 'blood-anything')
let backupDir

try {
  fs.mkdirSync(mainDir, { recursive: true })
  fs.cpSync(path.join(root, 'npm/blood-anything'), mainDir, { recursive: true })
  fs.cpSync(path.join(root, 'skills'), path.join(mainDir, 'skills'), { recursive: true })
  const main = JSON.parse(fs.readFileSync(path.join(mainDir, 'package.json'), 'utf8'))
  main.version = version
  if (!main.files.includes('skills')) main.files.push('skills')
  if (bundle) {
    delete main.optionalDependencies
    if (!main.files.includes('binaries')) main.files.push('binaries')
  } else {
    main.optionalDependencies = {}
  }

  for (const { key, exe, from } of inputs) {
    const [platform, cpu] = key.split('-')
    const name = `blood-anything-${key}`
    const dir = bundle ? path.join(mainDir, 'binaries', key) : path.join(stageDir, name)
    fs.mkdirSync(dir, { recursive: true })
    fs.copyFileSync(from, path.join(dir, exe))
    fs.chmodSync(path.join(dir, exe), 0o755)
    if (bundle) continue

    fs.copyFileSync(path.join(root, 'LICENSE'), path.join(dir, 'LICENSE'))
    const pkg = {
      name,
      version,
      description: `The ${key} binary of blood-anything. Install blood-anything instead: it picks this package for you.`,
      license: main.license,
      repository: main.repository,
      homepage: main.homepage,
      bugs: main.bugs,
      os: [platform],
      cpu: [cpu],
      files: [exe, 'LICENSE'],
    }
    if (platform === 'linux') pkg.libc = ['glibc']
    fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`)
    fs.writeFileSync(
      path.join(dir, 'README.md'),
      `# ${name}\n\nThe ${key} binary of [blood-anything](https://github.com/agnogad/blood-anything). ` +
        'Install `blood-anything` instead; npm installs the package for your platform.\n',
    )
    main.optionalDependencies[name] = version
  }

  fs.writeFileSync(path.join(mainDir, 'package.json'), `${JSON.stringify(main, null, 2)}\n`)
  fs.copyFileSync(path.join(root, 'README.md'), path.join(mainDir, 'README.md'))
  fs.copyFileSync(path.join(root, 'LICENSE'), path.join(mainDir, 'LICENSE'))

  if (fs.existsSync(outDir)) {
    backupDir = path.join(parentDir, `.${path.basename(outDir)}-backup-${process.pid}-${Date.now()}`)
    fs.renameSync(outDir, backupDir)
  }
  try {
    fs.renameSync(stageDir, outDir)
  } catch (error) {
    if (backupDir) fs.renameSync(backupDir, outDir)
    throw error
  }
  if (backupDir) {
    try {
      fs.rmSync(backupDir, { recursive: true, force: true })
    } catch (error) {
      console.error(`could not remove previous output at ${backupDir}: ${error.message}`)
    }
  }

  if (!bundle) {
    for (const { key } of inputs) console.log(path.join(outDir, `blood-anything-${key}`))
  }
  console.log(path.join(outDir, 'blood-anything'))
} finally {
  fs.rmSync(stageRoot, { recursive: true, force: true })
}
