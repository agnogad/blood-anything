import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const exe = process.platform === 'win32' ? 'blood-anything.exe' : 'blood-anything'
const name = `blood-anything-${process.platform}-${process.arch}`
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
const version = pkg.optionalDependencies[name]
const musl = process.platform === 'linux' && !process.report.getReport().header.glibcVersionRuntime

for (const source of ['bin/blood-anything.js', 'npm/blood-anything/bin/blood-anything.js']) {
  test(`${source} requires the pinned platform package version`, { skip: !version || musl }, (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blood-launcher-'))
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }))

    // An optional dependency omitted in a nested project can still resolve from its parent.
    const cli = path.join(dir, 'project', 'node_modules', 'blood-anything')
    const launcher = path.join(cli, 'bin', 'blood-anything.js')
    const platform = path.join(dir, 'node_modules', name)
    fs.mkdirSync(path.dirname(launcher), { recursive: true })
    fs.mkdirSync(platform, { recursive: true })
    fs.copyFileSync(path.join(root, source), launcher)
    fs.writeFileSync(path.join(cli, 'package.json'), JSON.stringify(pkg))
    // Use Node itself to observe delegation without requiring a Blood build.
    fs.copyFileSync(process.execPath, path.join(platform, exe))
    const run = (installed) => {
      fs.writeFileSync(path.join(platform, 'package.json'), JSON.stringify({ name, version: installed }))
      return spawnSync(process.execPath, [launcher, '--version'], { encoding: 'utf8' })
    }

    const stale = run('0.0.0-stale')
    assert.equal(stale.status, 1)
    assert.equal(stale.stdout, '')
    assert.match(stale.stderr, /cargo install blood-anything/)

    const matching = run(version)
    assert.equal(matching.status, 0, matching.stderr)
    assert.equal(matching.stdout.trim(), process.version)
  })
}
