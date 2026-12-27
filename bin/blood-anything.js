#!/usr/bin/env node
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const { spawnSync } = require('node:child_process')

const pkg = require('../package.json')
const exe = process.platform === 'win32' ? 'blood-anything.exe' : 'blood-anything'
const glibc = process.report?.getReport?.()?.header?.glibcVersionRuntime
const musl = process.platform === 'linux' && !glibc
const key = `${process.platform}-${process.arch}${musl ? '-musl' : ''}`

// A bundled release has no optionalDependencies and must never pick up a
// binary from another package version. Source checkouts keep
// optionalDependencies and may use a local cargo build.
const bundled = !pkg.optionalDependencies
const platformPackage = `blood-anything-${key}`
const requiredVersion = pkg.optionalDependencies?.[platformPackage]

function find() {
  if (bundled) {
    const local = path.join(__dirname, '..', 'binaries', key, exe)
    return fs.existsSync(local) ? local : null
  }
  try {
    // Node can resolve a different version from an ancestor's node_modules.
    const manifest = require.resolve(`${platformPackage}/package.json`)
    if (requiredVersion && require(manifest).version === requiredVersion) {
      const bin = path.join(path.dirname(manifest), exe)
      if (fs.existsSync(bin)) return bin
    }
  } catch {}
  const root = path.resolve(__dirname, '..')
  for (const profile of ['release', 'debug']) {
    const local = path.join(root, 'target', profile, exe)
    if (fs.existsSync(local)) return local
  }
  return null
}

const bin = find()
if (!bin) {
  const known = ['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64'].includes(key)
  if (!known) {
    console.error(
      `blood-anything: no prebuilt binary for ${key}${musl ? ' (the Linux binaries need glibc)' : ''}.\n` +
        'Install it with Cargo instead: cargo install blood-anything',
    )
  } else if (bundled) {
    console.error(`blood-anything: missing bundled binary for ${key}. Reinstall blood-anything.`)
  } else {
    console.error(
      `blood-anything: could not find the binary for ${platformPackage}@${requiredVersion}. ` +
        'Install blood-anything again without --omit=optional or --no-optional, or run: cargo install blood-anything',
    )
  }
  process.exit(1)
}

const result = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit' })
if (result.error) {
  console.error(`blood-anything: ${result.error.message}`)
  process.exit(1)
}
if (result.signal) {
  process.kill(process.pid, result.signal)
}
process.exit(result.status ?? 1)
