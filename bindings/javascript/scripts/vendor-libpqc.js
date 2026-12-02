#!/usr/bin/env node
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Copy the C library into bindings/javascript/libpqc for `npm pack`.
 *
 * npm only ships files inside the package directory, so the tarball
 * carries its own copy of the library sources, and `npm install` builds
 * that copy with cmake-js. `npm pack` / `npm publish` run this through the
 * "prepack" script; it is the Node counterpart of
 * bindings/rust/vendor_libpqc.py.
 *
 * It also checks that package.json's version equals the library's VERSION.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const PKG = path.resolve(__dirname, '..');
const ROOT = path.resolve(PKG, '..', '..');
const DEST = path.join(PKG, 'libpqc');
const ITEMS = ['CMakeLists.txt', 'VERSION', 'LICENSE-APACHE', 'LICENSE-MIT',
               'cmake', 'include', 'src'];

function main() {
    if (!fs.existsSync(path.join(ROOT, 'include', 'pqc', 'pqc.h'))) {
        // Packing from an unpacked tarball: the vendored copy is already there.
        if (fs.existsSync(path.join(DEST, 'CMakeLists.txt'))) {
            console.log('vendor-libpqc: no repository checkout; keeping ' + DEST);
            return;
        }
        throw new Error('vendor-libpqc: libpqc sources not found at ' + ROOT);
    }
    const version = fs.readFileSync(path.join(ROOT, 'VERSION'), 'ascii').trim();
    const pkg = JSON.parse(fs.readFileSync(path.join(PKG, 'package.json'), 'utf8'));
    if (pkg.version !== version) {
        throw new Error(`vendor-libpqc: package.json version ${pkg.version} ` +
                        `!= VERSION ${version}`);
    }
    fs.rmSync(DEST, { recursive: true, force: true });
    fs.mkdirSync(DEST);
    for (const item of ITEMS) {
        const src = path.join(ROOT, item);
        if (!fs.existsSync(src)) continue;
        fs.cpSync(src, path.join(DEST, item), {
            recursive: true,
            // The vendoring scripts under src/ are not needed to build.
            filter: (p) => !p.endsWith('.py') && path.basename(p) !== '__pycache__',
        });
    }
    console.log(`vendor-libpqc: copied libpqc ${version} into ${DEST}`);
}

main();
