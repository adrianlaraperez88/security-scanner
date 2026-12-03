import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  CorrelatorError,
  DEFAULT_MAX_CONFIG_BYTES,
  DEFAULT_MAX_SBOM_BYTES,
  scanRepositoryDependencies,
  parseCycloneDxSbom,
  parsePurl,
  normalizeAffectedRangeBranches,
  correlateCodeWithDast
} from '../../core/repo-sbom-correlator.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-correlator-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function writeRel(root, relPath, content) {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

test('scanRepositoryDependencies extracts multi-ecosystem dependencies & feature flags and ignores vendor dirs', () => {
  withTempDir((repoDir) => {
    writeRel(
      repoDir,
      'requirements.txt',
      [
        '# Production pins',
        'Django==5.2.19 ; python_version >= "3.11"',
        'requests>=2.31.0,<3.0.0',
        '-r base.txt'
      ].join('\n')
    );

    writeRel(
      repoDir,
      'pyproject.toml',
      [
        '[project]',
        'name = "demo-service"',
        'keywords = ["django", "security"]',
        'dependencies = ["starlette==0.38.0"]',
        '',
        '[tool.poetry.dependencies]',
        'python = "^3.11"',
        'jinja2 = "3.1.4"'
      ].join('\n')
    );

    writeRel(
      repoDir,
      'Pipfile.lock',
      JSON.stringify({
        default: {
          flask: { version: '==3.0.3' }
        }
      })
    );

    writeRel(
      repoDir,
      'package-lock.json',
      JSON.stringify({
        name: 'web-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'web-app', version: '1.0.0' },
          'node_modules/next': { version: '14.2.1' },
          'node_modules/axios': { version: '1.7.0' }
        }
      })
    );

    writeRel(
      repoDir,
      'sub-v1/package-lock.json',
      JSON.stringify({
        name: 'legacy-app',
        lockfileVersion: 1,
        dependencies: {
          express: {
            version: '4.18.2',
            dependencies: {
              ws: { version: '8.16.0' }
            }
          }
        }
      })
    );

    writeRel(
      repoDir,
      'composer.lock',
      JSON.stringify({
        packages: [
          { name: 'laravel/framework', version: 'v11.30.0' },
          { name: 'symfony/http-kernel', version: '7.1.5' }
        ]
      })
    );

    writeRel(
      repoDir,
      'pom.xml',
      [
        '<project>',
        '  <properties>',
        '    <spring.version>6.1.12</spring.version>',
        '  </properties>',
        '  <dependencies>',
        '    <dependency>',
        '      <groupId>org.springframework</groupId>',
        '      <artifactId>spring-webmvc</artifactId>',
        '      <version>${spring.version}</version>',
        '    </dependency>',
        '    <dependency>',
        '      <artifactId>spring-boot</artifactId>',
        '      <version>3.3.5</version>',
        '    </dependency>',
        '  </dependencies>',
        '</project>'
      ].join('\n')
    );

    writeRel(
      repoDir,
      'app/settings.py',
      [
        'DEBUG = True',
        'INSTALLED_APPS = [',
        "    'django.contrib.admin',",
        "    'django.contrib.gis',",
        ']',
        'MIDDLEWARE = [',
        "    'django.middleware.cache.UpdateCacheMiddleware',",
        ']',
        "ASGI_APPLICATION = 'app.asgi.application'"
      ].join('\n')
    );

    writeRel(repoDir, 'next.config.mjs', 'export default {};\n');
    writeRel(repoDir, 'src/middleware.ts', 'export function middleware() {}\n');
    writeRel(
      repoDir,
      'src/main/resources/application.yml',
      [
        'management:',
        '  endpoints:',
        '    web:',
        '      exposure:',
        '        include: "health,env"'
      ].join('\n')
    );

    // Ignored directories should never be parsed
    writeRel(repoDir, 'node_modules/fake-pkg/package.json', JSON.stringify({ dependencies: { next: '13.0.0' } }));
    writeRel(repoDir, '.venv/lib/requirements.txt', 'Django==4.2.1\n');
    writeRel(repoDir, 'vendor/composer.lock', JSON.stringify({ packages: [{ name: 'laravel/framework', version: '10.0.0' }] }));

    const result = scanRepositoryDependencies(repoDir);
    assert.equal(result.repoRoot, fs.realpathSync(repoDir));
    assert.ok(result.filesScanned >= 11);
    assert.deepEqual(result.skippedSymlinks, []);

    const byName = new Map(result.packages.map(p => [`${p.ecosystem}:${p.name}@${p.version}`, p]));
    assert.equal(byName.get('python:django@5.2.19')?.exact, true);
    assert.equal(byName.get('python:requests@2.31.0')?.exact, false);
    assert.equal(byName.get('python:starlette@0.38.0')?.exact, true);
    assert.equal(byName.get('python:jinja2@3.1.4')?.exact, true);
    assert.equal(byName.get('python:flask@3.0.3')?.exact, true);
    assert.equal(byName.get('node:next@14.2.1')?.exact, true);
    assert.equal(byName.get('node:axios@1.7.0')?.exact, true);
    assert.equal(byName.get('node:express@4.18.2')?.exact, true);
    assert.equal(byName.get('node:ws@8.16.0')?.exact, true);
    assert.equal(byName.get('php:laravel/framework@11.30.0')?.exact, true);
    assert.equal(byName.get('java:org.springframework:spring-webmvc@6.1.12')?.exact, true);
    assert.equal(byName.get('java:spring-boot@3.3.5')?.exact, true);

    // Ensure ignored dir packages were NOT picked up
    assert.equal(result.packages.some(p => p.version === '4.2.1' || p.version === '10.0.0'), false);
    // Ensure pyproject keywords = ["django"] was NOT mistaken for a package
    assert.equal(result.packages.some(p => p.sourceFile === 'pyproject.toml' && p.name === 'django'), false);

    assert.equal(result.featureFlags.geodjango, true);
    assert.equal(result.featureFlags.debug, true);
    assert.equal(result.featureFlags.admin, true);
    assert.equal(result.featureFlags.asgi, true);
    assert.equal(result.featureFlags.cache, true);
    assert.equal(result.featureFlags.nextjsConfig, true);
    assert.equal(result.featureFlags.nextjsMiddleware, true);
    assert.equal(result.featureFlags.middleware, true);
    assert.equal(result.featureFlags.springActuatorExposed, true);
    assert.equal(result.featureFlags.springActuatorExposureInclude, '"health,env"');
  });
});

test('scanRepositoryDependencies ignores commented-out Django flags and enforces config 256 KiB & invalid path errors', () => {
  assert.throws(
    () => scanRepositoryDependencies(''),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
  assert.throws(
    () => scanRepositoryDependencies(path.join(os.tmpdir(), 'definitely-missing-repo-xyz-999')),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );

  withTempDir((dir) => {
    const filePath = writeRel(dir, 'not-a-dir.txt', 'hello');
    assert.throws(
      () => scanRepositoryDependencies(filePath),
      err => err instanceof CorrelatorError && err.statusCode === 400
    );

    const repoDir = path.join(dir, 'repo');
    fs.mkdirSync(repoDir);
    const pad = '# '.repeat(Math.ceil((DEFAULT_MAX_CONFIG_BYTES + 2048) / 2));
    writeRel(
      repoDir,
      'settings.py',
      [
        "# 'django.contrib.gis',",
        '# DEBUG = True',
        "INSTALLED_APPS = ['django.contrib.auth']",
        pad,
        "INSTALLED_APPS += ['django.contrib.gis']"
      ].join('\n')
    );

    const res = scanRepositoryDependencies(repoDir);
    assert.equal(res.featureFlags.geodjango, false);
    assert.equal(res.featureFlags.debug, false);
  });
});

test('scanRepositoryDependencies symlink escape guard skips symlinks pointing outside repoRoot', (t) => {
  withTempDir((baseDir) => {
    const outsideDir = path.join(baseDir, 'outside');
    const repoDir = path.join(baseDir, 'repo');
    fs.mkdirSync(outsideDir);
    fs.mkdirSync(repoDir);

    const outsideReq = writeRel(outsideDir, 'requirements.txt', 'Django==4.2.0\n');
    writeRel(repoDir, 'package.json', JSON.stringify({ dependencies: { next: '14.2.1' } }));

    let realSymlinkCreated = false;
    const realLinkPath = path.join(repoDir, 'escaped-requirements.txt');
    try {
      fs.symlinkSync(outsideReq, realLinkPath);
      realSymlinkCreated = true;
    } catch (err) {
      if (err.code !== 'EPERM' && err.code !== 'EACCES') throw err;
    }

    if (realSymlinkCreated) {
      const res = scanRepositoryDependencies(repoDir);
      assert.ok(res.skippedSymlinks.includes('escaped-requirements.txt'));
      assert.equal(res.packages.some(p => p.name === 'django'), false);
      assert.equal(res.packages.some(p => p.name === 'next'), true);
      return;
    }

    // Fallback when running without Windows symlink privileges: exercise exact lstatSync + realpathSync guard
    writeRel(repoDir, 'escaped-requirements.txt', 'Django==4.2.0\n');
    writeRel(repoDir, 'loop-dir', 'placeholder');

    const origLstat = fs.lstatSync;
    const origRealpath = fs.realpathSync;
    const realRepoRoot = origRealpath(repoDir);

    t.mock.method(fs, 'lstatSync', (p) => {
      const base = path.basename(p);
      if (base === 'escaped-requirements.txt' || base === 'loop-dir') {
        return {
          isSymbolicLink: () => true,
          isDirectory: () => false,
          isFile: () => false
        };
      }
      return origLstat.call(fs, p);
    });

    t.mock.method(fs, 'realpathSync', (p) => {
      const base = path.basename(p);
      if (base === 'escaped-requirements.txt') {
        return outsideReq;
      }
      if (base === 'loop-dir') {
        return realRepoRoot; // Points to repoRoot itself, not strictly inside repoRoot + sep
      }
      return origRealpath.call(fs, p);
    });

    const res = scanRepositoryDependencies(repoDir);
    assert.ok(res.skippedSymlinks.includes('escaped-requirements.txt'));
    assert.ok(res.skippedSymlinks.includes('loop-dir'));
    assert.equal(res.packages.some(p => p.name === 'django'), false);
    assert.equal(res.packages.some(p => p.name === 'next'), true);
  });
});

test('parseCycloneDxSbom parses CycloneDX 1.5 JSON, extracts PURL ecosystems, and rejects prototype pollution & malformed SBOMs', () => {
  const sbomObj = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: 'urn:uuid:11111111-2222-3333-4444-555555555555',
    components: [
      {
        type: 'library',
        name: 'django',
        version: '5.2.19',
        purl: 'pkg:pypi/django@5.2.19'
      },
      {
        type: 'library',
        name: 'next',
        version: '14.2.1',
        purl: 'pkg:npm/next@14.2.1'
      },
      {
        type: 'library',
        group: 'laravel',
        name: 'framework',
        version: '11.30.0',
        purl: 'pkg:composer/laravel/framework@11.30.0'
      },
      {
        type: 'library',
        group: 'org.springframework',
        name: 'spring-webmvc',
        version: '6.1.12',
        purl: 'pkg:maven/org.springframework/spring-webmvc@6.1.12'
      },
      {
        type: 'library',
        name: '@next/env',
        version: '14.2.1',
        purl: 'pkg:npm/%40next/env@14.2.1'
      }
    ]
  };

  const parsedFromObj = parseCycloneDxSbom(sbomObj);
  assert.equal(parsedFromObj.bomFormat, 'CycloneDX');
  assert.equal(parsedFromObj.specVersion, '1.5');
  assert.equal(parsedFromObj.componentsCount, 5);

  const byName = new Map(parsedFromObj.packages.map(p => [p.name, p]));
  assert.deepEqual(
    {
      name: byName.get('django').name,
      ecosystem: byName.get('django').ecosystem,
      version: byName.get('django').version,
      exact: byName.get('django').exact,
      purl: byName.get('django').purl,
      sourceFile: byName.get('django').sourceFile
    },
    {
      name: 'django',
      ecosystem: 'python',
      version: '5.2.19',
      exact: true,
      purl: 'pkg:pypi/django@5.2.19',
      sourceFile: 'cyclonedx-sbom'
    }
  );
  assert.equal(byName.get('next').ecosystem, 'node');
  assert.equal(byName.get('laravel/framework').ecosystem, 'php');
  assert.equal(byName.get('org.springframework:spring-webmvc').ecosystem, 'java');
  assert.equal(byName.get('@next/env').ecosystem, 'node');

  // Parse from JSON file on disk
  withTempDir((dir) => {
    const sbomPath = writeRel(dir, 'bom.json', JSON.stringify(sbomObj));
    const parsedFromFile = parseCycloneDxSbom(sbomPath);
    assert.equal(parsedFromFile.componentsCount, 5);

    const oversizedPath = writeRel(dir, 'huge.json', 'a'.repeat(DEFAULT_MAX_SBOM_BYTES + 16));
    assert.throws(
      () => parseCycloneDxSbom(oversizedPath),
      err => err instanceof CorrelatorError && err.statusCode === 400
    );
  });

  // Prototype-pollution key rejection (JSON string + parsed object)
  const pollutedJson = '{"bomFormat":"CycloneDX","specVersion":"1.5","__proto__":{"polluted":true},"components":[{"name":"next","version":"14.2.1"}]}';
  assert.throws(
    () => parseCycloneDxSbom(pollutedJson),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
  assert.equal(({}).polluted, undefined);

  const constructorPolluted = '{"bomFormat":"CycloneDX","components":[{"name":"next","version":"14.2.1","constructor":{"prototype":{"pwned":true}}}]}';
  assert.throws(
    () => parseCycloneDxSbom(constructorPolluted),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );

  // Malformed SBOM rejection
  assert.throws(
    () => parseCycloneDxSbom('{not-valid-json'),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
  assert.throws(
    () => parseCycloneDxSbom({ bomFormat: 'SPDX', packages: [] }),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
  assert.throws(
    () => parseCycloneDxSbom({ foo: 'bar' }),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
  assert.throws(
    () => parseCycloneDxSbom({ bomFormat: 'CycloneDX', components: ['invalid-element'] }),
    err => err instanceof CorrelatorError && err.statusCode === 400
  );
});

test('correlateCodeWithDast elevates Django==5.2.19 + django.contrib.gis on hardened hidden-banner target to REACHABLE_CONFIRMED', () => {
  withTempDir((repoDir) => {
    writeRel(repoDir, 'requirements.txt', 'Django==5.2.19\n');
    writeRel(
      repoDir,
      'project/settings.py',
      [
        'DEBUG = False',
        'INSTALLED_APPS = [',
        "    'django.contrib.gis',",
        "    'django.contrib.auth',",
        ']'
      ].join('\n')
    );

    const inventory = scanRepositoryDependencies(repoDir);
    const dastFindings = [
      { id: 'cve-django-2026', status: 'SAFE', target: 'https://prod.example.com' },
      { id: 'headers', status: 'SAFE', target: 'https://prod.example.com' }
    ];

    const correlated = correlateCodeWithDast(inventory, dastFindings, {
      dastContext: {
        target: 'https://prod.example.com',
        detectedStacks: ['django'],
        discoveredRoutes: ['/api/maps/'],
        exposedEndpoints: []
      }
    });

    assert.ok(correlated.summary.hiddenBannerDetections >= 2);
    assert.ok(correlated.summary.reachableConfirmed >= 2);

    const sqli = correlated.findings.find(f => f.cveId === 'CVE-2026-132092');
    const geodjango = correlated.findings.find(f => f.cveId === 'CVE-2026-124827');
    assert.ok(sqli);
    assert.ok(geodjango);

    assert.equal(sqli.reachabilityTier, 'REACHABLE_CONFIRMED');
    assert.equal(sqli.reachabilityScore, 95);
    assert.equal(sqli.hiddenBannerDetection, true);

    assert.equal(geodjango.reachabilityTier, 'REACHABLE_CONFIRMED');
    assert.equal(geodjango.reachabilityScore, 95);
    assert.equal(geodjango.hiddenBannerDetection, true);
    assert.deepEqual(geodjango.observedPrerequisites, ['geodjango']);
  });
});

test('correlateCodeWithDast downgrades GeoDjango CVE-2026-124827 when django.contrib.gis is absent while keeping CVE-2026-132092 REACHABLE_CONFIRMED', () => {
  withTempDir((repoDir) => {
    writeRel(repoDir, 'requirements.txt', 'Django==5.2.19\n');
    writeRel(
      repoDir,
      'project/settings.py',
      [
        'DEBUG = False',
        'INSTALLED_APPS = [',
        "    'django.contrib.auth',",
        "    'django.contrib.contenttypes',",
        ']'
      ].join('\n')
    );

    const inventory = scanRepositoryDependencies(repoDir);
    const correlated = correlateCodeWithDast(
      inventory,
      [{ id: 'cve-django-2026', status: 'SAFE', target: 'https://prod.example.com' }],
      {
        dastContext: {
          target: 'https://prod.example.com',
          detectedStacks: ['django']
        }
      }
    );

    const sqli = correlated.findings.find(f => f.cveId === 'CVE-2026-132092');
    const geodjango = correlated.findings.find(f => f.cveId === 'CVE-2026-124827');
    assert.ok(sqli);
    assert.ok(geodjango);

    assert.equal(sqli.reachabilityTier, 'REACHABLE_CONFIRMED');
    assert.equal(sqli.reachabilityScore, 95);

    assert.equal(geodjango.reachabilityTier, 'INSTALLED_UNVERIFIED_EXPOSURE');
    assert.equal(geodjango.reachabilityScore, 65);
    assert.equal(geodjango.downgradedByMissingPrereq, true);
    assert.deepEqual(geodjango.missingPrerequisites, ['geodjango']);
    assert.match(geodjango.reachabilityReason, /geodjango/i);
    assert.ok(correlated.summary.suppressedByMissingPrereq >= 1);
  });
});

test('correlateCodeWithDast produces 0 matched Django 2026 CVEs for patched Django==5.2.20', () => {
  withTempDir((repoDir) => {
    writeRel(repoDir, 'requirements.txt', 'Django==5.2.20\n');
    writeRel(repoDir, 'settings.py', "INSTALLED_APPS = ['django.contrib.gis', 'django.contrib.admin']\n");

    const inventory = scanRepositoryDependencies(repoDir);
    const correlated = correlateCodeWithDast(inventory, [], {
      dastContext: {
        target: 'https://prod.example.com',
        detectedStacks: ['django']
      }
    });

    const django2026 = correlated.findings.filter(f => f.cveId.startsWith('CVE-2026-') && f.ecosystem === 'django');
    assert.equal(django2026.length, 0);
    assert.equal(correlated.summary.matchedCves, 0);
  });
});

test('correlateCodeWithDast handles INSTALLED_EXPOSED, POTENTIAL_RANGE, Django branch ranges, and multi-ecosystem SBOM+repo correlation', () => {
  // 1. Django 4.2.15 matches 4.2 < 4.2.16 (CVE-2024-45230), whereas 4.2.16 does not
  assert.deepEqual(
    normalizeAffectedRangeBranches('4.2 < 4.2.16, 5.0 < 5.0.9, 5.1 < 5.1.1'),
    ['>= 4.2.0 < 4.2.16', '>= 5.0.0 < 5.0.9', '>= 5.1.0 < 5.1.1']
  );

  const legacyDjangoSbom = parseCycloneDxSbom({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    components: [{ name: 'django', version: '4.2.15', purl: 'pkg:pypi/django@4.2.15' }]
  });
  const broadPythonExposure = correlateCodeWithDast(legacyDjangoSbom, [], {
    dastContext: {
      target: 'https://api.example.com',
      detectedStacks: ['python'] // Broad ecosystem without Django banner
    }
  });
  const urlize = broadPythonExposure.findings.find(f => f.cveId === 'CVE-2024-45230');
  assert.ok(urlize);
  assert.equal(urlize.reachabilityTier, 'INSTALLED_EXPOSED');
  assert.equal(urlize.reachabilityScore, 85);
  assert.ok(broadPythonExposure.summary.installedExposed >= 1);

  const patchedLegacy = parseCycloneDxSbom({
    bomFormat: 'CycloneDX',
    specVersion: '1.4',
    components: [{ name: 'django', version: '4.2.16', purl: 'pkg:pypi/django@4.2.16' }]
  });
  const patchedLegacyRes = correlateCodeWithDast(patchedLegacy, []);
  assert.equal(patchedLegacyRes.findings.some(f => f.cveId === 'CVE-2024-45230'), false);

  // 2. Unpinned range specifier -> POTENTIAL_RANGE (50) when vulnerable, 0 when patched range
  withTempDir((repoDir) => {
    writeRel(repoDir, 'package.json', JSON.stringify({ dependencies: { next: '^14.2.1' } }));
    writeRel(repoDir, 'requirements.txt', 'Django>=5.2.20,<5.3.0\n');
    const inv = scanRepositoryDependencies(repoDir);
    const res = correlateCodeWithDast(inv, [], {
      dastContext: { detectedStacks: ['nextjs'] }
    });
    const nextFinding = res.findings.find(f => f.cveId === 'CVE-2025-29927');
    assert.ok(nextFinding);
    assert.equal(nextFinding.reachabilityTier, 'POTENTIAL_RANGE');
    assert.equal(nextFinding.reachabilityScore, 50);
    assert.equal(res.findings.some(f => f.ecosystem === 'django'), false);
  });

  // 3. Combined repo + SBOM + extraAdvisories + Next.js middleware & Spring Actuator prerequisites
  withTempDir((repoDir) => {
    writeRel(repoDir, 'package.json', JSON.stringify({ dependencies: { next: '^14.2.0' } }));
    writeRel(repoDir, 'middleware.ts', 'export function middleware() {}\n');
    writeRel(
      repoDir,
      'application.properties',
      'management.endpoints.web.exposure.include=health,env\n'
    );
    writeRel(
      repoDir,
      'composer.json',
      JSON.stringify({ require: { php: '^8.2', 'laravel/framework': '11.30.0' } })
    );

    const repoInv = scanRepositoryDependencies(repoDir);
    const sbomInv = parseCycloneDxSbom({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { name: 'next', version: '14.2.1', purl: 'pkg:npm/next@14.2.1' },
        { group: 'org.springframework.boot', name: 'spring-boot', version: '3.3.5', purl: 'pkg:maven/org.springframework.boot/spring-boot@3.3.5' }
      ]
    });

    const combined = correlateCodeWithDast([repoInv, sbomInv], [], {
      dastContext: {
        target: 'https://hybrid.example.com',
        detectedStacks: ['nextjs', 'spring', 'laravel']
      },
      extraAdvisories: [
        {
          cveId: 'CVE-2099-0001',
          ecosystem: 'laravel',
          packages: ['laravel/framework'],
          severity: 'HIGH',
          cvssScore: 8.1,
          affectedRange: '< 11.31.0',
          fixedVersions: ['11.31.0'],
          title: 'Custom Laravel Advisory'
        }
      ]
    });

    const mwBypass = combined.findings.find(f => f.cveId === 'CVE-2025-29927');
    const actuatorBypass = combined.findings.find(f => f.cveId === 'CVE-2025-22235');
    const customAdv = combined.findings.find(f => f.cveId === 'CVE-2099-0001');

    // Exact SBOM next@14.2.1 should supersede unpinned package.json next@^14.2.0
    assert.ok(mwBypass);
    assert.equal(mwBypass.exact, true);
    assert.equal(mwBypass.installedVersion, '14.2.1');
    assert.equal(mwBypass.reachabilityTier, 'REACHABLE_CONFIRMED');

    assert.ok(actuatorBypass);
    assert.equal(actuatorBypass.reachabilityTier, 'REACHABLE_CONFIRMED');

    assert.ok(customAdv);
    assert.equal(customAdv.reachabilityTier, 'REACHABLE_CONFIRMED');
  });

  // 4. Walker bounds (maxDepth, maxFiles) & PURL helper
  withTempDir((repoDir) => {
    writeRel(repoDir, 'requirements.txt', 'Django==5.2.19\n');
    writeRel(repoDir, 'a/b/c/requirements.txt', 'flask==2.0.0\n');
    const shallow = scanRepositoryDependencies(repoDir, { maxDepth: 1 });
    assert.equal(shallow.packages.some(p => p.name === 'django'), true);
    assert.equal(shallow.packages.some(p => p.name === 'flask'), false);

    const capped = scanRepositoryDependencies(repoDir, { maxFiles: 1 });
    assert.ok(capped.filesScanned <= 1);
  });

  assert.deepEqual(parsePurl('pkg:maven/org.springframework/spring-webmvc@6.1.12'), {
    type: 'maven',
    namespace: 'org.springframework',
    name: 'org.springframework:spring-webmvc',
    version: '6.1.12'
  });
});
