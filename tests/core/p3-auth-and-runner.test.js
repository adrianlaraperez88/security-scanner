import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';

import {
  AuthRbacError,
  ROLES,
  ROLE_PERMISSIONS,
  hashPassword,
  verifyPassword,
  parseVaultPreviousKeys,
  SecretVault,
  reencryptPersistedSystemVariablesFile,
  AuthRbacStore,
  createAuthMiddleware
} from '../../core/auth-rbac.js';
import {
  normalizeSystemVariables,
  exportSystemVariables
} from '../../core/auth-session.js';

import {
  RunnerAgentError,
  RUNNER_SIGNATURE_WINDOW_MS,
  MAX_SEEN_SIGNATURES,
  computeRunnerSignature,
  RunnerJobBroker,
  VpcRunnerAgent
} from '../../core/runner-agent.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];

// ============================================================================
// Part A: Password Hashing & SecretVault (AES-256-GCM)
// ============================================================================

describe('Wave P3 Part A: Password Hashing & AES-256-GCM SecretVault', () => {
  test('hashPassword and verifyPassword enforce scrypt parameters, timing-safe check, and length validation', () => {
    const hash1 = hashPassword('CorrectHorseBattery99!');
    const hash2 = hashPassword('CorrectHorseBattery99!');

    assert.match(hash1, /^scrypt\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    assert.notEqual(hash1, hash2, 'Expected unique 16-byte salt per hash');

    assert.equal(verifyPassword('CorrectHorseBattery99!', hash1), true);
    assert.equal(verifyPassword('WrongPassword123!', hash1), false);

    // Tampered hash digest or malformed format fails closed
    const flipped = `${hash1.slice(0, -1)}${hash1.endsWith('0') ? '1' : '0'}`;
    assert.equal(verifyPassword('CorrectHorseBattery99!', flipped), false);
    assert.equal(verifyPassword('CorrectHorseBattery99!', 'sha256$abcd$1234'), false);
    assert.equal(verifyPassword('CorrectHorseBattery99!', ''), false);
    assert.equal(verifyPassword('', hash1), false);

    // Short / invalid passwords rejected
    assert.throws(() => hashPassword('short7'), err => err instanceof AuthRbacError && err.statusCode === 400);
    assert.throws(() => hashPassword('        '), err => err instanceof AuthRbacError && err.statusCode === 400);
    assert.throws(() => hashPassword(null), err => err instanceof AuthRbacError && err.statusCode === 400);
  });

  test('SecretVault requires master key in strict mode and supports 32-byte Buffer or passphrase scrypt derivation', () => {
    assert.throws(
      () => new SecretVault(),
      err => err instanceof AuthRbacError && err.statusCode === 500 && /Master key required/i.test(err.message)
    );
    assert.throws(
      () => new SecretVault({ masterKey: '' }),
      err => err instanceof AuthRbacError && err.statusCode === 500
    );
    assert.throws(
      () => new SecretVault({ masterKey: Buffer.alloc(16, 1) }),
      err => err instanceof AuthRbacError && err.statusCode === 500
    );

    const vaultA = new SecretVault({ masterKey: 'enterprise-vault-passphrase-alpha' });
    const vaultB = new SecretVault({ masterKey: 'enterprise-vault-passphrase-alpha' });
    assert.ok(vaultA.saltHex && vaultB.saltHex);
    assert.notEqual(vaultA.saltHex, vaultB.saltHex, 'Expected unique random per-vault salt');

    const rawKeyVault = new SecretVault({ masterKey: Buffer.alloc(32, 0x42) });
    assert.equal(rawKeyVault.saltHex, null);
  });

  test('SecretVault encrypts with unique 96-bit IVs, emits v2 envelopes, supports v1 backward compatibility, rejects tampering, and blocks cross-tenant AAD mismatch', () => {
    const rawKey = Buffer.alloc(32, 0x7a);
    const vault = new SecretVault({ masterKey: rawKey });

    const env1 = vault.encryptSecret('sk-live-secret-token-1234', 'org-a:jira_token');
    const env2 = vault.encryptSecret('sk-live-secret-token-1234', 'org-a:jira_token');

    assert.equal(env1.v, 2);
    assert.equal(env1.alg, 'aes-256-gcm');
    assert.equal(env1.keyId, vault.activeKeyId);
    assert.match(env1.keyId, /^[0-9a-f]{16}$/);
    assert.equal(env1.kdfSalt, null);
    assert.notEqual(env1.iv, env2.iv, 'Expected unique 96-bit IV per encryption');
    assert.notEqual(env1.ct, env2.ct, 'Expected unique ciphertext due to fresh IV');
    assert.equal(vault.needsReencryption(env1), false);

    assert.equal(vault.decryptSecret(env1, 'org-a:jira_token'), 'sk-live-secret-token-1234');

    // Legacy v: 1 envelope decryption & needsReencryption check
    const legacyIv = crypto.randomBytes(12);
    const legacyCipher = crypto.createCipheriv('aes-256-gcm', rawKey, legacyIv, { authTagLength: 16 });
    legacyCipher.setAAD(Buffer.from('org-a:legacy_key', 'utf8'));
    const legacyCt = Buffer.concat([legacyCipher.update('legacy-v1-secret', 'utf8'), legacyCipher.final()]);
    const legacyEnv = {
      v: 1,
      alg: 'aes-256-gcm',
      iv: legacyIv.toString('base64'),
      tag: legacyCipher.getAuthTag().toString('base64'),
      ct: legacyCt.toString('base64')
    };
    assert.equal(vault.decryptSecret(legacyEnv, 'org-a:legacy_key'), 'legacy-v1-secret');
    assert.equal(vault.needsReencryption(legacyEnv), true);

    // Cross-tenant AAD mismatch MUST fail with 403
    assert.throws(
      () => vault.decryptSecret(env1, 'org-b:jira_token'),
      err => err instanceof AuthRbacError && err.statusCode === 403 && /Vault decryption failed/i.test(err.message)
    );

    // Tampered ciphertext MUST fail with 403
    const ctBuf = Buffer.from(env1.ct, 'base64');
    ctBuf[0] ^= 0xff;
    assert.throws(
      () => vault.decryptSecret({ ...env1, ct: ctBuf.toString('base64') }, 'org-a:jira_token'),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );

    // Tampered auth tag MUST fail with 403
    const tagBuf = Buffer.from(env1.tag, 'base64');
    tagBuf[0] ^= 0xff;
    assert.throws(
      () => vault.decryptSecret({ ...env1, tag: tagBuf.toString('base64') }, 'org-a:jira_token'),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );

    // Tampered IV MUST fail with 403
    const ivBuf = Buffer.from(env1.iv, 'base64');
    ivBuf[0] ^= 0xff;
    assert.throws(
      () => vault.decryptSecret({ ...env1, iv: ivBuf.toString('base64') }, 'org-a:jira_token'),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );
  });

  test('SecretVault tenant-scoped CRUD isolates tenants and listMetadata never exposes plaintext', () => {
    const vault = new SecretVault('vault-passphrase-for-crud-test');
    const secretA = 'ghp_SuperSecretOrgAToken987654321';
    const shortSecret = 'pw123456';

    vault.set('org-a', 'github_token', secretA);
    vault.set('org-a', 'short_key', shortSecret);
    vault.set('org-b', 'slack_webhook', 'https://hooks.slack.com/services/T00/B00/XXX');

    assert.equal(vault.get('org-a', 'github_token'), secretA);
    assert.equal(vault.get('org-b', 'github_token'), null);

    const orgAList = vault.listMetadata('org-a');
    assert.equal(orgAList.length, 2);
    for (const item of orgAList) {
      assert.deepEqual(Object.keys(item).sort(), ['keyId', 'maskedPreview', 'name', 'needsRotation', 'updatedAt']);
      assert.equal(item.keyId, vault.activeKeyId);
      assert.equal(item.needsRotation, false);
      assert.ok(!JSON.stringify(item).includes(secretA));
      assert.ok(!JSON.stringify(item).includes(shortSecret));
    }
    const shortMeta = orgAList.find(i => i.name === 'short_key');
    assert.equal(shortMeta.maskedPreview, '****');

    assert.equal(vault.delete('org-a', 'github_token'), true);
    assert.equal(vault.get('org-a', 'github_token'), null);
    assert.equal(vault.delete('org-a', 'github_token'), false);
  });

  test('parseVaultPreviousKeys normalizes arrays, comma/newline strings, Buffers, null/undefined, and duplicates', () => {
    assert.deepEqual(parseVaultPreviousKeys(undefined), []);
    assert.deepEqual(parseVaultPreviousKeys(null), []);
    assert.deepEqual(parseVaultPreviousKeys(' , \n \r\n '), []);

    assert.deepEqual(
      parseVaultPreviousKeys('  old-key-1 , old-key-2\nold-key-1\r\n  old-key-3  , '),
      ['old-key-1', 'old-key-2', 'old-key-3']
    );

    const buf1 = Buffer.alloc(32, 0x11);
    const buf1Dup = Buffer.alloc(32, 0x11);
    const parsedArr = parseVaultPreviousKeys([
      null,
      '  alpha-key ',
      undefined,
      '',
      'alpha-key',
      buf1,
      Buffer.alloc(0),
      buf1Dup,
      'beta-key'
    ]);
    assert.equal(parsedArr.length, 3);
    assert.equal(parsedArr[0], 'alpha-key');
    assert.ok(Buffer.isBuffer(parsedArr[1]) && parsedArr[1].equals(buf1));
    assert.equal(parsedArr[2], 'beta-key');
  });

  test('SecretVault persists atomically across restarts with same passphrase via per-record kdfSalt and rejects malformed files', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-vault-persist-'));
    try {
      const storagePath = path.join(tmpDir, 'nested', 'vault.enc.json');
      const passphrase = 'persistent-enterprise-passphrase-2026';

      // Missing file starts empty; empty file also loads cleanly
      const emptyInit = new SecretVault({ masterKey: passphrase, storagePath });
      assert.equal(emptyInit.storagePath, path.resolve(storagePath));
      assert.equal(emptyInit.getRotationStatus().totalSecrets, 0);

      const envA = emptyInit.encryptSecret('secret-one', 'org-a:k1');
      const envB = emptyInit.encryptSecret('secret-two', 'org-a:k2');
      assert.equal(envA.v, 2);
      assert.match(envA.kdfSalt, /^[0-9a-f]{32}$/);
      assert.notEqual(envA.kdfSalt, envB.kdfSalt, 'Expected unique per-record kdfSalt when opts.salt is omitted');

      // Explicit opts.salt yields deterministic kdfSalt for tests
      const fixedSalt = '0123456789abcdef0123456789abcdef';
      const deterministicVault = new SecretVault({ masterKey: passphrase, salt: fixedSalt });
      const detEnv1 = deterministicVault.encryptSecret('val-1', 'org-a:d1');
      const detEnv2 = deterministicVault.encryptSecret('val-2', 'org-a:d2');
      assert.equal(detEnv1.kdfSalt, fixedSalt);
      assert.equal(detEnv2.kdfSalt, fixedSalt);
      assert.equal(deterministicVault.activeKeyId, emptyInit.activeKeyId);

      emptyInit.set('org-a', 'api_token', 'tok_live_alpha_1234567890');
      emptyInit.set('org-b', 'webhook_secret', 'whsec_beta_abcdef_987654');

      // Disk file contains structured v2 JSON, no plaintext secrets, and no leftover temp files
      assert.equal(fs.existsSync(storagePath), true);
      const rawDisk = fs.readFileSync(storagePath, 'utf8');
      assert.equal(rawDisk.includes('tok_live_alpha_1234567890'), false);
      assert.equal(rawDisk.includes('whsec_beta_abcdef_987654'), false);
      assert.equal(rawDisk.includes(passphrase), false);
      const parsedDisk = JSON.parse(rawDisk);
      assert.equal(parsedDisk.format, 'secscan-vault');
      assert.equal(parsedDisk.version, 2);
      assert.equal(parsedDisk.activeKeyId, emptyInit.activeKeyId);
      assert.equal(parsedDisk.records.length, 2);

      const siblings = fs.readdirSync(path.dirname(storagePath));
      assert.deepEqual(siblings, ['vault.enc.json']);

      // Simulate process restart with same passphrase (different random vault.saltHex, same kdfSalt in records)
      const reloadedVault = new SecretVault({ masterKey: passphrase, storagePath });
      assert.equal(reloadedVault.activeKeyId, emptyInit.activeKeyId);
      assert.notEqual(reloadedVault.saltHex, emptyInit.saltHex);
      assert.equal(reloadedVault.get('org-a', 'api_token'), 'tok_live_alpha_1234567890');
      assert.equal(reloadedVault.get('org-b', 'webhook_secret'), 'whsec_beta_abcdef_987654');

      // Delete persists across restarts
      assert.equal(reloadedVault.delete('org-b', 'webhook_secret'), true);
      const reloadedAfterDel = new SecretVault({ masterKey: passphrase, storagePath });
      assert.equal(reloadedAfterDel.get('org-b', 'webhook_secret'), null);
      assert.equal(reloadedAfterDel.get('org-a', 'api_token'), 'tok_live_alpha_1234567890');

      // Empty file does not crash startup
      const emptyFilePath = path.join(tmpDir, 'empty-vault.enc.json');
      fs.writeFileSync(emptyFilePath, '   \n', 'utf8');
      const fromEmpty = new SecretVault({ masterKey: passphrase, storagePath: emptyFilePath });
      assert.equal(fromEmpty.getRotationStatus().totalSecrets, 0);

      // Malformed JSON throws clear AuthRbacError
      const badJsonPath = path.join(tmpDir, 'bad-vault.enc.json');
      fs.writeFileSync(badJsonPath, '{not-valid-json', 'utf8');
      assert.throws(
        () => new SecretVault({ masterKey: passphrase, storagePath: badJsonPath }),
        err => err instanceof AuthRbacError && /Malformed vault storage JSON/i.test(err.message)
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('SecretVault supports zero-downtime key rotation, reencryptAll(), rotateMasterKey(), and preserves undecryptable records', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-vault-rotate-'));
    try {
      const storagePath = path.join(tmpDir, 'vault.enc.json');
      const keyV0 = 'vault-master-key-v0-ancient';
      const keyV1 = 'vault-master-key-v1-initial';
      const keyV2 = 'vault-master-key-v2-rotated';
      const keyV3 = Buffer.alloc(32, 0x9c);

      // Seed vault with v0 and v1 secrets
      const v0Vault = new SecretVault({ masterKey: keyV0, storagePath });
      v0Vault.set('org-a', 'ancient_token', 'secret_from_v0_era_123456');

      const v1Vault = new SecretVault({
        masterKey: keyV1,
        previousKeys: [keyV0],
        storagePath
      });
      v1Vault.set('org-a', 'current_token', 'secret_from_v1_era_123456');
      v1Vault.set('org-b', 'partner_token', 'partner_secret_v1_987654');

      // Step 1: Rotate SECSCAN_VAULT_KEY -> keyV2 with SECSCAN_VAULT_PREVIOUS_KEYS -> [keyV1, keyV0]
      const transitionVault = new SecretVault({
        masterKey: keyV2,
        previousKeys: `${keyV1},${keyV0}`,
        storagePath
      });
      assert.equal(transitionVault.previousKeysCount, 2);
      assert.notEqual(transitionVault.activeKeyId, v1Vault.activeKeyId);

      // Old records decrypt seamlessly in zero-downtime window
      assert.equal(transitionVault.get('org-a', 'ancient_token'), 'secret_from_v0_era_123456');
      assert.equal(transitionVault.get('org-a', 'current_token'), 'secret_from_v1_era_123456');
      assert.equal(transitionVault.get('org-b', 'partner_token'), 'partner_secret_v1_987654');

      const preStatus = transitionVault.getRotationStatus();
      assert.equal(preStatus.totalSecrets, 3);
      assert.equal(preStatus.staleKeyCount, 3);
      assert.equal(preStatus.currentKeyCount, 0);
      assert.equal(preStatus.canRetirePreviousKeys, false);

      const orgAMetaPre = transitionVault.listMetadata('org-a');
      assert.equal(orgAMetaPre.every(m => m.needsRotation === true), true);

      // Tenant-scoped reencryptAll rotates ONLY org-a, leaving org-b stale
      const scopedRotate = transitionVault.reencryptAll({ tenantId: 'org-a' });
      assert.equal(scopedRotate.rotatedCount, 2);
      assert.equal(scopedRotate.failedCount, 0);
      assert.equal(scopedRotate.status.staleKeyCount, 0);
      assert.equal(transitionVault.getRotationStatus().staleKeyCount, 1);
      assert.equal(transitionVault.getRotationStatus().canRetirePreviousKeys, false);

      // Full reencryptAll rotates remaining org-b record and counts org-a as alreadyCurrent
      const fullRotate = transitionVault.reencryptAll();
      assert.equal(fullRotate.activeKeyId, transitionVault.activeKeyId);
      assert.equal(fullRotate.rotatedCount, 1);
      assert.equal(fullRotate.alreadyCurrentCount, 2);
      assert.equal(fullRotate.failedCount, 0);
      assert.deepEqual(fullRotate.failedRecords, []);
      assert.equal(fullRotate.status.staleKeyCount, 0);
      assert.equal(fullRotate.status.currentKeyCount, 3);
      assert.equal(fullRotate.status.canRetirePreviousKeys, true);

      // Step 3: Remove previousKeys completely — all records still decrypt cleanly!
      const retiredOldKeysVault = new SecretVault({
        masterKey: keyV2,
        storagePath
      });
      assert.equal(retiredOldKeysVault.previousKeysCount, 0);
      assert.equal(retiredOldKeysVault.get('org-a', 'ancient_token'), 'secret_from_v0_era_123456');
      assert.equal(retiredOldKeysVault.get('org-a', 'current_token'), 'secret_from_v1_era_123456');
      assert.equal(retiredOldKeysVault.get('org-b', 'partner_token'), 'partner_secret_v1_987654');
      assert.equal(retiredOldKeysVault.listMetadata('org-a').every(m => m.needsRotation === false), true);

      // Live rotateMasterKey(newKey) validation & execution
      assert.throws(
        () => retiredOldKeysVault.rotateMasterKey(''),
        err => err instanceof AuthRbacError && err.statusCode === 500
      );
      const liveRotateRes = retiredOldKeysVault.rotateMasterKey(keyV3);
      assert.equal(liveRotateRes.activeKeyId, retiredOldKeysVault.activeKeyId);
      assert.equal(liveRotateRes.rotatedCount, 3);
      assert.equal(liveRotateRes.failedCount, 0);
      assert.equal(retiredOldKeysVault.previousKeysCount, 1);
      assert.equal(retiredOldKeysVault.saltHex, null);

      const postLiveReload = new SecretVault({ masterKey: keyV3, storagePath });
      assert.equal(postLiveReload.get('org-a', 'ancient_token'), 'secret_from_v0_era_123456');
      assert.equal(postLiveReload.get('org-b', 'partner_token'), 'partner_secret_v1_987654');

      // Undecryptable record preservation: write a record with an unknown key, rotate with missing previousKey
      const isolatedPath = path.join(tmpDir, 'missing-key-vault.enc.json');
      const seedMissing = new SecretVault({ masterKey: 'lost-legacy-key-alpha', storagePath: isolatedPath });
      seedMissing.set('org-z', 'orphan_secret', 'do-not-lose-this-value');

      const partialVault = new SecretVault({
        masterKey: 'new-active-key-omega',
        previousKeys: [], // intentionally missing 'lost-legacy-key-alpha'
        storagePath: isolatedPath
      });
      partialVault.set('org-z', 'fresh_secret', 'fresh-value-12345');

      const partialRotate = partialVault.reencryptAll();
      assert.equal(partialRotate.rotatedCount, 0);
      assert.equal(partialRotate.alreadyCurrentCount, 1);
      assert.equal(partialRotate.failedCount, 1);
      assert.deepEqual(partialRotate.failedRecords, [{ tenantId: 'org-z', name: 'orphan_secret' }]);
      assert.equal(partialRotate.status.staleKeyCount, 1);
      assert.equal(partialRotate.status.canRetirePreviousKeys, false);

      // Preserved orphan record can STILL be decrypted once the missing older key is supplied!
      const recoveredVault = new SecretVault({
        masterKey: 'new-active-key-omega',
        previousKeys: ['lost-legacy-key-alpha'],
        storagePath: isolatedPath
      });
      assert.equal(recoveredVault.get('org-z', 'orphan_secret'), 'do-not-lose-this-value');
      assert.equal(recoveredVault.get('org-z', 'fresh_secret'), 'fresh-value-12345');
      const recoveredRotate = recoveredVault.reencryptAll();
      assert.equal(recoveredRotate.rotatedCount, 1);
      assert.equal(recoveredRotate.failedCount, 0);
      assert.equal(recoveredRotate.status.canRetirePreviousKeys, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('reencryptPersistedSystemVariablesFile encrypts legacy plaintext secrets, rotates across keys, and preserves undecryptable entries', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sysvars-rotate-'));
    try {
      const sysVarsPath = path.join(tmpDir, 'system-variables.json');
      const vaultV1 = new SecretVault({ masterKey: 'sysvar-key-v1-alpha' });

      // Non-existent file returns zero counts cleanly without creating file
      assert.deepEqual(reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV1), {
        totalVariables: 0,
        rotatedCount: 0,
        alreadyCurrentCount: 0,
        failedCount: 0,
        failedVariables: []
      });
      assert.equal(fs.existsSync(sysVarsPath), false);

      // Seed legacy plaintext system-variables.json (mixed secret categories + non-secret username)
      const legacyVars = [
        {
          tenantId: 'org-a',
          name: 'corp_user',
          value: 'alice@example.com',
          isSecret: false,
          category: 'username'
        },
        {
          tenantId: 'org-a',
          name: 'corp_pass',
          value: 'SuperSecretPass!2026',
          isSecret: true,
          category: 'password'
        },
        {
          tenantId: 'org-a',
          name: 'corp_otp',
          value: 'JBSWY3DPEHPK3PXP',
          isSecret: false,
          category: 'otp_seed'
        },
        {
          tenantId: 'org-b',
          name: 'api_tok',
          value: 'ghp_LegacyPlaintextToken999',
          isSecret: false,
          category: 'token'
        }
      ];
      fs.writeFileSync(sysVarsPath, JSON.stringify(legacyVars, null, 2), 'utf8');

      // Pass 1: Encrypt legacy plaintext secrets under vaultV1
      const pass1 = reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV1);
      assert.equal(pass1.totalVariables, 4);
      assert.equal(pass1.rotatedCount, 3);
      assert.equal(pass1.alreadyCurrentCount, 1);
      assert.equal(pass1.failedCount, 0);

      const diskAfterPass1 = JSON.parse(fs.readFileSync(sysVarsPath, 'utf8'));
      const userEntry = diskAfterPass1.find(v => v.name === 'corp_user');
      assert.equal(userEntry.value, 'alice@example.com');
      assert.equal(userEntry.encryptedValue, undefined);

      const passEntry1 = diskAfterPass1.find(v => v.name === 'corp_pass');
      assert.equal(passEntry1.value, '[SECRET]');
      assert.equal(passEntry1.isSecret, true);
      assert.equal(passEntry1.hasValue, true);
      assert.equal(passEntry1.encryptedValue.keyId, vaultV1.activeKeyId);
      assert.equal(vaultV1.decryptSecret(passEntry1.encryptedValue, 'sysvar:org-a:corp_pass'), 'SuperSecretPass!2026');

      const otpEntry1 = diskAfterPass1.find(v => v.name === 'corp_otp');
      assert.equal(otpEntry1.value, '[SECRET]');
      assert.equal(vaultV1.decryptSecret(otpEntry1.encryptedValue, 'sysvar:org-a:corp_otp'), 'JBSWY3DPEHPK3PXP');

      // Pass 2: Key rotation v1 -> v2 + inject one undecryptable entry encrypted with unknown key
      const unknownVault = new SecretVault({ masterKey: 'unknown-forgotten-key' });
      const undecryptableEnv = unknownVault.encryptSecret('cannot-decrypt-yet', 'sysvar:org-c:lost_var');
      diskAfterPass1.push({
        tenantId: 'org-c',
        name: 'lost_var',
        value: '[SECRET]',
        isSecret: true,
        category: 'token',
        hasValue: true,
        encryptedValue: undecryptableEnv
      });
      fs.writeFileSync(sysVarsPath, JSON.stringify(diskAfterPass1, null, 2), 'utf8');

      const vaultV2 = new SecretVault({
        masterKey: 'sysvar-key-v2-beta',
        previousKeys: ['sysvar-key-v1-alpha']
      });
      const pass2 = reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV2);
      assert.equal(pass2.totalVariables, 5);
      assert.equal(pass2.rotatedCount, 3);
      assert.equal(pass2.alreadyCurrentCount, 1);
      assert.equal(pass2.failedCount, 1);
      assert.deepEqual(pass2.failedVariables, [{ tenantId: 'org-c', name: 'lost_var' }]);

      const diskAfterPass2 = JSON.parse(fs.readFileSync(sysVarsPath, 'utf8'));
      assert.equal(diskAfterPass2.length, 5, 'Undecryptable variable MUST NOT be deleted');
      assert.equal(
        vaultV2.decryptSecret(diskAfterPass2.find(v => v.name === 'corp_pass').encryptedValue, 'sysvar:org-a:corp_pass'),
        'SuperSecretPass!2026'
      );
      assert.equal(
        vaultV2.decryptSecret(diskAfterPass2.find(v => v.name === 'api_tok').encryptedValue, 'sysvar:org-b:api_tok'),
        'ghp_LegacyPlaintextToken999'
      );
      assert.deepEqual(diskAfterPass2.find(v => v.name === 'lost_var').encryptedValue, undecryptableEnv);

      // Pass 3: Adding forgotten key recovers the preserved variable cleanly
      const vaultV2WithAll = new SecretVault({
        masterKey: 'sysvar-key-v2-beta',
        previousKeys: ['sysvar-key-v1-alpha', 'unknown-forgotten-key']
      });
      const pass3 = reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV2WithAll);
      assert.equal(pass3.rotatedCount, 1);
      assert.equal(pass3.alreadyCurrentCount, 4);
      assert.equal(pass3.failedCount, 0);

      // Remove previousKeys -> all 4 secret variables decrypt with vaultV2 alone
      const vaultV2Only = new SecretVault({ masterKey: 'sysvar-key-v2-beta' });
      const finalDisk = JSON.parse(fs.readFileSync(sysVarsPath, 'utf8'));
      assert.equal(
        vaultV2Only.decryptSecret(finalDisk.find(v => v.name === 'lost_var').encryptedValue, 'sysvar:org-c:lost_var'),
        'cannot-decrypt-yet'
      );
      assert.equal(
        vaultV2Only.decryptSecret(finalDisk.find(v => v.name === 'corp_pass').encryptedValue, 'sysvar:org-a:corp_pass'),
        'SuperSecretPass!2026'
      );

      // Malformed JSON throws AuthRbacError
      fs.writeFileSync(sysVarsPath, '{corrupt', 'utf8');
      assert.throws(
        () => reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV2Only),
        err => err instanceof AuthRbacError && /Malformed system variables JSON/i.test(err.message)
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('CLI --vault-rotate rotates vault.enc.json and system-variables.json end-to-end and enforces SECSCAN_VAULT_KEY', () => {
    const cliPath = fileURLToPath(new URL('../../bin/cli.js', import.meta.url));
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-cli-vault-'));
    try {
      // --help documents --vault-rotate and --history-dir
      const helpRun = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
      assert.equal(helpRun.status, 0);
      assert.match(helpRun.stdout, /--vault-rotate/);
      assert.match(helpRun.stdout, /--history-dir/);

      // Missing SECSCAN_VAULT_KEY exits non-zero cleanly
      const envNoKey = { ...process.env };
      delete envNoKey.SECSCAN_VAULT_KEY;
      delete envNoKey.SECSCAN_VAULT_PREVIOUS_KEYS;
      const missingKeyRun = spawnSync(
        process.execPath,
        [cliPath, '--vault-rotate', '--history-dir', tmpDir, '--json'],
        { env: envNoKey, encoding: 'utf8' }
      );
      assert.notEqual(missingKeyRun.status, 0);
      assert.match(missingKeyRun.stderr, /SECSCAN_VAULT_KEY/);

      // Seed vault.enc.json with old key + system-variables.json with plaintext secret
      const oldKey = 'cli-old-vault-key-2025';
      const newKey = 'cli-new-vault-key-2026';
      const vaultFile = path.join(tmpDir, 'vault.enc.json');
      const sysVarsFile = path.join(tmpDir, 'system-variables.json');

      const seedVault = new SecretVault({ masterKey: oldKey, storagePath: vaultFile });
      seedVault.set('default', 'jira_pat', 'pat_cli_secret_value_999');

      fs.writeFileSync(
        sysVarsFile,
        JSON.stringify([
          { tenantId: 'default', name: 'svc_pass', value: 'CliSysVarPass!2026', isSecret: true, category: 'password' }
        ]),
        'utf8'
      );

      // Run CLI rotation with new SECSCAN_VAULT_KEY + old in SECSCAN_VAULT_PREVIOUS_KEYS
      const rotateRun = spawnSync(
        process.execPath,
        [cliPath, '--vault-rotate', '--history-dir', tmpDir, '--json'],
        {
          env: {
            ...process.env,
            SECSCAN_VAULT_KEY: newKey,
            SECSCAN_VAULT_PREVIOUS_KEYS: oldKey
          },
          encoding: 'utf8'
        }
      );
      assert.equal(rotateRun.status, 0, rotateRun.stderr);
      const summary = JSON.parse(rotateRun.stdout);
      assert.equal(summary.ok, true);
      assert.equal(summary.canRetirePreviousKeys, true);
      assert.equal(summary.vault.rotatedCount, 1);
      assert.equal(summary.systemVariables.rotatedCount, 1);
      assert.equal(summary.failedCount, 0);

      // Verify rotated files decrypt cleanly using ONLY newKey (no previousKeys)
      const verifyVault = new SecretVault({ masterKey: newKey, storagePath: vaultFile });
      assert.equal(verifyVault.get('default', 'jira_pat'), 'pat_cli_secret_value_999');
      const rotatedSysVars = JSON.parse(fs.readFileSync(sysVarsFile, 'utf8'));
      assert.equal(rotatedSysVars[0].value, '[SECRET]');
      assert.equal(
        verifyVault.decryptSecret(rotatedSysVars[0].encryptedValue, 'sysvar:default:svc_pass'),
        'CliSysVarPass!2026'
      );

      // Human-readable output when already rotated
      const humanRun = spawnSync(
        process.execPath,
        [cliPath, '--vault-rotate', '--history-dir', tmpDir],
        {
          env: {
            ...process.env,
            SECSCAN_VAULT_KEY: newKey
          },
          encoding: 'utf8'
        }
      );
      assert.equal(humanRun.status, 0, humanRun.stderr);
      assert.match(humanRun.stdout, /Active Key ID/);
      assert.match(humanRun.stdout, /Safe to remove SECSCAN_VAULT_PREVIOUS_KEYS/);

      // Exits 1 and preserves undecryptable record if an unknown-key secret is present
      const orphanVault = new SecretVault({ masterKey: 'unlisted-cli-orphan-key', storagePath: vaultFile });
      orphanVault.set('default', 'orphan_cli_key', 'preserve-me-cli');
      const failRun = spawnSync(
        process.execPath,
        [cliPath, '--vault-rotate', '--history-dir', tmpDir, '--json'],
        {
          env: {
            ...process.env,
            SECSCAN_VAULT_KEY: newKey,
            SECSCAN_VAULT_PREVIOUS_KEYS: oldKey
          },
          encoding: 'utf8'
        }
      );
      assert.equal(failRun.status, 1);
      const failSummary = JSON.parse(failRun.stdout);
      assert.equal(failSummary.ok, false);
      assert.equal(failSummary.failedCount, 1);
      assert.equal(failSummary.canRetirePreviousKeys, false);
      assert.deepEqual(failSummary.vault.failedRecords, [{ tenantId: 'default', name: 'orphan_cli_key' }]);

      // Confirm preserved orphan secret still decrypts when its key is provided
      const recoverCliVault = new SecretVault({
        masterKey: newKey,
        previousKeys: ['unlisted-cli-orphan-key'],
        storagePath: vaultFile
      });
      assert.equal(recoverCliVault.get('default', 'orphan_cli_key'), 'preserve-me-cli');
      assert.equal(recoverCliVault.get('default', 'jira_pat'), 'pat_cli_secret_value_999');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('FINDING-6: rotating between 32-char UTF-8 passphrase and identical-byte 32-byte raw Buffer produces distinct keyIds and rotates cleanly', () => {
    const passphrase = 'K'.repeat(32);
    const rawBuffer = Buffer.from(passphrase, 'utf8');

    const vault = new SecretVault({ masterKey: passphrase });
    const passKeyId = vault.activeKeyId;
    vault.set('org-a', 'api_secret', 'secret-bound-to-passphrase');

    const rawOnlyVault = new SecretVault({ masterKey: rawBuffer, previousKeys: [passphrase] });
    assert.notEqual(rawOnlyVault.activeKeyId, passKeyId);
    assert.equal(rawOnlyVault.previousKeysCount, 1);

    const rotToRaw = vault.rotateMasterKey(rawBuffer);
    assert.notEqual(vault.activeKeyId, passKeyId);
    assert.equal(vault.activeKeyId, rawOnlyVault.activeKeyId);
    assert.equal(vault.previousKeysCount, 1);
    assert.equal(rotToRaw.rotatedCount, 1);
    assert.equal(rotToRaw.failedCount, 0);
    assert.equal(vault.get('org-a', 'api_secret'), 'secret-bound-to-passphrase');

    // Rotating back to the identical-byte passphrase also produces a distinct transition & re-encrypts
    const rotToPass = vault.rotateMasterKey(passphrase);
    assert.equal(vault.activeKeyId, passKeyId);
    assert.equal(vault.previousKeysCount, 1);
    assert.equal(rotToPass.rotatedCount, 1);
    assert.equal(rotToPass.failedCount, 0);
    assert.equal(vault.get('org-a', 'api_secret'), 'secret-bound-to-passphrase');
  });

  test('FINDING-2: vault & sysvar storage enforces lstatSync symlink blocking (403 SYMLINK_BLOCKED), regular-file check (400), and >10 MiB cap (413)', (t) => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-vault-f2-'));
    try {
      const regularVaultFile = path.join(tmpDir, 'vault.enc.json');
      const regularSysVarFile = path.join(tmpDir, 'system-variables.json');
      const seedVault = new SecretVault({ masterKey: 'f2-guard-master-key', storagePath: regularVaultFile });
      seedVault.set('org-a', 'tok', 'secret-value-123');
      fs.writeFileSync(regularSysVarFile, '[]', 'utf8');

      // 1. Directory passed where regular file expected -> 400
      const dirAsFile = path.join(tmpDir, 'a-directory');
      fs.mkdirSync(dirAsFile);
      assert.throws(
        () => new SecretVault({ masterKey: 'f2-guard-master-key', storagePath: dirAsFile }),
        err => err instanceof AuthRbacError && err.statusCode === 400
      );
      assert.throws(
        () => reencryptPersistedSystemVariablesFile(dirAsFile, seedVault),
        err => err instanceof AuthRbacError && err.statusCode === 400
      );

      // 2. Symlink storage file blocked (403, SYMLINK_BLOCKED)
      const origLstat = fs.lstatSync;
      t.mock.method(fs, 'lstatSync', (p) => {
        const resolved = path.resolve(p);
        if (resolved === path.resolve(regularVaultFile) || resolved === path.resolve(regularSysVarFile)) {
          return { isSymbolicLink: () => true, isFile: () => false, isDirectory: () => false, size: 64 };
        }
        return origLstat.call(fs, p);
      });
      assert.throws(
        () => new SecretVault({ masterKey: 'f2-guard-master-key', storagePath: regularVaultFile }),
        err => err instanceof AuthRbacError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      assert.throws(
        () => seedVault.set('org-a', 'tok2', 'value-456'),
        err => err instanceof AuthRbacError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      assert.throws(
        () => reencryptPersistedSystemVariablesFile(regularSysVarFile, seedVault),
        err => err instanceof AuthRbacError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      t.mock.restoreAll();

      // 3. Symlink parent directory blocked (403, SYMLINK_BLOCKED)
      const symParentDir = path.join(tmpDir, 'sym-parent');
      fs.mkdirSync(symParentDir);
      const fileUnderSymParent = path.join(symParentDir, 'vault.enc.json');
      fs.writeFileSync(fileUnderSymParent, '{}', 'utf8');
      t.mock.method(fs, 'lstatSync', (p) => {
        if (path.resolve(p) === path.resolve(symParentDir)) {
          return { isSymbolicLink: () => true, isFile: () => false, isDirectory: () => false };
        }
        return origLstat.call(fs, p);
      });
      assert.throws(
        () => new SecretVault({ masterKey: 'f2-guard-master-key', storagePath: fileUnderSymParent }),
        err => err instanceof AuthRbacError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED' && /Symlink storage directory blocked/i.test(err.message)
      );
      assert.throws(
        () => reencryptPersistedSystemVariablesFile(fileUnderSymParent, seedVault),
        err => err instanceof AuthRbacError && err.statusCode === 403 && err.code === 'SYMLINK_BLOCKED'
      );
      t.mock.restoreAll();

      // 4. Oversized file (>10 MiB) rejected with 413 before readFileSync
      let readCalled = false;
      const origReadFile = fs.readFileSync;
      t.mock.method(fs, 'lstatSync', (p) => {
        const st = origLstat.call(fs, p);
        if (path.resolve(p) === path.resolve(regularVaultFile) || path.resolve(p) === path.resolve(regularSysVarFile)) {
          return {
            isSymbolicLink: () => false,
            isFile: () => true,
            isDirectory: () => false,
            size: 10 * 1024 * 1024 + 1
          };
        }
        return st;
      });
      t.mock.method(fs, 'readFileSync', (p, enc) => {
        if (path.resolve(p) === path.resolve(regularVaultFile) || path.resolve(p) === path.resolve(regularSysVarFile)) {
          readCalled = true;
        }
        return origReadFile.call(fs, p, enc);
      });
      assert.throws(
        () => new SecretVault({ masterKey: 'f2-guard-master-key', storagePath: regularVaultFile }),
        err => err instanceof AuthRbacError && err.statusCode === 413
      );
      assert.throws(
        () => reencryptPersistedSystemVariablesFile(regularSysVarFile, seedVault),
        err => err instanceof AuthRbacError && err.statusCode === 413
      );
      assert.equal(readCalled, false);
    } finally {
      t.mock.restoreAll();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('FINDING-1: reencryptPersistedSystemVariablesFile({ tenantId }) scopes rotation and leaves other tenants untouched', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secscan-sysvars-f1-'));
    try {
      const sysVarsPath = path.join(tmpDir, 'system-variables.json');
      const vaultV1 = new SecretVault({ masterKey: 'sysvar-f1-key-v1' });
      const vaultV2 = new SecretVault({ masterKey: 'sysvar-f1-key-v2', previousKeys: ['sysvar-f1-key-v1'] });

      const tenantAEnv = vaultV1.encryptSecret('tenant-a-secret-val', 'sysvar:tenant-a:a_token');
      const tenantBEnv = vaultV1.encryptSecret('tenant-b-secret-val', 'sysvar:tenant-b:b_token');

      const initialEntries = [
        {
          tenantId: 'tenant-a',
          name: 'a_token',
          value: '[SECRET]',
          isSecret: true,
          category: 'token',
          hasValue: true,
          encryptedValue: tenantAEnv,
          updatedAt: '2025-01-01T00:00:00.000Z'
        },
        {
          tenantId: 'tenant-b',
          name: 'b_token',
          value: '[SECRET]',
          isSecret: true,
          category: 'token',
          hasValue: true,
          encryptedValue: tenantBEnv,
          updatedAt: '2025-01-01T00:00:00.000Z'
        },
        {
          tenantId: 'tenant-b',
          name: 'b_plain_pass',
          value: 'PlaintextSecretForTenantB!',
          isSecret: true,
          category: 'password',
          updatedAt: '2025-01-01T00:00:00.000Z'
        }
      ];
      fs.writeFileSync(sysVarsPath, JSON.stringify(initialEntries, null, 2), 'utf8');

      assert.throws(
        () => reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV2, { tenantId: '../evil' }),
        err => err instanceof AuthRbacError && err.statusCode === 400
      );

      const scopedRes = reencryptPersistedSystemVariablesFile(sysVarsPath, vaultV2, { tenantId: 'tenant-a' });
      assert.deepEqual(scopedRes, {
        totalVariables: 1,
        rotatedCount: 1,
        alreadyCurrentCount: 0,
        failedCount: 0,
        failedVariables: []
      });

      const afterDisk = JSON.parse(fs.readFileSync(sysVarsPath, 'utf8'));
      assert.equal(afterDisk.length, 3);
      assert.equal(afterDisk[0].encryptedValue.keyId, vaultV2.activeKeyId);
      assert.equal(
        new SecretVault({ masterKey: 'sysvar-f1-key-v2' }).decryptSecret(afterDisk[0].encryptedValue, 'sysvar:tenant-a:a_token'),
        'tenant-a-secret-val'
      );
      // tenant-b entries MUST remain completely untouched
      assert.deepEqual(afterDisk[1], initialEntries[1]);
      assert.deepEqual(afterDisk[2], initialEntries[2]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('FINDING-7: normalizeSystemVariables enforces isSecret=true for secret categories and secret variable names even when isSecret: false is supplied', () => {
    const normalized = normalizeSystemVariables([
      { name: 'db_conn_hint', category: 'password', value: 'Hunter2!', isSecret: false },
      { name: 'svc_cred', category: 'token', value: 'tok_123456', isSecret: false },
      { name: 'mfa_val', category: 'otp_seed', value: 'JBSWY3DPEHPK3PXP', isSecret: false },
      { name: 'stripe_api_key', category: 'custom', value: 'sk_live_999', isSecret: false },
      { name: 'app_username', category: 'username', value: 'alice', isSecret: false }
    ]);

    const byName = Object.fromEntries(normalized.map(v => [v.name, v]));
    assert.equal(byName.db_conn_hint.isSecret, true);
    assert.equal(byName.svc_cred.isSecret, true);
    assert.equal(byName.mfa_val.isSecret, true);
    assert.equal(byName.stripe_api_key.isSecret, true);
    assert.equal(byName.app_username.isSecret, false);

    const masked = Object.fromEntries(exportSystemVariables(normalized, { includeSecrets: false }).map(v => [v.name, v]));
    assert.equal(masked.db_conn_hint.value, '[SECRET]');
    assert.equal(masked.svc_cred.value, '[SECRET]');
    assert.equal(masked.mfa_val.value, '[SECRET]');
    assert.equal(masked.stripe_api_key.value, '[SECRET]');
    assert.equal(masked.app_username.value, 'alice');
  });
});

// ============================================================================
// Part A2: Multi-Tenant AuthRbacStore, Middleware & Hash-Chained Audit Log
// ============================================================================

describe('Wave P3 Part A: Multi-Tenant AuthRbacStore, Middleware & Hash-Chained Audit Log', () => {
  test('RBAC matrix exports required roles and permissions', () => {
    assert.deepEqual(ROLES, ['admin', 'analyst', 'viewer', 'runner']);
    assert.deepEqual(ROLE_PERMISSIONS.admin, ['*']);
    assert.ok(ROLE_PERMISSIONS.analyst.includes('scans:write'));
    assert.ok(ROLE_PERMISSIONS.analyst.includes('vault:read'));
    assert.ok(!ROLE_PERMISSIONS.viewer.includes('scans:write'));
    assert.deepEqual(ROLE_PERMISSIONS.runner, ['runners:poll', 'runners:heartbeat', 'runners:complete']);
  });

  test('AuthRbacStore manages orgs, workspaces, users, API keys (hashed + expiry + revocation), and session tokens', () => {
    let nowMs = 1_750_000_000_000;
    const store = new AuthRbacStore({
      tokenSecret: 'super-strong-signing-secret-material-32',
      now: () => nowMs
    });

    store.createOrg({ tenantId: 'org-a', name: 'Org Alpha' });
    store.createOrg({ tenantId: 'org-b', name: 'Org Beta' });
    store.createWorkspace({ workspaceId: 'ws-prod', tenantId: 'org-a', name: 'Production' });

    const userA = store.createUser({
      userId: 'alice',
      tenantId: 'org-a',
      email: 'alice@orga.test',
      password: 'AlicePassword!2026',
      role: 'admin'
    });
    assert.equal(userA.role, 'admin');
    assert.equal('passwordHash' in userA, false);

    const authed = store.authenticateUser({
      tenantId: 'org-a',
      email: 'alice@orga.test',
      password: 'AlicePassword!2026'
    });
    assert.equal(authed.userId, 'alice');
    assert.throws(
      () => store.authenticateUser({ tenantId: 'org-a', email: 'alice@orga.test', password: 'WrongPassword!' }),
      err => err instanceof AuthRbacError && err.statusCode === 401
    );

    // API key creation, SHA-256 verification, revocation & expiry
    const createdKey = store.createApiKey({
      tenantId: 'org-a',
      userId: 'alice',
      role: 'analyst',
      name: 'ci-runner-key',
      expiresInMs: 5000
    });
    assert.ok(createdKey.apiKey.startsWith('secscan_'));
    const listedKeys = store.listApiKeys('org-a');
    assert.equal(listedKeys.length, 1);
    assert.equal('keyHash' in listedKeys[0], false);
    assert.equal('apiKey' in listedKeys[0], false);

    const keyPrincipal = store.verifyApiKey(createdKey.apiKey);
    assert.equal(keyPrincipal.tenantId, 'org-a');
    assert.equal(keyPrincipal.role, 'analyst');

    // Cross-tenant API key revocation blocked
    assert.throws(
      () => store.revokeApiKey('org-b', createdKey.keyId),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );

    // Privilege escalation guard: viewer user cannot mint admin API key
    store.createUser({ userId: 'bob', tenantId: 'org-a', role: 'viewer' });
    assert.throws(
      () => store.createApiKey({ tenantId: 'org-a', userId: 'bob', role: 'admin', name: 'escalate' }),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );

    // Same-tenant revocation blocks future auth
    store.revokeApiKey('org-a', createdKey.keyId);
    assert.throws(
      () => store.verifyApiKey(createdKey.apiKey),
      err => err instanceof AuthRbacError && err.statusCode === 401 && /revoked/i.test(err.message)
    );

    // Expiring API key
    const expKey = store.createApiKey({
      tenantId: 'org-a',
      role: 'viewer',
      name: 'short-lived',
      expiresInMs: 1000
    });
    assert.equal(store.verifyApiKey(expKey.apiKey).role, 'viewer');
    nowMs += 1500;
    assert.throws(
      () => store.verifyApiKey(expKey.apiKey),
      err => err instanceof AuthRbacError && err.statusCode === 401 && /expired/i.test(err.message)
    );

    // Session token signing, tamper detection & expiry
    const token = store.signSessionToken({
      tenantId: 'org-a',
      userId: 'alice',
      role: 'admin',
      ttlMs: 10_000
    });
    const verified = store.verifySessionToken(token);
    assert.equal(verified.tenantId, 'org-a');
    assert.equal(verified.userId, 'alice');
    assert.equal(verified.role, 'admin');
    assert.equal(verified.exp, nowMs + 10_000);

    // Tamper payload
    const [h, p, s] = token.split('.');
    const tamperedPayload = Buffer.from(
      JSON.stringify({ tenantId: 'org-b', userId: 'alice', role: 'admin', exp: nowMs + 99999 }),
      'utf8'
    ).toString('base64url');
    assert.throws(
      () => store.verifySessionToken(`${h}.${tamperedPayload}.${s}`),
      err => err instanceof AuthRbacError && err.statusCode === 401
    );

    // Expired session token
    nowMs += 15_000;
    assert.throws(
      () => store.verifySessionToken(token),
      err => err instanceof AuthRbacError && err.statusCode === 401 && /expired/i.test(err.message)
    );
  });

  test('AuthRbacStore.authorize enforces RBAC permissions and strict cross-tenant isolation even for admin', () => {
    const store = new AuthRbacStore({ tokenSecret: 'rbac-secret-key-at-least-16-bytes' });

    const orgAAdmin = { tenantId: 'org-a', userId: 'admin-a', role: 'admin' };
    const orgAViewer = { tenantId: 'org-a', userId: 'viewer-a', role: 'viewer' };

    assert.equal(store.authorize(orgAAdmin, 'scans:write', { targetTenantId: 'org-a' }).allowed, true);
    assert.equal(store.authorize(orgAViewer, 'scans:read', { targetTenantId: 'org-a' }).allowed, true);

    // Viewer blocked from scans:write with 403
    assert.throws(
      () => store.authorize(orgAViewer, 'scans:write', { targetTenantId: 'org-a' }),
      err => err instanceof AuthRbacError && err.statusCode === 403
    );

    // Org A admin blocked from Org B with 403
    assert.throws(
      () => store.authorize(orgAAdmin, 'scans:read', { targetTenantId: 'org-b' }),
      err => err instanceof AuthRbacError && err.statusCode === 403 && /Cross-tenant access denied/i.test(err.message)
    );
  });

  test('createAuthMiddleware passes through in local-single-user mode and fails closed when enabled', async () => {
    const store = new AuthRbacStore({ tokenSecret: 'middleware-signing-secret-32-chars' });
    store.createOrg({ tenantId: 'org-a', name: 'Org A' });
    store.createOrg({ tenantId: 'org-b', name: 'Org B' });

    // 1. Default single-user mode (enabled: false)
    const localMw = createAuthMiddleware(store, { enabled: false });
    const localReq = { url: '/api/scans', headers: {} };
    const localRes = { statusCode: 200, body: null };
    const localOut = await localMw(localReq, localRes);
    assert.deepEqual(localOut, { allowed: true, mode: 'local-single-user' });
    assert.equal(localReq.auth.mode, 'local-single-user');

    // 2. Multi-tenant mode (enabled: true)
    const enterpriseMw = createAuthMiddleware(store, {
      enabled: true,
      publicPaths: ['/healthz']
    });

    // Public path passes
    const healthOut = await enterpriseMw({ url: '/healthz', headers: {} }, { statusCode: 200 });
    assert.equal(healthOut.allowed, true);
    assert.equal(healthOut.mode, 'public');

    // Path traversal against public path blocked with 403
    const traversalRes = { statusCode: 200, body: null };
    const traversalOut = await enterpriseMw({ url: '/healthz/../api/scans', headers: {} }, traversalRes);
    assert.equal(traversalOut.allowed, false);
    assert.equal(traversalRes.statusCode, 403);

    // Missing Bearer token -> 401
    const unauthRes = { statusCode: 200, body: null };
    const unauthOut = await enterpriseMw(
      { url: '/api/scans', headers: {} },
      unauthRes,
      { permission: 'scans:read' }
    );
    assert.equal(unauthOut.allowed, false);
    assert.equal(unauthRes.statusCode, 401);

    // Viewer blocked from scans:write -> 403
    const viewerKey = store.createApiKey({ tenantId: 'org-a', role: 'viewer', name: 'viewer-key' });
    const forbiddenRes = { statusCode: 200, body: null };
    const forbiddenOut = await enterpriseMw(
      { url: '/api/scans', headers: { authorization: `Bearer ${viewerKey.apiKey}` } },
      forbiddenRes,
      { permission: 'scans:write', targetTenantId: 'org-a' }
    );
    assert.equal(forbiddenOut.allowed, false);
    assert.equal(forbiddenRes.statusCode, 403);

    // Org A admin blocked from Org B -> 403
    const adminToken = store.signSessionToken({ tenantId: 'org-a', userId: 'u-admin', role: 'admin' });
    const crossTenantRes = { statusCode: 200, body: null };
    const crossTenantOut = await enterpriseMw(
      {
        url: '/api/scans?tenantId=org-b',
        headers: { authorization: `Bearer ${adminToken}` }
      },
      crossTenantRes,
      { permission: 'scans:read' }
    );
    assert.equal(crossTenantOut.allowed, false);
    assert.equal(crossTenantRes.statusCode, 403);

    // Org A admin accessing Org A -> allowed 200
    const okReq = { url: '/api/scans', headers: { authorization: `Bearer ${adminToken}`, 'x-tenant-id': 'org-a' } };
    const okRes = { statusCode: 200, body: null };
    const okOut = await enterpriseMw(okReq, okRes, { permission: 'scans:write' });
    assert.equal(okOut.allowed, true);
    assert.equal(okOut.principal.tenantId, 'org-a');
    assert.equal(okReq.auth.authenticated, true);

    // Verify tamper-evident hash-chained audit log
    const integrity = store.verifyAuditLogIntegrity();
    assert.equal(integrity.valid, true);
    assert.ok(integrity.entriesChecked >= 6);

    // Detect tampering on cloned audit chain
    const clonedLog = store.getAuditLog({ limit: 100 });
    clonedLog[1].action = 'tampered.action';
    const tamperedIntegrity = store.verifyAuditLogIntegrity(clonedLog);
    assert.equal(tamperedIntegrity.valid, false);
    assert.equal(tamperedIntegrity.brokenAtIndex, 1);
  });
});

// ============================================================================
// Part B: RunnerJobBroker & Outbound-Only VpcRunnerAgent
// ============================================================================

describe('Wave P3 Part B: RunnerJobBroker & Outbound-Only VpcRunnerAgent', () => {
  test('RunnerJobBroker protects runner secrets, enforces HMAC replay window & signature verification', () => {
    let nowMs = 1_750_000_000_000;
    const broker = new RunnerJobBroker({ now: () => nowMs });
    const secretA = 'runner-secret-org-alpha-9876';

    broker.registerRunner({
      runnerId: 'runner-a1',
      tenantId: 'org-a',
      name: 'VPC Alpha Runner',
      labels: ['vpc-us', 'linux'],
      secret: secretA
    });

    const runners = broker.listRunners();
    assert.equal(runners.length, 1);
    assert.equal('secret' in runners[0], false);
    assert.ok(!JSON.stringify(runners).includes(secretA));

    const body = JSON.stringify({ runnerId: 'runner-a1', leaseMs: 30000 });
    const validSig = computeRunnerSignature('runner-a1', nowMs, body, secretA);

    const ok = broker.verifyRunnerSignature('runner-a1', nowMs, body, validSig);
    assert.equal(ok.valid, true);
    assert.equal(ok.tenantId, 'org-a');

    // Tampered body rejected
    assert.throws(
      () => broker.verifyRunnerSignature('runner-a1', nowMs, '{"runnerId":"runner-a1","leaseMs":99999}', validSig),
      err => err instanceof RunnerAgentError && err.statusCode === 401
    );

    // Tampered signature rejected
    const badSig = `${validSig.slice(0, -1)}${validSig.endsWith('a') ? 'b' : 'a'}`;
    assert.throws(
      () => broker.verifyRunnerSignature('runner-a1', nowMs, body, badSig),
      err => err instanceof RunnerAgentError && err.statusCode === 401
    );

    // Replay window (> 300000 ms) rejected
    const staleTs = nowMs - RUNNER_SIGNATURE_WINDOW_MS - 1;
    const staleSig = computeRunnerSignature('runner-a1', staleTs, body, secretA);
    assert.throws(
      () => broker.verifyRunnerSignature('runner-a1', staleTs, body, staleSig),
      err => err instanceof RunnerAgentError && err.statusCode === 401 && /replay window/i.test(err.message)
    );
  });

  test('RunnerJobBroker isolates tenants, checks labels, rejects forged leaseTokens, and reclaims expired leases', () => {
    let nowMs = 1_750_000_000_000;
    const broker = new RunnerJobBroker({ now: () => nowMs });

    broker.registerRunner({
      runnerId: 'runner-a1',
      tenantId: 'org-a',
      labels: ['vpc-eu', 'docker'],
      secret: 'secret-runner-a1-xxxx'
    });
    broker.registerRunner({
      runnerId: 'runner-a2',
      tenantId: 'org-a',
      labels: ['vpc-eu', 'docker'],
      secret: 'secret-runner-a2-xxxx'
    });
    broker.registerRunner({
      runnerId: 'runner-b1',
      tenantId: 'org-b',
      labels: ['vpc-eu', 'docker'],
      secret: 'secret-runner-b1-xxxx'
    });

    // SSRF target validation on enqueueJob
    assert.throws(
      () => broker.enqueueJob({ tenantId: 'org-a', target: 'http://169.254.169.254/latest/meta-data' }),
      err => err instanceof RunnerAgentError && err.statusCode === 400
    );

    const jobA = broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://app.internal-org-a.example',
      profile: 'full',
      checks: ['headers', 'cve-2025-29927'],
      labels: ['vpc-eu'],
      createdBy: 'alice'
    });
    assert.equal(jobA.status, 'queued');

    // Cross-tenant isolation: Org B runner NEVER receives Org A's queued job
    assert.equal(broker.pollJob('runner-b1'), null);

    // Org A runner claims job with short 5000ms lease
    const leased1 = broker.pollJob('runner-a1', { leaseMs: 5000 });
    assert.ok(leased1);
    assert.equal(leased1.jobId, jobA.jobId);
    assert.equal(leased1.status, 'leased');
    assert.ok(leased1.leaseToken);

    // Forged leaseToken rejected on heartbeat and completeJob
    assert.throws(
      () => broker.heartbeat('runner-a1', jobA.jobId, 'forged-lease-token-000000'),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );
    assert.throws(
      () => broker.completeJob('runner-a1', jobA.jobId, 'forged-lease-token-000000', { status: 'completed' }),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );

    // Another runner using runner-a1's valid leaseToken is also rejected
    assert.throws(
      () => broker.heartbeat('runner-a2', jobA.jobId, leased1.leaseToken),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );
    assert.throws(
      () => broker.heartbeat('runner-b1', jobA.jobId, leased1.leaseToken),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );

    // Advance clock past lease expiry -> runner-a2 reclaims expired lease
    nowMs += 6000;
    const leased2 = broker.pollJob('runner-a2', { leaseMs: 10_000 });
    assert.ok(leased2);
    assert.equal(leased2.jobId, jobA.jobId);
    assert.equal(leased2.leasedBy, 'runner-a2');
    assert.equal(leased2.attempts, 2);
    assert.notEqual(leased2.leaseToken, leased1.leaseToken);

    // Old runner-a1 token cannot complete reclaimed job
    assert.throws(
      () => broker.completeJob('runner-a1', jobA.jobId, leased1.leaseToken, { status: 'completed' }),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );

    // runner-a2 completes job
    const done = broker.completeJob('runner-a2', jobA.jobId, leased2.leaseToken, {
      status: 'completed',
      results: [{ checkId: 'headers', status: 'SAFE' }],
      summary: { total: 1, vulnerable: 0 }
    });
    assert.equal(done.status, 'completed');
    assert.equal(done.summary.total, 1);
    assert.equal('leaseToken' in done, false);

    // Org B cannot read Org A's job details
    assert.throws(
      () => broker.getJob(jobA.jobId, { tenantId: 'org-b' }),
      err => err instanceof RunnerAgentError && err.statusCode === 403
    );
  });

  test('VpcRunnerAgent executes full signed outbound poll -> heartbeat -> complete lifecycle and enforces SSRF guards', async () => {
    const broker = new RunnerJobBroker();
    const secret = 'vpc-runner-shared-hmac-secret-1';

    broker.registerRunner({
      runnerId: 'vpc-runner-1',
      tenantId: 'org-a',
      labels: ['vpc'],
      secret
    });

    const job = broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://service.example.com',
      profile: 'standard',
      checks: ['headers'],
      labels: ['vpc']
    });

    const requestLog = [];
    const mockBrokerFetcher = async (url, init = {}) => {
      assert.equal(init.method, 'POST');
      assert.equal(init.redirect, 'manual');

      const runnerId = init.headers['X-SecScan-Runner-Id'];
      const ts = init.headers['X-SecScan-Timestamp'];
      const nonce = init.headers['X-SecScan-Nonce'];
      const sig = init.headers['X-SecScan-Signature'];
      const bodyStr = init.body;

      assert.match(nonce, /^[0-9a-f]{32}$/i);

      // Broker verifies HMAC signature + per-request nonce on every outbound agent call
      broker.verifyRunnerSignature(runnerId, ts, bodyStr, sig, { nonce });

      const parsedBody = JSON.parse(bodyStr);
      const pathname = new URL(url).pathname;
      requestLog.push(pathname);

      if (pathname === '/api/runners/poll') {
        const claimed = broker.pollJob(runnerId, { leaseMs: parsedBody.leaseMs });
        return { status: 200, text: async () => JSON.stringify({ job: claimed }) };
      }
      if (pathname === '/api/runners/heartbeat') {
        const hb = broker.heartbeat(runnerId, parsedBody.jobId, parsedBody.leaseToken, {
          extendMs: parsedBody.extendMs
        });
        return { status: 200, text: async () => JSON.stringify(hb) };
      }
      if (pathname === '/api/runners/complete') {
        const completed = broker.completeJob(runnerId, parsedBody.jobId, parsedBody.leaseToken, {
          status: parsedBody.status,
          results: parsedBody.results,
          summary: parsedBody.summary,
          error: parsedBody.error
        });
        return { status: 200, text: async () => JSON.stringify(completed) };
      }
      return { status: 404, text: async () => JSON.stringify({ error: 'Not found' }) };
    };

    const agent = new VpcRunnerAgent({
      runnerId: 'vpc-runner-1',
      secret,
      brokerUrl: 'https://broker.secscan.example',
      fetcher: mockBrokerFetcher,
      dnsResolver: PUBLIC_DNS,
      leaseMs: 30_000,
      heartbeatIntervalMs: 0,
      executeScan: async (claimedJob, { heartbeat }) => {
        assert.equal(claimedJob.target, 'https://service.example.com');
        await heartbeat({ extendMs: 45_000 });
        return {
          results: [{ checkId: 'headers', status: 'VULNERABLE', severity: 'MEDIUM' }],
          summary: { total: 1, vulnerable: 1 }
        };
      }
    });

    const outcome = await agent.runOnce();
    assert.equal(outcome.status, 'completed');
    assert.equal(outcome.jobId, job.jobId);
    assert.deepEqual(requestLog, [
      '/api/runners/poll',
      '/api/runners/heartbeat',
      '/api/runners/complete'
    ]);

    const storedJob = broker.getJob(job.jobId, { tenantId: 'org-a' });
    assert.equal(storedJob.status, 'completed');
    assert.equal(storedJob.summary.vulnerable, 1);

    // Second poll sees idle queue
    const idleOutcome = await agent.runOnce();
    assert.equal(idleOutcome.status, 'idle');

    // SSRF protections on VpcRunnerAgent
    assert.throws(
      () => new VpcRunnerAgent({
        runnerId: 'vpc-runner-1',
        secret,
        brokerUrl: 'http://broker.secscan.example',
        allowPrivate: false
      }),
      err => err instanceof RunnerAgentError && err.statusCode === 400
    );

    let rebindFetcherCalled = false;
    const rebindAgent = new VpcRunnerAgent({
      runnerId: 'vpc-runner-1',
      secret,
      brokerUrl: 'https://rebind.secscan.example',
      dnsResolver: async () => [{ address: '169.254.169.254', family: 4 }],
      fetcher: async () => {
        rebindFetcherCalled = true;
        return { status: 200, text: async () => '{}' };
      },
      executeScan: async () => ({ results: [] })
    });
    await assert.rejects(
      () => rebindAgent.poll(),
      err => err instanceof RunnerAgentError && err.statusCode === 400
    );
    assert.equal(rebindFetcherCalled, false);

    // 3xx redirect from broker blocked
    const redirectAgent = new VpcRunnerAgent({
      runnerId: 'vpc-runner-1',
      secret,
      brokerUrl: 'https://broker.secscan.example',
      dnsResolver: PUBLIC_DNS,
      fetcher: async () => ({ status: 302, headers: new Map([['location', 'https://169.254.169.254/']]), text: async () => '' })
    });
    await assert.rejects(
      () => redirectAgent.poll(),
      err => err instanceof RunnerAgentError && err.statusCode === 502 && /redirect/i.test(err.message)
    );
  });

  test('VpcRunnerAgent sends automatic background heartbeats, reports failed scans, and enforces result payload limits', async () => {
    const broker = new RunnerJobBroker({ maxResultBytes: 2048 });
    const secret = 'vpc-runner-hb-secret-1234';

    broker.registerRunner({
      runnerId: 'vpc-hb-runner',
      tenantId: 'org-a',
      labels: ['vpc'],
      secret
    });

    const job1 = broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://slow.example.com',
      labels: ['vpc']
    });
    const job2 = broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://failing.example.com',
      labels: ['vpc']
    });

    const pathsHit = [];
    const brokerFetcher = async (url, init = {}) => {
      const runnerId = init.headers['X-SecScan-Runner-Id'];
      const ts = init.headers['X-SecScan-Timestamp'];
      const nonce = init.headers['X-SecScan-Nonce'];
      const sig = init.headers['X-SecScan-Signature'];
      assert.match(nonce, /^[0-9a-f]{32}$/i);
      broker.verifyRunnerSignature(runnerId, ts, init.body, sig, { nonce });

      const body = JSON.parse(init.body);
      const pathname = new URL(url).pathname;
      pathsHit.push(pathname);

      if (pathname === '/api/runners/poll') {
        return { status: 200, text: async () => JSON.stringify({ job: broker.pollJob(runnerId, { leaseMs: body.leaseMs }) }) };
      }
      if (pathname === '/api/runners/heartbeat') {
        return {
          status: 200,
          text: async () => JSON.stringify(broker.heartbeat(runnerId, body.jobId, body.leaseToken, { extendMs: body.extendMs }))
        };
      }
      if (pathname === '/api/runners/complete') {
        return {
          status: 200,
          text: async () => JSON.stringify(broker.completeJob(runnerId, body.jobId, body.leaseToken, body))
        };
      }
      return { status: 404, text: async () => '{}' };
    };

    const agent = new VpcRunnerAgent({
      runnerId: 'vpc-hb-runner',
      secret,
      brokerUrl: 'https://broker.secscan.example',
      fetcher: brokerFetcher,
      dnsResolver: PUBLIC_DNS,
      leaseMs: 500,
      heartbeatIntervalMs: 15
    });

    // Job 1: periodic background heartbeat triggers during 50ms scan
    const res1 = await agent.runOnce({
      executeScan: async () => {
        await new Promise(resolve => setTimeout(resolve, 50));
        return [{ checkId: 'tls', status: 'SAFE' }];
      }
    });
    assert.equal(res1.status, 'completed');
    assert.ok(pathsHit.includes('/api/runners/heartbeat'), 'Expected automatic background heartbeat');

    // Job 2: throwing executeScan reports failed status back to broker
    const res2 = await agent.runOnce({
      executeScan: async () => {
        throw new Error('Target timed out inside VPC');
      }
    });
    assert.equal(res2.status, 'failed');
    const storedJob2 = broker.getJob(job2.jobId, { tenantId: 'org-a' });
    assert.equal(storedJob2.status, 'failed');
    assert.match(storedJob2.error, /Target timed out inside VPC/);

    // Job 3: oversized result payload rejected by broker (413)
    const job3 = broker.enqueueJob({ tenantId: 'org-a', target: 'https://huge.example.com', labels: ['vpc'] });
    const leased3 = broker.pollJob('vpc-hb-runner');
    assert.throws(
      () => broker.completeJob('vpc-hb-runner', job3.jobId, leased3.leaseToken, {
        status: 'completed',
        results: 'A'.repeat(4096)
      }),
      err => err instanceof RunnerAgentError && err.statusCode === 413
    );
  });

  test('FINDING-3: computeRunnerSignature nonce binding and RunnerJobBroker bounded single-use replay cache', () => {
    let nowMs = 1_750_000_000_000;
    const broker = new RunnerJobBroker({ now: () => nowMs });
    const secret = 'runner-replay-secret-material-9876';
    broker.registerRunner({
      runnerId: 'runner-replay',
      tenantId: 'org-a',
      secret
    });

    const body = JSON.stringify({ runnerId: 'runner-replay', leaseMs: 10000 });
    const nonce1 = '0123456789abcdef0123456789abcdef';
    const nonce2 = 'fedcba9876543210fedcba9876543210';

    const sigWithNonce = computeRunnerSignature('runner-replay', nowMs, body, secret, { nonce: nonce1 });
    const sigNoNonce = computeRunnerSignature('runner-replay', nowMs, body, secret);
    assert.notEqual(sigWithNonce, sigNoNonce);

    // Verification succeeds first time with nonce
    assert.equal(
      broker.verifyRunnerSignature('runner-replay', nowMs, body, sigWithNonce, { nonce: nonce1 }).valid,
      true
    );

    // Exact replay with same nonce MUST fail with 401
    assert.throws(
      () => broker.verifyRunnerSignature('runner-replay', nowMs, body, sigWithNonce, { nonce: nonce1 }),
      err => err instanceof RunnerAgentError && err.statusCode === 401 && /Replay detected/i.test(err.message)
    );

    // Omitting nonce on a nonce-signed request fails signature check
    assert.throws(
      () => broker.verifyRunnerSignature('runner-replay', nowMs, body, sigWithNonce),
      err => err instanceof RunnerAgentError && err.statusCode === 401
    );

    // Different nonce with fresh signature succeeds
    const sigWithNonce2 = computeRunnerSignature('runner-replay', nowMs, body, secret, { nonce: nonce2 });
    assert.equal(
      broker.verifyRunnerSignature('runner-replay', nowMs, body, sigWithNonce2, { nonce: nonce2 }).valid,
      true
    );

    // Backward-compatible nonceless signature works once, then replay (even with uppercase hex) fails with 401
    assert.equal(
      broker.verifyRunnerSignature('runner-replay', nowMs, body, sigNoNonce).valid,
      true
    );
    assert.throws(
      () => broker.verifyRunnerSignature('runner-replay', nowMs, body, sigNoNonce.toUpperCase()),
      err => err instanceof RunnerAgentError && err.statusCode === 401 && /Replay detected/i.test(err.message)
    );

    // Newline injection in nonce is rejected
    assert.throws(
      () => computeRunnerSignature('runner-replay', nowMs, body, secret, { nonce: 'abc\ninjected' }),
      err => err instanceof RunnerAgentError && err.statusCode === 400
    );

    // VpcRunnerAgent generates distinct 16-byte hex X-SecScan-Nonce per signRequest call
    const agent = new VpcRunnerAgent({
      runnerId: 'runner-replay',
      secret,
      brokerUrl: 'https://broker.secscan.example',
      dnsResolver: PUBLIC_DNS,
      fetcher: async () => ({ status: 200, text: async () => '{}' })
    });
    const hdrs1 = agent.signRequest(body, nowMs);
    const hdrs2 = agent.signRequest(body, nowMs);
    assert.match(hdrs1['X-SecScan-Nonce'], /^[0-9a-f]{32}$/);
    assert.match(hdrs2['X-SecScan-Nonce'], /^[0-9a-f]{32}$/);
    assert.notEqual(hdrs1['X-SecScan-Nonce'], hdrs2['X-SecScan-Nonce']);

    // Bounded cache: > MAX_SEEN_SIGNATURES (10,000) evicts oldest and remains bounded
    const totalEntries = MAX_SEEN_SIGNATURES + 5;
    let firstSig = null;
    let firstNonce = null;
    let lastSig = null;
    let lastNonce = null;
    for (let i = 0; i < totalEntries; i += 1) {
      const n = `nonce_${i}`;
      const s = computeRunnerSignature('runner-replay', nowMs, body, secret, { nonce: n });
      assert.equal(broker.verifyRunnerSignature('runner-replay', nowMs, body, s, { nonce: n }).valid, true);
      if (i === 0) {
        firstSig = s;
        firstNonce = n;
      }
      if (i === totalEntries - 1) {
        lastSig = s;
        lastNonce = n;
      }
    }
    // Latest entry is still in cache -> replay rejected
    assert.throws(
      () => broker.verifyRunnerSignature('runner-replay', nowMs, body, lastSig, { nonce: lastNonce }),
      err => err instanceof RunnerAgentError && err.statusCode === 401 && /Replay detected/i.test(err.message)
    );
    // Oldest entry was evicted when exceeding 10,000 -> verify succeeds (and clock pruning test)
    assert.equal(
      broker.verifyRunnerSignature('runner-replay', nowMs, body, firstSig, { nonce: firstNonce }).valid,
      true
    );

    // Advance clock beyond RUNNER_SIGNATURE_WINDOW_MS: expired entries are pruned cleanly
    nowMs += RUNNER_SIGNATURE_WINDOW_MS + 1;
    const postWindowNonce = 'post_window_nonce_1';
    const postWindowSig = computeRunnerSignature('runner-replay', nowMs, body, secret, { nonce: postWindowNonce });
    assert.equal(
      broker.verifyRunnerSignature('runner-replay', nowMs, body, postWindowSig, { nonce: postWindowNonce }).valid,
      true
    );
  });

  test('FINDING-8: VpcRunnerAgent uses IP-pinned dialPinnedSourceIpRequest / pinnedDialer instead of globalThis.fetch when no custom fetcher is injected', async () => {
    const broker = new RunnerJobBroker();
    const secret = 'vpc-pinned-dialer-secret-9876';
    broker.registerRunner({
      runnerId: 'vpc-pinned-1',
      tenantId: 'org-a',
      secret
    });
    broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://target.example.com'
    });

    const originalFetch = globalThis.fetch;
    let globalFetchCalled = false;
    globalThis.fetch = async () => {
      globalFetchCalled = true;
      throw new Error('Raw unpinned globalThis.fetch MUST NOT be called by VpcRunnerAgent');
    };

    try {
      const dialCalls = [];
      const pinnedAgent = new VpcRunnerAgent({
        runnerId: 'vpc-pinned-1',
        secret,
        brokerUrl: 'https://broker.secscan.example',
        allowPrivate: false,
        dnsResolver: async () => [{ address: '93.184.216.34', family: 4 }],
        pinnedDialer: async (targetUrl, opts) => {
          dialCalls.push({ targetUrl, opts });
          const hdrs = opts.headers;
          broker.verifyRunnerSignature(
            hdrs['X-SecScan-Runner-Id'],
            hdrs['X-SecScan-Timestamp'],
            opts.body,
            hdrs['X-SecScan-Signature'],
            { nonce: hdrs['X-SecScan-Nonce'] }
          );
          const parsedBody = JSON.parse(opts.body);
          const claimed = broker.pollJob(parsedBody.runnerId, { leaseMs: parsedBody.leaseMs });
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            text: JSON.stringify({ job: claimed })
          };
        }
      });

      const job = await pinnedAgent.poll();
      assert.ok(job && job.jobId);
      assert.equal(globalFetchCalled, false);
      assert.equal(dialCalls.length, 1);
      assert.equal(dialCalls[0].targetUrl, 'https://broker.secscan.example/api/runners/poll');
      assert.deepEqual(dialCalls[0].opts.resolvedIps, ['93.184.216.34']);
      assert.equal(dialCalls[0].opts.followRedirects, false);
      assert.equal(dialCalls[0].opts.tlsRejectUnauthorized, true);

      // DNS rebinding to private IP blocks BEFORE pinnedDialer is invoked
      let rebindDialerCalled = false;
      const rebindAgent = new VpcRunnerAgent({
        runnerId: 'vpc-pinned-1',
        secret,
        brokerUrl: 'https://evil-rebind.secscan.example',
        allowPrivate: false,
        dnsResolver: async () => [{ address: '127.0.0.1', family: 4 }],
        pinnedDialer: async () => {
          rebindDialerCalled = true;
          return { status: 200, headers: {}, text: '{}' };
        }
      });
      await assert.rejects(
        () => rebindAgent.poll(),
        err => err instanceof RunnerAgentError && err.statusCode === 400
      );
      assert.equal(rebindDialerCalled, false);

      // Real loopback HTTP using default dialPinnedSourceIpRequest (no custom fetcher, no pinnedDialer)
      const loopbackBroker = new RunnerJobBroker();
      loopbackBroker.registerRunner({
        runnerId: 'vpc-loopback-1',
        tenantId: 'org-a',
        secret
      });
      const expectedJob = loopbackBroker.enqueueJob({
        tenantId: 'org-a',
        target: 'https://service.example.com'
      });

      const mockHttp = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', () => {
          const bodyStr = Buffer.concat(chunks).toString('utf8');
          loopbackBroker.verifyRunnerSignature(
            req.headers['x-secscan-runner-id'],
            req.headers['x-secscan-timestamp'],
            bodyStr,
            req.headers['x-secscan-signature'],
            { nonce: req.headers['x-secscan-nonce'] }
          );
          const claimed = loopbackBroker.pollJob(req.headers['x-secscan-runner-id']);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ job: claimed }));
        });
      });

      await new Promise((resolve, reject) => {
        mockHttp.once('error', reject);
        mockHttp.listen(0, '127.0.0.1', resolve);
      });

      try {
        const addr = mockHttp.address();
        const livePinnedAgent = new VpcRunnerAgent({
          runnerId: 'vpc-loopback-1',
          secret,
          brokerUrl: `http://127.0.0.1:${addr.port}`,
          allowPrivate: true
        });
        const polled = await livePinnedAgent.poll();
        assert.equal(polled.jobId, expectedJob.jobId);
        assert.equal(globalFetchCalled, false);
      } finally {
        mockHttp.closeAllConnections?.();
        await new Promise(resolve => mockHttp.close(resolve));
      }
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  test('CYCLE2-FINDING-2: allowPrivate: true still enforces TLS certificate verification and forwards full resolvedIps array unless allowSelfSignedTls: true is set', async () => {
    const secret = 'vpc-tls-strict-secret-9876';
    const broker = new RunnerJobBroker();
    broker.registerRunner({
      runnerId: 'vpc-tls-runner',
      tenantId: 'org-a',
      secret
    });
    const expectedJob = broker.enqueueJob({
      tenantId: 'org-a',
      target: 'https://service.example.com'
    });

    // 1. Mock pinnedDialer verifies allowPrivate: true still passes tlsRejectUnauthorized: true & full resolvedIps array
    const seenDialCalls = [];
    const multiIpAgent = new VpcRunnerAgent({
      runnerId: 'vpc-tls-runner',
      secret,
      brokerUrl: 'https://broker.internal.local',
      allowPrivate: true,
      dnsResolver: async () => [
        { address: '10.10.0.1', family: 4 },
        { address: '10.10.0.2', family: 4 }
      ],
      pinnedDialer: async (targetUrl, opts) => {
        seenDialCalls.push({ targetUrl, opts });
        return { status: 204, headers: {}, text: '' };
      }
    });
    await multiIpAgent.poll();
    assert.equal(seenDialCalls.length, 1);
    assert.equal(seenDialCalls[0].opts.tlsRejectUnauthorized, true);
    assert.deepEqual(seenDialCalls[0].opts.resolvedIps, ['10.10.0.1', '10.10.0.2']);

    // 2. Real self-signed mismatched HTTPS broker server on 127.0.0.1
    const derLen = (n) => {
      if (n < 128) return Buffer.from([n]);
      const bytes = [];
      let v = n;
      while (v > 0) {
        bytes.unshift(v & 0xff);
        v >>= 8;
      }
      return Buffer.from([0x80 | bytes.length, ...bytes]);
    };
    const tlv = (tag, ...parts) => {
      const body = Buffer.concat(parts);
      return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
    };
    const derInt = (buf) => tlv(0x02, (buf[0] & 0x80) ? Buffer.concat([Buffer.from([0]), buf]) : buf);

    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    const algId = tlv(0x30, Buffer.from('06092a864886f70d01010b', 'hex'), Buffer.from([0x05, 0x00]));
    const rdn = tlv(0x30, tlv(0x31, tlv(0x30, Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from('wrong-broker.invalid', 'utf8')))));
    const validity = tlv(0x30, tlv(0x17, Buffer.from('240101000000Z')), tlv(0x17, Buffer.from('490101000000Z')));
    const tbs = tlv(0x30, tlv(0xa0, derInt(Buffer.from([2]))), derInt(crypto.randomBytes(8)), algId, rdn, validity, rdn, spki);
    const sig = crypto.sign('sha256', tbs, privateKey);
    const certDer = tlv(0x30, tbs, algId, tlv(0x03, Buffer.concat([Buffer.from([0]), sig])));
    const certPem = `-----BEGIN CERTIFICATE-----\n${certDer.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
    const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

    const tlsBrokerServer = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        broker.verifyRunnerSignature(
          req.headers['x-secscan-runner-id'],
          req.headers['x-secscan-timestamp'],
          bodyStr,
          req.headers['x-secscan-signature'],
          { nonce: req.headers['x-secscan-nonce'] }
        );
        const claimed = broker.pollJob(req.headers['x-secscan-runner-id']);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ job: claimed }));
      });
    });

    await new Promise((resolve, reject) => {
      tlsBrokerServer.once('error', reject);
      tlsBrokerServer.listen(0, '127.0.0.1', resolve);
    });

    try {
      const { port } = tlsBrokerServer.address();

      // Default allowPrivate: true MUST reject self-signed mismatched cert
      const strictPrivateAgent = new VpcRunnerAgent({
        runnerId: 'vpc-tls-runner',
        secret,
        brokerUrl: `https://127.0.0.1:${port}`,
        allowPrivate: true
      });
      await assert.rejects(
        () => strictPrivateAgent.poll(),
        err => err instanceof RunnerAgentError && err.statusCode === 502 && /self-signed|certificate|altname|hostname|TLS|verify/i.test(err.message)
      );

      // Explicit allowSelfSignedTls: true permits self-signed internal broker cert
      const optInSelfSignedAgent = new VpcRunnerAgent({
        runnerId: 'vpc-tls-runner',
        secret,
        brokerUrl: `https://127.0.0.1:${port}`,
        allowPrivate: true,
        allowSelfSignedTls: true
      });
      const polled = await optInSelfSignedAgent.poll();
      assert.equal(polled.jobId, expectedJob.jobId);
    } finally {
      tlsBrokerServer.closeAllConnections?.();
      await new Promise(resolve => tlsBrokerServer.close(resolve));
    }
  });
});
