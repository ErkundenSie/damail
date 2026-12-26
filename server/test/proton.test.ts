import assert from 'node:assert/strict';
import test from 'node:test';
import * as openpgp from 'openpgp';
import { simpleParser } from 'mailparser';
import { headerBlock } from '../src/lib/list-headers.js';
import { parseAuthResults } from '../src/lib/phishing.js';
import {
  bcryptBase64,
  computeKeyPassphrase,
  decodeProtonSecret,
  decryptProtonAttachmentBytes,
  decryptProtonMessageToMime,
  encodeProtonSecret,
  expandHash,
  splitPgpPackets,
} from '../src/sync/proton.js';

test('encodeProtonSecret / decodeProtonSecret roundtrip', () => {
  const enc = encodeProtonSecret({
    password: 'my-secret-password',
    uid: 'uid-123',
    accessToken: 'at-456',
    refreshToken: 'rt-789',
    expiresAt: 9999999999,
  });
  const dec = decodeProtonSecret(enc);
  assert.equal(dec.password, 'my-secret-password');
  assert.equal(dec.uid, 'uid-123');
  assert.equal(dec.accessToken, 'at-456');
  assert.equal(dec.refreshToken, 'rt-789');
  assert.equal(dec.expiresAt, 9999999999);
});

test('bcryptBase64 and expandHash produce expected lengths', () => {
  const salt = Buffer.alloc(16, 0x41);
  const b64 = bcryptBase64(salt);
  assert.equal(b64.length, 22);
  const expanded = expandHash(Buffer.from('hello'));
  assert.equal(expanded.length, 256);
  const kp = computeKeyPassphrase('password123', salt.toString('base64'));
  assert.equal(kp.length, 31);
});

test('decryptProtonMessageToMime decrypts PGP armored HTML body and synthesizes valid MIME', async () => {
  const { privateKey: armoredPriv, publicKey: armoredPub } = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519Legacy',
    userIDs: [{ name: 'Test', email: 'test@proton.me' }],
    passphrase: 'key-passphrase',
  });
  const privKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: armoredPriv }),
    passphrase: 'key-passphrase',
  });
  const pubKey = await openpgp.readKey({ armoredKey: armoredPub });
  const encrypted = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: '<html><body><p>验证码：<b>739201</b></p></body></html>' }),
    encryptionKeys: pubKey,
  });

  const mime = await decryptProtonMessageToMime(
    'test@proton.me',
    {
      ID: 'pm-msg-1',
      Subject: 'Proton 安全验证码',
      Sender: { Name: 'Proton Team', Address: 'noreply@proton.me' },
      ToList: [{ Address: 'test@proton.me' }],
      Time: 1766587000,
      MIMEType: 'text/html',
      ExternalID: '<ext-123@proton.me>',
      Body: String(encrypted),
    },
    [privKey],
  );
  const parsed = await simpleParser(mime);
  assert.equal(parsed.subject, 'Proton 安全验证码');
  assert.equal(parsed.from?.value[0]?.address, 'noreply@proton.me');
  assert.equal(parsed.messageId, '<ext-123@proton.me>');
  assert.ok(String(parsed.html).includes('739201'));
});

test('splitPgpPackets + decryptProtonAttachmentBytes roundtrip and embeds attachment in MIME', async () => {
  const { privateKey: armoredPriv, publicKey: armoredPub } = await openpgp.generateKey({
    type: 'ecc',
    curve: 'curve25519Legacy',
    userIDs: [{ name: 'AttTest', email: 'att@proton.me' }],
    passphrase: 'pw',
  });
  const privKey = await openpgp.decryptKey({
    privateKey: await openpgp.readPrivateKey({ armoredKey: armoredPriv }),
    passphrase: 'pw',
  });
  const pubKey = await openpgp.readKey({ armoredKey: armoredPub });

  const origBytes = Buffer.from('Proton secret attachment payload 123456', 'utf8');
  const encBinary = await openpgp.encrypt({
    message: await openpgp.createMessage({ binary: new Uint8Array(origBytes) }),
    encryptionKeys: pubKey,
    format: 'binary',
  });
  const { keyPackets, dataPacket } = await splitPgpPackets(encBinary);
  assert.ok(keyPackets.length > 0);
  assert.ok(dataPacket.length > 0);

  const decryptedAtt = await decryptProtonAttachmentBytes(Buffer.from(keyPackets).toString('base64'), dataPacket, [privKey]);
  assert.deepEqual(decryptedAtt, origBytes);

  const encBody = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: '<p>带加密附件的邮件</p>' }),
    encryptionKeys: pubKey,
  });
  const mime = await decryptProtonMessageToMime(
    'att@proton.me',
    {
      ID: 'pm-msg-2',
      Subject: 'Proton 附件测试',
      Sender: { Address: 'sender@proton.me' },
      ToList: [{ Address: 'att@proton.me' }],
      Time: 1766587100,
      MIMEType: 'text/html',
      Header: 'Return-Path: <sender@proton.me>\r\nAuthentication-Results: mail.protonmail.ch; dmarc=pass; spf=pass; dkim=pass\r\n',
      Body: String(encBody),
    },
    [privKey],
    [{ filename: '加密文档.txt', contentType: 'text/plain', content: decryptedAtt }],
  );
  const auth = parseAuthResults(headerBlock(mime));
  assert.equal(auth?.dmarc, 'pass');
  assert.equal(auth?.spf, 'pass');
  assert.equal(auth?.dkim, 'pass');
  const parsed = await simpleParser(mime);
  assert.ok(String(parsed.html).includes('带加密附件的邮件'));
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0]?.filename, '加密文档.txt');
  assert.deepEqual(parsed.attachments[0]?.content, origBytes);
});
