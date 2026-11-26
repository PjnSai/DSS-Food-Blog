// Tests for encryption, password hashing and encrypted user data.

import dotenv from 'dotenv';
import { expect } from 'chai';
import bcrypt from 'bcrypt';
import { encrypt, decrypt, hashPassword, verifyPassword, encryptInfo, decryptInfo, sealDisplayName, openDisplayName } from '../../utils/crypto.js';

dotenv.config({ path: '.env.test' });

/*****************************
 * CRYPTOGRAPHIC TESTS
 *****************************/
describe('Cryptography', function() {
  const testKey = Buffer.from('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex');
  
  describe('Symmetric Encryption', function() {
    it('should correctly encrypt and decrypt messages', function() {
      const plaintext = 'This is a secret message';
      const encrypted = encrypt(Buffer.from(plaintext, 'utf8'), testKey);
      const decrypted = decrypt(encrypted, testKey);
      
      expect(decrypted.toString('utf8')).to.equal(plaintext);
    });
    
    it('should produce different ciphertexts for the same plaintext', function() {
      const plaintext = 'This is a secret message';
      const encrypted1 = encrypt(Buffer.from(plaintext, 'utf8'), testKey);
      const encrypted2 = encrypt(Buffer.from(plaintext, 'utf8'), testKey);
      
      expect(encrypted1.toString('hex')).to.not.equal(encrypted2.toString('hex'));
    });
    
    it('should throw error when decrypting with wrong key', function() {
      const plaintext = 'This is a secret message';
      const encrypted = encrypt(Buffer.from(plaintext, 'utf8'), testKey);
      const wrongKey = Buffer.from('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'hex');
      
      expect(() => decrypt(encrypted, wrongKey)).to.throw();
    });

    it('should store a 12-byte random IV, the ciphertext and a 16-byte tag', function() {
      const a = encrypt(Buffer.from('abc', 'utf8'), testKey);
      const b = encrypt(Buffer.from('abc', 'utf8'), testKey);
      expect(a).to.have.length(12 + 3 + 16);
      expect(a.subarray(0, 12).equals(b.subarray(0, 12)), 'IV is never reused').to.be.false;
    });

    it('should refuse ciphertext that was changed anywhere (GCM integrity)', function() {
      const encrypted = encrypt(Buffer.from('john.doe@example.com', 'utf8'), testKey);
      for (const [where, index] of [['IV', 0], ['ciphertext', 12], ['tag', encrypted.length - 1]]) {
        const tampered = Buffer.from(encrypted);
        tampered[index] ^= 0x01;
        expect(() => decrypt(tampered, testKey), where).to.throw();
      }
    });
  });

  describe('Display name in the session', function() {
    it('should round-trip and never hold the name in plain text', function() {
      const sealed = sealDisplayName('Ann', 'Bee', testKey);
      expect(Buffer.from(sealed, 'base64').toString('utf8')).to.not.contain('Ann');
      expect(openDisplayName(sealed, testKey)).to.deep.equal({ firstname: 'Ann', lastname: 'Bee' });
    });

    it('should give empty names, not an error, for a damaged or foreign value', function() {
      const sealed = sealDisplayName('Ann', 'Bee', testKey);
      const otherKey = Buffer.alloc(32, 7);
      for (const bad of ['', 'not-base64!', sealed.slice(0, -4) + 'AAAA', null]) {
        expect(openDisplayName(bad, testKey), String(bad)).to.deep.equal({ firstname: '', lastname: '' });
      }
      expect(openDisplayName(sealed, otherKey)).to.deep.equal({ firstname: '', lastname: '' });
    });
  });
  
  describe('Password Hashing & Verification', function() {
    // Mock process.env.PEPPER
    before(function() {
      process.env.PEPPER = 'test-pepper-value';
    });
    
    it('should hash passwords with salt and pepper', async function() {
      const password = 'StrongP@ssw0rd';
      const hash = await hashPassword(password);
      
      // Labelled bcrypt hash: prefix, cost, then the 53-character salt and hash
      expect(hash).to.match(/^v2:\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/);
    });
    
    it('should verify correct passwords', async function() {
      const password = 'StrongP@ssw0rd';
      const hash = await hashPassword(password);
      const result = await verifyPassword(password, hash);
      
      expect(result).to.be.true;
    });
    
    it('should reject incorrect passwords', async function() {
      const password = 'StrongP@ssw0rd';
      const wrongPassword = 'WrongP@ssw0rd';
      const hash = await hashPassword(password);
      const result = await verifyPassword(wrongPassword, hash);
      
      expect(result).to.be.false;
    });

    it('should not ignore characters after the 72nd byte', async function() {
      const long = 'A1b'.repeat(30); // 90 characters
      const hash = await hashPassword(long);
      expect(await verifyPassword(long, hash)).to.be.true;
      expect(await verifyPassword(long.slice(0, 80) + 'X', hash)).to.be.false;
    });

    it('should depend on the pepper', async function() {
      const hash = await hashPassword('StrongP@ssw0rd');
      const original = process.env.PEPPER;
      process.env.PEPPER = 'a-different-pepper-value';
      try {
        expect(await verifyPassword('StrongP@ssw0rd', hash)).to.be.false;
      } finally {
        process.env.PEPPER = original;
      }
    });

    it('should still verify hashes made before the v2 scheme', async function() {
      const legacy = await bcrypt.hash('StrongP@ssw0rd' + process.env.PEPPER, 10);
      expect(await verifyPassword('StrongP@ssw0rd', legacy)).to.be.true;
      expect(await verifyPassword('WrongP@ssw0rd', legacy)).to.be.false;
    });
  });
  
  describe('User Data Encryption', function() {
    it('should encrypt and decrypt user information correctly', function() {
      const firstname = 'John';
      const lastname = 'Doe';
      const email = 'john.doe@example.com';
      const phone = '1234567890';
      
      const encrypted = encryptInfo(firstname, lastname, email, phone, testKey);
      
      expect(encrypted.firstname).to.be.a('string');
      expect(encrypted.lastname).to.be.a('string');
      expect(encrypted.email).to.be.a('string');
      expect(encrypted.phone).to.be.a('string');
      
      // Check if values are actually encrypted
      expect(encrypted.firstname).to.not.equal(firstname);
      expect(encrypted.email).to.not.equal(email);
      
      const decrypted = decryptInfo(encrypted, testKey);
      
      expect(decrypted.firstname).to.equal(firstname);
      expect(decrypted.lastname).to.equal(lastname);
      expect(decrypted.email).to.equal(email);
      expect(decrypted.phone).to.equal(phone);
    });
    
    it('should handle null phone values', function() {
      const firstname = 'John';
      const lastname = 'Doe';
      const email = 'john.doe@example.com';
      const phone = null;
      
      const encrypted = encryptInfo(firstname, lastname, email, phone, testKey);
      expect(encrypted.phone).to.be.null;
      
      const decrypted = decryptInfo(encrypted, testKey);
      expect(decrypted.phone).to.be.null;
    });
  });
});
