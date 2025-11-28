/**
 * Test suite for typage-ssh package
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { encrypt, decrypt, KeyType, detectKeyType } from '../src/index.js';
import sshpk from 'sshpk';
import * as age from 'age-encryption';

// Test utilities
function generateRandomString(length: number = 50): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 !@#$%^&*()';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

interface TestKeyPair {
  type: string;
  publicKey: string;
  privateKey: string;
  description: string;
}

describe('typage-ssh Package Tests', () => {
  let keyPairs: TestKeyPair[] = [];
  let testString: string = '';

  beforeAll(async () => {
    console.log('🔑 Generating test key pairs...');

    // Generate SSH RSA key pair
    const rsaPrivateKey = sshpk.generatePrivateKey('rsa', { bits: 2048 });
    const rsaPublicKey = rsaPrivateKey.toPublic();

    // Generate SSH Ed25519 key pair  
    const ed25519PrivateKey = sshpk.generatePrivateKey('ed25519');
    const ed25519PublicKey = ed25519PrivateKey.toPublic();

    // Generate Age X25519 key pair
    const ageIdentity = await age.generateIdentity();
    const ageRecipient = await age.identityToRecipient(ageIdentity);

    keyPairs = [
      {
        type: 'SSH RSA',
        publicKey: rsaPublicKey.toString('ssh'),
        privateKey: rsaPrivateKey.toString('openssh'),
        description: `RSA ${rsaPrivateKey.size}-bit`
      },
      {
        type: 'SSH Ed25519', 
        publicKey: ed25519PublicKey.toString('ssh'),
        privateKey: ed25519PrivateKey.toString('openssh'),
        description: `Ed25519 ${ed25519PrivateKey.size}-bit`
      },
      {
        type: 'Age X25519',
        publicKey: ageRecipient,
        privateKey: ageIdentity,
        description: 'X25519 (native age)'
      }
    ];

    testString = generateRandomString(80);

    console.log('✅ Generated key pairs:');
    keyPairs.forEach(kp => {
      console.log(`   ${kp.type}: ${kp.description}`);
      console.log(`     Public: ${kp.publicKey.substring(0, 50)}...`);
    });
    console.log(`📝 Test string: "${testString}"`);
  });

  describe('Key Detection', () => {
    it('should correctly detect all key types', () => {
      const [rsaKeys, ed25519Keys, ageKeys] = keyPairs;

      // Test public key detection
      expect(detectKeyType(rsaKeys.publicKey)).toBe(KeyType.SSH_RSA);
      expect(detectKeyType(ed25519Keys.publicKey)).toBe(KeyType.SSH_ED25519);
      expect(detectKeyType(ageKeys.publicKey)).toBe(KeyType.AGE_X25519);

      // Test private key detection  
      expect(detectKeyType(rsaKeys.privateKey)).toBe(KeyType.SSH_RSA);
      expect(detectKeyType(ed25519Keys.privateKey)).toBe(KeyType.SSH_ED25519);
      expect(detectKeyType(ageKeys.privateKey)).toBe(KeyType.AGE_X25519);

      console.log('✅ Key detection working correctly');
    });

    it('should detect unknown key types', () => {
      expect(detectKeyType('invalid-key')).toBe(KeyType.UNKNOWN);
      expect(detectKeyType('')).toBe(KeyType.UNKNOWN);
      expect(detectKeyType('ssh-dsa AAAAB3...')).toBe(KeyType.UNKNOWN);

      console.log('✅ Unknown key detection working correctly');
    });
  });

  describe('Multi-Key Encryption/Decryption', () => {
    let encryptedData: string;

    it('should encrypt to all three public key types', async () => {
      console.log('🔒 Testing multi-recipient encryption...');

      const publicKeys = keyPairs.map(kp => kp.publicKey);
      encryptedData = await encrypt(testString, publicKeys);

      expect(encryptedData).toBeDefined();
      expect(typeof encryptedData).toBe('string');
      expect(encryptedData.length).toBeGreaterThan(0);

      // Should be valid base64
      expect(() => atob(encryptedData)).not.toThrow();

      console.log(`✅ Encrypted ${testString.length} chars to ${encryptedData.length} base64 chars`);
    });

    it('should decrypt with SSH RSA private key', async () => {
      console.log('🔓 Testing SSH RSA decryption...');

      const rsaKeys = keyPairs.find(kp => kp.type === 'SSH RSA')!;
      const decrypted = await decrypt(encryptedData, rsaKeys.privateKey);

      expect(decrypted).toBe(testString);
      console.log('✅ SSH RSA decryption successful');
    });

    it('should decrypt with SSH Ed25519 private key', async () => {
      console.log('🔓 Testing SSH Ed25519 decryption...');

      const ed25519Keys = keyPairs.find(kp => kp.type === 'SSH Ed25519')!;
      const decrypted = await decrypt(encryptedData, ed25519Keys.privateKey);

      expect(decrypted).toBe(testString);
      console.log('✅ SSH Ed25519 decryption successful');
    });

    it('should decrypt with Age X25519 private key', async () => {
      console.log('🔓 Testing Age X25519 decryption...');

      const ageKeys = keyPairs.find(kp => kp.type === 'Age X25519')!;
      const decrypted = await decrypt(encryptedData, ageKeys.privateKey);

      expect(decrypted).toBe(testString);
      console.log('✅ Age X25519 decryption successful');
    });
  });

  describe('Multiple Encryption Cycles', () => {
    it('should handle multiple encrypt/decrypt cycles', async () => {
      console.log('🔄 Testing multiple encryption cycles...');

      const publicKeys = keyPairs.map(kp => kp.publicKey);

      for (let i = 0; i < 5; i++) {
        const randomString = generateRandomString(40 + i * 10);

        // Encrypt
        const encrypted = await encrypt(randomString, publicKeys);

        // Decrypt with each private key
        for (const keyPair of keyPairs) {
          const decrypted = await decrypt(encrypted, keyPair.privateKey);
          expect(decrypted).toBe(randomString);
        }
      }

      console.log('✅ Multiple encryption cycles successful');
    });
  });

  describe('Special Characters and Formats', () => {
    it('should handle Unicode and special characters', async () => {
      console.log('🌍 Testing Unicode and special characters...');

      const testStrings = [
        '',
        ' ',
        'Hello, World! 🌍',
        'Unicode: 你好世界 🚀 🔐',
        'Special chars: àáâãäåæçèéêëìíîïðñòóôõö',
        'Emoji: 😀 😃 😄 😁 😆 🥰 😍 🤩',
        'JSON: {"key": "value", "number": 42, "array": [1,2,3]}',
        'Multiline:\nLine 1\nLine 2\nLine 3\n',
        'Tabs\tand\tspaces   and\nnewlines\r\nand carriage returns'
      ];

      const publicKeys = keyPairs.map(kp => kp.publicKey);

      for (const testStr of testStrings) {
        const encrypted = await encrypt(testStr, publicKeys);

        // Test with one key type for speed (Ed25519)
        const ed25519Keys = keyPairs.find(kp => kp.type === 'SSH Ed25519')!;
        const decrypted = await decrypt(encrypted, ed25519Keys.privateKey);

        expect(decrypted).toBe(testStr);
      }

      console.log('✅ Unicode and special characters handled correctly');
    });
  });

  describe('Single Key Type Encryption', () => {
    it('should work with single SSH RSA key', async () => {
      const rsaKeys = keyPairs.find(kp => kp.type === 'SSH RSA')!;
      const testMsg = 'RSA only encryption test';

      const encrypted = await encrypt(testMsg, [rsaKeys.publicKey]);
      const decrypted = await decrypt(encrypted, rsaKeys.privateKey);

      expect(decrypted).toBe(testMsg);
      console.log('✅ Single RSA key encryption/decryption successful');
    });

    it('should work with single SSH Ed25519 key', async () => {
      const ed25519Keys = keyPairs.find(kp => kp.type === 'SSH Ed25519')!;
      const testMsg = 'Ed25519 only encryption test';

      const encrypted = await encrypt(testMsg, [ed25519Keys.publicKey]);
      const decrypted = await decrypt(encrypted, ed25519Keys.privateKey);

      expect(decrypted).toBe(testMsg);
      console.log('✅ Single Ed25519 key encryption/decryption successful');
    });

    it('should work with single Age key', async () => {
      const ageKeys = keyPairs.find(kp => kp.type === 'Age X25519')!;
      const testMsg = 'Age only encryption test';

      const encrypted = await encrypt(testMsg, [ageKeys.publicKey]);
      const decrypted = await decrypt(encrypted, ageKeys.privateKey);

      expect(decrypted).toBe(testMsg);
      console.log('✅ Single Age key encryption/decryption successful');
    });
  });

  describe('Error Handling', () => {
    it('should handle invalid public keys gracefully', async () => {
      await expect(
        encrypt('test', ['invalid-public-key'])
      ).rejects.toThrow();

      console.log('✅ Invalid public key error handling working');
    });

    it('should handle invalid private keys gracefully', async () => {
      const publicKeys = keyPairs.map(kp => kp.publicKey);
      const encrypted = await encrypt('test', publicKeys);

      await expect(
        decrypt(encrypted, 'invalid-private-key')
      ).rejects.toThrow();

      console.log('✅ Invalid private key error handling working');
    });

    it('should handle invalid base64 encrypted data', async () => {
      const ageKeys = keyPairs.find(kp => kp.type === 'Age X25519')!;

      await expect(
        decrypt('invalid-base64!@#', ageKeys.privateKey)
      ).rejects.toThrow();

      console.log('✅ Invalid encrypted data error handling working');
    });
  });

  describe('sshpk Integration Tests', () => {
    it('should verify Ed25519 to Curve25519 conversion works', async () => {
      console.log('🔄 Testing sshpk derive() method...');

      const ed25519Keys = keyPairs.find(kp => kp.type === 'SSH Ed25519')!;
      
      // Parse the Ed25519 private key
      const ed25519PrivateKey = sshpk.parsePrivateKey(ed25519Keys.privateKey, 'openssh');
      expect(ed25519PrivateKey.type).toBe('ed25519');

      // Use sshpk's derive() method
      const curve25519PrivateKey = ed25519PrivateKey.derive('curve25519');
      expect(curve25519PrivateKey.type).toBe('curve25519');

      // Verify we can get the key parts
      const privateKeyBytes = curve25519PrivateKey.part.k.data;
      const publicKeyBytes = curve25519PrivateKey.part.A.data;
      
      expect(privateKeyBytes).toBeInstanceOf(Buffer);
      expect(publicKeyBytes).toBeInstanceOf(Buffer);
      expect(privateKeyBytes.length).toBe(32); // X25519 private key size
      expect(publicKeyBytes.length).toBe(32);  // X25519 public key size

      console.log('✅ sshpk derive() method working correctly');
    });

    it('should verify RSA key conversion works', async () => {
      console.log('🔧 Testing RSA key conversion...');

      const rsaKeys = keyPairs.find(kp => kp.type === 'SSH RSA')!;
      
      // Parse the RSA private key
      const rsaPrivateKey = sshpk.parsePrivateKey(rsaKeys.privateKey, 'openssh');
      expect(rsaPrivateKey.type).toBe('rsa');
      expect(rsaPrivateKey.size).toBe(2048);

      // Convert to JWK format
      const jwkBuffer = rsaPrivateKey.toBuffer('jwk');
      const jwkObject = JSON.parse(jwkBuffer.toString());

      expect(jwkObject.kty).toBe('RSA');
      expect(jwkObject.n).toBeDefined(); // RSA modulus
      expect(jwkObject.e).toBeDefined(); // RSA public exponent
      expect(jwkObject.d).toBeDefined(); // RSA private exponent

      console.log('✅ RSA key conversion working correctly');
    });
  });

  describe('Base64 Encoding/Decoding', () => {
    it('should produce valid base64 output', async () => {
      const publicKeys = keyPairs.map(kp => kp.publicKey);
      const encrypted = await encrypt('test message', publicKeys);

      // Should be valid base64
      expect(() => atob(encrypted)).not.toThrow();

      // Should not contain invalid base64 characters
      expect(/^[A-Za-z0-9+/]*={0,2}$/.test(encrypted)).toBe(true);

      console.log('✅ Base64 encoding/decoding working correctly');
    });
  });
});

// Performance test (optional)
describe('Performance Tests', () => {
  it('should handle reasonable performance for encryption', async () => {
    console.log('⚡ Testing encryption performance...');

    // Generate keys
    const ed25519PrivateKey = sshpk.generatePrivateKey('ed25519');
    const ed25519PublicKey = ed25519PrivateKey.toPublic();
    const ageIdentity = await age.generateIdentity();
    const ageRecipient = await age.identityToRecipient(ageIdentity);

    const publicKeys = [
      ed25519PublicKey.toString('ssh'),
      ageRecipient
    ];

    const privateKeys = [
      ed25519PrivateKey.toString('openssh'),
      ageIdentity
    ];

    // Test with moderately large text (1KB)
    const largeText = generateRandomString(1024);

    const startTime = Date.now();

    // Encrypt
    const encrypted = await encrypt(largeText, publicKeys);
    const encryptTime = Date.now() - startTime;

    // Decrypt
    const decryptStart = Date.now();
    const decrypted = await decrypt(encrypted, privateKeys[0]);
    const decryptTime = Date.now() - decryptStart;

    expect(decrypted).toBe(largeText);
    expect(encryptTime).toBeLessThan(2000); // Should be under 2 seconds
    expect(decryptTime).toBeLessThan(2000); // Should be under 2 seconds

    console.log(`✅ Performance test results:`);
    console.log(`   Text size: ${largeText.length} chars`);
    console.log(`   Encrypted size: ${encrypted.length} base64 chars`);
    console.log(`   Encryption time: ${encryptTime}ms`);
    console.log(`   Decryption time: ${decryptTime}ms`);
  });
});
