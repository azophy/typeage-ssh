/**
 * SSH RSA Identity and Recipient implementations using ASN.1 DER format
 */

import sshpk from 'sshpk';
import * as age from 'age-encryption';
import type { webcrypto } from 'crypto';

/**
 * SSH RSA Identity implementation
 */
export class SSHRSAIdentity {
  private rsaKey!: sshpk.PrivateKey;
  private rsaCryptoKey: webcrypto.CryptoKey | null = null;

  constructor(private sshPrivateKey: string) {
    // Keys will be initialized in initialize()
  }

  /**
   * Initialize the identity by parsing SSH RSA key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH RSA private key
      this.rsaKey = sshpk.parsePrivateKey(this.sshPrivateKey, 'openssh');

      if (this.rsaKey.type !== 'rsa') {
        throw new Error(`Expected RSA key, got ${this.rsaKey.type}`);
      }

      // Check key size if available - sshpk may not have keySize property
      const keySize = (this.rsaKey as any).size || (this.rsaKey as any).keySize;
      if (keySize && keySize < 2048) {
        throw new Error(`RSA key size is too small: ${keySize}, minimum 2048 bits required`);
      }

      // Convert to Web Crypto API format using PKCS#8 DER format for private key
      const pkcs8Buffer = this.rsaKey.toBuffer('pkcs8');

      this.rsaCryptoKey = await crypto.subtle.importKey(
        'pkcs8',
        pkcs8Buffer,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false, // extractable
        ['decrypt']
      );

    } catch (error) {
      console.error('RSA initialization error details:', error);
      throw new Error(`Failed to initialize SSH RSA identity: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Identity interface
   */
  async unwrapFileKey(stanzas: age.Stanza[]): Promise<Uint8Array | null> {
    // Find ssh-rsa stanza (first argument should be 'ssh-rsa')
    const stanza = stanzas.find(s => s.args[0] === 'ssh-rsa');
    if (!stanza) {
      return null;
    }

    return await this.unwrapStanza(stanza);
  }

  /**
   * Helper method to unwrap a single stanza
   */
  private async unwrapStanza(stanza: age.Stanza): Promise<Uint8Array> {
    if (!this.rsaCryptoKey) {
      throw new Error('Identity not initialized');
    }

    try {
      // Decrypt the file key using RSA-OAEP directly
      const decryptedKey = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP', label: new Uint8Array() },
        this.rsaCryptoKey,
        stanza.body
      );

      return new Uint8Array(decryptedKey);

    } catch (error) {
      throw new Error(`Failed to unwrap with RSA key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHKey(sshPrivateKey: string): Promise<SSHRSAIdentity> {
    const identity = new SSHRSAIdentity(sshPrivateKey);
    await identity.initialize();
    return identity;
  }
}

/**
 * SSH RSA Recipient implementation
 */
export class SSHRSARecipient {
  private rsaKey!: sshpk.Key;
  private rsaCryptoKey: webcrypto.CryptoKey | null = null;
  private recipientFingerprint: Uint8Array;

  constructor(private sshPublicKey: string, fingerprint: Uint8Array) {
    this.recipientFingerprint = fingerprint;
  }

  /**
   * Initialize the recipient by parsing SSH RSA key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH RSA public key (use 'ssh' format for public keys)
      this.rsaKey = sshpk.parseKey(this.sshPublicKey, 'ssh');

      if (this.rsaKey.type !== 'rsa') {
        throw new Error(`Expected RSA key, got ${this.rsaKey.type}`);
      }

      // Check key size if available - sshpk may not have keySize property
      const keySize = (this.rsaKey as any).size || (this.rsaKey as any).keySize;
      if (keySize && keySize < 2048) {
        throw new Error(`RSA key size is too small: ${keySize}, minimum 2048 bits required`);
      }

      // Convert RSA public key to JWK format
      const parts = (this.rsaKey as any).parts;
      const nPart = parts.find((p: any) => p.name === 'n');
      const ePart = parts.find((p: any) => p.name === 'e');

      if (!nPart || !ePart) {
        throw new Error('Missing required RSA public key components');
      }

      // Create JWK for public key
      const jwk = {
        kty: 'RSA',
        n: nPart.data.toString('base64url'),
        e: ePart.data.toString('base64url'),
      };

      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false, // extractable
        ['encrypt']
      );

    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Recipient interface
   */
  async wrapFileKey(fileKey: Uint8Array): Promise<age.Stanza[]> {
    if (!this.rsaCryptoKey) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Encrypt file key directly with RSA-OAEP
      const encryptedFileKey = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP', label: new Uint8Array() },
        this.rsaCryptoKey,
        fileKey
      );

      return [new age.Stanza(
        ['ssh-rsa'], // args: first argument is the recipient type
        new Uint8Array(encryptedFileKey) // body: RSA-encrypted file key
      )];

    } catch (error) {
      throw new Error(`Failed to wrap with RSA key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method from SSH public key string
   */
  static async fromSSHPublicKey(sshPublicKey: string): Promise<SSHRSARecipient> {
    // Calculate fingerprint from public key
    const key = sshpk.parseKey(sshPublicKey, 'ssh');
    const fingerprintHex = key.fingerprint('sha256').toString();
    // Convert hex string to Uint8Array
    const fingerprint = new Uint8Array(fingerprintHex.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));

    const recipient = new SSHRSARecipient(sshPublicKey, fingerprint);
    await recipient.initialize();
    return recipient;
  }
}
