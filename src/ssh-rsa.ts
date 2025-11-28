/**
 * SSH RSA Identity and Recipient implementations using the reference age approach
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

      // Convert to Web Crypto API format using JWK
      const jwkObject = await this.rsaToJwk(this.rsaKey);

      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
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
   * Helper to convert RSA key to JWK format
   */
  private rsaToJwk(key: sshpk.PrivateKey | sshpk.Key): Promise<any> {
    return new Promise((resolve, reject) => {
      try {
        // Extract key parts from sshpk key
        const parts = (key as any).parts || (key as any)._parts;

        if (!parts) {
          reject(new Error('Could not extract key parts'));
          return;
        }

        // Function to safely convert binary data to base64url
        const toBase64Url = (data: any) => {
          if (!data) return undefined;

          let buffer;
          if (Buffer.isBuffer(data)) {
            buffer = data;
          } else if (data instanceof Uint8Array) {
            buffer = Buffer.from(data);
          } else {
            buffer = Buffer.from(data);
          }

          // Check if buffer is empty
          if (!buffer || buffer.length === 0) {
            return undefined;
          }

          return buffer.toString('base64url');
        };

        // For RSA public key components (n, e)
        const nPart = parts.find((p: any) => p.name === 'n');
        const ePart = parts.find((p: any) => p.name === 'e');

        if (!nPart || !ePart) {
          reject(new Error('Could not find required RSA key components (n, e)'));
          return;
        }

        // Build JWK object for RSA - ensure no undefined values
        const jwk: any = {
          kty: 'RSA',
          n: toBase64Url(nPart.data),
          e: toBase64Url(ePart.data),
        };

        // Verify that we have the minimum required fields
        if (!jwk.n || !jwk.e) {
          reject(new Error('Could not extract essential RSA key components (n, e)'));
          return;
        }

        // Add private key components if this is a private key
        const isPrivate = key.type === 'rsa' && 'part' in key && typeof (key as any).part === 'object';
        if (isPrivate) {
          const dPart = parts.find((p: any) => p.name === 'd');
          const pPart = parts.find((p: any) => p.name === 'p');
          const qPart = parts.find((p: any) => p.name === 'q');
          const dmpPart = parts.find((p: any) => p.name === 'dmp1');
          const dmqPart = parts.find((p: any) => p.name === 'dmq1');
          const iqmpPart = parts.find((p: any) => p.name === 'iqmp');

          // Only add private components if they exist and are not undefined
          if (dPart && dPart.data) jwk.d = toBase64Url(dPart.data);
          if (pPart && pPart.data) jwk.p = toBase64Url(pPart.data);
          if (qPart && qPart.data) jwk.q = toBase64Url(qPart.data);
          if (dmpPart && dmpPart.data) jwk.dp = toBase64Url(dmpPart.data);
          if (dmqPart && dmqPart.data) jwk.dq = toBase64Url(dmqPart.data);
          if (iqmpPart && iqmpPart.data) jwk.qi = toBase64Url(iqmpPart.data);
        }

        // For RSA-OAEP, we only need the basic private exponent 'd' in addition to public components
        if (isPrivate && !jwk.d) {
          reject(new Error('Missing required private exponent (d) for RSA private key'));
          return;
        }

        resolve(jwk);
      } catch (error) {
        console.error('Error creating RSA JWK:', error);
        reject(error);
      }
    });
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

      // Convert to Web Crypto API format using JWK
      const jwkObject = await this.rsaToJwk(this.rsaKey);

      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false, // extractable
        ['encrypt']
      );

    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Helper to convert RSA key to JWK format
   */
  private rsaToJwk(key: sshpk.PrivateKey | sshpk.Key): Promise<any> {
    return new Promise((resolve, reject) => {
      try {
        // Extract key parts from sshpk key
        const parts = (key as any).parts || (key as any)._parts;

        if (!parts) {
          reject(new Error('Could not extract key parts'));
          return;
        }

        // Function to safely convert binary data to base64url
        const toBase64Url = (data: any) => {
          if (!data) return undefined;
          let buffer;
          if (Buffer.isBuffer(data)) {
            buffer = data;
          } else if (data instanceof Uint8Array) {
            buffer = Buffer.from(data);
          } else {
            buffer = Buffer.from(data);
          }
          return buffer.toString('base64url');
        };

        // Build JWK object for RSA
        const jwk: any = {
          kty: 'RSA',
          n: toBase64Url(parts.find((p: any) => p.name === 'n')?.data),
          e: toBase64Url(parts.find((p: any) => p.name === 'e')?.data),
        };

        // Verify that we have the minimum required fields (public key only)
        if (!jwk.n || !jwk.e) {
          reject(new Error('Could not extract essential RSA key components (n, e)'));
          return;
        }

        resolve(jwk);
      } catch (error) {
        reject(error);
      }
    });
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
