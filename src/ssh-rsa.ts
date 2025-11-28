/**
 * SSH RSA Identity and Recipient implementations using key wrapping strategy
 */

import sshpk from 'sshpk';
import * as age from 'age-encryption';
import type { webcrypto } from 'crypto';

/**
 * SSH RSA Identity using key wrapping approach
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
      
      // Convert to Web Crypto API format using pem format
      const pem = this.rsaKey.toBuffer('pem');
      const jwkObject = await this.rsaToJwk(pem.toString(), this.rsaKey);
      
      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['decrypt']
      );

    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA identity: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Helper to convert RSA key to JWK format
   */
  private async rsaToJwk(pem: string, key: sshpk.PrivateKey | sshpk.Key): Promise<any> {
    try {
      // Extract key parts from sshpk key
      const parts = (key as any).parts || (key as any)._parts;

      if (!parts || !Array.isArray(parts)) {
        throw new Error('Invalid key parts structure');
      }

      // Helper to convert Buffer to base64url
      const toBase64Url = (buffer: Buffer | undefined): string | undefined => {
        if (!buffer) return undefined;
        return buffer.toString('base64')
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=/g, '');
      };

      // Build JWK object for RSA
      const nPart = parts.find((p: any) => p.name === 'n');
      const ePart = parts.find((p: any) => p.name === 'e');

      if (!nPart?.data || !ePart?.data) {
        throw new Error('Missing required RSA public key components (n, e)');
      }

      const jwk: any = {
        kty: 'RSA',
        use: 'enc',  // Key usage for encryption/decryption
        n: toBase64Url(nPart.data),
        e: toBase64Url(ePart.data),
      };

      // Add private key components if this is a private key
      const isPrivate = key.constructor.name.includes('PrivateKey');
      if (isPrivate) {
        const dPart = parts.find((p: any) => p.name === 'd');
        const pPart = parts.find((p: any) => p.name === 'p');
        const qPart = parts.find((p: any) => p.name === 'q');
        const dmpPart = parts.find((p: any) => p.name === 'dmp1');
        const dmqPart = parts.find((p: any) => p.name === 'dmq1');
        const iqmpPart = parts.find((p: any) => p.name === 'iqmp');

        if (!dPart?.data) {
          throw new Error('Missing required RSA private key component (d)');
        }

        jwk.d = toBase64Url(dPart.data);
        if (pPart?.data) jwk.p = toBase64Url(pPart.data);
        if (qPart?.data) jwk.q = toBase64Url(qPart.data);
        if (dmpPart?.data) jwk.dp = toBase64Url(dmpPart.data);
        if (dmqPart?.data) jwk.dq = toBase64Url(dmqPart.data);
        if (iqmpPart?.data) jwk.qi = toBase64Url(iqmpPart.data);
      }

      return jwk;
    } catch (error) {
      throw new Error(`Failed to convert RSA key to JWK: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Identity interface
   */
  async unwrapFileKey(stanzas: age.Stanza[]): Promise<Uint8Array | null> {
    // Find ssh-rsa stanza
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

    // Check if this is our custom RSA stanza
    if (stanza.args[0] !== 'ssh-rsa') {
      throw new Error(`Unsupported stanza type for RSA identity: ${stanza.args[0]}`);
    }

    try {
      // Decrypt the RSA-encrypted symmetric key
      const encryptedSymmetricKey = stanza.body;
      const symmetricKey = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        encryptedSymmetricKey
      );

      return new Uint8Array(symmetricKey);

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
 * SSH RSA Recipient using key wrapping approach
 */
export class SSHRSARecipient {
  private rsaKey!: sshpk.Key;
  private rsaCryptoKey: webcrypto.CryptoKey | null = null;

  constructor(private sshPublicKey: string) {
    // Key will be initialized in initialize()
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
      
      // Convert to Web Crypto API format using pem format
      const pem = this.rsaKey.toBuffer('pem');
      const jwkObject = await this.rsaToJwk(pem.toString(), this.rsaKey);
      
      this.rsaCryptoKey = await crypto.subtle.importKey(
        'jwk',
        jwkObject,
        { name: 'RSA-OAEP', hash: 'SHA-256' },
        false,
        ['encrypt']
      );
      
    } catch (error) {
      throw new Error(`Failed to initialize SSH RSA recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Helper to convert RSA key to JWK format
   */
  private async rsaToJwk(pem: string, key: sshpk.PrivateKey | sshpk.Key): Promise<any> {
    try {
      // Extract key parts from sshpk key
      const parts = (key as any).parts || (key as any)._parts;

      if (!parts || !Array.isArray(parts)) {
        throw new Error('Invalid key parts structure');
      }

      // Helper to convert Buffer to base64url
      const toBase64Url = (buffer: Buffer | undefined): string | undefined => {
        if (!buffer) return undefined;
        return buffer.toString('base64')
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=/g, '');
      };

      // Build JWK object for RSA
      const nPart = parts.find((p: any) => p.name === 'n');
      const ePart = parts.find((p: any) => p.name === 'e');

      if (!nPart?.data || !ePart?.data) {
        throw new Error('Missing required RSA public key components (n, e)');
      }

      const jwk: any = {
        kty: 'RSA',
        use: 'enc',  // Key usage for encryption/decryption
        n: toBase64Url(nPart.data),
        e: toBase64Url(ePart.data),
      };

      // Add private key components if this is a private key
      const isPrivate = key.constructor.name.includes('PrivateKey');
      if (isPrivate) {
        const dPart = parts.find((p: any) => p.name === 'd');
        const pPart = parts.find((p: any) => p.name === 'p');
        const qPart = parts.find((p: any) => p.name === 'q');
        const dmpPart = parts.find((p: any) => p.name === 'dmp1');
        const dmqPart = parts.find((p: any) => p.name === 'dmq1');
        const iqmpPart = parts.find((p: any) => p.name === 'iqmp');

        if (!dPart?.data) {
          throw new Error('Missing required RSA private key component (d)');
        }

        jwk.d = toBase64Url(dPart.data);
        if (pPart?.data) jwk.p = toBase64Url(pPart.data);
        if (qPart?.data) jwk.q = toBase64Url(qPart.data);
        if (dmpPart?.data) jwk.dp = toBase64Url(dmpPart.data);
        if (dmqPart?.data) jwk.dq = toBase64Url(dmqPart.data);
        if (iqmpPart?.data) jwk.qi = toBase64Url(iqmpPart.data);
      }

      return jwk;
    } catch (error) {
      throw new Error(`Failed to convert RSA key to JWK: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Recipient interface
   * The fileKey is the key that will be used to encrypt the actual file content.
   * We need to encrypt this fileKey with the RSA public key.
   */
  async wrapFileKey(fileKey: Uint8Array): Promise<age.Stanza[]> {
    if (!this.rsaCryptoKey) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Encrypt the provided fileKey directly with RSA public key
      const encryptedFileKey = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        fileKey
      );

      // Create custom age stanza for RSA-wrapped file key
      return [new age.Stanza(
        ['ssh-rsa'], // RSA recipient identifier
        new Uint8Array(encryptedFileKey) // RSA-encrypted file key
      )];

    } catch (error) {
      console.log('wrapFIleKey error', error)
      throw new Error(`Failed to wrap with RSA key: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method from SSH public key string
   */
  static async fromSSHPublicKey(sshPublicKey: string): Promise<SSHRSARecipient> {
    const recipient = new SSHRSARecipient(sshPublicKey);
    await recipient.initialize();
    return recipient;
  }
}
