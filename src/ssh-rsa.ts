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
    // Extract key parts from sshpk key
    const parts = (key as any).parts || (key as any)._parts;

    // Build JWK object for RSA
    const jwk: any = {
      kty: 'RSA',
      n: parts.find((p: any) => p.name === 'n')?.data.toString('base64url'),
      e: parts.find((p: any) => p.name === 'e')?.data.toString('base64url'),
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

      if (dPart) jwk.d = dPart.data.toString('base64url');
      if (pPart) jwk.p = pPart.data.toString('base64url');
      if (qPart) jwk.q = qPart.data.toString('base64url');
      if (dmpPart) jwk.dp = dmpPart.data.toString('base64url');
      if (dmqPart) jwk.dq = dmqPart.data.toString('base64url');
      if (iqmpPart) jwk.qi = iqmpPart.data.toString('base64url');
    }

    return jwk;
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
      // Decrypt the wrapped X25519 private key using RSA
      const wrappedX25519Key = stanza.body;
      const x25519KeyBytes = await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        wrappedX25519Key
      );

      // Import the unwrapped X25519 private key
      const x25519PrivateKey = await crypto.subtle.importKey(
        'raw',
        x25519KeyBytes,
        { name: 'X25519' },
        false,
        ['deriveBits']
      );

      // Perform X25519 key agreement with the ephemeral public key
      const ephemeralPublicKeyBytes = Buffer.from(stanza.args[1], 'base64');
      const ephemeralPublicKey = await crypto.subtle.importKey(
        'raw',
        ephemeralPublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );

      // Derive shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: ephemeralPublicKey },
        x25519PrivateKey,
        256
      );

      return new Uint8Array(sharedSecret);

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
    // Extract key parts from sshpk key
    const parts = (key as any).parts || (key as any)._parts;

    // Build JWK object for RSA
    const jwk: any = {
      kty: 'RSA',
      n: parts.find((p: any) => p.name === 'n')?.data.toString('base64url'),
      e: parts.find((p: any) => p.name === 'e')?.data.toString('base64url'),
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

      if (dPart) jwk.d = dPart.data.toString('base64url');
      if (pPart) jwk.p = pPart.data.toString('base64url');
      if (qPart) jwk.q = qPart.data.toString('base64url');
      if (dmpPart) jwk.dp = dmpPart.data.toString('base64url');
      if (dmqPart) jwk.dq = dmqPart.data.toString('base64url');
      if (iqmpPart) jwk.qi = iqmpPart.data.toString('base64url');
    }

    return jwk;
  }

  /**
   * Required by age-encryption Recipient interface
   */
  async wrapFileKey(fileKey: Uint8Array): Promise<age.Stanza[]> {
    if (!this.rsaCryptoKey) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Generate a fresh X25519 key pair for this encryption
      const x25519KeyPair = await crypto.subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits']
      ) as unknown as webcrypto.CryptoKeyPair;

      // Export X25519 private key to encrypt it with RSA
      const x25519PrivateKeyBytes = await crypto.subtle.exportKey(
        'raw',
        x25519KeyPair.privateKey
      );

      // Encrypt X25519 private key with RSA public key
      const wrappedX25519Key = await crypto.subtle.encrypt(
        { name: 'RSA-OAEP' },
        this.rsaCryptoKey,
        x25519PrivateKeyBytes
      );

      // Export X25519 public key for the stanza
      const x25519PublicKeyBytes = await crypto.subtle.exportKey(
        'raw',
        x25519KeyPair.publicKey
      );

      // Create custom age stanza for RSA-wrapped X25519
      const x25519PublicKeyBase64 = Buffer.from(x25519PublicKeyBytes).toString('base64');

      return [new age.Stanza(
        ['ssh-rsa', x25519PublicKeyBase64], // X25519 ephemeral public key
        new Uint8Array(wrappedX25519Key)    // RSA-encrypted X25519 private key
      )];

    } catch (error) {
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
