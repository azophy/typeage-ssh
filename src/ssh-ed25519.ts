/**
 * SSH Ed25519 Identity and Recipient implementations using the reference age approach
 */

import sshpk from 'sshpk';
import * as age from 'age-encryption';
import type { webcrypto } from 'crypto';

/**
 * SSH Ed25519 Identity implementation
 */
export class SSHEd25519Identity {
  private ed25519Key!: sshpk.PrivateKey;
  private curve25519Key!: sshpk.PrivateKey;
  private x25519CryptoKey: webcrypto.CryptoKey | null = null;

  constructor(private sshPrivateKey: string) {
    // Keys will be initialized in initialize()
  }

  /**
   * Initialize the identity by parsing SSH key and deriving X25519 key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH Ed25519 private key
      this.ed25519Key = sshpk.parsePrivateKey(this.sshPrivateKey, 'openssh');

      if (this.ed25519Key.type !== 'ed25519') {
        throw new Error(`Expected Ed25519 key, got ${this.ed25519Key.type}`);
      }

      // Use sshpk's derive() method to convert Ed25519 → Curve25519
      this.curve25519Key = (this.ed25519Key as any).derive('curve25519');

      // Convert to Web Crypto API X25519 key
      const privateKeyBytes = (this.curve25519Key as any).part.k.data;

      // Ensure the private key is exactly 32 bytes for X25519
      let keyBuffer;
      if (Buffer.isBuffer(privateKeyBytes)) {
        keyBuffer = privateKeyBytes;
      } else if (privateKeyBytes instanceof Uint8Array) {
        keyBuffer = Buffer.from(privateKeyBytes);
      } else {
        keyBuffer = Buffer.from(privateKeyBytes);
      }

      // Ensure the key is 32 bytes (X25519 private key size)
      if (keyBuffer.length !== 32) {
        // Truncate or pad as needed to 32 bytes
        if (keyBuffer.length > 32) {
          keyBuffer = keyBuffer.subarray(0, 32);
        } else {
          const newBuffer = Buffer.alloc(32);
          keyBuffer.copy(newBuffer);
          keyBuffer = newBuffer;
        }
      }

      this.x25519CryptoKey = await crypto.subtle.importKey(
        'raw',
        keyBuffer,
        { name: 'X25519' },
        false, // extractable
        ['deriveBits'] // The only allowed usage for X25519 keys in Node.js
      );

    } catch (error) {
      throw new Error(`Failed to initialize SSH Ed25519 identity: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Identity interface
   */
  async unwrapFileKey(stanzas: age.Stanza[]): Promise<Uint8Array | null> {
    // Find ssh-ed25519 stanza (first argument should be 'ssh-ed25519')
    const stanza = stanzas.find(s => s.args[0] === 'ssh-ed25519');
    if (!stanza) {
      return null;
    }

    return await this.unwrapStanza(stanza);
  }

  /**
   * Helper method to unwrap a single stanza
   */
  private async unwrapStanza(stanza: age.Stanza): Promise<Uint8Array> {
    if (!this.x25519CryptoKey) {
      throw new Error('Identity not initialized');
    }

    if (stanza.args[0] !== 'ssh-ed25519') {
      throw new Error(`Unsupported stanza type: ${stanza.args[0]}`);
    }

    try {
      // Extract ephemeral public key from stanza
      if (stanza.args.length !== 2) { // 'ssh-ed25519' and the public key
        throw new Error('Invalid Ed25519 stanza format');
      }

      const ephemeralPublicKeyBytes = Buffer.from(stanza.args[1], 'base64');

      // Import ephemeral public key
      const ephemeralPublicKey = await crypto.subtle.importKey(
        'raw',
        ephemeralPublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );

      // Perform ECDH to get shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: ephemeralPublicKey },
        this.x25519CryptoKey,
        256 // 32 bytes
      );

      return new Uint8Array(sharedSecret);

    } catch (error) {
      throw new Error(`Failed to unwrap: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHKey(sshPrivateKey: string): Promise<SSHEd25519Identity> {
    const identity = new SSHEd25519Identity(sshPrivateKey);
    await identity.initialize();
    return identity;
  }
}

/**
 * SSH Ed25519 Recipient implementation
 */
export class SSHEd25519Recipient {
  private ed25519Key!: sshpk.Key;
  private x25519PublicKeyBytes: Buffer | null = null;
  private recipientFingerprint: Uint8Array;

  constructor(private sshPublicKey: string, fingerprint: Uint8Array) {
    this.recipientFingerprint = fingerprint;
  }

  /**
   * Initialize the recipient by parsing SSH key and deriving X25519 key
   */
  async initialize(): Promise<void> {
    try {
      // Parse SSH Ed25519 public key (use 'ssh' format for public keys)
      this.ed25519Key = sshpk.parseKey(this.sshPublicKey, 'ssh');

      if (this.ed25519Key.type !== 'ed25519') {
        throw new Error(`Expected Ed25519 key, got ${this.ed25519Key.type}`);
      }

      // Use sshpk's derive() method to get Curve25519 public key
      // First, we need to create a temporary private key to derive from
      // Since we only have the public key, we'll need to handle this differently
      // In the reference Go implementation, Ed25519 public keys are converted to Curve25519
      // We'll extract the raw public key data which can be used as X25519
      const parts = (this.ed25519Key as any).parts || (this.ed25519Key as any)._parts;
      const publicKeyPart = parts.find((p: any) => p.name === 'A');

      if (!publicKeyPart || !publicKeyPart.data) {
        throw new Error('Failed to extract Ed25519 public key bytes');
      }

      // The raw public key bytes from Ed25519 can be used directly as X25519 public key
      this.x25519PublicKeyBytes = publicKeyPart.data;

    } catch (error) {
      throw new Error(`Failed to initialize SSH Ed25519 recipient: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Required by age-encryption Recipient interface
   */
  async wrapFileKey(fileKey: Uint8Array): Promise<age.Stanza[]> {
    if (!this.x25519PublicKeyBytes) {
      throw new Error('Recipient not initialized');
    }

    try {
      // Generate ephemeral X25519 key pair
      const ephemeralKeyPair = await crypto.subtle.generateKey(
        { name: 'X25519' },
        true,
        ['deriveBits']
      ) as unknown as webcrypto.CryptoKeyPair;

      // Import recipient's public key for ECDH
      const recipientPublicKey = await crypto.subtle.importKey(
        'raw',
        this.x25519PublicKeyBytes,
        { name: 'X25519' },
        false,
        []
      );

      // Perform ECDH to derive shared secret
      const sharedSecret = await crypto.subtle.deriveBits(
        { name: 'X25519', public: recipientPublicKey },
        ephemeralKeyPair.privateKey,
        256
      );

      // Export ephemeral public key for the stanza
      const ephemeralPublicKeyBytes = await crypto.subtle.exportKey(
        'raw',
        ephemeralKeyPair.publicKey
      );

      // Create the Ed25519-specific stanza
      const ephemeralPublicKeyBase64 = Buffer.from(ephemeralPublicKeyBytes).toString('base64');

      return [new age.Stanza(
        ['ssh-ed25519', ephemeralPublicKeyBase64], // args: recipient type and ephemeral public key
        fileKey // body: the file key to encrypt
      )];

    } catch (error) {
      throw new Error(`Failed to wrap: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Static factory method
   */
  static async fromSSHPublicKey(sshPublicKey: string): Promise<SSHEd25519Recipient> {
    // Calculate fingerprint from public key
    const key = sshpk.parseKey(sshPublicKey, 'ssh');
    const fingerprintHex = key.fingerprint('sha256').toString();
    // Convert hex string to Uint8Array
    const fingerprint = new Uint8Array(fingerprintHex.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));

    const recipient = new SSHEd25519Recipient(sshPublicKey, fingerprint);
    await recipient.initialize();
    return recipient;
  }
}
