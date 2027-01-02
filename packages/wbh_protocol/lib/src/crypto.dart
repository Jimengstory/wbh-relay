import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import 'util.dart';

/// End-to-end crypto. The relay server never sees keys or plaintext.
///
/// * Identity: X25519 key pair per phone (32-byte seed stored on device).
/// * Session key: HKDF-SHA256(X25519(me, partner), salt = sorted pubkeys).
/// * Payloads: XChaCha20-Poly1305 with random 24-byte nonce;
///   AAD binds sender device id and envelope kind.
class WbhCrypto {
  static final X25519 _x25519 = X25519();
  static final Xchacha20 _aead = Xchacha20.poly1305Aead();
  static final Hkdf _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
  static final Sha256 _sha256 = Sha256();

  // ---- identity -----------------------------------------------------------

  static List<int> newSeed() => randomBytes(32);

  static Future<SimpleKeyPair> keyPairFromSeed(List<int> seed) =>
      _x25519.newKeyPairFromSeed(seed);

  static Future<List<int>> publicKeyOf(List<int> seed) async {
    final kp = await keyPairFromSeed(seed);
    return (await kp.extractPublicKey()).bytes;
  }

  // ---- session ------------------------------------------------------------

  static bool _isAllZero(List<int> bytes) => bytes.every((b) => b == 0);

  static void _validatePubKey(List<int> pub) {
    if (pub.length != 32 || _isAllZero(pub)) {
      throw ArgumentError('Invalid X25519 public key');
    }
  }

  static Future<SecretKey> sessionKey({
    required List<int> mySeed,
    required List<int> partnerPub,
  }) async {
    _validatePubKey(partnerPub);
    final kp = await keyPairFromSeed(mySeed);
    final myPub = (await kp.extractPublicKey()).bytes;
    final shared = await _x25519.sharedSecretKey(
      keyPair: kp,
      remotePublicKey: SimplePublicKey(partnerPub, type: KeyPairType.x25519),
    );
    return _hkdf.deriveKey(
      secretKey: shared,
      nonce: _sortedConcat(myPub, partnerPub),
      info: utf8.encode('wbh-session-v1'),
    );
  }

  /// Short human-comparable safety number, identical on both phones.
  static Future<String> safetyNumber(List<int> pubA, List<int> pubB) async {
    final h = (await _sha256.hash(_sortedConcat(pubA, pubB))).bytes;
    final groups = <String>[];
    for (var i = 0; i < 4; i++) {
      final v = (h[i * 3] << 16) | (h[i * 3 + 1] << 8) | h[i * 3 + 2];
      groups.add((v % 100000).toString().padLeft(5, '0'));
    }
    return groups.join(' ');
  }

  // ---- payload sealing ----------------------------------------------------

  static Future<String> seal(
    SecretKey key,
    Map<String, dynamic> payload, {
    required String senderId,
    required String kind,
  }) async {
    final box = await _aead.encrypt(
      utf8.encode(jsonEncode(payload)),
      secretKey: key,
      nonce: randomBytes(24),
      aad: utf8.encode('$senderId|$kind'),
    );
    return b64uEncode(box.concatenation());
  }

  /// Throws [SecretBoxAuthenticationError] if tampered / wrong key.
  static Future<Map<String, dynamic>> open(
    SecretKey key,
    String blob, {
    required String senderId,
    required String kind,
  }) async {
    final box = SecretBox.fromConcatenation(
      b64uDecode(blob),
      nonceLength: 24,
      macLength: 16,
    );
    final clear = await _aead.decrypt(
      box,
      secretKey: key,
      aad: utf8.encode('$senderId|$kind'),
    );
    return jsonDecode(utf8.decode(clear)) as Map<String, dynamic>;
  }

  // ---- pairing ------------------------------------------------------------

  /// Value the server stores/compares; reveals nothing about the secret.
  static Future<String> joinProof(List<int> joinSecret) async {
    final h = await _sha256.hash([...utf8.encode('wbh-join-v1|'), ...joinSecret]);
    return hexEncode(h.bytes);
  }

  static Future<SecretKey> _pairSealKey(List<int> joinSecret) => _hkdf.deriveKey(
        secretKey: SecretKey(joinSecret),
        nonce: utf8.encode('wbh-pair-v1'),
        info: utf8.encode('seal'),
      );

  /// Joiner encrypts its public key with a key only the inviter can derive.
  static Future<String> sealJoinerKey(List<int> joinSecret, List<int> joinerPub) async {
    final key = await _pairSealKey(joinSecret);
    return seal(key, {'pub': b64uEncode(joinerPub)}, senderId: 'join', kind: 'pair');
  }

  static Future<List<int>> openJoinerKey(List<int> joinSecret, String sealed) async {
    final key = await _pairSealKey(joinSecret);
    final m = await open(key, sealed, senderId: 'join', kind: 'pair');
    final pub = b64uDecode(m['pub'] as String);
    _validatePubKey(pub);
    return pub;
  }

  // ---- misc ---------------------------------------------------------------

  static Future<String> sha256Hex(List<int> data) async =>
      hexEncode((await _sha256.hash(data)).bytes);

  static List<int> _sortedConcat(List<int> a, List<int> b) {
    for (var i = 0; i < a.length && i < b.length; i++) {
      if (a[i] != b[i]) return a[i] < b[i] ? [...a, ...b] : [...b, ...a];
    }
    return a.length <= b.length ? [...a, ...b] : [...b, ...a];
  }
}
