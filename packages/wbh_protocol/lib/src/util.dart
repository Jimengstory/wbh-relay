import 'dart:convert';
import 'dart:math';

final Random _rng = Random.secure();

/// Cryptographically secure random bytes.
List<int> randomBytes(int n) => List<int>.generate(n, (_) => _rng.nextInt(256));

/// Random URL-safe id (default 128 bit).
String randomId([int bytes = 16]) => b64uEncode(randomBytes(bytes));

String b64uEncode(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

List<int> b64uDecode(String s) {
  final pad = (4 - s.length % 4) % 4;
  return base64Url.decode(s + ('=' * pad));
}

String hexEncode(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

List<int> hexDecode(String hex) {
  final clean = hex.replaceAll(':', '').toLowerCase();
  if (clean.length.isOdd) throw const FormatException('odd hex length');
  return List<int>.generate(
    clean.length ~/ 2,
    (i) => int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16),
  );
}

/// Constant-time comparison of two strings.
bool constantTimeEquals(String a, String b) {
  if (a.length != b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) {
    r |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return r == 0;
}

int nowMs() => DateTime.now().millisecondsSinceEpoch;
